//! Multi-process tests for `harden_process` and `SecretBuf` locking limits.
//!
//! The test binary re-executes itself as a helper child (`helper_child`, selected by the
//! `SERENO_SECMEM_HELPER` environment variable). Hardening is process-wide and irreversible, so it
//! is only ever applied to a child, never to the test process.
//!
//! Ptrace model: the child is a descendant of the test process, so Yama
//! (`kernel.yama.ptrace_scope` = 1) would allow `PTRACE_ATTACH` to it. Only the non-dumpable flag
//! can refuse it, which makes the plain-child control a real control: it proves the attach is
//! permitted by the environment and that hardening is what blocks it.
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::FileExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use sereno_secmem::{ErrorKind, SecretBuf, harden_process};

const MODE_VAR: &str = "SERENO_SECMEM_HELPER";
const MARKER_VAR: &str = "SERENO_SECMEM_ENV_MARKER";
const MARKER_ENV: &str = "environ-marker-7c1f3a";
const MARKER_MEM: &[u8] = b"memory-marker-5e9d02b4";

/// Helper child. A no-op when run as a normal test.
#[test]
fn helper_child() {
    let Ok(mode) = std::env::var(MODE_VAR) else {
        return;
    };
    match mode.as_str() {
        "hardened" | "plain" => {
            if mode == "hardened" {
                harden_process().unwrap();
                // Repeating it must be harmless.
                harden_process().unwrap();
            }
            let secret: Vec<u8> = MARKER_MEM.to_vec();
            let addr = secret.as_ptr() as usize;
            let (core_soft, core_hard) = core_limit();
            // SAFETY: `PR_GET_DUMPABLE` takes no arguments.
            let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
            println!("\nREADY {addr} {core_soft} {core_hard} {dumpable}");
            // Block until the parent closes our stdin (or dies), keeping `secret` alive.
            let _ = std::io::stdin().read_to_end(&mut Vec::new());
            drop(secret);
        }
        "memlock0" => {
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: valid `rlimit` that outlives the call.
            let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const zero) };
            assert_eq!(rc, 0);
            match SecretBuf::new(16) {
                Ok(_) => println!("\nRESULT ok"),
                Err(e) => println!("\nRESULT err {:?} {}", e.kind(), e.os_error().unwrap_or(-1)),
            }
        }
        other => unreachable!("unknown helper mode {other}"),
    }
}

fn core_limit() -> (u64, u64) {
    let mut lim = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: `lim` is a valid out-parameter.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut lim) };
    assert_eq!(rc, 0);
    (lim.rlim_cur, lim.rlim_max)
}

struct Helper {
    child: Child,
    stdin: Option<ChildStdin>,
    /// Kept open so the child never hits a broken pipe.
    _stdout: BufReader<ChildStdout>,
    pid: libc::pid_t,
    addr: u64,
    core: (u64, u64),
    dumpable: i32,
}

impl Helper {
    fn spawn(mode: &str) -> Self {
        let mut child = spawn_mode(mode, Stdio::piped());
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let mut ready = None;
        let mut stdout = BufReader::new(stdout);
        let mut line = String::new();
        while stdout.read_line(&mut line).unwrap() > 0 {
            let line = std::mem::take(&mut line);
            let line = line.trim_end();
            if let Some(rest) = line.strip_prefix("READY ") {
                ready = Some(rest.to_owned());
                break;
            }
        }
        let ready = ready.expect("helper exited before READY");
        let nums: Vec<u64> = ready.split(' ').map(|n| n.parse().unwrap()).collect();
        Self {
            child,
            stdin,
            _stdout: stdout,
            pid,
            addr: nums[0],
            core: (nums[1], nums[2]),
            dumpable: i32::try_from(nums[3]).unwrap(),
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_mode(mode: &str, stdin: Stdio) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "helper_child", "--nocapture", "--test-threads=1"])
        .env(MODE_VAR, mode)
        .env(MARKER_VAR, MARKER_ENV)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap()
}

fn has_cap_sys_ptrace() -> bool {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let eff = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .unwrap()
        .trim();
    u64::from_str_radix(eff, 16).unwrap() & (1 << 19) != 0
}

/// Returns false (loudly) when the environment makes the refusal assertions meaningless.
fn can_prove_refusal() -> bool {
    let scope = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .map_or_else(|_| "absent".to_owned(), |s| s.trim().to_owned());
    // SAFETY: `getuid` has no preconditions.
    let uid = unsafe { libc::getuid() };
    eprintln!("ptrace_scope={scope}, uid={uid}");
    if has_cap_sys_ptrace() {
        eprintln!("SKIPPED: test process has CAP_SYS_PTRACE, which bypasses the dumpable check");
        return false;
    }
    true
}

fn is_denied(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
}

fn read_marker_from_mem(pid: libc::pid_t, addr: u64) -> std::io::Result<Vec<u8>> {
    let mem = File::open(format!("/proc/{pid}/mem"))?;
    let mut buf = vec![0; MARKER_MEM.len()];
    mem.read_exact_at(&mut buf, addr)?;
    Ok(buf)
}

fn read_environ(pid: libc::pid_t) -> std::io::Result<Vec<u8>> {
    fs::read(format!("/proc/{pid}/environ"))
}

/// `Ok(())` if attached (and cleanly detached), `Err(errno)` if refused.
fn ptrace_attach(pid: libc::pid_t) -> Result<(), i32> {
    // SAFETY: `PTRACE_ATTACH` on a pid; the data and addr arguments are unused.
    let rc = unsafe { libc::ptrace(libc::PTRACE_ATTACH, pid, 0, 0) };
    if rc == -1 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap());
    }
    let mut status = 0;
    // SAFETY: `status` is a valid out-parameter; the pid is our traced child.
    let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
    assert_eq!(waited, pid);
    assert!(libc::WIFSTOPPED(status), "tracee not stopped: {status:#x}");
    // SAFETY: detaching from the tracee attached above, with no signal.
    let rc = unsafe { libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0) };
    assert_eq!(rc, 0, "detach failed");
    Ok(())
}

#[test]
fn control_plain_child_is_readable_and_attachable() {
    if !can_prove_refusal() {
        return;
    }
    let helper = Helper::spawn("plain");
    assert_eq!(helper.dumpable, 1, "plain child must be dumpable");
    assert_eq!(
        read_marker_from_mem(helper.pid, helper.addr).unwrap(),
        MARKER_MEM
    );
    let environ = read_environ(helper.pid).unwrap();
    let needle = format!("{MARKER_VAR}={MARKER_ENV}");
    assert!(
        environ
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    );
    assert_eq!(ptrace_attach(helper.pid), Ok(()));
}

#[test]
fn hardened_process_refuses_same_user_memory_environ_and_ptrace() {
    if !can_prove_refusal() {
        return;
    }
    let helper = Helper::spawn("hardened");
    assert_eq!(helper.dumpable, 0);
    assert_eq!(
        helper.core,
        (0, 0),
        "RLIMIT_CORE must be 0/0 after hardening"
    );

    let mem = read_marker_from_mem(helper.pid, helper.addr).expect_err("mem read must fail");
    assert!(is_denied(&mem), "unexpected /proc/pid/mem error: {mem}");

    let env = read_environ(helper.pid).expect_err("environ read must fail");
    assert!(is_denied(&env), "unexpected /proc/pid/environ error: {env}");

    let attach = ptrace_attach(helper.pid).expect_err("ptrace attach must be refused");
    assert!(
        matches!(attach, libc::EPERM | libc::EACCES),
        "unexpected errno {attach}"
    );
}

#[test]
fn memlock_limit_failure_is_reported_not_hidden() {
    let mut child = spawn_mode("memlock0", Stdio::null());
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert!(child.wait().unwrap().success(), "helper failed: {out}");
    let line = out
        .lines()
        .find(|l| l.starts_with("RESULT "))
        .expect("no RESULT line");
    let kind = format!("{:?}", ErrorKind::Lock);
    let enomem = libc::ENOMEM;
    let eperm = libc::EPERM;
    assert!(
        line == format!("RESULT err {kind} {enomem}")
            || line == format!("RESULT err {kind} {eperm}"),
        "{line}"
    );
}
