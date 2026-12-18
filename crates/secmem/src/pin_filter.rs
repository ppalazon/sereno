//! Linux syscall wrapper for the PIN helper.
#![allow(unsafe_code)]

use std::io;

/// Irreversibly confines the calling thread after X11 and fonts have been prepared.
///
/// The helper must be single-threaded. No new files, sockets, processes or executable mappings
/// can be created. Existing X11 and Gate descriptors remain usable: the helper writes each PIN to
/// standard output and reads the Gate's verdict from standard input (`read` is allowed on
/// descriptor 0 only). A violation kills the whole process rather than returning an error to
/// potentially compromised event-handling code.
///
/// # Errors
/// Returns an error if no audited filter exists for this architecture or the kernel refuses
/// no-new-privileges or the filter. The caller must not process input after an error.
pub fn confine_pin_prompt() -> io::Result<()> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        #[cfg(feature = "test-support")]
        let probe = std::env::var("SERENO_PIN_PROMPT_SECCOMP_PROBE").ok();
        install()?;
        #[cfg(feature = "test-support")]
        if let Some(probe) = probe {
            forbidden_probe(&probe);
        }
        Ok(())
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no audited PIN helper syscall filter",
    ))
}

/// Ends the process with `code` at once, running no exit handler and flushing nothing.
///
/// The helper leaves this way after [`confine_pin_prompt`]: a handler registered with the C
/// library (the profile writer of an instrumented build, for one) may need a syscall the filter
/// forbids, and the kernel would then kill the process in place of its exit status. Everything
/// the helper owes the Gate is already written: its output has no buffer.
pub fn exit_without_handlers(code: u8) -> ! {
    // SAFETY: `_exit` takes an integer and never returns; it touches no Rust state.
    unsafe { libc::_exit(libc::c_int::from(code)) }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn install() -> io::Result<()> {
    fn instruction(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }
    fn syscall(number: libc::c_long) -> io::Result<u32> {
        u32::try_from(number).map_err(|_| io::Error::other("invalid native syscall number"))
    }
    // Classic BPF: load arch; kill unless AUDIT_ARCH_X86_64; load syscall number.
    // x32 calls have bit 30 set and therefore match none of these native syscall numbers.
    let mut program = vec![
        instruction(0x20, 0, 0, 4),
        instruction(0x15, 1, 0, 0xc000_003e),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        instruction(0x20, 0, 0, 0),
    ];
    // Derived from strace of real Xvfb PIN entry. brk/mmap/munmap cover rendering and secret
    // buffer teardown; mremap covers allocator resizing. clock_gettime is a vDSO fallback,
    // clock_nanosleep covers grab retries, and signal return/restart cover interrupted waits.
    // SecretBuf is prepared before confinement: mlock/madvise are not needed here.
    // No mprotect (or executable mmap) is allowed.
    let allowed = [
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_futex,
        libc::SYS_ppoll,
        libc::SYS_recvmsg,
        libc::SYS_sendmsg,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_restart_syscall,
        libc::SYS_rt_sigreturn,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    for number in allowed {
        program.push(instruction(0x15, 0, 1, syscall(number)?));
        program.push(instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW));
    }
    // fcntl is needed only for x11rb's close-time F_GETFD check. No descriptor duplication.
    program.extend([
        instruction(0x15, 0, 4, syscall(libc::SYS_fcntl)?),
        instruction(0x20, 0, 0, 24), // seccomp_data.args[1] (command), low word
        instruction(0x15, 0, 1, libc::F_GETFD as u32),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        // read is needed only for the Gate's verdict on a wrong PIN, which arrives on standard
        // input. No other descriptor can be read: the X11 socket goes through recvmsg.
        instruction(0x15, 0, 4, syscall(libc::SYS_read)?),
        instruction(0x20, 0, 0, 16), // seccomp_data.args[0] (descriptor), low word
        instruction(0x15, 0, 1, 0),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        instruction(0x15, 0, 4, syscall(libc::SYS_mmap)?),
        instruction(0x20, 0, 0, 32), // args[2] (protection), low word
        instruction(0x45, 1, 0, libc::PROT_EXEC as u32),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
    ]);
    let filter = libc::sock_fprog {
        len: u16::try_from(program.len()).map_err(|_| io::Error::other("filter too large"))?,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: integer-only prctl operation; unused arguments are zero.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filter and its backing instruction array remain valid throughout the call;
    // the kernel copies the array. This thread has not created any other threads.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const filter,
            0,
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(feature = "test-support", target_os = "linux", target_arch = "x86_64"))]
fn forbidden_probe(probe: &str) {
    // A forbidden call made by a handler that runs when the process exits, as the profile writer
    // of an instrumented build does. The process carries on until then.
    extern "C" fn open_at_exit() {
        // SAFETY: test-only adversarial syscall with a valid path; the filter must kill the process.
        unsafe {
            libc::open(c"/etc/passwd".as_ptr(), libc::O_RDONLY);
        }
    }
    if probe == "exit-handler" {
        // SAFETY: `open_at_exit` is a valid handler that takes no arguments.
        unsafe {
            libc::atexit(open_at_exit);
        }
        return;
    }
    // SAFETY: test-only adversarial syscalls, with valid pointers. Each must kill the process
    // under the filter. No secret is present. If a probe returns, exit distinctly as a failure.
    unsafe {
        match probe {
            "open" => {
                libc::open(c"/etc/passwd".as_ptr(), libc::O_RDONLY);
            }
            "socket" => {
                libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            }
            "execve" => {
                let argv = [c"/bin/true".as_ptr(), std::ptr::null()];
                let env = [std::ptr::null()];
                libc::execve(argv[0], argv.as_ptr(), env.as_ptr());
            }
            "read" => {
                // Any descriptor but standard input: here standard error.
                let mut byte = 0u8;
                libc::read(2, (&raw mut byte).cast(), 1);
            }
            "ptrace" => {
                libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
            }
            _ => {}
        }
        libc::_exit(99);
    }
}
