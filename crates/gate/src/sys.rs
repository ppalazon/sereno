//! Syscall wrappers: starting the agent, passing a directory descriptor, signals.
//!
//! The only `unsafe` code of the crate lives here.
//!
//! # Starting the agent
//!
//! [`spawn_agent`] forks by hand instead of using `std::process::Command`. The
//! child needs file descriptor 3 for the listening socket (4 for the ssh one), and
//! `Command` keeps its own error pipe in the lowest free descriptors, so a `dup2`
//! onto them could destroy it. The child also has to run syscalls that `Command::pre_exec`
//! cannot report precisely. Between `fork` and `execve` the child is the only
//! thread of a possibly multi-threaded process, so it does nothing but raw
//! syscalls on memory prepared before the fork: no allocation, no locks.
//!
//! The child does, in this order:
//!
//! 1. With [`Isolation::UserMountNamespace`]: `unshare(CLONE_NEWUSER |
//!    CLONE_NEWNS)`, then `setgroups` = `deny`, `uid_map`, `gid_map` (this
//!    order is mandatory for an unprivileged process; the child is made
//!    dumpable just for these writes, see `enter_namespaces`), then the whole mount
//!    tree becomes `MS_PRIVATE` so no mount leaks to the host, then a `tmpfs`
//!    is mounted on the socket directory.
//! 2. Bind and listen on the agent socket inside that directory, which only
//!    exists in the private mount namespace. With an ssh socket, a second one
//!    next to it.
//! 3. Open the directory with `O_PATH` and send the descriptor to the Gate over
//!    a socket pair. The Gate lives outside the namespace and reaches the
//!    socket only through that descriptor (`/proc/self/fd/N/...`), never
//!    through a path any other process could resolve.
//! 4. Move the listening socket to descriptor 3, and the ssh one to 4
//!    (`gpg-agent --supervised`, whose `LISTEN_FDNAMES` the Gate sets to
//!    `std` or `std:ssh`).
//! 5. `PR_SET_PDEATHSIG` last: creating a user namespace gains capabilities,
//!    which makes the kernel clear a signal set earlier. Then check that the
//!    parent is still alive, because it may have died before the `prctl`.
//! 6. `execve`.
//!
//! Any failure writes `[stage, errno]` to a pipe that closes on `execve`, so
//! the parent learns precisely what failed, or sees EOF when the exec worked.
#![allow(unsafe_code)]
// File descriptors, sizes and flags cross the C ABI as differently sized
// integers; every cast below is between values that fit.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_ptr_alignment
)]

pub(crate) fn take_phrase_fd(fd: i32) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    // SAFETY: fcntl validates this inherited descriptor; ownership transfers exactly once.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the CLI transfers ownership to this function and no other owner is constructed.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    // SAFETY: fd is valid and setting CLOEXEC changes no memory.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is valid; nonblocking reads preserve the runtime bound even if another inherited
    // copy of the input is read concurrently.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

pub(crate) fn kill_process_group(pid: u32) {
    // SAFETY: the child owns the process group with this id; no pointers are involved.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
}

use std::cmp::Ordering;
use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{self, AtomicBool};

use libc::{c_int, c_void, pid_t};

/// Descriptor where `gpg-agent --supervised` expects the first listening socket.
const LISTEN_FD: RawFd = 3;
/// The descriptor of the named ssh socket, the second one the agent inherits.
const SSH_LISTEN_FD: RawFd = 4;
/// The Gate's own descriptors are moved above this, clear of [`LISTEN_FD`].
const FIRST_PRIVATE_FD: c_int = 10;
const SOCKADDR_PATH_MAX: usize = 107;

/// How much of a private world the agent gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Isolation {
    /// A new user and mount namespace with a private `tmpfs` for the socket directory.
    UserMountNamespace,
    /// Same process setup without any namespace. Tests only.
    #[cfg(any(test, feature = "unisolated-agent"))]
    None,
}

/// A step of the child between `fork` and `execve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Signals,
    UnshareUser,
    Dumpable,
    SetGroups,
    UidMap,
    GidMap,
    MountPrivate,
    MountTmpfs,
    Stdio,
    Socket,
    Bind,
    Listen,
    OpenDir,
    SendDir,
    ListenerFd,
    ParentGone,
    Exec,
}

const STAGES: [Stage; 17] = [
    Stage::Signals,
    Stage::UnshareUser,
    Stage::Dumpable,
    Stage::SetGroups,
    Stage::UidMap,
    Stage::GidMap,
    Stage::MountPrivate,
    Stage::MountTmpfs,
    Stage::Stdio,
    Stage::Socket,
    Stage::Bind,
    Stage::Listen,
    Stage::OpenDir,
    Stage::SendDir,
    Stage::ListenerFd,
    Stage::ParentGone,
    Stage::Exec,
];

impl Stage {
    fn from_code(code: u8) -> Option<Self> {
        STAGES.get(usize::from(code)).copied()
    }

    fn code(self) -> u8 {
        STAGES.iter().position(|s| *s == self).unwrap_or(0) as u8
    }

    /// True for the steps that only a working unprivileged user namespace allows.
    pub(crate) fn is_namespace_step(self) -> bool {
        matches!(
            self,
            Self::UnshareUser
                | Self::Dumpable
                | Self::SetGroups
                | Self::UidMap
                | Self::GidMap
                | Self::MountPrivate
                | Self::MountTmpfs
        )
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Signals => "reset signals",
            Self::UnshareUser => "create user and mount namespaces",
            Self::Dumpable => "make the child dumpable to write its id maps",
            Self::SetGroups => "write /proc/self/setgroups",
            Self::UidMap => "write /proc/self/uid_map",
            Self::GidMap => "write /proc/self/gid_map",
            Self::MountPrivate => "make the mount tree private",
            Self::MountTmpfs => "mount tmpfs on the agent socket directory",
            Self::Stdio => "open /dev/null",
            Self::Socket => "create the agent socket",
            Self::Bind => "bind the agent socket",
            Self::Listen => "listen on the agent socket",
            Self::OpenDir => "open the agent socket directory",
            Self::SendDir => "send the agent socket directory to the Gate",
            Self::ListenerFd => "move the agent sockets to their descriptors",
            Self::ParentGone => "the Gate exited while the agent was starting",
            Self::Exec => "execute the agent",
        }
    }
}

/// Why the agent could not be started.
#[derive(Debug)]
pub(crate) struct SpawnError {
    pub(crate) stage: Option<Stage>,
    pub(crate) source: io::Error,
}

impl SpawnError {
    fn parent(source: io::Error) -> Self {
        Self {
            stage: None,
            source,
        }
    }
}

pub(crate) struct SpawnRequest<'a> {
    pub(crate) program: &'a Path,
    /// Arguments after `argv[0]`.
    pub(crate) args: &'a [OsString],
    pub(crate) env: &'a [(OsString, OsString)],
    /// Directory that holds the agent socket (the mount point of the private `tmpfs`).
    pub(crate) socket_dir: &'a Path,
    pub(crate) socket_name: &'a OsStr,
    /// The name of the agent's ssh socket in the same directory, if it gets one.
    pub(crate) ssh_socket_name: Option<&'a OsStr>,
    pub(crate) isolation: Isolation,
}

pub(crate) struct Spawned {
    pub(crate) pid: pid_t,
    /// `O_PATH` descriptor of the agent's socket directory, valid in the Gate's namespace.
    pub(crate) socket_dir: OwnedFd,
}

/// Everything the child needs, built before the fork.
struct ChildPlan {
    isolate: bool,
    program: CString,
    argv: Vec<*const libc::c_char>,
    envp: Vec<*const libc::c_char>,
    socket_dir: CString,
    addr: libc::sockaddr_un,
    ssh_addr: Option<libc::sockaddr_un>,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
    parent_pid: pid_t,
    err_fd: RawFd,
    ctl_fd: RawFd,
}

fn cstring(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in argument"))
}

fn last_errno() -> i32 {
    // SAFETY: `__errno_location` returns the calling thread's errno slot.
    unsafe { *libc::__errno_location() }
}

fn cvt(rc: c_int) -> io::Result<c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Moves `fd` to a descriptor number of at least [`FIRST_PRIVATE_FD`], close-on-exec.
fn move_up(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: plain fcntl on a descriptor we own.
    let new = cvt(unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, FIRST_PRIVATE_FD) })?;
    // SAFETY: `fd` is owned by the caller and not used again; `new` is fresh.
    unsafe { libc::close(fd) };
    // SAFETY: `new` is a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(new) })
}

fn sockaddr(path: &Path) -> io::Result<libc::sockaddr_un> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > SOCKADDR_PATH_MAX || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agent socket path is too long for a Unix socket",
        ));
    }
    // SAFETY: `sockaddr_un` is plain data; all-zero is a valid value.
    let mut addr: libc::sockaddr_un = unsafe { zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in addr.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    Ok(addr)
}

fn pointers(strings: &[CString]) -> Vec<*const libc::c_char> {
    let mut out: Vec<_> = strings.iter().map(|s| s.as_ptr()).collect();
    out.push(ptr::null());
    out
}

/// Starts `request.program`; see the module documentation for the child's steps.
pub(crate) fn spawn_agent(request: &SpawnRequest<'_>) -> Result<Spawned, SpawnError> {
    let program = cstring(request.program.as_os_str().as_bytes()).map_err(SpawnError::parent)?;
    let base = request
        .program
        .file_name()
        .map_or(&b"gpg-agent"[..], OsStr::as_bytes);
    let mut argv_owned = vec![cstring(base).map_err(SpawnError::parent)?];
    for arg in request.args {
        argv_owned.push(cstring(arg.as_bytes()).map_err(SpawnError::parent)?);
    }
    let mut env_owned = Vec::with_capacity(request.env.len());
    for (key, value) in request.env {
        let mut pair = key.as_bytes().to_vec();
        pair.push(b'=');
        pair.extend_from_slice(value.as_bytes());
        env_owned.push(cstring(&pair).map_err(SpawnError::parent)?);
    }
    let socket_path = request.socket_dir.join(request.socket_name);
    // SAFETY: these calls have no preconditions.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };

    let mut pipe_fds = [0 as c_int; 2];
    // SAFETY: `pipe_fds` has room for the two descriptors `pipe2` writes.
    cvt(unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) })
        .map_err(SpawnError::parent)?;
    let [err_read, err_write] = pipe_fds;
    let err_read = move_up(err_read).map_err(SpawnError::parent)?;
    let err_write = move_up(err_write).map_err(SpawnError::parent)?;
    let mut pair = [0 as c_int; 2];
    // SAFETY: `pair` has room for the two descriptors `socketpair` writes.
    cvt(unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    })
    .map_err(SpawnError::parent)?;
    let [ctl_parent, ctl_child] = pair;
    let ctl_parent = move_up(ctl_parent).map_err(SpawnError::parent)?;
    let ctl_child = move_up(ctl_child).map_err(SpawnError::parent)?;

    let plan = ChildPlan {
        isolate: request.isolation == Isolation::UserMountNamespace,
        program,
        argv: pointers(&argv_owned),
        envp: pointers(&env_owned),
        socket_dir: cstring(request.socket_dir.as_os_str().as_bytes())
            .map_err(SpawnError::parent)?,
        addr: sockaddr(&socket_path).map_err(SpawnError::parent)?,
        ssh_addr: request
            .ssh_socket_name
            .map(|name| sockaddr(&request.socket_dir.join(name)))
            .transpose()
            .map_err(SpawnError::parent)?,
        uid_map: format!("{uid} {uid} 1\n").into_bytes(),
        gid_map: format!("{gid} {gid} 1\n").into_bytes(),
        // SAFETY: no preconditions.
        parent_pid: unsafe { libc::getpid() },
        err_fd: err_write.as_raw_fd(),
        ctl_fd: ctl_child.as_raw_fd(),
    };

    // SAFETY: the child branch below only performs async-signal-safe syscalls on memory
    // prepared above and then calls `_exit` or `execve`; it never returns into Rust code.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(SpawnError::parent(io::Error::last_os_error()));
    }
    if pid == 0 {
        // SAFETY: we are the single thread of the forked child.
        let (stage, errno) = unsafe { child(&plan) };
        let report = [stage.code(), errno as u8];
        // SAFETY: writing two bytes from a live array; `_exit` never returns.
        unsafe {
            libc::write(plan.err_fd, report.as_ptr().cast::<c_void>(), report.len());
            libc::_exit(127)
        }
    }

    drop(err_write);
    drop(ctl_child);
    let report = match read_report(err_read.as_raw_fd()) {
        Ok(report) => report,
        Err(source) => {
            reap(pid);
            return Err(SpawnError::parent(source));
        }
    };
    if let Some([code, errno]) = report {
        reap(pid);
        return Err(SpawnError {
            stage: Stage::from_code(code),
            source: io::Error::from_raw_os_error(i32::from(errno)),
        });
    }
    match recv_fd(ctl_parent.as_raw_fd()) {
        Ok(socket_dir) => Ok(Spawned { pid, socket_dir }),
        Err(source) => {
            reap(pid);
            Err(SpawnError::parent(source))
        }
    }
}

/// Reads the child's failure report. `None` means the pipe closed unused: `execve` worked.
fn read_report(fd: RawFd) -> io::Result<Option<[u8; 2]>> {
    let mut report = [0u8; 2];
    let mut got = 0;
    while let Some(slot) = report.get_mut(got..).filter(|slot| !slot.is_empty()) {
        // SAFETY: `slot` is a valid writable buffer of `slot.len()` bytes.
        let n = unsafe { libc::read(fd, slot.as_mut_ptr().cast::<c_void>(), slot.len()) };
        if n < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            break;
        }
        got += n as usize;
    }
    match got {
        0 => Ok(None),
        2 => Ok(Some(report)),
        _ => Err(io::Error::other("short report from the agent launcher")),
    }
}

/// Runs in the forked child. Returns only on failure.
///
/// # Safety
///
/// Must be called in a freshly forked child of a single thread.
unsafe fn child(plan: &ChildPlan) -> (Stage, i32) {
    macro_rules! step {
        ($stage:expr, $rc:expr) => {
            if $rc < 0 {
                return ($stage, last_errno());
            }
        };
    }
    // SAFETY (whole function): every call receives pointers to memory that outlives it and
    // has the documented layout.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        let mut mask: libc::sigset_t = zeroed();
        step!(Stage::Signals, libc::sigemptyset(&raw mut mask));
        step!(
            Stage::Signals,
            libc::sigprocmask(libc::SIG_SETMASK, &raw const mask, ptr::null_mut())
        );

        if plan.isolate
            && let Err(failure) = enter_namespaces(plan)
        {
            return failure;
        }

        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        step!(Stage::Stdio, null);
        step!(Stage::Stdio, libc::dup2(null, 0));
        step!(Stage::Stdio, libc::dup2(null, 1));
        if null > 2 {
            libc::close(null);
        }

        let listener = match listen(&plan.addr) {
            Ok(fd) => fd,
            Err(failure) => return failure,
        };
        let ssh_listener = match &plan.ssh_addr {
            Some(addr) => match listen(addr) {
                Ok(fd) => Some(fd),
                Err(failure) => return failure,
            },
            None => None,
        };

        let dir = libc::open(
            plan.socket_dir.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        step!(Stage::OpenDir, dir);
        step!(Stage::SendDir, send_fd(plan.ctl_fd, dir));
        libc::close(dir);

        // Out of the way of descriptors 3 and 4 first, so placing one cannot replace the other.
        let listener = match park(listener) {
            Ok(fd) => fd,
            Err(failure) => return failure,
        };
        let ssh_listener = match ssh_listener {
            Some(fd) => match park(fd) {
                Ok(fd) => Some(fd),
                Err(failure) => return failure,
            },
            None => None,
        };
        step!(Stage::ListenerFd, libc::dup2(listener, LISTEN_FD));
        libc::close(listener);
        if let Some(fd) = ssh_listener {
            step!(Stage::ListenerFd, libc::dup2(fd, SSH_LISTEN_FD));
            libc::close(fd);
        }

        step!(
            Stage::ParentGone,
            libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0,
                0,
                0
            )
        );
        if libc::getppid() != plan.parent_pid {
            return (Stage::ParentGone, libc::ESRCH);
        }

        libc::execve(
            plan.program.as_ptr(),
            plan.argv.as_ptr(),
            plan.envp.as_ptr(),
        );
    }
    (Stage::Exec, last_errno())
}

/// Binds and listens on `addr`, a socket that closes on `execve` until it is placed.
///
/// # Safety
///
/// Must be called in a freshly forked child of a single thread.
unsafe fn listen(addr: &libc::sockaddr_un) -> Result<c_int, (Stage, i32)> {
    macro_rules! step {
        ($stage:expr, $rc:expr) => {
            if $rc < 0 {
                return Err(($stage, last_errno()));
            }
        };
    }
    // SAFETY (whole function): every call receives pointers to memory that outlives it.
    unsafe {
        let listener = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        step!(Stage::Socket, listener);
        step!(
            Stage::Bind,
            libc::bind(
                listener,
                ptr::from_ref(addr).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        );
        // The umask must not take the owner's write bit away: connecting needs it.
        step!(Stage::Bind, libc::chmod(addr.sun_path.as_ptr(), 0o600));
        step!(Stage::Listen, libc::listen(listener, 128));
        Ok(listener)
    }
}

/// Moves `fd` to a descriptor number of at least [`FIRST_PRIVATE_FD`], so that descriptors 3
/// and 4 are free to be taken.
///
/// # Safety
///
/// Must be called in a freshly forked child of a single thread; `fd` is consumed.
unsafe fn park(fd: c_int) -> Result<c_int, (Stage, i32)> {
    // SAFETY: plain fcntl and close on a descriptor the caller owns.
    unsafe {
        let parked = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, FIRST_PRIVATE_FD);
        if parked < 0 {
            return Err((Stage::ListenerFd, last_errno()));
        }
        libc::close(fd);
        Ok(parked)
    }
}

/// The namespace part of the child; see the module documentation.
///
/// # Safety
///
/// Must be called in a freshly forked child of a single thread.
unsafe fn enter_namespaces(plan: &ChildPlan) -> Result<(), (Stage, i32)> {
    macro_rules! step {
        ($stage:expr, $rc:expr) => {
            if $rc < 0 {
                return Err(($stage, last_errno()));
            }
        };
    }
    // SAFETY (whole function): every call receives pointers to memory that outlives it.
    unsafe {
        step!(
            Stage::UnshareUser,
            libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS)
        );
        // A non-dumpable process owns its /proc/self files as root, which is unmapped in the new
        // namespace, so it could not write its own id maps. The Gate is non-dumpable and the fork
        // inherited that; unsharing keeps it. Be dumpable only while writing the maps. The copy of
        // the Gate's memory in this child is open to a same-user tracer for those microseconds,
        // which is why secrets live in `SecretBuf`s that `fork` wipes.
        step!(
            Stage::Dumpable,
            libc::prctl(libc::PR_SET_DUMPABLE, 1 as libc::c_ulong, 0, 0, 0)
        );
        if !write_file(c"/proc/self/setgroups", b"deny") {
            return Err((Stage::SetGroups, last_errno()));
        }
        if !write_file(c"/proc/self/uid_map", &plan.uid_map) {
            return Err((Stage::UidMap, last_errno()));
        }
        if !write_file(c"/proc/self/gid_map", &plan.gid_map) {
            return Err((Stage::GidMap, last_errno()));
        }
        step!(
            Stage::Dumpable,
            libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0)
        );
        step!(
            Stage::MountPrivate,
            libc::mount(
                ptr::null(),
                c"/".as_ptr(),
                ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                ptr::null(),
            )
        );
        step!(
            Stage::MountTmpfs,
            libc::mount(
                c"tmpfs".as_ptr(),
                plan.socket_dir.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"mode=0700,size=1m".as_ptr().cast::<c_void>(),
            )
        );
    }
    Ok(())
}

/// Writes `data` to an existing file in one `write`, as the kernel requires for id maps.
///
/// # Safety
///
/// Async-signal-safe; callable in the forked child.
unsafe fn write_file(path: &std::ffi::CStr, data: &[u8]) -> bool {
    // SAFETY: valid NUL-terminated path; the buffer is live for the call.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let n = libc::write(fd, data.as_ptr().cast::<c_void>(), data.len());
        let saved = last_errno();
        libc::close(fd);
        if n < 0 || n as usize != data.len() {
            *libc::__errno_location() = if n < 0 { saved } else { libc::EIO };
            return false;
        }
    }
    true
}

/// Sends `fd` over the Unix socket `sock` with `SCM_RIGHTS`. No allocation: safe in the child.
///
/// # Safety
///
/// Async-signal-safe; callable in the forked child.
unsafe fn send_fd(sock: RawFd, fd: RawFd) -> c_int {
    // 8-byte aligned and larger than `CMSG_SPACE(4)`.
    let mut control = [0u64; 8];
    let mut byte = 0u8;
    // SAFETY: the iovec, control buffer and message header point at live locals; the control
    // buffer is aligned for `cmsghdr` and large enough for one `c_int`.
    unsafe {
        let mut iov = libc::iovec {
            iov_base: (&raw mut byte).cast::<c_void>(),
            iov_len: 1,
        };
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast::<c_void>();
        msg.msg_controllen = libc::CMSG_SPACE(size_of::<c_int>() as u32) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        if cmsg.is_null() {
            *libc::__errno_location() = libc::EINVAL;
            return -1;
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<c_int>() as u32) as _;
        ptr::copy_nonoverlapping(
            (&raw const fd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            size_of::<c_int>(),
        );
        let sent = libc::sendmsg(sock, &raw const msg, libc::MSG_NOSIGNAL);
        if sent == 1 { 0 } else { -1 }
    }
}

/// Receives one descriptor sent by [`send_fd`].
fn recv_fd(sock: RawFd) -> io::Result<OwnedFd> {
    let mut control = [0u64; 8];
    let mut byte = 0u8;
    loop {
        // SAFETY: as in `send_fd`; the kernel fills the control buffer within its length.
        let received = unsafe {
            let mut iov = libc::iovec {
                iov_base: (&raw mut byte).cast::<c_void>(),
                iov_len: 1,
            };
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast::<c_void>();
            msg.msg_controllen = libc::CMSG_SPACE(size_of::<c_int>() as u32) as _;
            match libc::recvmsg(sock, &raw mut msg, libc::MSG_CMSG_CLOEXEC).cmp(&0) {
                Ordering::Less => Err(io::Error::last_os_error()),
                Ordering::Equal => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ordering::Greater => passed_fd(&msg),
            }
        };
        match received {
            // SAFETY: the kernel installed a fresh descriptor that only we own.
            Ok(fd) => return Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// The descriptor in the `SCM_RIGHTS` message of a received `msg`.
///
/// # Safety
///
/// `msg` must come from a successful `recvmsg` whose control buffer is still alive.
unsafe fn passed_fd(msg: &libc::msghdr) -> io::Result<RawFd> {
    // SAFETY: guaranteed by the caller; `CMSG_DATA` of a checked `SCM_RIGHTS` header holds a `c_int`.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(io::Error::other("agent launcher sent no descriptor"));
        }
        let mut fd: c_int = -1;
        ptr::copy_nonoverlapping(
            libc::CMSG_DATA(cmsg),
            (&raw mut fd).cast::<u8>(),
            size_of::<c_int>(),
        );
        Ok(fd)
    }
}

/// Kills and reaps a child that failed before it could be handed out.
fn reap(pid: pid_t) {
    kill_and_wait(pid);
}

/// Sends `SIGKILL` to `pid` and waits for it. `pid` must be an unreaped child.
pub(crate) fn kill_and_wait(pid: pid_t) {
    // SAFETY: `pid` is our own unreaped child, so it cannot have been recycled.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        let mut status = 0;
        loop {
            let rc = libc::waitpid(pid, &raw mut status, 0);
            if rc >= 0 || last_errno() != libc::EINTR {
                break;
            }
        }
    }
}

/// True when the child has exited (it stays a zombie, so `pid` remains ours).
pub(crate) fn has_exited(pid: pid_t) -> bool {
    // SAFETY: `info` is plain data; `WNOWAIT` leaves the child unreaped.
    unsafe {
        let mut info: libc::siginfo_t = zeroed();
        let rc = libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &raw mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        );
        rc == 0 && info.si_pid() != 0
    }
}

static TERMINATION: AtomicBool = AtomicBool::new(false);

extern "C" fn on_termination(_signal: c_int) {
    TERMINATION.store(true, atomic::Ordering::Relaxed);
}

/// Makes `SIGINT`, `SIGTERM` and `SIGHUP` set the flag read by [`termination_requested`].
pub fn install_termination_handlers() -> io::Result<()> {
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
        let previous =
            unsafe { libc::signal(signal, on_termination as *const () as libc::sighandler_t) };
        if previous == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// True once a signal installed by [`install_termination_handlers`] arrived.
#[must_use]
pub fn termination_requested() -> bool {
    TERMINATION.load(atomic::Ordering::Relaxed)
}
