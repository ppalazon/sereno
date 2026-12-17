//! Process-wide hardening against memory disclosure.
#![allow(unsafe_code)]

use crate::{Error, ErrorKind};

/// Disables core dumps and marks the process non-dumpable.
///
/// - `RLIMIT_CORE` is set to 0 (soft and hard, so it cannot be raised again).
/// - `PR_SET_DUMPABLE` is set to 0, so other processes of the same user cannot `ptrace`-attach
///   or read `/proc/<pid>/mem` and `/proc/<pid>/environ`, and no core file is written.
///
/// Both steps are always attempted. The first failure is returned. Call it early, before any
/// secret is loaded. Locking memory is separate: see [`SecretBuf::new`](crate::SecretBuf::new).
///
/// # Errors
///
/// [`ErrorKind::CoreLimit`] or [`ErrorKind::Dumpable`] when the kernel refuses a step.
pub fn harden_process() -> Result<(), Error> {
    let core = disable_core_dumps();
    let dumpable = disable_dumpable();
    core?;
    dumpable
}

fn disable_core_dumps() -> Result<(), Error> {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `zero` is a valid `rlimit` that outlives the call.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const zero) };
    if rc == 0 {
        Ok(())
    } else {
        Err(Error::last_os(ErrorKind::CoreLimit))
    }
}

fn disable_dumpable() -> Result<(), Error> {
    // SAFETY: `PR_SET_DUMPABLE` takes one integer argument; the others are ignored but must be
    // passed as zero.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) };
    if rc != 0 {
        return Err(Error::last_os(ErrorKind::Dumpable));
    }
    // SAFETY: `PR_GET_DUMPABLE` takes no arguments and returns the flag.
    let state = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) };
    if state == 0 {
        Ok(())
    } else {
        Err(Error::with_errno(ErrorKind::Dumpable, libc::EINVAL))
    }
}
