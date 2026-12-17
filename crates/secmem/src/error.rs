use std::fmt;
use std::io;

/// The operation that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// `mmap` of the buffer failed.
    Map,
    /// `mlock` failed. Usually `RLIMIT_MEMLOCK` is too low (`ENOMEM`) or the process lacks
    /// the privilege to lock memory (`EPERM`). The caller decides whether to continue unlocked
    /// by not using [`SecretBuf`](crate::SecretBuf) for that secret, or to abort.
    Lock,
    /// `madvise` (`MADV_DONTDUMP` or `MADV_WIPEONFORK`) failed.
    Advise,
    /// `setrlimit(RLIMIT_CORE, 0)` failed.
    CoreLimit,
    /// `prctl(PR_SET_DUMPABLE, 0)` failed or did not take effect.
    Dumpable,
}

impl ErrorKind {
    const fn describe(self) -> &'static str {
        match self {
            Self::Map => "cannot allocate secret memory (mmap)",
            Self::Lock => "cannot lock secret memory (mlock)",
            Self::Advise => "cannot mark secret memory (madvise)",
            Self::CoreLimit => "cannot disable core dumps (setrlimit RLIMIT_CORE)",
            Self::Dumpable => "cannot mark process non-dumpable (prctl PR_SET_DUMPABLE)",
        }
    }
}

/// A failed memory-protection or hardening step, with the operating system's reason.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    source: io::Error,
}

impl Error {
    pub(crate) fn last_os(kind: ErrorKind) -> Self {
        Self {
            kind,
            source: io::Error::last_os_error(),
        }
    }

    pub(crate) fn with_errno(kind: ErrorKind, errno: i32) -> Self {
        Self {
            kind,
            source: io::Error::from_raw_os_error(errno),
        }
    }

    /// Which step failed.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The raw `errno`, when the failure came from the operating system.
    #[must_use]
    pub fn os_error(&self) -> Option<i32> {
        self.source.raw_os_error()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.describe(), self.source)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
