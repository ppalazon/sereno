//! Writing a program the test then runs.
//!
//! A program written by a test thread and run at once fails with `ETXTBSY` (`Text file busy`)
//! when another thread of the process forks while the file is open for writing: the child holds
//! a copy of the descriptor until it executes, and the kernel refuses to run a file that anyone
//! has open for writing. So no thread of the test process may hold such a descriptor. The bytes
//! go to a file nobody runs, and `cp`, a process that never forks, copies them into the program.
#![allow(dead_code, unreachable_pub)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// Writes `contents` to `path` as a program with `mode`.
pub fn write_executable(path: &Path, contents: &str, mode: u32) {
    let mut source = OsString::from(path);
    source.push(".source");
    let source = Path::new(&source);
    fs::write(source, contents).unwrap();
    let status = Command::new("cp").arg(source).arg(path).status().unwrap();
    assert!(
        status.success(),
        "cp {} {}: {status}",
        source.display(),
        path.display()
    );
    fs::remove_file(source).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}
