//! A program written by a test thread can be run at once, whatever the other threads of the test
//! process start meanwhile.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use common::TempDir;
use common::executable::write_executable;

#[test]
fn a_written_program_runs_while_other_threads_start_processes() {
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        // Every fork of these threads can hold the descriptor of a file being written.
        for _ in 0..4 {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    Command::new("/bin/true")
                        .stdin(Stdio::null())
                        .status()
                        .unwrap();
                }
            });
        }
        let writers: Vec<_> = (0..4)
            .map(|n| {
                scope.spawn(move || {
                    let dir = TempDir::new("executable");
                    for round in 0..150 {
                        let program = dir.path().join(format!("program-{n}-{round}"));
                        write_executable(&program, "#!/bin/sh\nexit 0\n", 0o700);
                        let status = Command::new(&program)
                            .status()
                            .unwrap_or_else(|e| panic!("round {round}: {e}"));
                        assert!(status.success());
                    }
                })
            })
            .collect();
        let results: Vec<_> = writers
            .into_iter()
            .map(thread::ScopedJoinHandle::join)
            .collect();
        stop.store(true, Ordering::Relaxed);
        for result in results {
            result.unwrap();
        }
    });
}
