//! Runs a helper program for its output and gives up after a deadline.

use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};

/// The most output that is kept. More than this is not what the caller asked for.
const MAX_OUTPUT: usize = 1 << 20;

/// What `command` writes to standard output, if it exits with success within `timeout` and writes
/// at most [`MAX_OUTPUT`] bytes.
///
/// The program runs in a process group of its own. At the deadline, or when the output is
/// refused, the whole group is killed, so a program that left a child behind cannot hold the
/// caller up. Standard input and error are closed.
pub(crate) fn stdout_within(mut command: Command, timeout: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .ok()?;
    let result = child
        .stdout
        .take()
        .and_then(|stdout| read_until(stdout, deadline))
        .filter(|_| finished_successfully(&mut child, deadline));
    crate::sys::kill_process_group(child.id());
    let _ = child.wait();
    result
}

fn read_until(mut stdout: std::process::ChildStdout, deadline: Instant) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        let time = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let mut polls = [PollFd::new(&stdout, PollFlags::IN)];
        match rustix::event::poll(&mut polls, Some(&time)) {
            Err(rustix::io::Errno::INTR) => {}
            Ok(0) | Err(_) => return None,
            Ok(_) => match stdout.read(&mut chunk) {
                Ok(0) => return Some(out),
                Ok(n) => {
                    out.extend_from_slice(chunk.get(..n)?);
                    if out.len() > MAX_OUTPUT {
                        return None;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            },
        }
    }
}

fn finished_successfully(child: &mut std::process::Child, deadline: Instant) -> bool {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Ok(None) | Err(_) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn the_output_of_a_program_that_finishes_in_time_is_returned() {
        let out = stdout_within(sh("printf listing"), Duration::from_secs(5));
        assert_eq!(out.as_deref(), Some(&b"listing"[..]));
    }

    #[test]
    fn a_program_that_exits_with_failure_has_no_output() {
        assert_eq!(
            stdout_within(sh("echo partial; exit 2"), Duration::from_secs(5)),
            None
        );
    }

    #[test]
    fn a_program_that_hangs_is_given_up_on_at_the_deadline() {
        let start = Instant::now();
        assert_eq!(
            stdout_within(sh("sleep 30"), Duration::from_millis(200)),
            None
        );
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_background_process_holding_the_pipe_does_not_outlast_the_deadline() {
        let start = Instant::now();
        assert_eq!(
            stdout_within(sh("sleep 30 & echo started"), Duration::from_millis(200)),
            None
        );
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn output_beyond_the_limit_is_refused() {
        let out = stdout_within(sh("head -c 2000000 /dev/zero"), Duration::from_secs(5));
        assert_eq!(out, None);
    }
}
