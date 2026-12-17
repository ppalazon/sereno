//! Opt-in startup phrase. Commands use ASCII whitespace, single/double quotes and backslash
//! escapes (outside single quotes); no expansions, substitutions, redirection or shell execution.
use rustix::event::{PollFd, PollFlags, Timespec};
use sereno_secmem::SecretBuf;
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The most bytes read from the command or descriptor.
const MAX_INPUT: usize = 8192;
/// The most characters kept.
const MAX_LEN: usize = sereno_control::MAX_PHRASE_LEN;

fn failure() -> io::Error {
    io::Error::other("Verification Phrase unavailable (empty, failed, oversized or timed out)")
}

/// Parses argv without a shell. Error text never includes command arguments or output.
pub fn argv(command: &str) -> io::Result<Vec<String>> {
    let mut args = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escape = false;
    let mut started = false;
    for c in command.chars() {
        if escape {
            word.push(c);
            escape = false;
            started = true;
        } else if c == '\\' && quote != Some('\'') {
            escape = true;
            started = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && matches!(c, '\'' | '"') {
            quote = Some(c);
            started = true;
        } else if quote.is_none() && c.is_ascii_whitespace() {
            if started {
                args.push(std::mem::take(&mut word));
                started = false;
            }
        } else {
            word.push(c);
            started = true;
        }
    }
    if escape || quote.is_some() {
        return Err(failure());
    }
    if started {
        args.push(word);
    }
    if args.first().is_none_or(String::is_empty) {
        return Err(failure());
    }
    Ok(args)
}

/// Reads bounded input into locked memory, strips ANSI sequences and non-ASCII/control bytes,
/// collapses whitespace and keeps at most [`sereno_control::MAX_PHRASE_LEN`] printable ASCII characters.
pub fn from_reader(mut reader: impl Read) -> io::Result<SecretBuf> {
    let mut raw = SecretBuf::new(MAX_INPUT).map_err(|_| failure())?;
    let mut chunk = [0; 256];
    loop {
        let read = reader.read(&mut chunk);
        let result = match read {
            Ok(0) => {
                sereno_secmem::wipe(&mut chunk);
                break;
            }
            Ok(n) => chunk
                .get(..n)
                .ok_or_else(failure)
                .and_then(|read| raw.append(read).map_err(|_| failure())),
            Err(e) => Err(e),
        };
        sereno_secmem::wipe(&mut chunk);
        result?;
    }
    let mut out = SecretBuf::new(MAX_LEN).map_err(|_| failure())?;
    let mut state = 0;
    let mut space = false;
    for &b in raw.as_bytes() {
        match state {
            1 => {
                state = if b == b'[' {
                    2
                } else if b == b']' {
                    3
                } else if (0x20..=0x2f).contains(&b) {
                    5
                } else {
                    0
                };
                continue;
            }
            2 => {
                if (0x40..=0x7e).contains(&b) {
                    state = 0;
                }
                continue;
            }
            3 => {
                if b == 7 {
                    state = 0;
                } else if b == 27 {
                    state = 4;
                }
                continue;
            }
            4 => {
                state = if b == b'\\' { 0 } else { 3 };
                continue;
            }
            5 => {
                if (0x30..=0x7e).contains(&b) {
                    state = 0;
                }
                continue;
            }
            _ => {}
        }
        if b == 27 {
            state = 1;
            continue;
        }
        if b == 0x9b {
            state = 2;
            continue;
        }
        if b == 0x9d {
            state = 3;
            continue;
        }
        if b.is_ascii_whitespace() {
            space = !out.as_bytes().is_empty();
            continue;
        }
        if !(0x20..=0x7e).contains(&b) {
            continue;
        }
        if space && out.as_bytes().len() < MAX_LEN {
            out.push(b' ').map_err(|_| failure())?;
        }
        space = false;
        if out.as_bytes().len() < MAX_LEN {
            out.push(b).map_err(|_| failure())?;
        }
    }
    if out.as_bytes().is_empty() {
        Err(failure())
    } else {
        Ok(out)
    }
}

struct Timed<R> {
    reader: R,
    deadline: Instant,
}

impl<R: Read + AsFd> Read for Timed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(failure());
            }
            let time = Timespec {
                tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(left.subsec_nanos()),
            };
            let mut polls = [PollFd::new(&self.reader, PollFlags::IN)];
            match rustix::event::poll(&mut polls, Some(&time)) {
                Err(rustix::io::Errno::INTR) => {}
                Ok(0) | Err(_) => return Err(failure()),
                Ok(_) => match self.reader.read(buf) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    result => return result,
                },
            }
        }
    }
}

/// Takes ownership of an inherited descriptor and closes it before returning, on success or error.
pub fn from_fd(fd: i32, timeout: Duration) -> io::Result<SecretBuf> {
    if fd < 3 {
        return Err(failure());
    }
    let reader = crate::sys::take_phrase_fd(fd)?;
    from_reader(Timed {
        reader,
        deadline: Instant::now() + timeout,
    })
}

/// Runs the command, capturing stdout only. Its process group is killed and reaped on failure.
pub fn from_command(command: &str, timeout: Duration) -> io::Result<SecretBuf> {
    let args = argv(command)?;
    let (program, rest) = args.split_first().ok_or_else(failure)?;
    let mut child = Command::new(program)
        .args(rest)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| failure())?;
    let deadline = Instant::now() + timeout;
    let result = from_reader(Timed {
        reader: child.stdout.take().ok_or_else(failure)?,
        deadline,
    });
    let result = result.and_then(|phrase| {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    break if status.success() {
                        Ok(phrase)
                    } else {
                        Err(failure())
                    };
                }
                Err(_) => break Err(failure()),
                Ok(None) => {}
            }
            if Instant::now() >= deadline {
                break Err(failure());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    crate::sys::kill_process_group(child.id());
    let _ = child.wait();
    result
}
