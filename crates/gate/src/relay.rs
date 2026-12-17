//! One Assuan session: a peer on the public socket, a connection to the agent.
//!
//! The relay is transparent. It forwards what the [`SessionPolicy`] lets through, word for word,
//! and returns every reply line of the agent, including the greeting and `INQUIRE`, with three
//! exceptions that belong to the Gate:
//!
//! - The relay asks the agent for `allow-pinentry-notify` itself. When the agent starts a pinentry
//!   it then sends `INQUIRE PINENTRY_LAUNCHED <pid> ...`. The relay tells the policy the pid and
//!   answers `END`; the peer never sees the inquiry. A client's own `OPTION allow-pinentry-notify`
//!   is dropped by the policy.
//! - The agent's final `OK` or `ERR` for a command is held back until the policy has seen it
//!   ([`SessionPolicy::completed`]), then sent. Everything the policy records about a result is in
//!   place before the peer can act on it.

use std::cell::Cell;
use std::io::{self, BufReader};
use std::os::unix::net::UnixStream;

use sereno_assuan::{
    AgentClient, Error, ErrorCode, Line, LineReader, LineWriter, Outcome, ParseError, Source,
};

use crate::policy::{
    Command, SessionPolicy, SshFrameFault, SshRequest, SshSessionPolicy, SshVerdict, Verdict,
};
use crate::ssh;

const SOURCE: Source = Source::GPG_AGENT;

/// Serves `peer` until it leaves or either side fails.
///
/// `agent` is a fresh connection to the agent, whose greeting has not been read yet.
pub(crate) fn run(
    agent: UnixStream,
    peer: UnixStream,
    policy: &mut dyn SessionPolicy,
) -> Result<(), Error> {
    let mut agent = AgentClient::new(BufReader::new(agent.try_clone()?), agent);
    let mut peer_in = LineReader::new(BufReader::new(peer.try_clone()?));
    let mut peer_out = LineWriter::new(peer);

    match agent.recv()? {
        greeting @ Line::Ok(_) => peer_out.write_line(&greeting)?,
        Line::Err { code, .. } => return Err(Error::Refused(code)),
        _ => return Err(Error::UnexpectedLine),
    }
    match agent.request("OPTION", b"allow-pinentry-notify")?.outcome {
        Outcome::Ok => {}
        Outcome::Err(code) => return Err(Error::Refused(code)),
    }

    loop {
        // The command is copied: the peer's reader is needed again while an inquiry is relayed.
        let (name, params) = match peer_in.read_line() {
            Ok(Some(Line::Command { name, params })) => (name.to_owned(), params.to_vec()),
            // libassuan ignores comments without answering.
            Ok(Some(Line::Comment(_))) => continue,
            Ok(Some(_)) => {
                peer_out.err(ErrorCode::new(
                    SOURCE,
                    sereno_assuan::Code::ASS_UNEXPECTED_CMD,
                ))?;
                continue;
            }
            Ok(None) => return Ok(()),
            // The reader skipped the bad line and stays in sync.
            Err(Error::Parse(e)) => {
                peer_out.err(parse_error_code(e))?;
                continue;
            }
            Err(e) => return Err(e),
        };

        let command = Command {
            name: &name,
            params: &params,
        };
        match policy.check(&command) {
            Verdict::Swallow => peer_out.ok(b"")?,
            Verdict::Deny(code) => peer_out.err(code)?,
            Verdict::DenyWith(code, why) => peer_out.err_with(code, why.as_bytes())?,
            Verdict::Forward => {
                let launched = Cell::new(false);
                let mut last = None;
                let outcome = agent.transact(
                    &Line::Command {
                        name: &name,
                        params: &params,
                    },
                    |reply| match *reply {
                        Line::Inquire {
                            keyword: PINENTRY_LAUNCHED,
                            params,
                        } => {
                            launched.set(true);
                            policy.pinentry_launched(launched_pid(params));
                            Ok(())
                        }
                        Line::Ok(text) => {
                            last = Some(Final::Ok(text.to_vec()));
                            Ok(())
                        }
                        Line::Err { code, description } => {
                            last = Some(Final::Err(code, description.to_vec()));
                            Ok(())
                        }
                        _ => peer_out.write_line(reply),
                    },
                    |answer| {
                        if launched.replace(false) {
                            return answer.end();
                        }
                        loop {
                            let line = peer_in.read_line()?.ok_or(Error::UnexpectedEof)?;
                            answer.forward(&line)?;
                            if matches!(line, Line::End | Line::Cancel) {
                                return Ok(());
                            }
                        }
                    },
                )?;
                policy.completed(&command, outcome);
                match last {
                    Some(Final::Ok(text)) => peer_out.ok(&text)?,
                    Some(Final::Err(code, description)) => {
                        peer_out.err_with(code, &description)?;
                    }
                    None => return Err(Error::UnexpectedLine),
                }
                if name == "BYE" && matches!(outcome, Outcome::Ok) {
                    peer_out.flush()?;
                    return Ok(());
                }
            }
        }
        peer_out.flush()?;
    }
}

/// Serves `peer` on the ssh Socket until it leaves or either side fails.
///
/// `agent` is a fresh connection to the agent's ssh socket. Requests and replies are whole
/// frames ([`crate::ssh`]); a frame the policy forwards reaches the agent as the peer sent it.
pub(crate) fn run_ssh(
    agent: UnixStream,
    peer: UnixStream,
    policy: &mut dyn SshSessionPolicy,
) -> io::Result<()> {
    let mut agent_in = agent.try_clone()?;
    let mut agent_out = agent;
    let mut peer_in = BufReader::new(peer.try_clone()?);
    let mut peer_out = peer;
    let mut frame = Vec::new();
    let mut reply = Vec::new();
    loop {
        match ssh::read_frame(&mut peer_in, ssh::MAX_REQUEST, &mut frame) {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(error) => {
                match error {
                    ssh::FrameError::Oversize(_) => policy.refused(SshFrameFault::Oversize),
                    ssh::FrameError::Truncated => policy.refused(SshFrameFault::Truncated),
                    ssh::FrameError::Io(_) => {}
                }
                return Err(error.into());
            }
        }
        // A frame without a type is no request.
        let Some((&kind, body)) = frame.split_first() else {
            policy.refused(SshFrameFault::Empty);
            ssh::write_frame(&mut peer_out, &[ssh::FAILURE])?;
            continue;
        };
        let request = SshRequest { kind, body };
        match policy.check(&request) {
            SshVerdict::Forward => {
                ssh::write_frame(&mut agent_out, &frame)?;
                if !ssh::read_frame(&mut agent_in, ssh::MAX_REPLY, &mut reply)? {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                policy.completed(&request, &reply);
                ssh::write_frame(&mut peer_out, &reply)?;
            }
            SshVerdict::Failure => ssh::write_frame(&mut peer_out, &[ssh::FAILURE])?,
        }
    }
}

/// The agent's final line, held until the policy has seen it.
enum Final {
    Ok(Vec<u8>),
    Err(ErrorCode, Vec<u8>),
}

const PINENTRY_LAUNCHED: &str = "PINENTRY_LAUNCHED";

/// The pid at the start of the inquiry's parameters, or 0 when there is none.
fn launched_pid(params: &[u8]) -> u32 {
    params
        .split(|&b| b == b' ')
        .next()
        .and_then(|token| std::str::from_utf8(token).ok())
        .and_then(|token| token.parse().ok())
        .unwrap_or(0)
}

fn parse_error_code(error: ParseError) -> ErrorCode {
    error.error_code(SOURCE)
}
