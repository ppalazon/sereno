//! The ssh-agent protocol on the ssh Socket: whole frames, with a size limit.
//!
//! The ssh-agent protocol is length-prefixed binary, not Assuan. A frame is a 4-byte big-endian
//! length and that many bytes: a message type, then the message. The Gate reads and writes
//! frames whole, so what its policy judged is exactly what the agent gets, and it fails closed:
//!
//! - A request longer than [`MAX_REQUEST`] ends the connection, without reading it: the agent
//!   closes such a connection too (it takes at most 65503 bytes), and a request this large is
//!   never one the Gate would forward.
//! - A request cut short by the end of the stream ends the connection. The agent never sees it.
//! - An empty frame has no type. It is answered `SSH_AGENT_FAILURE` and the connection stays open,
//!   as the agent does.
//! - A reply of the agent longer than [`MAX_REPLY`] ends the connection. OpenSSH refuses such a
//!   reply too.
//!
//! The policy sees one request at a time ([`SshRequest`]) and answers with a [`SshVerdict`]. The
//! relay does the framing; what a message type means is the policy's business. A new message
//! type (signing, next) is a new arm in the policy and, if it needs the agent's answer, a hook
//! next to the verdict, not a change to the framing.

use std::io::{self, Read, Write};

/// `SSH_AGENT_FAILURE`.
pub(crate) const FAILURE: u8 = 5;

/// The most bytes the Gate reads for one request frame (type and message).
pub(crate) const MAX_REQUEST: usize = 64 * 1024;

/// The most bytes the Gate reads for one reply frame of the agent.
pub(crate) const MAX_REPLY: usize = 256 * 1024;

/// Why a frame could not be read whole.
#[derive(Debug)]
pub(crate) enum FrameError {
    /// The length is above the limit. The frame was not read.
    Oversize(u32),
    /// The stream ended in the middle of a frame.
    Truncated,
    /// The stream failed.
    Io(io::Error),
}

impl From<FrameError> for io::Error {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Oversize(length) => Self::new(
                io::ErrorKind::InvalidData,
                format!("an ssh-agent frame of {length} bytes is over the limit"),
            ),
            FrameError::Truncated => Self::from(io::ErrorKind::UnexpectedEof),
            FrameError::Io(e) => e,
        }
    }
}

/// Reads one frame into `payload`, replacing what it held. `Ok(false)` is the end of the stream
/// between two frames.
pub(crate) fn read_frame(
    reader: &mut impl Read,
    limit: usize,
    payload: &mut Vec<u8>,
) -> Result<bool, FrameError> {
    let mut header = [0u8; 4];
    let mut filled = 0;
    while let Some(rest) = header.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match reader.read(rest) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => return Err(FrameError::Truncated),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    let announced = u32::from_be_bytes(header);
    let length = usize::try_from(announced)
        .ok()
        .filter(|length| *length <= limit)
        .ok_or(FrameError::Oversize(announced))?;
    payload.clear();
    // `take` grows the buffer with what arrives: a client that announces a length and sends
    // nothing costs no memory.
    let read = reader
        .take(length as u64)
        .read_to_end(payload)
        .map_err(FrameError::Io)?;
    if read == length {
        Ok(true)
    } else {
        Err(FrameError::Truncated)
    }
}

/// Writes `payload` as one frame, in one write.
pub(crate) fn write_frame(writer: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let length = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too long"))?;
    let mut frame = Vec::with_capacity(payload.len() + 4);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(payload);
    writer.write_all(&frame)?;
    writer.flush()
}
