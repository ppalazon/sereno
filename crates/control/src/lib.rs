//! The Gate's private control socket: how the pinentry hands over the pending Access PIN.
//!
//! The pinentry connects to the socket named by [`ENV_SOCKET`], sends one fixed-size frame and
//! reads one reply byte. The frame is binary and has a fixed length on purpose: both sides read
//! and write it with plain `read`/`write` on the socket, so the PIN never passes through a
//! buffered reader or a growing string. The only copies are a stack array, which is wiped, and the
//! locked [`SecretBuf`] of the receiver.
//!
//! ```text
//! pinentry -> Gate   [version = 1][keygrip: 40 ASCII hex digits][PIN: 4 ASCII digits]
//! Gate -> pinentry   [Reply]
//! ```
//!
//! The Gate decides whether to accept the frame from who sent it (`SO_PEERCRED`), not from
//! anything in the frame.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use sereno_secmem::SecretBuf;

/// The environment variable that tells the pinentry where the Gate's control socket is.
pub const ENV_SOCKET: &str = "SERENO_GATE_CONTROL";
/// The environment variable that tells the pinentry how long a dialog may stay unanswered, in
/// whole seconds. The Gate sets it from its own configuration; nothing a client sends reaches it.
pub const ENV_DIALOG_TIMEOUT: &str = "SERENO_GATE_DIALOG_TIMEOUT";
/// The longest accepted dialog timeout: whole seconds, no more than the agent takes as a lifetime.
pub const MAX_DIALOG_TIMEOUT_SECS: u64 = i32::MAX as u64;
/// The Access PIN has exactly this many digits.
pub const PIN_LEN: usize = 4;
/// A keygrip is 20 bytes written as hex.
pub const KEYGRIP_LEN: usize = 40;
/// A frame that names a key and carries no PIN: the kind byte, then the keygrip.
pub const KEYGRIP_FRAME_LEN: usize = 1 + KEYGRIP_LEN;
/// The longest Verification Phrase, in printable ASCII characters.
pub const MAX_PHRASE_LEN: usize = 200;
/// How long a dialog waits for the user when nothing configures it.
pub const DEFAULT_DIALOG_TIMEOUT: Duration = Duration::from_mins(1);
/// How long either side waits for the other before it gives up.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Independent request for the startup phrase; contains no Requester-controlled text.
pub const PHRASE_REQUEST: u8 = 0x50;

/// Writes a bounded optional phrase over a private pipe or control connection.
pub fn write_phrase(out: &mut impl Write, phrase: Option<&SecretBuf>) -> io::Result<()> {
    let bytes = phrase.map_or(&[][..], SecretBuf::as_bytes);
    if bytes.len() > MAX_PHRASE_LEN {
        return Err(io::Error::other("invalid phrase length"));
    }
    let len = u8::try_from(bytes.len()).map_err(|_| io::Error::other("invalid phrase length"))?;
    out.write_all(&[len])?;
    out.write_all(bytes)
}

/// Reads a phrase directly into locked memory; temporary bytes are wiped on every path.
pub fn read_phrase(input: &mut impl Read) -> io::Result<Option<SecretBuf>> {
    let mut length = [0];
    input.read_exact(&mut length)?;
    let len = usize::from(length[0]);
    if len == 0 {
        return Ok(None);
    }
    if len > MAX_PHRASE_LEN {
        return Err(io::Error::other("invalid phrase length"));
    }
    let mut bytes = [0; MAX_PHRASE_LEN];
    let result = bytes
        .get_mut(..len)
        .ok_or_else(|| io::Error::other("invalid phrase length"))
        .and_then(|text| {
            input.read_exact(text)?;
            if !text.iter().all(|b| (0x20..=0x7e).contains(b)) {
                return Err(io::Error::other("invalid phrase text"));
            }
            SecretBuf::from_slice(text)
                .map(Some)
                .map_err(|_| io::Error::other("no locked memory"))
        });
    sereno_secmem::wipe(&mut bytes);
    result
}

/// Gets the phrase only from the Gate's authenticated private connection.
pub fn request_phrase(socket: &Path) -> io::Result<Option<SecretBuf>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(&[PHRASE_REQUEST])?;
    read_phrase(&mut stream)
}

/// What the Gate tells the PIN prompt helper about a PIN the helper just sent.
///
/// The helper never compares a PIN. The Gate does, and answers with one of these on the helper's
/// private stdin pipe, one line per PIN, after the context and phrase frames. The verdict holds no
/// secret: not the PIN and not a hint about it.
///
/// ```text
/// accepted\n          the PIN was right: close the dialog
/// wrong N\n           the PIN was wrong, N attempts are left: keep the dialog, show it, ask again
/// locked-out\n        the last attempt was wrong: close the dialog
/// closed\n            the Gate ended the prompt without a verdict on the PIN: close the dialog
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinVerdict {
    /// The PIN was right.
    Accepted,
    /// The PIN was wrong; the dialog stays open for another try.
    Wrong {
        /// How many wrong PINs the Gate still tolerates before the Lockout. Never zero.
        attempts_left: u8,
    },
    /// The PIN was wrong and was the last attempt: the Lockout happened.
    LockedOut,
    /// The Gate ended the prompt: the key's state changed or the Gate cannot go on.
    Closed,
}

/// The longest verdict line, with its newline.
const MAX_VERDICT_LINE: u8 = 16;

impl PinVerdict {
    /// Whether the dialog closes after this verdict.
    #[must_use]
    pub const fn ends_prompt(self) -> bool {
        !matches!(self, Self::Wrong { .. })
    }

    /// Writes the verdict as one line, in one write.
    pub fn write_to(self, out: &mut impl Write) -> io::Result<()> {
        let line = match self {
            Self::Accepted => "accepted\n".to_owned(),
            Self::Wrong { attempts_left } => format!("wrong {attempts_left}\n"),
            Self::LockedOut => "locked-out\n".to_owned(),
            Self::Closed => "closed\n".to_owned(),
        };
        out.write_all(line.as_bytes())
    }

    /// Reads one verdict line. Anything else is an error: a line too long, a line that is not a
    /// verdict, and the end of the input before a complete line.
    pub fn read_from(input: &mut impl BufRead) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid PIN verdict");
        let mut line = Vec::with_capacity(usize::from(MAX_VERDICT_LINE));
        input
            .take(u64::from(MAX_VERDICT_LINE))
            .read_until(b'\n', &mut line)?;
        let text = match line.split_last() {
            Some((b'\n', text)) => text,
            Some(_) => return Err(invalid()),
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
        };
        match text {
            b"accepted" => Ok(Self::Accepted),
            b"locked-out" => Ok(Self::LockedOut),
            b"closed" => Ok(Self::Closed),
            _ => {
                let left = text.strip_prefix(b"wrong ").ok_or_else(invalid)?;
                if left.is_empty() || left.len() > 3 || !left.iter().all(u8::is_ascii_digit) {
                    return Err(invalid());
                }
                let attempts_left = std::str::from_utf8(left)
                    .ok()
                    .and_then(|digits| digits.parse::<u8>().ok())
                    .filter(|&n| n > 0)
                    .ok_or_else(invalid)?;
                Ok(Self::Wrong { attempts_left })
            }
        }
    }
}

/// Independent request type; the pending-PIN frame remains version 1.
pub const CONTEXT_REQUEST: u8 = 2;

/// Request type of the notice that the user pasted text into the passphrase field. The frame is
/// this byte and the keygrip, nothing else: the text never leaves the dialog.
pub const PASTE_NOTICE: u8 = 3;

/// The endpoint through which a client reached the Gate. Every connection carries one from accept
/// to the audit journal: an Access Session, the dialogs and the journal all distinguish them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SocketKind {
    /// The `OpenPGP` socket: a program on this machine speaking to the agent.
    OpenPgp,
    /// The extra socket, offered for a remote site.
    Extra,
    /// The browser socket, offered for a web browser.
    Browser,
    /// The ssh socket, offered for an ssh client or a forwarded agent.
    Ssh,
}

impl SocketKind {
    /// The short name used in the journal, on the helper's command line and on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenPgp => "openpgp",
            Self::Extra => "extra",
            Self::Browser => "browser",
            Self::Ssh => "ssh",
        }
    }

    /// The inverse of [`as_str`](Self::as_str).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [Self::OpenPgp, Self::Extra, Self::Browser, Self::Ssh]
            .into_iter()
            .find(|kind| kind.as_str() == text)
    }

    /// The name `gpgconf --list-dirs` gives the directory entry of the Socket's path.
    #[must_use]
    pub const fn gpgconf_dir(self) -> &'static str {
        match self {
            Self::OpenPgp => "agent-socket",
            Self::Extra => "agent-extra-socket",
            Self::Browser => "agent-browser-socket",
            Self::Ssh => "agent-ssh-socket",
        }
    }

    /// The Socket as the journal's text names it: the browser Socket is the `web browser`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::OpenPgp => "openpgp",
            Self::Extra => "extra",
            Self::Browser => "web browser",
            Self::Ssh => "ssh",
        }
    }

    /// The Socket in the words a dialog uses: where the request comes from.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::OpenPgp => "OpenPGP socket (a program on this machine)",
            Self::Extra => "extra socket (a remote site)",
            Self::Browser => "browser socket (a web browser)",
            Self::Ssh => "ssh socket (an ssh client or a forwarded agent)",
        }
    }
}

/// Nonsecret information resolved by the Gate for one in-flight request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogContext {
    pub requester: String,
    pub weak: bool,
    pub operation: String,
    pub socket: SocketKind,
    pub uid: String,
    pub fingerprint: String,
    pub cache: String,
    pub description: String,
}

/// Single-line display text. Remove controls and invisible direction/format characters.
#[must_use]
pub fn display_text(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c, '\u{00ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        .take(240)
        .collect()
}

impl DialogContext {
    pub fn write_to(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(&[u8::from(self.weak)])?;
        for field in [
            &self.requester,
            &self.operation,
            self.socket.as_str(),
            &self.uid,
            &self.fingerprint,
            &self.cache,
            &self.description,
        ] {
            let text = display_text(field);
            let len = u16::try_from(text.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "dialog context too long")
            })?;
            out.write_all(&len.to_be_bytes())?;
            out.write_all(text.as_bytes())?;
        }
        Ok(())
    }

    pub fn read_from(input: &mut impl Read) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid dialog context");
        let mut flag = [0];
        input.read_exact(&mut flag)?;
        if flag[0] > 1 {
            return Err(invalid());
        }
        let mut fields = Vec::with_capacity(7);
        for _ in 0..7 {
            let mut size = [0; 2];
            input.read_exact(&mut size)?;
            let len = usize::from(u16::from_be_bytes(size));
            if len > 960 {
                return Err(invalid());
            }
            let mut bytes = vec![0; len];
            input.read_exact(&mut bytes)?;
            fields.push(display_text(
                std::str::from_utf8(&bytes).map_err(|_| invalid())?,
            ));
        }
        let mut fields = fields.into_iter();
        let requester = fields.next().unwrap_or_default();
        let operation = fields.next().unwrap_or_default();
        let socket = SocketKind::parse(&fields.next().unwrap_or_default()).ok_or_else(invalid)?;
        Ok(Self {
            weak: flag[0] == 1,
            requester,
            operation,
            socket,
            uid: fields.next().unwrap_or_default(),
            fingerprint: fields.next().unwrap_or_default(),
            cache: fields.next().unwrap_or_default(),
            description: fields.next().unwrap_or_default(),
        })
    }
}

/// Asks for context on a new authenticated control connection.
pub fn request_context(socket: &Path, keygrip: &Keygrip) -> io::Result<DialogContext> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(&[CONTEXT_REQUEST])?;
    stream.write_all(keygrip.as_str().as_bytes())?;
    DialogContext::read_from(&mut stream)
}

/// Reads a dialog timeout: decimal seconds, at least 1 and at most [`MAX_DIALOG_TIMEOUT_SECS`].
/// No sign, no unit, no spaces.
#[must_use]
pub fn parse_dialog_timeout(text: &str) -> Option<Duration> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seconds: u64 = text.parse().ok()?;
    (1..=MAX_DIALOG_TIMEOUT_SECS)
        .contains(&seconds)
        .then(|| Duration::from_secs(seconds))
}

const VERSION: u8 = 1;
const FRAME_LEN: usize = 1 + KEYGRIP_LEN + PIN_LEN;

/// A key's keygrip: 40 upper-case hex digits. This is how the agent names a key.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Keygrip(String);

impl Keygrip {
    /// Accepts exactly 40 hex digits, in either case, and stores them in upper case.
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self> {
        if text.len() == KEYGRIP_LEN && text.iter().all(u8::is_ascii_hexdigit) {
            Some(Self(
                String::from_utf8_lossy(&text.to_ascii_uppercase()).into_owned(),
            ))
        } else {
            None
        }
    }

    /// The upper-case hex text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Keygrip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for Keygrip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The Gate's answer to a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reply {
    /// The PIN is held as pending.
    Accepted = 0,
    /// The sender is not the pinentry of a request the Gate is waiting for.
    Rejected = 1,
    /// The frame is malformed.
    Invalid = 2,
    /// The Gate could not hold the PIN (no locked memory).
    Failed = 3,
}

impl Reply {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Accepted),
            1 => Some(Self::Rejected),
            2 => Some(Self::Invalid),
            3 => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Why a pending PIN did not reach the Gate.
#[derive(Debug)]
pub enum SendError {
    /// The socket could not be reached or broke.
    Io(io::Error),
    /// The Gate answered with something other than [`Reply::Accepted`].
    Refused(Reply),
    /// The reply byte is unknown.
    BadReply,
    /// The keygrip or the PIN has the wrong shape.
    Invalid,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "control socket: {e}"),
            Self::Refused(reply) => write!(f, "the Gate refused the Access PIN ({reply:?})"),
            Self::BadReply => f.write_str("the Gate sent an unknown reply"),
            Self::Invalid => f.write_str("not a keygrip and a four-digit Access PIN"),
        }
    }
}

impl std::error::Error for SendError {}

/// A frame read from the socket.
#[derive(Debug)]
pub struct PendingPin {
    /// The key the PIN is for.
    pub keygrip: Keygrip,
    /// The four digits, in locked memory.
    pub pin: SecretBuf,
}

/// Why a frame was not understood.
#[derive(Debug)]
pub enum FrameError {
    /// The stream broke or ended early.
    Io(io::Error),
    /// The version byte, the keygrip or the digits are wrong.
    Malformed,
    /// No locked memory for the PIN.
    NoMemory,
}

/// Sends the pending PIN for `keygrip` to the Gate at `socket` and waits for its answer.
///
/// `pin` must be [`PIN_LEN`] ASCII digits. The bytes are copied into a stack frame that is wiped
/// before this returns.
pub fn send_pending_pin(socket: &Path, keygrip: &Keygrip, pin: &[u8]) -> Result<(), SendError> {
    if pin.len() != PIN_LEN || !pin.iter().all(u8::is_ascii_digit) {
        return Err(SendError::Invalid);
    }
    let mut stream = UnixStream::connect(socket).map_err(SendError::Io)?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(SendError::Io)?;

    let mut frame = [0u8; FRAME_LEN];
    let bytes = std::iter::once(VERSION)
        .chain(keygrip.as_str().bytes())
        .chain(pin.iter().copied());
    for (slot, byte) in frame.iter_mut().zip(bytes) {
        *slot = byte;
    }
    let written = stream.write_all(&frame);
    sereno_secmem::wipe(&mut frame);
    written.map_err(SendError::Io)?;

    let mut reply = [0u8; 1];
    stream.read_exact(&mut reply).map_err(SendError::Io)?;
    match reply.first().copied().and_then(Reply::from_byte) {
        Some(Reply::Accepted) => Ok(()),
        Some(other) => Err(SendError::Refused(other)),
        None => Err(SendError::BadReply),
    }
}

/// Tells the Gate at `socket` that the user pasted text into the passphrase dialog for `keygrip`,
/// and waits for its answer. The Gate writes it to its audit log. Only the fact travels, never
/// the text or its length.
pub fn send_paste_notice(socket: &Path, keygrip: &Keygrip) -> Result<(), SendError> {
    let mut stream = UnixStream::connect(socket).map_err(SendError::Io)?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(SendError::Io)?;
    let mut frame = [0u8; KEYGRIP_FRAME_LEN];
    let bytes = std::iter::once(PASTE_NOTICE).chain(keygrip.as_str().bytes());
    for (slot, byte) in frame.iter_mut().zip(bytes) {
        *slot = byte;
    }
    stream.write_all(&frame).map_err(SendError::Io)?;
    let mut reply = [0u8; 1];
    stream.read_exact(&mut reply).map_err(SendError::Io)?;
    match reply.first().copied().and_then(Reply::from_byte) {
        Some(Reply::Accepted) => Ok(()),
        Some(other) => Err(SendError::Refused(other)),
        None => Err(SendError::BadReply),
    }
}

/// Reads a paste notice from `stream` and returns its keygrip. Pair it with [`write_reply`].
pub fn read_paste_notice(stream: &mut impl Read) -> Result<Keygrip, FrameError> {
    let mut frame = [0u8; KEYGRIP_FRAME_LEN];
    stream.read_exact(&mut frame).map_err(FrameError::Io)?;
    match frame.split_first() {
        Some((&PASTE_NOTICE, grip)) => Keygrip::parse(grip).ok_or(FrameError::Malformed),
        _ => Err(FrameError::Malformed),
    }
}

/// Reads one frame from `stream`. Pair it with [`write_reply`].
pub fn read_pending_pin(stream: &mut impl Read) -> Result<PendingPin, FrameError> {
    let mut frame = [0u8; FRAME_LEN];
    let read = stream.read_exact(&mut frame).map_err(FrameError::Io);
    let parsed = read.and_then(|()| parse_frame(&frame));
    sereno_secmem::wipe(&mut frame);
    parsed
}

fn parse_frame(frame: &[u8; FRAME_LEN]) -> Result<PendingPin, FrameError> {
    let (version, rest) = frame.split_first().ok_or(FrameError::Malformed)?;
    if *version != VERSION {
        return Err(FrameError::Malformed);
    }
    let (grip, pin) = rest.split_at(KEYGRIP_LEN);
    let keygrip = Keygrip::parse(grip).ok_or(FrameError::Malformed)?;
    if !pin.iter().all(u8::is_ascii_digit) {
        return Err(FrameError::Malformed);
    }
    let pin = SecretBuf::from_slice(pin).map_err(|_| FrameError::NoMemory)?;
    Ok(PendingPin { keygrip, pin })
}

/// Answers a frame.
pub fn write_reply(stream: &mut impl Write, reply: Reply) -> io::Result<()> {
    stream.write_all(&[reply as u8])
}
