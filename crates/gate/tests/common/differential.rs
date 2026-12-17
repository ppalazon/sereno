//! The differential harness: one scripted client session against a stock `gpg-agent` (the
//! reference) and against the Gate, and the rules that compare what each answered.
//!
//! The harness is generic over the Socket. A [`Wire`] speaks one Socket's protocol (Assuan for the
//! extra and browser Sockets, [`AssuanWire`]; the ssh-agent protocol for the ssh Socket,
//! [`SshWire`]) and turns
//! an answer into a [`Reply`]. Everything else is shared: the reference agent
//! ([`ReferenceAgent`]), the Gate over a copy of its home ([`Fixture`]), the comparison
//! ([`compare`]), the deviation list ([`Deviation`]) and the rows kept for the results matrix
//! ([`record`], [`recorded`]).
//!
//! # Comparison rules
//!
//! 1. The Gate allows what the reference refuses: always a [`Failure`].
//! 2. The Gate refuses what the reference allows: a [`Failure`] unless a [`Deviation`] covers the
//!    case and names the refusal the Gate gives.
//! 3. Both allow: the answers must carry the same data lines.
//! 4. Both refuse: not a failure, whatever the error codes. The code of the reference is kept in
//!    the row; a test that needs a particular refusal from the Gate asks for it.
//!
//! Description texts and volatile values are not part of an answer's class or data.
//!
//! # Skips
//!
//! A missing prerequisite is a visible skip ([`super::skipped`]) that also leaves a `not run` row
//! ([`skip_not_run`]). With `SERENO_REQUIRE_SECURITY_TESTS=1` it is a failure instead.

use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sereno_gate::{CommandPolicy, DisplayEnv, Policy, SocketKind};

use super::clients::{self, Bounded};
use super::{Client, Launcher, RunningGate, TempDir, TestHome, Xvfb, wait_for};

/// What an answer amounts to: the agent let the request through, or refused it with an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Class {
    /// The request was accepted (`OK`, data, or an inquiry the agent opened).
    Allowed,
    /// The request was refused; the text is the error code (source and code in one number).
    Refused(String),
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowed => f.write_str("allowed"),
            Self::Refused(code) => write!(f, "refused ({code})"),
        }
    }
}

/// An answer, as the comparison reads it.
pub trait Reply: fmt::Debug {
    /// Allowed or refused, and the error code of a refusal.
    fn class(&self) -> Class;
    /// What a client reads from an allowed answer, without description texts and volatile values.
    fn data(&self) -> Vec<Vec<u8>>;
    /// A short text for failure messages.
    fn summary(&self) -> String;
    /// The answer as the results matrix shows it: the same on every run, so no process IDs,
    /// paths, keygrips or other volatile values.
    fn answer(&self) -> String {
        self.summary()
    }
}

/// A client of one Socket: it connects to a path and exchanges one request for one answer.
pub trait Wire: Sized {
    /// One request of this protocol.
    type Request: fmt::Debug;
    /// The answer to it.
    type Reply: Reply;
    /// Connects to `path` and gets past the greeting.
    fn connect(path: &Path) -> Self;
    /// Sends `request` and reads the whole answer.
    fn exchange(&mut self, request: &Self::Request) -> Self::Reply;
}

/// A scripted session. The last request is the one under test; the earlier ones prepare the
/// connection (select a key, set a hash) and must be answered alike on both sides.
pub struct Case<R> {
    /// The name in the matrix and the deviation list.
    pub id: String,
    /// The requests, in order.
    pub script: Vec<R>,
}

impl<R> Case<R> {
    pub fn new(id: impl Into<String>, script: Vec<R>) -> Self {
        Self {
            id: id.into(),
            script,
        }
    }
}

/// A case where the Gate is deliberately stricter than the reference.
pub struct Deviation {
    /// The row of the spec's deviation list.
    pub name: &'static str,
    /// The Sockets the row applies to.
    pub sockets: &'static [SocketKind],
    /// Whether the row covers the case with this id.
    pub applies: fn(&str) -> bool,
    /// The error code the Gate answers with (source and code in one number).
    pub gate_code: &'static str,
    /// Why the Gate is stricter.
    pub why: &'static str,
}

impl Deviation {
    fn covers(&self, socket: SocketKind, case: &str) -> bool {
        self.sockets.contains(&socket) && (self.applies)(case)
    }
}

/// The verdict of one row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Same class and same data.
    Same,
    /// Both refused, perhaps with different codes.
    BothRefuse,
    /// The Gate refused what the reference allowed, as the deviation list says it does.
    Stricter(&'static str),
    /// A property of the Gate alone held in real namespaces; there is no reference answer.
    Verified,
    /// The row did not run; the text is the missing prerequisite.
    NotRun(String),
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Same => f.write_str("same"),
            Self::BothRefuse => f.write_str("both refuse"),
            Self::Stricter(name) => write!(f, "stricter: {name}"),
            Self::Verified => f.write_str("verified"),
            Self::NotRun(why) => write!(f, "not run: {why}"),
        }
    }
}

/// One line of the results matrix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub socket: SocketKind,
    pub case: String,
    pub reference: String,
    pub gate: String,
    pub verdict: Verdict,
}

/// Why a comparison failed the suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The Gate allowed what the reference refused.
    MorePermissive { reference: String, gate: String },
    /// The Gate refused what the reference allowed, and no deviation covers it.
    UnlistedDeviation { reference: String, gate: String },
    /// A deviation covers the case but the Gate refused with another code.
    WrongRefusal { expected: String, gate: String },
    /// Both allowed, with different data.
    DataDiffers {
        reference: Vec<String>,
        gate: Vec<String>,
    },
    /// A request that prepares the case was answered differently.
    SetupDiffers { request: String },
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MorePermissive { reference, gate } => write!(
                f,
                "the Gate is more permissive than the reference: reference {reference}, Gate {gate}"
            ),
            Self::UnlistedDeviation { reference, gate } => write!(
                f,
                "the Gate refuses what the reference allows and no deviation covers it: \
                 reference {reference}, Gate {gate}"
            ),
            Self::WrongRefusal { expected, gate } => write!(
                f,
                "the deviation names the refusal {expected}, the Gate answered {gate}"
            ),
            Self::DataDiffers { reference, gate } => {
                write!(f, "data differs: reference {reference:?}, Gate {gate:?}")
            }
            Self::SetupDiffers { request } => {
                write!(f, "the setup request {request} was answered differently")
            }
        }
    }
}

/// Compares the Gate's answer with the reference's under the rules in the module documentation.
pub fn compare<R: Reply>(
    reference: &R,
    gate: &R,
    deviation: Option<&Deviation>,
) -> Result<Verdict, Failure> {
    match (reference.class(), gate.class()) {
        (Class::Refused(_), Class::Allowed) => Err(Failure::MorePermissive {
            reference: reference.summary(),
            gate: gate.summary(),
        }),
        (Class::Allowed, Class::Allowed) => {
            if reference.data() == gate.data() {
                Ok(Verdict::Same)
            } else {
                let show = |lines: Vec<Vec<u8>>| {
                    lines
                        .iter()
                        .map(|line| String::from_utf8_lossy(line).into_owned())
                        .collect()
                };
                Err(Failure::DataDiffers {
                    reference: show(reference.data()),
                    gate: show(gate.data()),
                })
            }
        }
        (Class::Refused(a), Class::Refused(b)) => Ok(if a == b {
            Verdict::Same
        } else {
            Verdict::BothRefuse
        }),
        (Class::Allowed, Class::Refused(code)) => match deviation {
            Some(d) if d.gate_code == code => Ok(Verdict::Stricter(d.name)),
            Some(d) => Err(Failure::WrongRefusal {
                expected: d.gate_code.to_owned(),
                gate: code,
            }),
            None => Err(Failure::UnlistedDeviation {
                reference: reference.summary(),
                gate: gate.summary(),
            }),
        },
    }
}

static ROWS: Mutex<Vec<Row>> = Mutex::new(Vec::new());

/// Keeps a row for the results matrix.
pub fn record(row: Row) {
    ROWS.lock().unwrap().push(row);
}

/// The rows kept so far in this test process.
pub fn recorded() -> Vec<Row> {
    ROWS.lock().unwrap().clone()
}

/// A visible skip that leaves a `not run` row for each Socket. Fails instead when
/// `SERENO_REQUIRE_SECURITY_TESTS=1`.
pub fn skip_not_run(sockets: &[SocketKind], case: &str, why: &str) {
    skip_not_run_unless(super::security_tests_required(), sockets, case, why);
}

/// [`skip_not_run`] with the requirement given.
pub fn skip_not_run_unless(required: bool, sockets: &[SocketKind], case: &str, why: &str) {
    // The row first: a failing skip must not lose it.
    record_not_run(sockets, case, why);
    super::skipped_unless(required, case, why);
}

/// Leaves a `not run` row for each Socket, without saying anything.
pub fn record_not_run(sockets: &[SocketKind], case: &str, why: &str) {
    for socket in sockets {
        record(Row {
            socket: *socket,
            case: case.to_owned(),
            reference: "not run".to_owned(),
            gate: "not run".to_owned(),
            verdict: Verdict::NotRun(why.to_owned()),
        });
    }
}

/// What one run of a case came to.
pub struct Outcome {
    pub row: Row,
    pub reference: Class,
    pub gate: Class,
}

/// Runs cases of one Socket against the reference and the Gate.
pub struct Differential<'a, W: Wire> {
    socket: SocketKind,
    reference: PathBuf,
    gate: PathBuf,
    deviations: &'a [Deviation],
    _wire: std::marker::PhantomData<W>,
}

impl<'a, W: Wire> Differential<'a, W> {
    pub fn new(
        socket: SocketKind,
        reference: PathBuf,
        gate: PathBuf,
        deviations: &'a [Deviation],
    ) -> Self {
        Self {
            socket,
            reference,
            gate,
            deviations,
            _wire: std::marker::PhantomData,
        }
    }

    /// The deviation covering `case` on this Socket, if any.
    pub fn deviation(&self, case: &str) -> Option<&Deviation> {
        self.deviations.iter().find(|d| d.covers(self.socket, case))
    }

    /// Runs `case` on a fresh connection to each side, compares the last answers and keeps the
    /// row.
    pub fn run(&self, case: &Case<W::Request>) -> Result<Outcome, Failure> {
        let (subject, setup) = case.script.split_last().expect("a case has a request");
        let mut reference = W::connect(&self.reference);
        let mut gate = W::connect(&self.gate);
        for request in setup {
            let (a, b) = (reference.exchange(request), gate.exchange(request));
            if a.class() != b.class() {
                return Err(Failure::SetupDiffers {
                    request: format!("{request:?}"),
                });
            }
        }
        let (a, b) = (reference.exchange(subject), gate.exchange(subject));
        let verdict = compare(&a, &b, self.deviation(&case.id));
        let row = |verdict| Row {
            socket: self.socket,
            case: case.id.clone(),
            reference: a.answer(),
            gate: b.answer(),
            verdict,
        };
        let verdict = verdict?;
        let row = row(verdict);
        record(row.clone());
        Ok(Outcome {
            row,
            reference: a.class(),
            gate: b.class(),
        })
    }

    /// Runs `case` against the Gate alone and returns its answer.
    pub fn on_gate(&self, case: &Case<W::Request>) -> W::Reply {
        let mut gate = W::connect(&self.gate);
        let mut last = None;
        for request in &case.script {
            last = Some(gate.exchange(request));
        }
        last.expect("a case has a request")
    }
}

/// Assuan on the extra and browser Sockets. A request is one line.
pub struct AssuanWire {
    client: Client,
}

impl Wire for AssuanWire {
    type Request = String;
    type Reply = AssuanReply;

    fn connect(path: &Path) -> Self {
        let mut client = Client::connect(path);
        let greeting = client.line().expect("a greeting");
        assert!(greeting.starts_with("OK "), "greeting: {greeting}");
        Self { client }
    }

    fn exchange(&mut self, request: &String) -> AssuanReply {
        self.client.send(request);
        let mut lines = Vec::new();
        let mut inquired = false;
        loop {
            let line = self
                .client
                .line_bytes()
                .expect("the connection closed in the middle of an answer");
            let last = line == b"OK" || line.starts_with(b"OK ") || line.starts_with(b"ERR ");
            if line.starts_with(b"INQUIRE ") {
                // The agent accepted the command and wants data: that is the answer. Cancel it.
                inquired = true;
                self.client.send("CAN");
            }
            lines.push(line);
            if last {
                return AssuanReply { lines, inquired };
            }
        }
    }
}

/// The lines an Assuan command got, up to its final `OK` or `ERR`.
#[derive(Clone, Debug)]
pub struct AssuanReply {
    pub lines: Vec<Vec<u8>>,
    /// The agent opened an inquiry: the command got through.
    pub inquired: bool,
}

impl AssuanReply {
    /// An answer written out, for the harness's own tests.
    pub fn of(lines: &[&str], inquired: bool) -> Self {
        Self {
            lines: lines.iter().map(|l| l.as_bytes().to_vec()).collect(),
            inquired,
        }
    }

    fn last(&self) -> String {
        self.lines
            .last()
            .map_or_default(|line| String::from_utf8_lossy(line).into_owned())
    }
}

impl Reply for AssuanReply {
    fn answer(&self) -> String {
        let last = self.last();
        if self.inquired {
            let keyword = self
                .lines
                .iter()
                .filter_map(|line| line.strip_prefix(b"INQUIRE "))
                .find_map(|rest| rest.split(|b| *b == b' ').next())
                .map_or_default(|word| String::from_utf8_lossy(word).into_owned());
            return format!("INQUIRE {keyword}");
        }
        if last.ends_with(" <SCD>") && last.starts_with("ERR ") {
            // Which error scdaemon gives depends on the reader it found and on what it did before.
            return "ERR <SCD>".to_owned();
        }
        if last.starts_with("ERR ") {
            return last;
        }
        // The kinds of line that came before the `OK`: `D`, `S KEYINFO`, `#`. Their values are
        // volatile.
        let mut kinds: Vec<String> = Vec::new();
        for line in self.lines.iter().take(self.lines.len().saturating_sub(1)) {
            let text = String::from_utf8_lossy(line);
            let mut words = text.split(' ');
            let kind = match words.next() {
                Some("S") => format!("S {}", words.next().unwrap_or_default()),
                Some(word) => word.to_owned(),
                None => continue,
            };
            if kinds.last() != Some(&kind) {
                kinds.push(kind);
            }
        }
        kinds.push("OK".to_owned());
        kinds.join(", ")
    }

    fn class(&self) -> Class {
        let last = self.last();
        match last.strip_prefix("ERR ") {
            Some(rest) if !self.inquired => {
                Class::Refused(rest.split(' ').next().unwrap_or_default().to_owned())
            }
            _ => Class::Allowed,
        }
    }

    fn data(&self) -> Vec<Vec<u8>> {
        let end = self.lines.len().saturating_sub(1);
        self.lines.iter().take(end).cloned().collect()
    }

    fn summary(&self) -> String {
        if self.inquired {
            return "INQUIRE".to_owned();
        }
        let last = self.last();
        match self.data().first() {
            Some(first) if self.class() == Class::Allowed => {
                format!("{} ({last})", String::from_utf8_lossy(first))
            }
            _ => last,
        }
    }
}

/// One request on the ssh Socket.
#[derive(Clone, PartialEq, Eq)]
pub enum SshRequest {
    /// A frame that carries this payload (the type byte and the message): the wire adds the length.
    Frame(Vec<u8>),
    /// These bytes exactly as given, then the end of the stream: a frame that lies about its
    /// length, or is cut short.
    Cut(Vec<u8>),
}

impl SshRequest {
    /// A frame of one message type with nothing after it.
    pub fn of_type(kind: u8) -> Self {
        Self::Frame(vec![kind])
    }

    /// A frame of one message type and a body.
    pub fn with_body(kind: u8, body: &[u8]) -> Self {
        let mut payload = vec![kind];
        payload.extend_from_slice(body);
        Self::Frame(payload)
    }

    /// The bytes on the wire.
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Frame(payload) => {
                let mut out = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
                out.extend_from_slice(payload);
                out
            }
            Self::Cut(bytes) => bytes.clone(),
        }
    }
}

impl fmt::Debug for SshRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(payload) => match payload.first() {
                Some(kind) => write!(f, "frame of type {kind}, {} bytes", payload.len()),
                None => f.write_str("empty frame"),
            },
            Self::Cut(bytes) => write!(f, "{} bytes, then the end of the stream", bytes.len()),
        }
    }
}

/// What the ssh Socket answered.
#[derive(Clone, PartialEq, Eq)]
pub enum SshReply {
    /// One whole frame: the type byte and the message.
    Frame(Vec<u8>),
    /// The connection ended without a frame.
    Closed,
    /// Nothing came before the deadline.
    Silent,
}

impl SshReply {
    /// The message type of a frame.
    pub fn kind(&self) -> Option<u8> {
        match self {
            Self::Frame(payload) => payload.first().copied(),
            Self::Closed | Self::Silent => None,
        }
    }

    /// True for the one-byte `SSH_AGENT_FAILURE`.
    pub fn is_failure(&self) -> bool {
        *self == Self::Frame(vec![SSH_AGENT_FAILURE])
    }
}

impl fmt::Debug for SshReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary())
    }
}

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_IDENTITIES_ANSWER: u8 = 12;

impl Reply for SshReply {
    fn class(&self) -> Class {
        match self {
            Self::Frame(payload) if payload.first() == Some(&SSH_AGENT_FAILURE) => {
                Class::Refused("failure".to_owned())
            }
            Self::Frame(_) => Class::Allowed,
            Self::Closed => Class::Refused("closed".to_owned()),
            Self::Silent => Class::Refused("silent".to_owned()),
        }
    }

    /// The summary without the length of an answer of another type than the listing: an RSA
    /// signature is one byte shorter now and then.
    fn answer(&self) -> String {
        match self {
            Self::Frame(payload) => match payload.first() {
                Some(kind)
                    if ![SSH_AGENT_FAILURE, SSH_AGENT_SUCCESS, SSH_IDENTITIES_ANSWER]
                        .contains(kind) =>
                {
                    format!("type {kind}")
                }
                _ => self.summary(),
            },
            Self::Closed | Self::Silent => self.summary(),
        }
    }

    fn data(&self) -> Vec<Vec<u8>> {
        match self {
            Self::Frame(payload) => vec![payload.clone()],
            Self::Closed | Self::Silent => Vec::new(),
        }
    }

    fn summary(&self) -> String {
        match self {
            Self::Frame(payload) => match payload.first() {
                Some(&SSH_AGENT_FAILURE) => "FAILURE".to_owned(),
                Some(&SSH_AGENT_SUCCESS) => "SUCCESS".to_owned(),
                Some(&SSH_IDENTITIES_ANSWER) => {
                    let keys = payload
                        .get(1..5)
                        .map_or(0, |n| u32::from_be_bytes(n.try_into().unwrap()));
                    format!("IDENTITIES_ANSWER ({keys} keys)")
                }
                Some(kind) => format!("type {kind} ({} bytes)", payload.len()),
                None => "empty frame".to_owned(),
            },
            Self::Closed => "connection closed".to_owned(),
            Self::Silent => "no answer".to_owned(),
        }
    }
}

/// The ssh-agent protocol on the ssh Socket. There is no greeting.
pub struct SshWire {
    stream: UnixStream,
}

impl SshWire {
    /// How long an answer may take. Both sides answer at once; a missing answer is `Silent`.
    const DEADLINE: Duration = Duration::from_secs(5);

    fn read_reply(&mut self) -> SshReply {
        let mut header = [0u8; 4];
        match self.read_all(&mut header) {
            Ok(true) => {}
            Ok(false) => return SshReply::Closed,
            Err(reply) => return reply,
        }
        let length = u32::from_be_bytes(header) as usize;
        assert!(length <= 1 << 20, "an answer of {length} bytes");
        let mut payload = vec![0u8; length];
        match self.read_all(&mut payload) {
            Ok(true) => SshReply::Frame(payload),
            Ok(false) => SshReply::Closed,
            Err(reply) => reply,
        }
    }

    /// Fills `buf`. `Ok(false)` when the stream ended first; `Err` carries the reply to give when
    /// nothing came in time.
    fn read_all(&mut self, buf: &mut [u8]) -> Result<bool, SshReply> {
        let mut filled = 0;
        while filled < buf.len() {
            match self.stream.read(&mut buf[filled..]) {
                Ok(0) => return Ok(false),
                Ok(n) => filled += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(SshReply::Silent);
                }
                // A reset: the peer closed with unread bytes.
                Err(_) => return Ok(false),
            }
        }
        Ok(true)
    }
}

impl Wire for SshWire {
    type Request = SshRequest;
    type Reply = SshReply;

    fn connect(path: &Path) -> Self {
        let stream = UnixStream::connect(path).unwrap();
        stream.set_read_timeout(Some(Self::DEADLINE)).unwrap();
        Self { stream }
    }

    fn exchange(&mut self, request: &SshRequest) -> SshReply {
        // A side that closes in the middle of a large request makes the write fail; the answer
        // is what the test is after.
        let _ = self.stream.write_all(&request.bytes());
        if matches!(request, SshRequest::Cut(_)) {
            let _ = self.stream.shutdown(std::net::Shutdown::Write);
        }
        self.read_reply()
    }
}

/// A stock `gpg-agent` in a throwaway home that holds a copy of the keys of another home.
///
/// It listens on every standard Socket, the ssh one included, as a user's agent would.
pub struct ReferenceAgent {
    _dir: TempDir,
    home: PathBuf,
}

impl ReferenceAgent {
    /// Starts the agent over a copy of the keys in `keys_from`. A host without `gpg-agent` skips.
    pub fn start(test: &str, sockets: &[SocketKind], keys_from: &TestHome) -> Option<Self> {
        let probe = Command::new("gpg-agent")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !probe.is_ok_and(|status| status.success()) {
            skip_not_run(sockets, test, "gpg-agent is not available");
            return None;
        }
        let dir = TempDir::new("ref");
        let home = dir.path().join("home");
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        for name in [
            "private-keys-v1.d",
            "pubring.kbx",
            "trustdb.gpg",
            "sshcontrol",
        ] {
            let from = keys_from.home.join(name);
            if from.exists() {
                let out = Command::new("cp")
                    .arg("-R")
                    .arg(&from)
                    .arg(home.join(name))
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{}", super::text(&out));
            }
        }
        let this = Self { _dir: dir, home };
        let out = clients::command("gpg-agent")
            .arg("--homedir")
            .arg(&this.home)
            .args(["--daemon", "--enable-ssh-support"])
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .stdin(Stdio::null())
            .bounded_output()
            .unwrap();
        assert!(
            out.status.success(),
            "the reference agent did not start: {}",
            super::text(&out)
        );
        let socket = this.socket(SocketKind::OpenPgp);
        assert!(
            wait_for(Duration::from_secs(10), || {
                std::os::unix::net::UnixStream::connect(&socket).is_ok()
            }),
            "the reference agent never listened on {}",
            socket.display()
        );
        Some(this)
    }

    /// `gpgconf`'s answer for `what` in the reference home.
    fn dir(&self, what: &str) -> PathBuf {
        clients::gpgconf_dir(&self.home, what)
    }

    /// The reference's path for the Socket `kind`.
    pub fn socket(&self, kind: SocketKind) -> PathBuf {
        self.dir(match kind {
            SocketKind::OpenPgp => "agent-socket",
            SocketKind::Extra => "agent-extra-socket",
            SocketKind::Browser => "agent-browser-socket",
            SocketKind::Ssh => "agent-ssh-socket",
        })
    }

    /// The command names the reference lists in `HELP`.
    pub fn help(&self) -> Vec<String> {
        let mut client = Client::connect(&self.socket(SocketKind::OpenPgp));
        client.line().expect("a greeting");
        client
            .command("HELP")
            .iter()
            .filter_map(|line| line.strip_prefix("# "))
            .filter_map(|line| line.split_whitespace().next())
            .map(str::to_owned)
            .collect()
    }

    /// Lists `grip` as an ssh key (`sshcontrol`). The agent reads the file on each request.
    pub fn list_for_ssh(&self, grip: &str) {
        fs::write(self.home.join("sshcontrol"), format!("{grip}\n")).unwrap();
    }

    /// The keygrips of the secret key: the signing key first, then the encryption subkey.
    pub fn keygrips(&self) -> Vec<String> {
        let out = clients::command("gpg")
            .arg("--homedir")
            .arg(&self.home)
            .args([
                "--batch",
                "--with-colons",
                "--with-keygrip",
                "--list-secret-keys",
            ])
            .stdin(Stdio::null())
            .bounded_output()
            .unwrap();
        assert!(out.status.success(), "{}", super::text(&out));
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.strip_prefix("grp:::::::::"))
            .map(|l| l.trim_end_matches(':').to_owned())
            .collect()
    }
}

impl Drop for ReferenceAgent {
    fn drop(&mut self) {
        let _ = clients::command("gpgconf")
            .env("GNUPGHOME", &self.home)
            .args(["--kill", "gpg-agent"])
            .bounded_output();
        clients::discard_socket_dir(&self.home);
    }
}

/// The reference agent, and the Gate over a copy of the same home and keys with the given
/// Sockets enabled. The key has no passphrase, so a request that uses it needs no dialog.
pub struct Fixture {
    pub home: TestHome,
    pub reference: ReferenceAgent,
    pub gate: RunningGate,
    /// The keygrips of the key: signing key first, then the encryption subkey.
    pub grips: Vec<String>,
    _display: Xvfb,
}

impl Fixture {
    /// `None` after a visible skip when a prerequisite is missing: `gpg-agent`, or `Xvfb` (a
    /// request that uses a key fails closed without a display).
    pub fn start(test: &str, sockets: &[SocketKind]) -> Option<Self> {
        Self::start_in(test, sockets, TestHome::with_key())
    }

    /// [`start`](Self::start) over the keys of `home`.
    pub fn start_in(test: &str, sockets: &[SocketKind], home: TestHome) -> Option<Self> {
        Self::start_with_policy(test, sockets, home, |display| {
            Arc::new(CommandPolicy::new(display.clone()))
        })
    }

    /// [`start_in`](Self::start_in) with the Gate running `policy`, which is given the display.
    pub fn start_with_policy(
        test: &str,
        sockets: &[SocketKind],
        home: TestHome,
        policy: impl FnOnce(&DisplayEnv) -> Arc<dyn Policy>,
    ) -> Option<Self> {
        let reference = ReferenceAgent::start(test, sockets, &home)?;
        let Some(display) = Xvfb::start() else {
            // `Xvfb::start` has said so already.
            record_not_run(sockets, test, "Xvfb is not available");
            return None;
        };
        let grips = reference.keygrips();
        let mut config = home.config();
        config.display = display.env();
        for kind in sockets {
            match kind {
                SocketKind::OpenPgp => {}
                SocketKind::Extra => config.extra_socket = true,
                SocketKind::Browser => config.browser_socket = true,
                SocketKind::Ssh => {
                    config.ssh_socket = true;
                    // The signing key is an ssh key, on both sides; the encryption subkey is not.
                    reference.list_for_ssh(&grips[0]);
                    fs::write(home.home.join("sshcontrol"), format!("{}\n", grips[0])).unwrap();
                }
            }
        }
        let policy = policy(&display.env());
        let gate = RunningGate::start_with(config, Launcher::Unisolated, policy).unwrap();
        Some(Self {
            home,
            reference,
            gate,
            grips,
            _display: display,
        })
    }

    /// Takes every key off the ssh listing, on both sides. The keys stay in the key store: they
    /// are `OpenPGP` keys only.
    pub fn unlist_for_ssh(&self) {
        self.reference.list_for_ssh("");
        fs::write(self.home.home.join("sshcontrol"), "").unwrap();
    }

    /// The runner for the Socket `socket`, which both sides must offer.
    pub fn differential<'a, W: Wire>(
        &self,
        socket: SocketKind,
        deviations: &'a [Deviation],
    ) -> Differential<'a, W> {
        Differential::new(
            socket,
            self.reference.socket(socket),
            self.gate
                .socket(socket)
                .expect("the Gate listens on that Socket")
                .to_path_buf(),
            deviations,
        )
    }
}
