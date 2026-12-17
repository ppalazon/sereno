//! Gate configuration and the facts derived from it.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sereno_control::SocketKind;

use crate::sessions::SessionTimings;
use crate::{DisplayEnv, Error};

/// The longest span any setting takes: what the agent accepts as a lifetime in seconds.
pub const MAX_SPAN: Duration = Duration::from_secs(sereno_control::MAX_DIALOG_TIMEOUT_SECS);

/// Environment variables the agent may inherit. The agent hands its environment to every
/// pinentry it starts, so everything else is dropped.
const INHERITED_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "XDG_RUNTIME_DIR",
    "LANG",
    "LANGUAGE",
];

/// What the Gate needs to know before it starts.
#[derive(Debug, Clone)]
pub struct GateConfig {
    /// The `GnuPG` home. `None` uses `GNUPGHOME` from the environment, then `GnuPG`'s default.
    pub gnupg_home: Option<PathBuf>,
    /// Directory for the Gate's private runtime directory. `None` uses `XDG_RUNTIME_DIR`.
    pub runtime_dir: Option<PathBuf>,
    /// The agent program: a name looked up in `PATH`, or a path.
    pub agent_program: PathBuf,
    /// The pinentry the agent starts. `None` keeps `GnuPG`'s choice.
    pub pinentry_program: Option<PathBuf>,
    /// `default-cache-ttl`, `max-cache-ttl` and their `-ssh` twins of the agent.
    pub cache_ttl: Duration,
    /// When Access Sessions end: after `idle` without use, and after `hard` whatever the use.
    pub session_timings: SessionTimings,
    /// How long a dialog (the agent's pinentry and the PIN prompt helper) waits for the user
    /// before it counts as cancelled.
    pub dialog_timeout: Duration,
    /// The `DISPLAY` and `XAUTHORITY` the agent's pinentry gets, whatever a client asks for.
    /// Defaults to this process's environment.
    pub display: DisplayEnv,
    /// Offer the extra Socket (`--enable-extra-socket`) at the `agent-extra-socket` path of the
    /// home.
    pub extra_socket: bool,
    /// Offer the browser Socket (`--enable-browser-socket`) at the `agent-browser-socket` path of
    /// the home.
    pub browser_socket: bool,
    /// Offer the ssh Socket (`--enable-ssh-socket`) at the `agent-ssh-socket` path of the home,
    /// and give the agent its own ssh socket, which only the Gate reaches.
    pub ssh_socket: bool,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            gnupg_home: None,
            runtime_dir: None,
            agent_program: PathBuf::from("gpg-agent"),
            pinentry_program: None,
            cache_ttl: Duration::from_secs(28800),
            session_timings: SessionTimings::default(),
            dialog_timeout: sereno_control::DEFAULT_DIALOG_TIMEOUT,
            display: DisplayEnv::from_process_env(),
            extra_socket: false,
            browser_socket: false,
            ssh_socket: false,
        }
    }
}

impl GateConfig {
    /// Refuses settings that cannot be kept: every span is a whole number of seconds between one
    /// second and [`MAX_SPAN`], and the session hard cap is not shorter than the idle time.
    pub fn validate(&self) -> Result<(), Error> {
        let timings = self.session_timings;
        for (name, span) in [
            ("cache lifetime", self.cache_ttl),
            ("session idle time", timings.idle),
            ("session hard cap", timings.hard),
            ("dialog timeout", self.dialog_timeout),
        ] {
            if span.is_zero() {
                return Err(Error::InvalidConfig(format!("the {name} must be positive")));
            }
            if span > MAX_SPAN || span.subsec_nanos() != 0 {
                return Err(Error::InvalidConfig(format!(
                    "the {name} must be whole seconds, at most {}",
                    MAX_SPAN.as_secs()
                )));
            }
        }
        timings.validate().map_err(Error::InvalidConfig)
    }

    /// The arguments of the agent.
    ///
    /// `--supervised` makes the agent serve only the listening sockets the Gate hands it (the
    /// standard one and, with the ssh Socket, a named ssh one), so no other socket (SSH, extra,
    /// browser) is ever created. The rest closes ways around the Gate:
    /// no loopback pinentry (it would let a client unlock a key without the pinentry), no
    /// smartcard daemon, and no changing the display from a client. The agent's periodic check
    /// that it can connect to its own socket would connect to the Gate's public socket (the
    /// standard path for this home) and shut the agent down once a policy refuses its probe;
    /// the Gate supervises the agent itself, so the check is off.
    pub(crate) fn agent_args(&self) -> Vec<OsString> {
        let ttl = self.cache_ttl.as_secs().to_string();
        let mut args: Vec<OsString> = [
            "--supervised",
            "--disable-check-own-socket",
            "--no-allow-loopback-pinentry",
            "--disable-scdaemon",
            "--keep-display",
            "--keep-tty",
            "--extra-socket",
            "none",
            "--browser-socket",
            "none",
            "--default-cache-ttl",
            &ttl,
            "--max-cache-ttl",
            &ttl,
            // The ssh socket ages the one shared cache with its own, shorter lifetimes unless
            // told otherwise: the Access PIN would outlive the unlock.
            "--default-cache-ttl-ssh",
            &ttl,
            "--max-cache-ttl-ssh",
            &ttl,
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        if let Some(pinentry) = &self.pinentry_program {
            args.push("--pinentry-program".into());
            args.push(pinentry.clone().into_os_string());
        }
        args
    }

    /// The environment of the agent: a short list from the Gate's own, the configured display,
    /// and the socket hand-over.
    pub(crate) fn agent_env(&self) -> Vec<(OsString, OsString)> {
        let mut env: Vec<(OsString, OsString)> = std::env::vars_os()
            .filter(|(key, _)| {
                let key = key.as_bytes();
                INHERITED_ENV.iter().any(|name| name.as_bytes() == key) || key.starts_with(b"LC_")
            })
            .collect();
        if let Some(home) = self.effective_gnupg_home() {
            env.push(("GNUPGHOME".into(), home.into_os_string()));
        }
        // Not a secret: the agent hands it to its pinentry with the rest of its environment.
        env.push((
            sereno_control::ENV_DIALOG_TIMEOUT.into(),
            self.dialog_timeout.as_secs().to_string().into(),
        ));
        if let Some(display) = self.display.display() {
            env.push(("DISPLAY".into(), display.clone()));
        }
        if let Some(xauthority) = self.display.xauthority() {
            env.push(("XAUTHORITY".into(), xauthority.clone()));
        }
        // No `LISTEN_PID`: the agent warns and carries on without it.
        let (count, names) = if self.ssh_socket {
            ("2", "std:ssh")
        } else {
            ("1", "std")
        };
        env.push(("LISTEN_FDS".into(), count.into()));
        env.push(("LISTEN_FDNAMES".into(), names.into()));
        env
    }

    fn effective_gnupg_home(&self) -> Option<PathBuf> {
        self.gnupg_home
            .clone()
            .or_else(|| std::env::var_os("GNUPGHOME").map(PathBuf::from))
    }

    /// The absolute path of the agent program.
    pub(crate) fn resolve_agent_program(&self) -> Result<PathBuf, Error> {
        let program = &self.agent_program;
        if program.components().count() > 1 {
            return Ok(program.clone());
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&path)
            .map(|dir| dir.join(program))
            .find(|candidate| {
                candidate.is_file()
                    && fs::metadata(candidate).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
            })
            .ok_or_else(|| Error::AgentProgramNotFound(program.display().to_string()))
    }

    /// The enabled Sockets besides the `OpenPGP` socket, which is always offered.
    pub(crate) fn other_sockets(&self) -> Vec<SocketKind> {
        let mut kinds = Vec::new();
        if self.extra_socket {
            kinds.push(SocketKind::Extra);
        }
        if self.browser_socket {
            kinds.push(SocketKind::Browser);
        }
        if self.ssh_socket {
            kinds.push(SocketKind::Ssh);
        }
        kinds
    }

    /// Where clients look for the Socket `kind`: `GnuPG`'s own answer for this home.
    pub(crate) fn socket_path(&self, kind: SocketKind) -> Result<PathBuf, Error> {
        let name = match kind {
            SocketKind::OpenPgp => "agent-socket",
            SocketKind::Extra => "agent-extra-socket",
            SocketKind::Browser => "agent-browser-socket",
            SocketKind::Ssh => "agent-ssh-socket",
        };
        let mut command = Command::new("gpgconf");
        command.args(["--list-dirs", name]);
        if let Some(home) = self.effective_gnupg_home() {
            command.env("GNUPGHOME", home);
        }
        let output = command
            .output()
            .map_err(|e| Error::Gpgconf(format!("cannot run gpgconf: {e}")))?;
        if !output.status.success() {
            return Err(Error::Gpgconf(format!("gpgconf failed: {}", output.status)));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let path = PathBuf::from(text.trim_end_matches('\n'));
        if path.is_absolute() {
            Ok(path)
        } else {
            Err(Error::Gpgconf(format!("unexpected {name} answer {text:?}")))
        }
    }

    pub(crate) fn runtime_base(&self) -> Result<PathBuf, Error> {
        self.runtime_dir
            .clone()
            .or_else(|| std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from))
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or(Error::NoRuntimeDir)
    }
}

/// Reads a span written as whole seconds with an optional unit: `90`, `90s`, `5m`, `8h` or `1d`.
///
/// The result is between one second and [`MAX_SPAN`]; zero, a sign, a fraction, an unknown unit
/// and an overflow are errors.
pub fn parse_span(text: &str) -> Result<Duration, String> {
    let (digits, unit) = match text.char_indices().last() {
        Some((at, 's')) => (text.get(..at), 1),
        Some((at, 'm')) => (text.get(..at), 60),
        Some((at, 'h')) => (text.get(..at), 3600),
        Some((at, 'd')) => (text.get(..at), 86400),
        _ => (Some(text), 1),
    };
    let digits = digits.filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
    let Some(digits) = digits else {
        return Err(format!(
            "`{text}` is not a duration: write whole seconds, or a number with s, m, h or d"
        ));
    };
    let seconds = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .filter(|seconds| *seconds <= MAX_SPAN.as_secs())
        .ok_or_else(|| {
            format!(
                "`{text}` is too long: at most {} seconds",
                MAX_SPAN.as_secs()
            )
        })?;
    if seconds == 0 {
        return Err(format!("`{text}` is zero: the duration must be positive"));
    }
    Ok(Duration::from_secs(seconds))
}

/// The Gate's private directory, removed on drop.
///
/// It holds the mount point of the agent's socket directory. On the host that mount point is an
/// empty directory for as long as the agent runs.
#[derive(Debug)]
pub(crate) struct RuntimeDir {
    root: PathBuf,
    agent_socket_dir: PathBuf,
}

impl RuntimeDir {
    pub(crate) fn create(base: &Path) -> Result<Self, Error> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        for attempt in 0..16u32 {
            let root = base.join(format!(
                "sereno-gate-{}-{stamp:x}-{attempt}",
                std::process::id()
            ));
            match fs::DirBuilder::new().mode(0o700).create(&root) {
                Ok(()) => {
                    let agent_socket_dir = root.join("agent");
                    let made = fs::DirBuilder::new().mode(0o700).create(&agent_socket_dir);
                    let this = Self {
                        root,
                        agent_socket_dir,
                    };
                    made.map_err(|e| Error::io("cannot create the agent socket directory", e))?;
                    return Ok(this);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(Error::io(
                        format!("cannot create a runtime directory in {}", base.display()),
                        e,
                    ));
                }
            }
        }
        Err(Error::io(
            "cannot create a runtime directory",
            std::io::Error::from(std::io::ErrorKind::AlreadyExists),
        ))
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn agent_socket_dir(&self) -> &Path {
        &self.agent_socket_dir
    }
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        // Best effort: the directory was created by this Gate and holds nothing else.
        let _ = fs::remove_dir_all(&self.root);
    }
}
