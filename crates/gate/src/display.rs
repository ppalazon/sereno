//! The display the Gate's dialogs and the agent's pinentry use.
//!
//! The Gate fixes `DISPLAY` and `XAUTHORITY` from its own startup environment. A client cannot
//! change them (the policy drops `OPTION display`, `xauthority` and `putenv`). The Gate also
//! needs a working X11 display itself: without one nobody can type a passphrase or an Access
//! PIN, so a request that needs them must fail instead of waiting for a dialog that cannot
//! appear.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::time::Duration;

const X11_SOCKET_DIR: &str = "/tmp/.X11-unix";
const X11_TCP_BASE_PORT: u16 = 6000;
const TCP_TIMEOUT: Duration = Duration::from_secs(1);

/// The display variables the Gate started with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplayEnv {
    display: Option<OsString>,
    xauthority: Option<OsString>,
    wayland_display: Option<OsString>,
}

/// Why the display is unusable.
#[derive(Debug)]
pub enum DisplayError {
    /// `WAYLAND_DISPLAY` is set and `DISPLAY` is not: a Wayland-only session.
    WaylandOnly,
    /// `DISPLAY` is not set.
    NoDisplay,
    /// `DISPLAY` is not of the form `[host]:number[.screen]`.
    Malformed(OsString),
    /// The X server does not accept connections.
    Unreachable(io::Error),
}

impl fmt::Display for DisplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WaylandOnly => f.write_str("a Wayland-only session is not supported"),
            Self::NoDisplay => f.write_str("DISPLAY is not set"),
            Self::Malformed(value) => write!(f, "DISPLAY {} is malformed", value.display()),
            Self::Unreachable(e) => write!(f, "the X server is unreachable: {e}"),
        }
    }
}

impl std::error::Error for DisplayError {}

impl DisplayEnv {
    /// The values of `DISPLAY`, `XAUTHORITY` and `WAYLAND_DISPLAY` in this process's
    /// environment. Empty values count as unset.
    #[must_use]
    pub fn from_process_env() -> Self {
        let var = |name| std::env::var_os(name).filter(|v| !v.is_empty());
        Self {
            display: var("DISPLAY"),
            xauthority: var("XAUTHORITY"),
            wayland_display: var("WAYLAND_DISPLAY"),
        }
    }

    /// An X11 display, such as `:0`, with an optional authority file.
    #[must_use]
    pub fn x11(display: impl Into<OsString>, xauthority: Option<OsString>) -> Self {
        Self {
            display: Some(display.into()),
            xauthority,
            wayland_display: None,
        }
    }

    /// No display at all.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// A Wayland session with no X11 display.
    #[must_use]
    pub fn wayland(wayland_display: impl Into<OsString>) -> Self {
        Self {
            wayland_display: Some(wayland_display.into()),
            ..Self::default()
        }
    }

    /// The `DISPLAY` the agent and its pinentry get.
    #[must_use]
    pub fn display(&self) -> Option<&OsString> {
        self.display.as_ref()
    }

    /// The `XAUTHORITY` the agent and its pinentry get.
    #[must_use]
    pub fn xauthority(&self) -> Option<&OsString> {
        self.xauthority.as_ref()
    }

    /// Checks that an X11 server answers on this display.
    ///
    /// Run it for every request that needs a dialog: the server can come and go while the Gate
    /// runs.
    pub fn check(&self) -> Result<(), DisplayError> {
        let Some(display) = &self.display else {
            return Err(if self.wayland_display.is_some() {
                DisplayError::WaylandOnly
            } else {
                DisplayError::NoDisplay
            });
        };
        let target =
            parse_display(display).ok_or_else(|| DisplayError::Malformed(display.clone()))?;
        target.connect().map_err(DisplayError::Unreachable)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Target {
    /// `None` for the local machine.
    host: Option<String>,
    number: u16,
}

/// Parses `[host]:number[.screen]`. A path or a `host/unix:` form is not supported.
fn parse_display(display: &OsStr) -> Option<Target> {
    let text = display.to_str()?;
    let (host, rest) = text.rsplit_once(':')?;
    let (number, screen) = match rest.split_once('.') {
        Some((number, screen)) => (number, Some(screen)),
        None => (rest, None),
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(number) || screen.is_some_and(|s| !digits(s)) {
        return None;
    }
    let host = match host {
        "" | "unix" => None,
        host if host.bytes().all(|b| b.is_ascii_graphic()) => Some(host.to_owned()),
        _ => return None,
    };
    Some(Target {
        host,
        number: number.parse().ok()?,
    })
}

impl Target {
    fn connect(&self) -> io::Result<()> {
        match self.host.as_deref() {
            None => {
                let path = format!("{X11_SOCKET_DIR}/X{}", self.number);
                UnixStream::connect(&path).map(drop).or_else(|first| {
                    // Servers that listen in the abstract namespace only.
                    let addr = SocketAddr::from_abstract_name(path.as_bytes())?;
                    UnixStream::connect_addr(&addr).map(drop).map_err(|_| first)
                })
            }
            Some(host) => {
                let port = X11_TCP_BASE_PORT
                    .checked_add(self.number)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
                let mut last = io::Error::from(io::ErrorKind::NotFound);
                for addr in (host, port).to_socket_addrs()? {
                    match TcpStream::connect_timeout(&addr, TCP_TIMEOUT) {
                        Ok(_) => return Ok(()),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Option<(Option<String>, u16)> {
        parse_display(OsStr::new(text)).map(|t| (t.host, t.number))
    }

    #[test]
    fn parses_the_display_forms() {
        assert_eq!(parse(":0"), Some((None, 0)));
        assert_eq!(parse(":12.1"), Some((None, 12)));
        assert_eq!(parse("unix:3"), Some((None, 3)));
        assert_eq!(parse("host:10.0"), Some((Some("host".to_owned()), 10)));
        assert_eq!(parse("host"), None);
        assert_eq!(parse(":"), None);
        assert_eq!(parse(":a"), None);
        assert_eq!(parse(":1."), None);
        assert_eq!(parse(":1.x"), None);
        assert_eq!(parse("ho st:1"), None);
    }
}
