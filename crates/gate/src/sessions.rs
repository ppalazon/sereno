//! Access Sessions: which Requester may use which PIN's keys without entering the PIN again.
//!
//! A session belongs to one [`RequesterId`], one [`SocketKind`] and one PIN record: a session made
//! through one Socket grants nothing through another. It ends after `idle` without use
//! and after `hard` whatever the use. Time comes from a [`Clock`], so a test moves it by hand.

use std::collections::HashMap;
#[cfg(any(test, feature = "unisolated-agent"))]
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sereno_control::SocketKind;

use crate::requester::RequesterId;
#[cfg(any(test, feature = "unisolated-agent"))]
use crate::sync::lock;

/// A source of monotonic time.
pub trait Clock: Send + Sync {
    /// The current instant.
    fn now(&self) -> Instant;
}

/// The system's monotonic clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A clock that only moves when told to. For tests.
#[cfg(any(test, feature = "unisolated-agent"))]
#[doc(hidden)]
#[derive(Debug)]
pub struct ManualClock {
    base: Instant,
    elapsed: Mutex<Duration>,
}

#[cfg(any(test, feature = "unisolated-agent"))]
impl Default for ManualClock {
    fn default() -> Self {
        Self {
            base: Instant::now(),
            elapsed: Mutex::new(Duration::ZERO),
        }
    }
}

#[cfg(any(test, feature = "unisolated-agent"))]
impl ManualClock {
    /// Moves the clock forward.
    pub fn advance(&self, by: Duration) {
        let mut elapsed = lock(&self.elapsed);
        *elapsed += by;
    }
}

#[cfg(any(test, feature = "unisolated-agent"))]
impl Clock for ManualClock {
    fn now(&self) -> Instant {
        let elapsed = *lock(&self.elapsed);
        self.base + elapsed
    }
}

/// How long an Access Session lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTimings {
    /// A session ends this long after its last use.
    pub idle: Duration,
    /// A session ends this long after it began, however busy it was.
    pub hard: Duration,
}

impl Default for SessionTimings {
    fn default() -> Self {
        Self {
            idle: Duration::from_mins(5),
            hard: Duration::from_mins(30),
        }
    }
}

impl SessionTimings {
    /// Checks that the timings can be kept: both are positive and `hard` is not shorter than
    /// `idle` (a cap below the idle time would make the idle time meaningless).
    pub fn validate(&self) -> Result<(), String> {
        if self.idle.is_zero() {
            return Err("the session idle time must be positive".to_owned());
        }
        if self.hard < self.idle {
            return Err(format!(
                "the session hard cap ({}s) is shorter than the idle time ({}s)",
                self.hard.as_secs(),
                self.idle.as_secs()
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct Session {
    started: Instant,
    last_used: Instant,
}

/// The live sessions, by Requester, Socket and PIN record.
#[derive(Debug)]
pub(crate) struct SessionStore {
    timings: SessionTimings,
    sessions: HashMap<(RequesterId, SocketKind, u64), Session>,
}

impl SessionStore {
    pub(crate) fn new(timings: SessionTimings) -> Self {
        Self {
            timings,
            sessions: HashMap::new(),
        }
    }

    /// Starts (or restarts) the session of `requester` through `socket` on `record`.
    pub(crate) fn grant(
        &mut self,
        requester: &RequesterId,
        socket: SocketKind,
        record: u64,
        now: Instant,
    ) {
        self.sessions.insert(
            (requester.clone(), socket, record),
            Session {
                started: now,
                last_used: now,
            },
        );
    }

    /// True while the session lives; counts as a use then.
    pub(crate) fn touch(
        &mut self,
        requester: &RequesterId,
        socket: SocketKind,
        record: u64,
        now: Instant,
    ) -> bool {
        let timings = self.timings;
        let key = (requester.clone(), socket, record);
        match self.sessions.get_mut(&key) {
            Some(session) if live(session, &timings, now) => {
                session.last_used = now;
                true
            }
            Some(_) => {
                self.sessions.remove(&key);
                false
            }
            None => false,
        }
    }

    /// Forgets every session on `record`.
    pub(crate) fn end_record(&mut self, record: u64) {
        self.sessions.retain(|(_, _, id), _| *id != record);
    }

    /// Forgets every session.
    pub(crate) fn clear(&mut self) {
        self.sessions.clear();
    }

    /// Drops the sessions that have ended.
    pub(crate) fn purge(&mut self, now: Instant) {
        let timings = self.timings;
        self.sessions
            .retain(|_, session| live(session, &timings, now));
    }
}

fn live(session: &Session, timings: &SessionTimings, now: Instant) -> bool {
    now.saturating_duration_since(session.last_used) < timings.idle
        && now.saturating_duration_since(session.started) < timings.hard
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::similar_names
)]
mod tests {
    use super::*;
    use crate::requester::Executable;

    const SOCKET: SocketKind = SocketKind::OpenPgp;

    fn id(pid: u32) -> RequesterId {
        RequesterId {
            pid,
            start_time: 1,
            executable: Executable::Comm("t".to_owned()),
        }
    }

    fn timings() -> SessionTimings {
        SessionTimings {
            idle: Duration::from_mins(5),
            hard: Duration::from_mins(30),
        }
    }

    #[test]
    fn a_session_ends_after_the_idle_time_without_use() {
        let clock = ManualClock::default();
        let mut store = SessionStore::new(timings());
        store.grant(&id(1), SOCKET, 7, clock.now());
        clock.advance(Duration::from_secs(299));
        assert!(store.touch(&id(1), SOCKET, 7, clock.now()));
        clock.advance(Duration::from_secs(299));
        assert!(
            store.touch(&id(1), SOCKET, 7, clock.now()),
            "use restarts the idle time"
        );
        clock.advance(Duration::from_secs(300));
        assert!(!store.touch(&id(1), SOCKET, 7, clock.now()));
        assert!(
            !store.touch(&id(1), SOCKET, 7, clock.now()),
            "it stays ended"
        );
    }

    #[test]
    fn the_hard_limit_ends_a_session_that_is_used_all_the_time() {
        let clock = ManualClock::default();
        let mut store = SessionStore::new(timings());
        store.grant(&id(1), SOCKET, 7, clock.now());
        // Used every 299 s: 1794 s in, the session still lives.
        for _ in 0..6 {
            clock.advance(Duration::from_secs(299));
            assert!(store.touch(&id(1), SOCKET, 7, clock.now()));
        }
        clock.advance(Duration::from_secs(299));
        assert!(
            !store.touch(&id(1), SOCKET, 7, clock.now()),
            "2093 s is past the hard limit"
        );
    }

    #[test]
    fn a_session_covers_only_its_requester_and_its_record() {
        let clock = ManualClock::default();
        let mut store = SessionStore::new(timings());
        store.grant(&id(1), SOCKET, 7, clock.now());
        assert!(!store.touch(&id(2), SOCKET, 7, clock.now()));
        assert!(!store.touch(&id(1), SOCKET, 8, clock.now()));
        let reused_pid = RequesterId {
            start_time: 2,
            ..id(1)
        };
        assert!(!store.touch(&reused_pid, SOCKET, 7, clock.now()));
    }

    #[test]
    fn a_session_made_on_one_socket_is_not_found_from_another() {
        let clock = ManualClock::default();
        let mut store = SessionStore::new(timings());
        store.grant(&id(1), SocketKind::Ssh, 7, clock.now());
        for other in [SocketKind::OpenPgp, SocketKind::Extra, SocketKind::Browser] {
            assert!(!store.touch(&id(1), other, 7, clock.now()), "{other:?}");
        }
        assert!(store.touch(&id(1), SocketKind::Ssh, 7, clock.now()));
        // A session on the other socket is a session of its own, with its own clock.
        store.grant(&id(1), SocketKind::OpenPgp, 7, clock.now());
        clock.advance(Duration::from_secs(299));
        assert!(store.touch(&id(1), SocketKind::OpenPgp, 7, clock.now()));
        clock.advance(Duration::from_secs(2));
        assert!(
            !store.touch(&id(1), SocketKind::Ssh, 7, clock.now()),
            "the ssh session was last used 301 s ago"
        );
        assert!(store.touch(&id(1), SocketKind::OpenPgp, 7, clock.now()));
    }

    #[test]
    fn ending_a_record_ends_its_sessions() {
        let clock = ManualClock::default();
        let mut store = SessionStore::new(timings());
        store.grant(&id(1), SOCKET, 7, clock.now());
        store.grant(&id(1), SocketKind::Ssh, 7, clock.now());
        store.grant(&id(1), SOCKET, 8, clock.now());
        store.end_record(7);
        assert!(!store.touch(&id(1), SOCKET, 7, clock.now()));
        assert!(!store.touch(&id(1), SocketKind::Ssh, 7, clock.now()));
        assert!(store.touch(&id(1), SOCKET, 8, clock.now()));
        store.clear();
        assert!(!store.touch(&id(1), SOCKET, 8, clock.now()));
    }
}
