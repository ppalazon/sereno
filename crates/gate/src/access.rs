//! The Access PIN and the Access Sessions: [`AccessControl`] is the Gate's [`GateDecision`].
//!
//! # Life of a PIN
//!
//! 1. A key is used for the first time. It is not cached, so no PIN exists. The Gate forwards the
//!    command and the agent starts the pinentry. The pinentry takes the Passphrase and the Access
//!    PIN in one dialog and sends the PIN to the control socket, tied to the keygrip. It is
//!    **pending**: it can unlock nothing.
//! 2. The agent answers `OK`. Only then the PIN becomes **active**: a *PIN record* holding the PIN
//!    in locked memory, the keys it covers and the unlock time. The Requester that triggered the
//!    prompt gets an **Access Session** on that record, for the Socket it connected to.
//! 3. While the record lives, another Requester, or the same one through another Socket, must
//!    enter the PIN before its `PKSIGN` or `PKDECRYPT` reaches the agent. A helper process shows
//!    the prompt and sends each typed PIN over a pipe; the comparison happens here, and the helper
//!    gets only a verdict back: accepted, wrong with the attempts left (the same window stays open
//!    for another try), or locked out.
//! 4. If the agent answers `ERR` (wrong passphrase, cancel), the pending PIN is discarded.
//! 5. A record ends with the Cached Key: `cache_ttl` after the unlock.
//!
//! # Lockout
//!
//! Every PIN record counts the wrong PINs entered against it. The count belongs to the record, that
//! is to the cached unlock and every key it covers, not to a Requester: wrong attempts of
//! different Requesters add up, so two programs cannot guess three times each. A correct PIN sets
//! the count back to zero. A cancelled or timed-out prompt, and a prompt that could not run, are
//! not attempts: nobody typed a wrong PIN. A wrong PIN counts when it is entered, so the tries of
//! one dialog and the tries of different dialogs add up, and a cancel after a wrong PIN leaves the
//! wrong PIN counted. Each wrong PIN that leaves the prompt open is journaled as a refusal.
//!
//! The third wrong PIN is a **Lockout**, whether it is the third try of one dialog or the last of
//! several: the dialog closes, the Gate forgets every PIN and every Access Session,
//! flushes the agent's cached passphrase of every key it knows (`CLEAR_PASSPHRASE`, never
//! `RELOADAGENT`), tells the user through the [`Notifier`] and fails the request. The next use of
//! any key starts with the Passphrase. A new record, made by the next unlock, starts at zero.
//! The PIN is forgotten before the flush, so a flush that fails still ends the PIN; the agent's
//! leftover cache is then caught by the rule for a Cached Key the Gate holds no PIN for.
//!
//! A PIN also ends, without a Lockout, when its Cached Key expires (`cache_ttl` on the Gate's
//! [`Clock`]) and when the Gate stops: a record's PIN is wiped when the record is dropped.
//!
//! # Keys that share a passphrase
//!
//! The agent unlocks a second key with the passphrase of the most recent unlock and starts no
//! pinentry. Such a key has no PIN of its own. It is covered by the record of the most recent
//! unlock: a Requester needs a session on that record, and the key joins the record when the
//! agent confirms. A key that the agent reports as cached while the Gate holds no record for it
//! cannot be used safely; the Gate clears the agent's cached passphrases and starts over.
//!
//! # Races
//!
//! A key without a record is unlocked by at most one request at a time: the others wait until
//! that request is done and then meet the new record. Without this, a second Requester could slip
//! in between the agent's unlock and the Gate's promotion of the PIN.
//!
//! # Where the PIN lives
//!
//! Only in [`SecretBuf`](sereno_secmem::SecretBuf)s: locked, excluded from dumps, zeroed on drop. It
//! reaches the Gate on a pipe from the helper and over the control socket from the pinentry,
//! never in a file, an argument or the environment.

use std::collections::{HashMap, HashSet};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use sereno_assuan::{Code, ErrorCode, Outcome, Source};
use sereno_control::{FrameError, Keygrip, PinVerdict, Reply, SocketKind};
use sereno_secmem::SecretBuf;

use crate::agent::AgentLink;
use crate::audit::{Audit, AuditEvent, NoAudit};
use crate::bounded::stdout_within;
use crate::command_policy::{GateDecision, GatedOperation, GatedRequest};
use crate::notify::{NoNotifier, Notification, Notifier, escape_markup};
use crate::policy::{PeerCred, Verdict};
use crate::requester::{ProcFs, Requester};
use crate::sessions::{Clock, SessionStore, SessionTimings};
use crate::sync::lock;

/// What a wrong Access PIN is called to the client and in the audit log.
const WRONG_PIN: ErrorCode = ErrorCode::new(Source::GPG_AGENT, Code::BAD_PIN);
const WRONG_PIN_REASON: &str = "Wrong Access PIN";
const CANCELLED: Verdict = Verdict::Deny(ErrorCode::PINENTRY_CANCELED);
const NO_DIALOG: Verdict = Verdict::DenyWith(
    ErrorCode::new(Source::GPG_AGENT, Code::PIN_ENTRY),
    "The Access PIN dialog failed",
);
const LOCKED_OUT: Verdict = Verdict::DenyWith(
    WRONG_PIN,
    "Lockout after three wrong Access PINs: the passphrase is needed again",
);
const AGENT_TROUBLE: Verdict = Verdict::DenyWith(
    ErrorCode::new(Source::GPG_AGENT, Code::GENERAL),
    "The Gate cannot check the key with the agent",
);

/// The wrong Access PINs that cause a Lockout.
const MAX_WRONG_PINS: u32 = 3;

/// How many times a request starts over after the state changed under it, before it is refused.
const MAX_ATTEMPTS: usize = 8;

/// How long the public key listing for the dialog may take. The agent is blocked on it.
const KEY_LISTING_TIMEOUT: Duration = Duration::from_secs(3);
/// What the dialog says of a key the Gate has no description for.
const UNAVAILABLE: &str = "Unavailable";

/// Settings of the Access PIN and the Access Sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessConfig {
    /// How long the agent keeps a Cached Key: its `default-cache-ttl` and `max-cache-ttl`. A
    /// PIN lives as long as that.
    pub cache_ttl: Duration,
    /// When Access Sessions end.
    pub timings: SessionTimings,
}

impl AccessConfig {
    /// The default session timings with the given cache lifetime.
    #[must_use]
    pub fn new(cache_ttl: Duration) -> Self {
        Self {
            cache_ttl,
            timings: SessionTimings::default(),
        }
    }
}

/// A question for the PIN prompt helper.
#[derive(Debug, Clone, Copy)]
pub struct PinRequest<'a> {
    /// Who wants the key.
    pub requester: &'a Requester,
    /// What for.
    pub operation: GatedOperation,
    /// Through which Socket the request came.
    pub socket: SocketKind,
    /// Which key.
    pub keygrip: &'a Keygrip,
    /// Nonsecret context, shared with the passphrase dialog.
    pub context: Option<&'a sereno_control::DialogContext>,
}

/// Why the prompt gave no PIN.
#[derive(Debug)]
pub enum PinPromptError {
    /// The user cancelled.
    Cancelled,
    /// The user did nothing for the whole timeout. Counts as a cancel.
    TimedOut,
    /// The helper could not run or broke.
    Failed(String),
}

/// Asks the user for the Access PIN.
pub trait PinPrompter: Send + Sync {
    /// Shows the prompt and hands every PIN the user enters, in locked memory, to `judge`, one
    /// after the other. The prompter shows the user the verdict:
    ///
    /// - [`PinVerdict::Wrong`]: the same prompt stays open, shows how many attempts are left and
    ///   waits for the next PIN.
    /// - Any other verdict ends the prompt, and `ask` returns `Ok(())` once it has ended.
    ///
    /// The user cancelling or the timeout ends the prompt with the matching error, also after a
    /// wrong PIN. A prompter never compares a PIN or keeps one beyond the call to `judge`.
    fn ask(
        &self,
        request: &PinRequest<'_>,
        judge: &mut dyn FnMut(&SecretBuf) -> PinVerdict,
    ) -> Result<(), PinPromptError>;
}

struct PinRecord {
    id: u64,
    pin: SecretBuf,
    expires_at: Instant,
    keygrips: Vec<Keygrip>,
    /// Wrong PINs entered against this record since it was made or last answered correctly.
    wrong_pins: u32,
}

impl Drop for PinRecord {
    /// Wipes the PIN the moment the record ends, whatever ended it: expiry, replacement, Lockout,
    /// the Gate stopping.
    fn drop(&mut self) {
        self.pin.clear();
        #[cfg(test)]
        tests::WIPED.with(|wiped| wiped.set(wiped.get() + 1));
    }
}

struct State {
    next_id: u64,
    /// Oldest first: the last one is the most recent unlock.
    records: Vec<PinRecord>,
    /// A PIN the pinentry sent, waiting for the agent's verdict.
    pending: HashMap<Keygrip, SecretBuf>,
    /// The pinentries the agent started for requests in flight, by pid.
    launched: HashMap<u32, Keygrip>,
    contexts: HashMap<u32, sereno_control::DialogContext>,
    /// Who each of those requests is for and through which Socket, as the audit log names them.
    requesters: HashMap<u32, (String, SocketKind)>,
    /// Keys with no record that a request is unlocking now.
    inflight: HashSet<Keygrip>,
    /// The ssh sign requests the agent is working on, by key: the agent has no way to tell the
    /// Gate which pinentry it starts for one (see [`AccessControl::adopt_ssh_pinentry`]).
    ssh_requests: HashMap<Keygrip, GatedRequest>,
    sessions: SessionStore,
    /// Grips invalidated locally whose agent cache still needs to be cleared.
    flush_pending: Vec<Keygrip>,
}

impl State {
    fn new(timings: SessionTimings) -> Self {
        Self {
            next_id: 0,
            records: Vec::new(),
            pending: HashMap::new(),
            launched: HashMap::new(),
            contexts: HashMap::new(),
            requesters: HashMap::new(),
            inflight: HashSet::new(),
            ssh_requests: HashMap::new(),
            sessions: SessionStore::new(timings),
            flush_pending: Vec::new(),
        }
    }

    fn record_for(&self, keygrip: &Keygrip) -> Option<u64> {
        self.records
            .iter()
            .rev()
            .find(|record| record.keygrips.contains(keygrip))
            .map(|record| record.id)
    }

    fn latest(&self) -> Option<u64> {
        self.records.last().map(|record| record.id)
    }

    fn purge(&mut self, now: Instant) {
        let ended: Vec<u64> = self
            .records
            .iter()
            .filter(|record| record.expires_at <= now)
            .map(|record| record.id)
            .collect();
        for id in ended {
            self.end_record(id);
        }
        self.sessions.purge(now);
    }

    fn end_record(&mut self, id: u64) {
        self.records.retain(|record| record.id != id);
        self.sessions.end_record(id);
    }

    fn clear(&mut self) {
        self.records.clear();
        self.pending.clear();
        self.launched.clear();
        self.requesters.clear();
        self.ssh_requests.clear();
        self.sessions.clear();
    }
}

enum Step {
    Done(Verdict),
    Again,
}

/// How the verdicts on the PINs of one prompt ended it.
enum Settled {
    /// The right PIN: the Requester has a session.
    Granted,
    /// The record ended while the prompt was open: the request starts over.
    Retry,
    /// The Gate could not go on.
    Denied(Verdict),
    /// The last wrong PIN: every PIN is forgotten, the Lockout is still to be announced.
    LockedOut,
}

enum Demand {
    Granted,
    Retry,
    Denied(Verdict),
}

/// The Access PIN and Access Session rules, as a [`GateDecision`].
pub struct AccessControl {
    config: AccessConfig,
    prompter: Arc<dyn PinPrompter>,
    clock: Arc<dyn Clock>,
    notifier: Arc<dyn Notifier>,
    audit: Arc<dyn Audit>,
    procfs: ProcFs,
    agent: OnceLock<AgentLink>,
    state: Mutex<State>,
    inflight_released: Condvar,
    /// One PIN dialog at a time.
    prompt_lock: Mutex<()>,
    phrase: Option<Arc<SecretBuf>>,
}

impl std::fmt::Debug for AccessControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessControl")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// A time span for a person: `7h 59m`, `12m`, `45s`. Seconds are dropped once hours are shown, and
/// minutes are rounded down.
fn human_duration(span: Duration) -> String {
    let secs = span.as_secs();
    let (hours, minutes) = (secs / 3600, secs % 3600 / 60);
    if hours > 0 {
        format!("{hours}h {minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m")
    } else {
        format!("{secs}s")
    }
}

impl AccessControl {
    /// A decision that asks `prompter` for the PIN and measures time with `clock`.
    #[must_use]
    pub fn new(
        config: AccessConfig,
        prompter: Arc<dyn PinPrompter>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let state = State::new(config.timings);
        Self {
            config,
            prompter,
            clock,
            notifier: Arc::new(NoNotifier),
            audit: Arc::new(NoAudit),
            procfs: ProcFs::default(),
            agent: OnceLock::new(),
            state: Mutex::new(state),
            inflight_released: Condvar::new(),
            prompt_lock: Mutex::new(()),
            phrase: None,
        }
    }

    /// Sets the opt-in phrase shared only with authenticated dialogs.
    #[must_use]
    pub fn with_verification_phrase(mut self, phrase: Option<Arc<SecretBuf>>) -> Self {
        self.phrase = phrase;
        self
    }

    /// Tells the user through `notifier` when a Lockout happens. Without it the Gate says nothing.
    #[must_use]
    pub fn with_notifier(mut self, notifier: Arc<dyn Notifier>) -> Self {
        self.notifier = notifier;
        self
    }

    /// Writes a Lockout and every paste into the passphrase dialog to `audit`. Without it the Gate
    /// records neither.
    #[must_use]
    pub fn with_audit(mut self, audit: Arc<dyn Audit>) -> Self {
        self.audit = audit;
        self
    }

    /// How long the unlock of `keygrip` still lasts, or `None` if the Gate holds no PIN for it.
    ///
    /// The agent does not report this, so the Gate counts from the unlock it saw.
    #[must_use]
    pub fn cache_time_left(&self, keygrip: &Keygrip) -> Option<Duration> {
        let now = self.clock.now();
        let mut state = lock(&self.state);
        let _ = self.purge_expired(&mut state, now);
        state
            .records
            .iter()
            .rev()
            .find(|record| record.expires_at > now && record.keygrips.contains(keygrip))
            .map(|record| record.expires_at - now)
    }

    /// Clear expired entries in the agent before forgetting their grips. In particular this
    /// clears its last-passphrase reuse, even if the next request selects a different key.
    fn purge_expired(&self, state: &mut State, now: Instant) -> Result<(), ()> {
        Self::expire(state, now);
        if !state.flush_pending.is_empty() {
            let agent = self.agent.get().ok_or(())?;
            flush(agent, &state.flush_pending)?;
            state.flush_pending.clear();
        }
        Ok(())
    }

    fn expire(state: &mut State, now: Instant) {
        for record in &state.records {
            if record.expires_at <= now {
                state.flush_pending.extend(record.keygrips.iter().cloned());
            }
        }
        // Wipe locally even if the agent is unavailable. Retain only public keygrips so no
        // subsequent request can reuse a stale agent cache after a failed clear.
        state.purge(now);
    }

    fn context(&self, request: &GatedRequest, keygrip: &Keygrip) -> sereno_control::DialogContext {
        let mut context = sereno_control::DialogContext {
            requester: request.requester.describe(),
            weak: request.requester.is_weak(),
            operation: request.operation.describe().into(),
            socket: request.socket,
            uid: "Unavailable (not supplied by the Gate keyring)".into(),
            fingerprint: UNAVAILABLE.into(),
            cache: self.cache_time_left(keygrip).map_or_else(
                || "Not cached; passphrase required".into(),
                |left| format!("{} left", human_duration(left)),
            ),
            description: request.description.clone(),
        };
        if let Some(home) = self.agent.get().and_then(|agent| agent.keyring.as_ref()) {
            // Public listing only. No shell, no network lookup, no secret-key export. The agent
            // waits for this while the pinentry is launched, so it must not hang.
            let mut gpg = std::process::Command::new("gpg");
            gpg.args([
                "--batch",
                "--no-options",
                "--no-autostart",
                "--no-auto-check-trustdb",
                "--homedir",
            ])
            .arg(home)
            .args(["--with-colons", "--with-keygrip", "--list-keys"]);
            if let Some(output) = stdout_within(gpg, KEY_LISTING_TIMEOUT) {
                let listing = String::from_utf8_lossy(&output);
                let mut uid = "";
                let mut fingerprint = "";
                for line in listing.lines() {
                    let fields: Vec<_> = line.split(':').collect();
                    match fields.first().copied() {
                        Some("pub") => {
                            uid = "";
                            fingerprint = "";
                        }
                        Some("uid") => uid = fields.get(9).copied().unwrap_or(""),
                        Some("fpr") => fingerprint = fields.get(9).copied().unwrap_or(""),
                        Some("grp") if fields.get(9).copied() == Some(keygrip.as_str()) => {
                            // UIDs follow the primary grip, so finish the block below.
                            context.fingerprint = fingerprint.into();
                        }
                        _ => {}
                    }
                    if !uid.is_empty() && context.fingerprint != UNAVAILABLE {
                        context.uid = uid.into();
                        break;
                    }
                }
            }
        }
        // A key the agent lists as an ssh key may not be in the keyring at all: the agent's own
        // name for it is all there is to show.
        if context.fingerprint == UNAVAILABLE
            && let Some(key) = &request.ssh_key
        {
            context.fingerprint.clone_from(&key.fingerprint);
            context.uid = format!("ssh key comment: {}", key.comment);
        }
        context
    }

    fn step(&self, request: &GatedRequest, keygrip: &Keygrip) -> Step {
        let Some(agent) = self.agent.get() else {
            return Step::Done(AGENT_TROUBLE);
        };
        let now = self.clock.now();
        let mut state = lock(&self.state);
        if self.purge_expired(&mut state, now).is_err() {
            return Step::Done(AGENT_TROUBLE);
        }
        let mut own = state.record_for(keygrip);

        if own.is_none() {
            drop(state);
            let info = match agent.key_info(keygrip) {
                Ok(Some(info)) => info,
                // The agent does not know the key and will say so.
                Ok(None) => return Step::Done(Verdict::Forward),
                Err(_) => return Step::Done(AGENT_TROUBLE),
            };
            if !info.protected {
                return Step::Done(Verdict::Forward);
            }
            state = lock(&self.state);
            if self.purge_expired(&mut state, self.clock.now()).is_err() {
                return Step::Done(AGENT_TROUBLE);
            }
            own = state.record_for(keygrip);
            if own.is_none() && info.cached {
                if state.inflight.contains(keygrip) {
                    // Another request just unlocked it and has not recorded the PIN yet.
                    self.wait_for_unlock(state, keygrip);
                    return Step::Again;
                }
                drop(state);
                return match self.reset(agent, keygrip) {
                    Ok(()) => Step::Again,
                    Err(()) => Step::Done(AGENT_TROUBLE),
                };
            }
        }

        let requester = request.requester.id();
        if let Some(record) = own.or_else(|| state.latest())
            && !state.sessions.touch(requester, request.socket, record, now)
        {
            drop(state);
            return match self.demand_pin(request, keygrip, record) {
                Demand::Granted | Demand::Retry => Step::Again,
                Demand::Denied(verdict) => Step::Done(verdict),
            };
        }
        if own.is_some() {
            return Step::Done(Verdict::Forward);
        }
        if state.inflight.contains(keygrip) {
            self.wait_for_unlock(state, keygrip);
            return Step::Again;
        }
        state.inflight.insert(keygrip.clone());
        Step::Done(Verdict::Forward)
    }

    fn wait_for_unlock(&self, state: MutexGuard<'_, State>, keygrip: &Keygrip) {
        drop(
            self.inflight_released
                .wait_while(state, |state| state.inflight.contains(keygrip))
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    /// Flushes the cached passphrase of `keygrip` and of every key the Gate holds a PIN for, and
    /// forgets every PIN, so the next use starts with a passphrase.
    fn reset(&self, agent: &AgentLink, keygrip: &Keygrip) -> Result<(), ()> {
        let mut state = lock(&self.state);
        let keygrips = Self::known_keygrips(&state, keygrip);
        state.clear();
        state.flush_pending.extend(keygrips);
        flush(agent, &state.flush_pending)?;
        state.flush_pending.clear();
        Ok(())
    }

    /// `keygrip` and every key the Gate holds a PIN for.
    fn known_keygrips(state: &State, keygrip: &Keygrip) -> Vec<Keygrip> {
        let mut keygrips: Vec<Keygrip> = state
            .records
            .iter()
            .flat_map(|record| record.keygrips.iter().cloned())
            .collect();
        keygrips.push(keygrip.clone());
        keygrips.sort();
        keygrips.dedup();
        keygrips
    }

    /// The third wrong PIN, part one: forgets every PIN and Access Session. What follows may
    /// fail, and the PIN is already worthless.
    fn forget_everything(&self, keygrip: &Keygrip) {
        let mut state = lock(&self.state);
        let keygrips = Self::known_keygrips(&state, keygrip);
        state.clear();
        state.flush_pending.extend(keygrips);
    }

    /// The third wrong PIN, part two: records the Lockout, tells the user and flushes the agent's
    /// cache. Runs when the dialog is closed, so a slow notification keeps no window open.
    fn announce_lockout(&self, request: &GatedRequest, keygrip: &Keygrip) -> Verdict {
        // The journal first: the notification is best effort and may be slow or lost.
        self.audit.record(&AuditEvent::Lockout {
            requester: request.requester.to_string(),
            socket: request.socket,
            keygrip: keygrip.clone(),
        });
        self.notifier.notify(&Notification {
            summary: "Access PIN lockout".to_owned(),
            body: format!(
                "Three wrong Access PINs were entered for a protected key, the last by {}. \
                 The key is locked and needs its passphrase again.",
                escape_markup(&request.requester.describe())
            ),
        });
        match self.purge_expired(&mut lock(&self.state), self.clock.now()) {
            Ok(()) => LOCKED_OUT,
            Err(()) => AGENT_TROUBLE,
        }
    }

    /// The verdict on one PIN the user entered into the prompt. A wrong PIN counts against the
    /// record at once, and is journaled as a refusal, whether or not the prompt stays open.
    fn judge(
        &self,
        request: &GatedRequest,
        keygrip: &Keygrip,
        record: u64,
        entered: &SecretBuf,
        settled: &mut Option<Settled>,
    ) -> PinVerdict {
        let requester = request.requester.id();
        let now = self.clock.now();
        let mut state = lock(&self.state);
        if self.purge_expired(&mut state, now).is_err() {
            *settled = Some(Settled::Denied(AGENT_TROUBLE));
            return PinVerdict::Closed;
        }
        let Some(held) = state.records.iter_mut().find(|r| r.id == record) else {
            *settled = Some(Settled::Retry);
            return PinVerdict::Closed;
        };
        if held.pin.ct_eq(entered) {
            held.wrong_pins = 0;
            state.sessions.grant(requester, request.socket, record, now);
            *settled = Some(Settled::Granted);
            return PinVerdict::Accepted;
        }
        held.wrong_pins += 1;
        let wrong = held.wrong_pins;
        if wrong >= MAX_WRONG_PINS {
            drop(state);
            self.forget_everything(keygrip);
            *settled = Some(Settled::LockedOut);
            return PinVerdict::LockedOut;
        }
        drop(state);
        // The Lockout has its own entry and the refusal of the request; a wrong PIN that leaves
        // the prompt open has no request refusal to carry it.
        self.audit.record(&AuditEvent::Denied {
            requester: request.requester.to_string(),
            socket: request.socket,
            operation: request.operation,
            keygrip: Some(keygrip.clone()),
            code: WRONG_PIN,
            reason: Some(WRONG_PIN_REASON.to_owned()),
        });
        PinVerdict::Wrong {
            attempts_left: u8::try_from(MAX_WRONG_PINS - wrong).unwrap_or(u8::MAX),
        }
    }

    fn demand_pin(&self, request: &GatedRequest, keygrip: &Keygrip, record: u64) -> Demand {
        let _dialog = lock(&self.prompt_lock);
        let requester = request.requester.id();
        {
            let now = self.clock.now();
            let mut state = lock(&self.state);
            if self.purge_expired(&mut state, now).is_err() {
                return Demand::Denied(AGENT_TROUBLE);
            }
            if !state.records.iter().any(|r| r.id == record) {
                return Demand::Retry;
            }
            // Another request of the same Requester answered while this one waited.
            if state.sessions.touch(requester, request.socket, record, now) {
                return Demand::Granted;
            }
        }
        let context = self.context(request, keygrip);
        // How the verdicts ended the prompt, if they did.
        let mut settled = None;
        let result = self.prompter.ask(
            &PinRequest {
                requester: &request.requester,
                operation: request.operation,
                socket: request.socket,
                keygrip,
                context: Some(&context),
            },
            &mut |entered| self.judge(request, keygrip, record, entered, &mut settled),
        );
        // What the Gate decided stands, however the prompter ended afterwards.
        match settled {
            Some(Settled::Granted) => Demand::Granted,
            Some(Settled::Retry) => Demand::Retry,
            Some(Settled::Denied(verdict)) => Demand::Denied(verdict),
            Some(Settled::LockedOut) => Demand::Denied(self.announce_lockout(request, keygrip)),
            None => match result {
                Err(PinPromptError::Cancelled | PinPromptError::TimedOut) => {
                    Demand::Denied(CANCELLED)
                }
                Ok(()) | Err(PinPromptError::Failed(_)) => Demand::Denied(NO_DIALOG),
            },
        }
    }

    /// Ends what a request in flight held: its pinentries, its claim on the key, its pending PIN.
    /// Returns the pending PIN and whether the agent started a pinentry for it.
    fn release(&self, state: &mut State, keygrip: &Keygrip) -> (Option<SecretBuf>, bool) {
        let launched = state.launched.values().any(|grip| grip == keygrip);
        let pids: Vec<_> = state
            .launched
            .iter()
            .filter(|(_, grip)| *grip == keygrip)
            .map(|(pid, _)| *pid)
            .collect();
        for pid in pids {
            state.contexts.remove(&pid);
            state.requesters.remove(&pid);
        }
        state.launched.retain(|_, grip| grip != keygrip);
        state.ssh_requests.remove(keygrip);
        state.inflight.remove(keygrip);
        self.inflight_released.notify_all();
        (state.pending.remove(keygrip), launched)
    }

    fn promote(
        &self,
        state: &mut State,
        request: &GatedRequest,
        keygrip: &Keygrip,
        pin: SecretBuf,
    ) {
        let now = self.clock.now();
        // A fresh unlock replaces what the Gate knew of this key.
        let emptied: Vec<u64> = state
            .records
            .iter_mut()
            .filter_map(|record| {
                record.keygrips.retain(|grip| grip != keygrip);
                record.keygrips.is_empty().then_some(record.id)
            })
            .collect();
        for id in emptied {
            state.end_record(id);
        }
        state.next_id += 1;
        let id = state.next_id;
        state.records.push(PinRecord {
            id,
            pin,
            expires_at: now + self.config.cache_ttl,
            keygrips: vec![keygrip.clone()],
            wrong_pins: 0,
        });
        // The program that triggered the prompt needs no second one.
        state
            .sessions
            .grant(request.requester.id(), request.socket, id, now);
    }
}

/// Flushes the agent's cached passphrase of each key in `keygrips`.
fn flush(agent: &AgentLink, keygrips: &[Keygrip]) -> Result<(), ()> {
    for keygrip in keygrips {
        agent.clear_passphrase(keygrip).map_err(|_| ())?;
    }
    Ok(())
}

impl GateDecision for AccessControl {
    fn decide(&self, request: &GatedRequest) -> Verdict {
        let Some(keygrip) = &request.keygrip else {
            // No key selected: the agent refuses the command itself.
            return Verdict::Forward;
        };
        for _ in 0..MAX_ATTEMPTS {
            match self.step(request, keygrip) {
                Step::Done(verdict) => {
                    if verdict == Verdict::Forward
                        && request.operation == GatedOperation::Authenticate
                    {
                        lock(&self.state)
                            .ssh_requests
                            .insert(keygrip.clone(), request.clone());
                    }
                    return verdict;
                }
                Step::Again => {}
            }
        }
        Verdict::DenyWith(
            ErrorCode::new(Source::GPG_AGENT, Code::GENERAL),
            "The key state keeps changing",
        )
    }

    fn pinentry_launched(&self, request: &GatedRequest, pid: u32) {
        if let Some(keygrip) = &request.keygrip {
            let context = self.context(request, keygrip);
            let mut state = lock(&self.state);
            state.launched.insert(pid, keygrip.clone());
            state.contexts.insert(pid, context);
            state
                .requesters
                .insert(pid, (request.requester.to_string(), request.socket));
        }
    }

    fn completed(&self, request: &GatedRequest, outcome: Outcome) {
        let Some(keygrip) = &request.keygrip else {
            return;
        };
        let mut anomaly = false;
        {
            let mut state = lock(&self.state);
            let (pending, launched) = self.release(&mut state, keygrip);
            if outcome == Outcome::Ok {
                match pending {
                    Some(pin) => self.promote(&mut state, request, keygrip, pin),
                    // A pinentry ran and no PIN came with it: the key is unlocked and the Gate
                    // holds nothing to protect it with.
                    None if launched => anomaly = true,
                    None => {
                        // Cache hit, or the agent reused the last passphrase. The key joins the
                        // record it rides on; an unprotected key has none.
                        if state.record_for(keygrip).is_none()
                            && let Some(latest) = state.latest()
                            && let Some(record) =
                                state.records.iter_mut().find(|record| record.id == latest)
                        {
                            record.keygrips.push(keygrip.clone());
                        }
                    }
                }
            }
        }
        if anomaly && let Some(agent) = self.agent.get() {
            let _ = self.reset(agent, keygrip);
        }
    }

    fn abandoned(&self, request: &GatedRequest) {
        if let Some(keygrip) = &request.keygrip {
            let mut state = lock(&self.state);
            let _ = self.release(&mut state, keygrip);
        }
    }

    fn agent_ready(&self, agent: AgentLink) {
        let _ = self.agent.set(agent);
    }

    fn maintain(&self) {
        // Never queue behind a client operation: the next poll tick will try again.
        let mut state = match self.state.try_lock() {
            Ok(state) => state,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return,
        };
        Self::expire(&mut state, self.clock.now());
        // At most one bounded agent command per tick. All expired PINs and sessions are
        // already gone, regardless of how many cached keygrips need clearing.
        if let Some(keygrip) = state.flush_pending.last()
            && let Some(agent) = self.agent.get()
            && agent.clear_passphrase(keygrip).is_ok()
        {
            state.flush_pending.pop();
        }
    }

    fn control_connection(&self, peer: PeerCred, mut stream: UnixStream) {
        let mut kind = [0];
        if rustix::net::recv(&stream, &mut kind, rustix::net::RecvFlags::PEEK)
            .is_ok_and(|(n, _)| n == 1)
            && kind[0] == sereno_control::PHRASE_REQUEST
        {
            // The agent announces the pinentries of requests on its standard socket. The one
            // for an ssh request is not announced, and the agent's own confirmation dialog of a
            // key flagged `confirm` asks for the phrase before it asks about any key, so a
            // child of the agent while an ssh request waits is as good as an announced one.
            let authorized = self.agent.get().is_some_and(|agent| {
                self.procfs.parent(peer.pid) == Some(agent.pid()) && {
                    let state = lock(&self.state);
                    state.launched.contains_key(&peer.pid) || !state.ssh_requests.is_empty()
                }
            });
            if authorized {
                let _ = sereno_control::write_phrase(&mut stream, self.phrase.as_deref());
            }
            return;
        }
        let reply = self.take_pending_pin(peer.pid, &mut stream);
        if let Some(reply) = reply {
            let _ = sereno_control::write_reply(&mut stream, reply);
        }
    }
}

impl AccessControl {
    /// Makes the pinentry with process ID `pid` the one of the ssh sign request in flight for
    /// `keygrip`. `false` when no such request is in flight.
    ///
    /// The agent announces the pinentry it starts for a request on its standard socket with an
    /// inquiry on that connection (`PINENTRY_LAUNCHED`), and the Gate learns the pid from it. An
    /// ssh request is not an Assuan session, so the agent cannot announce anything. The caller
    /// has checked that the process is a child of the agent, which starts no other process that
    /// talks to the Gate, and `keygrip` is what the pinentry says it asks for: the key the agent
    /// named in `SETKEYINFO s/<keygrip>`.
    fn adopt_ssh_pinentry(&self, pid: u32, keygrip: &Keygrip) -> bool {
        let Some(request) = lock(&self.state).ssh_requests.get(keygrip).cloned() else {
            return false;
        };
        let context = self.context(&request, keygrip);
        let mut state = lock(&self.state);
        // The request may have ended while the context was being made.
        if !state.ssh_requests.contains_key(keygrip) {
            return false;
        }
        state.launched.insert(pid, keygrip.clone());
        state.contexts.insert(pid, context);
        state
            .requesters
            .insert(pid, (request.requester.to_string(), request.socket));
        true
    }

    /// Writes the paste the pinentry with process ID `pid` reports to the audit log. Only a notice
    /// for the key of its own request counts.
    fn take_paste_notice(&self, pid: u32, expected: &Keygrip, stream: &mut UnixStream) -> Reply {
        match sereno_control::read_paste_notice(stream) {
            Ok(keygrip) if keygrip == *expected => {}
            Ok(_) => return Reply::Rejected,
            Err(FrameError::Malformed | FrameError::Io(_)) => return Reply::Invalid,
            Err(FrameError::NoMemory) => return Reply::Failed,
        }
        let who = {
            let state = lock(&self.state);
            if state.launched.get(&pid) != Some(expected) {
                return Reply::Rejected;
            }
            state.requesters.get(&pid).cloned()
        };
        let (requester, socket) = who.unzip();
        self.audit.record(&AuditEvent::Paste {
            requester,
            socket,
            keygrip: expected.clone(),
        });
        Reply::Accepted
    }

    /// Reads a pending PIN from the pinentry with process ID `pid`. `None` means: say nothing.
    fn take_pending_pin(&self, pid: u32, stream: &mut UnixStream) -> Option<Reply> {
        // Only the pinentry the agent started for a request in flight may speak here. Anyone else
        // who can reach the socket is turned away before it can send anything.
        let agent = self.agent.get()?;
        if self.procfs.parent(pid) != Some(agent.pid()) {
            return Some(Reply::Rejected);
        }
        let mut kind = [0];
        let peeked = rustix::net::recv(&*stream, &mut kind, rustix::net::RecvFlags::PEEK)
            .ok()?
            .0;
        if peeked == 1 && kind[0] == sereno_control::CONTEXT_REQUEST {
            use std::io::Read;
            let mut frame = [0; sereno_control::KEYGRIP_FRAME_LEN];
            stream.read_exact(&mut frame).ok()?;
            let asked = Keygrip::parse(&frame[1..])?;
            let known = lock(&self.state).launched.get(&pid).cloned();
            // A pinentry the agent did not announce is the one of an ssh request, if one waits
            // for the key it asks about. Its first frame is this one.
            if known.as_ref() != Some(&asked)
                && (known.is_some() || !self.adopt_ssh_pinentry(pid, &asked))
            {
                return Some(Reply::Rejected);
            }
            let state = lock(&self.state);
            if state.launched.get(&pid) == Some(&asked)
                && let Some(context) = state.contexts.get(&pid)
            {
                let _ = context.write_to(stream);
            }
            return None;
        }
        let expected = lock(&self.state).launched.get(&pid).cloned();
        let Some(expected) = expected else {
            return Some(Reply::Rejected);
        };
        if peeked == 1 && kind[0] == sereno_control::PASTE_NOTICE {
            return Some(self.take_paste_notice(pid, &expected, stream));
        }
        let pending = match sereno_control::read_pending_pin(stream) {
            Ok(pending) => pending,
            Err(FrameError::Malformed) => return Some(Reply::Invalid),
            Err(FrameError::NoMemory) => return Some(Reply::Failed),
            Err(FrameError::Io(_)) => return None,
        };
        let mut state = lock(&self.state);
        // The request may have ended while the frame was on its way.
        if pending.keygrip != expected || state.launched.get(&pid) != Some(&expected) {
            return Some(Reply::Rejected);
        }
        state.pending.insert(expected, pending.pin);
        Some(Reply::Accepted)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use std::cell::Cell;

    use super::*;
    use crate::sessions::ManualClock;

    thread_local! {
        /// How many PIN records this thread dropped.
        pub(super) static WIPED: Cell<usize> = const { Cell::new(0) };
    }

    struct NoPrompts;

    impl PinPrompter for NoPrompts {
        fn ask(
            &self,
            _request: &PinRequest<'_>,
            _judge: &mut dyn FnMut(&SecretBuf) -> PinVerdict,
        ) -> Result<(), PinPromptError> {
            Err(PinPromptError::Cancelled)
        }
    }

    fn control(clock: &Arc<ManualClock>) -> AccessControl {
        AccessControl::new(
            AccessConfig::new(Duration::from_secs(60)),
            Arc::new(NoPrompts),
            Arc::clone(clock) as Arc<dyn Clock>,
        )
    }

    fn add_record(access: &AccessControl, clock: &ManualClock, pin: &[u8]) {
        let mut state = lock(&access.state);
        state.next_id += 1;
        let id = state.next_id;
        state.records.push(PinRecord {
            id,
            pin: SecretBuf::from_slice(pin).unwrap(),
            expires_at: clock.now() + access.config.cache_ttl,
            keygrips: Vec::new(),
            wrong_pins: 0,
        });
    }

    fn wiped() -> usize {
        WIPED.with(Cell::get)
    }

    #[test]
    fn the_cache_time_left_reads_as_a_duration() {
        let cases = [
            (28_799, "7h 59m"),
            (28_800, "8h 0m"),
            (3_600, "1h 0m"),
            (3_599, "59m"),
            (61, "1m"),
            (59, "59s"),
            (0, "0s"),
        ];
        for (secs, text) in cases {
            assert_eq!(human_duration(Duration::from_secs(secs)), text, "{secs} s");
        }
    }

    #[test]
    fn a_pin_is_wiped_when_the_cached_key_expires() {
        let clock = Arc::new(ManualClock::default());
        let access = control(&clock);
        add_record(&access, &clock, b"1234");
        let before = wiped();

        clock.advance(Duration::from_secs(59));
        lock(&access.state).purge(clock.now());
        assert_eq!(wiped(), before, "still cached");

        clock.advance(Duration::from_secs(1));
        lock(&access.state).purge(clock.now());
        assert_eq!(wiped(), before + 1);
        assert!(lock(&access.state).records.is_empty());
    }

    #[test]
    fn every_pin_is_wiped_when_the_gate_stops() {
        let clock = Arc::new(ManualClock::default());
        let access = control(&clock);
        add_record(&access, &clock, b"1234");
        add_record(&access, &clock, b"5678");
        let before = wiped();

        drop(access);
        assert_eq!(wiped(), before + 2);
    }
}
