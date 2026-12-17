//! The command policy through the Gate's public socket, against a real `gpg-agent`.
//!
//! The agent runs without namespaces (the test-only launcher), behind the shipping
//! [`CommandPolicy`]. A scripted Assuan client and real `gpg` talk to the public socket. A
//! stub pinentry records what the agent hands it, which shows what really reached the agent.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as Process, Stdio};
use std::sync::{Arc, Mutex};

use common::{Client, Launcher, RunningGate, TestHome, process_alive, skipped, text};
use sereno_gate::{
    Audit, AuditEvent, Command, CommandPolicy, DisplayEnv, GateDecision, GatedOperation,
    GatedRequest, Policy, SocketKind, Verdict,
};

const FORBIDDEN: &str = "ERR 67109115 Forbidden <GPG Agent>";
const UNKNOWN_COMMAND: &str = "ERR 67109139 Unknown IPC command <GPG Agent>";
const UNKNOWN_OPTION: &str = "ERR 67109038 Unknown option <GPG Agent>";
const NOT_SUPPORTED: &str = "ERR 67108924 Not supported <GPG Agent>";
const SYNTAX: &str = "ERR 67109140 IPC syntax error <GPG Agent>";
const BAD_VALUE: &str = "ERR 67109115 Unsupported option value";
const ONLY_OPTIONS: &str = "ERR 67109115 Only options are allowed";
const NO_SECRET_KEY: &str = "ERR 67108881 No secret key <GPG Agent>";
const PASSPHRASE: &str = "correct horse";
const EVIL: &[&str] = &["evil", "@im=evil"];

/// An X server on a display number the server picked, so parallel tests never collide.
struct Xvfb {
    child: Child,
    display: String,
}

impl Xvfb {
    fn start() -> Option<Self> {
        let mut child = match Process::new("Xvfb")
            .args([
                "-displayfd",
                "1",
                "-nolisten",
                "tcp",
                "-screen",
                "0",
                "320x200x24",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                skipped("policy tests", &format!("Xvfb is not available: {e}"));
                return None;
            }
        };
        let mut number = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut number)
            .unwrap();
        let number = number.trim();
        assert!(
            !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()),
            "Xvfb did not report a display: {number:?}"
        );
        Some(Self {
            child,
            display: format!(":{number}"),
        })
    }

    fn env(&self) -> DisplayEnv {
        DisplayEnv::x11(self.display.clone(), Some("/gate/xauthority".into()))
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Xvfb {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A pinentry that logs its argument vector, its environment and every command, and answers
/// `GETPIN` with [`PASSPHRASE`].
struct StubPinentry {
    program: PathBuf,
    log: PathBuf,
}

impl StubPinentry {
    fn new(dir: &Path) -> Self {
        let program = dir.join("pinentry-stub");
        let log = dir.join("pinentry.log");
        let script = format!(
            r#"#!/bin/sh
exec 2>/dev/null
log() {{ printf '%s\n' "$*" >> '{log}'; }}
log "START argv=$*"
log "ENV DISPLAY=${{DISPLAY-unset}} XAUTHORITY=${{XAUTHORITY-unset}} GPG_TTY=${{GPG_TTY-unset}} TERM=${{TERM-unset}} WAYLAND_DISPLAY=${{WAYLAND_DISPLAY-unset}} PINENTRY_USER_DATA=${{PINENTRY_USER_DATA-unset}} DBUS_SESSION_BUS_ADDRESS=${{DBUS_SESSION_BUS_ADDRESS-unset}} XMODIFIERS=${{XMODIFIERS-unset}}"
echo "OK Pleased to meet you"
while IFS= read -r line; do
  log "< $line"
  case "$line" in
    GETPIN) echo "D {PASSPHRASE}"; echo OK ;;
    BYE) echo "OK closing connection"; exit 0 ;;
    "GETINFO pid") echo "D $$"; echo OK ;;
    "GETINFO flavor") echo "D stub"; echo OK ;;
    "GETINFO version") echo "D 1.0"; echo OK ;;
    "GETINFO ttyinfo") echo "D - - -"; echo OK ;;
    *) echo OK ;;
  esac
done
"#,
            log = log.display()
        );
        fs::write(&program, script).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        Self { program, log }
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn launches(&self) -> usize {
        self.log()
            .lines()
            .filter(|l| l.starts_with("START"))
            .count()
    }
}

fn gate_with(
    home: &TestHome,
    display: DisplayEnv,
    pinentry: Option<&StubPinentry>,
    policy: CommandPolicy,
) -> RunningGate {
    let mut config = home.config();
    config.display = display;
    config.pinentry_program = pinentry.map(|p| p.program.clone());
    RunningGate::start_with(config, Launcher::Unisolated, Arc::new(policy)).unwrap()
}

fn gate(home: &TestHome, display: &DisplayEnv, pinentry: Option<&StubPinentry>) -> RunningGate {
    gate_with(
        home,
        display.clone(),
        pinentry,
        CommandPolicy::new(display.clone()),
    )
}

/// The keygrips of the secret key: the signing key first, then the encryption subkey.
fn keygrips(home: &TestHome) -> Vec<String> {
    let out = home
        .gpg(&["--with-colons", "--with-keygrip", "--list-secret-keys"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.strip_prefix("grp:::::::::"))
        .map(|l| l.trim_end_matches(':').to_owned())
        .collect()
}

fn greeted(gate: &RunningGate) -> Client {
    let mut client = gate.client();
    assert!(client.line().unwrap().starts_with("OK "));
    client
}

fn only(reply: Vec<String>) -> String {
    assert_eq!(reply.len(), 1, "{reply:?}");
    reply.into_iter().next().unwrap()
}

fn gpg_with_evil_environment(home: &TestHome, args: &[&str]) -> std::process::Output {
    home.gpg(args)
        .env("DISPLAY", ":evil")
        .env("XAUTHORITY", "/evil/xauthority")
        .env("XMODIFIERS", "@im=evil")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/evil")
        .env("WAYLAND_DISPLAY", "evil")
        .output()
        .unwrap()
}

fn assert_no_evil(log: &str) {
    for word in EVIL {
        assert!(!log.contains(word), "{word} reached the pinentry:\n{log}");
    }
}

#[test]
fn harmless_commands_pass_through_to_the_agent() {
    let Some(x) = Xvfb::start() else { return };
    let home = TestHome::with_key();
    let gate = gate(&home, &x.env(), None);
    let grip = keygrips(&home).remove(0);
    let mut client = greeted(&gate);

    assert_eq!(client.command("NOP"), ["OK"]);
    assert_eq!(client.command("RESET"), ["OK"]);
    let version = client.command("GETINFO version");
    assert!(version[0].starts_with("D 2.4."), "{version:?}");
    assert_eq!(version.last().unwrap(), "OK");
    assert_eq!(client.command(&format!("HAVEKEY {grip}")), ["OK"]);
    let info = client.command(&format!("KEYINFO {grip}"));
    assert!(
        info[0].starts_with(&format!("S KEYINFO {grip} ")),
        "{info:?}"
    );
    assert_eq!(info.last().unwrap(), "OK");
    let key = client.command(&format!("READKEY {grip}"));
    assert!(key[0].starts_with("D "), "{key:?}");
    assert_eq!(key.last().unwrap(), "OK");
    assert_eq!(client.command(&format!("SIGKEY {grip}")), ["OK"]);
    assert_eq!(client.command(&format!("SETKEY {grip}")), ["OK"]);
    assert_eq!(client.command("SETKEYDESC Please+unlock+me%0A"), ["OK"]);
    let hash = "00".repeat(32);
    assert_eq!(
        client.command(&format!("SETHASH --hash=sha256 {hash}")),
        ["OK"]
    );

    // What `gpg` sends first.
    for option in [
        "agent-awareness=2.1.0",
        "lc-ctype=en_US.UTF-8",
        "lc-messages=C.UTF-8",
    ] {
        assert_eq!(
            client.command(&format!("OPTION {option}")),
            ["OK"],
            "{option}"
        );
    }
    assert_eq!(client.command("BYE"), ["OK closing connection"]);
    gate.stop();
}

#[test]
fn dangerous_commands_get_an_error_and_never_reach_the_agent() {
    let Some(x) = Xvfb::start() else { return };
    let home = TestHome::with_key();
    let pinentry = StubPinentry::new(home.dir.path());
    let gate = gate(&home, &x.env(), Some(&pinentry));
    let grip = keygrips(&home).remove(0);
    let mut client = greeted(&gate);

    let blocked = [
        "GET_PASSPHRASE --data cache-id err prompt desc",
        "GET_PASSPHRASE",
        "PRESET_PASSPHRASE 0123456789ABCDEF0123456789ABCDEF01234567 -1 70617373",
        "CLEAR_PASSPHRASE 0123456789ABCDEF0123456789ABCDEF01234567",
        "EXPORT_KEY",
        "IMPORT_KEY",
        "DELETE_KEY",
        "KILLAGENT",
        "RELOADAGENT",
        "GENKEY",
        "PASSWD",
        "KEYATTR",
        "KEYTOCARD",
        "KEYTOTPM",
        "GET_CONFIRMATION really?",
        "GET_SECRET",
        "PUT_SECRET",
        "GETVAL key",
        "PUTVAL key value",
        "KEYWRAP_KEY --import",
        "UPDATESTARTUPTTY",
        "ISTRUSTED 0123456789ABCDEF0123456789ABCDEF01234567",
        "LISTTRUSTED",
        "MARKTRUSTED",
        "LEARN",
        "GETEVENTCOUNTER",
        "INPUT FD=3",
        "OUTPUT FD=3",
        "HELP",
        // `GETINFO` leaks the agent's environment, pid and socket.
        "GETINFO pid",
        "GETINFO getenv HOME",
        "GETINFO socket_name",
        "GETINFO std_session_env",
        "GETINFO version2",
        "GETINFO version ",
        "GETINFO",
    ];
    // Each of them, with and without a key selected.
    for selected in [false, true] {
        if selected {
            assert_eq!(client.command(&format!("SIGKEY {grip}")), ["OK"]);
        }
        for command in blocked {
            assert_eq!(only(client.command(command)), FORBIDDEN, "{command}");
        }
    }
    assert_eq!(
        only(client.command(&format!("EXPORT_KEY {grip}"))),
        FORBIDDEN
    );

    // Nothing reached the agent: it is alive and no pinentry was launched for GET_PASSPHRASE.
    assert!(process_alive(gate.agent_pid));
    assert_eq!(pinentry.launches(), 0, "{}", pinentry.log());
    assert_eq!(client.command("NOP"), ["OK"]);
    assert_eq!(greeted(&gate).command("NOP"), ["OK"]);
    gate.stop();
}

#[test]
fn unlisted_commands_and_scd_get_an_error() {
    let Some(x) = Xvfb::start() else { return };
    let home = TestHome::empty();
    let gate = gate(&home, &x.env(), None);
    let mut client = greeted(&gate);

    // `PKAUTH` does not exist in the 2.4.9 agent; the Gate does not add it.
    for command in [
        "FROBNICATE now",
        "PKAUTH",
        "AUTH",
        "CANCEL",
        "NOPE",
        "X_Y_Z 1",
    ] {
        assert_eq!(only(client.command(command)), UNKNOWN_COMMAND, "{command}");
    }
    // `gpg` sends this before decrypting and tolerates the error.
    assert_eq!(only(client.command("SCD SERIALNO")), NOT_SUPPORTED);
    assert_eq!(only(client.command("SCD")), NOT_SUPPORTED);

    // libassuan matches names case-insensitively, so a lower-case spelling is a syntax error
    // and never reaches a policy that would not recognise it.
    for command in [
        "pksign",
        "get_passphrase x",
        "Option display=:1",
        "killagent",
    ] {
        assert_eq!(only(client.command(command)), SYNTAX, "{command}");
    }
    // `END` and `CAN` mean something only inside an inquiry.
    for line in ["END", "CAN", "D abc"] {
        let reply = only(client.command(line));
        assert!(reply.starts_with("ERR "), "{line}: {reply}");
    }
    assert_eq!(client.command("NOP"), ["OK"]);
    gate.stop();
}

#[test]
fn option_names_are_forwarded_dropped_or_blocked() {
    let Some(x) = Xvfb::start() else { return };
    let home = TestHome::empty();
    let pinentry = StubPinentry::new(home.dir.path());
    let gate = gate(&home, &x.env(), Some(&pinentry));
    let mut client = greeted(&gate);

    let answers: &[(&str, &str)] = &[
        // Forwarded.
        ("agent-awareness=2.1.0", "OK"),
        ("lc-ctype=de_DE.UTF-8", "OK"),
        ("lc-messages=en_US", "OK"),
        // Answered `OK` and dropped: an error would make `gpg` fail.
        ("ttyname=/dev/pts/9", "OK"),
        ("ttytype=xterm", "OK"),
        ("display=:evil", "OK"),
        ("xauthority=/evil", "OK"),
        ("pinentry-user-data=evil", "OK"),
        ("allow-pinentry-notify", "OK"),
        // `putenv` and unlisted names: the one error `gpg` tolerates.
        ("putenv=DISPLAY=:evil", UNKNOWN_OPTION),
        ("putenv=XAUTHORITY=/evil", UNKNOWN_OPTION),
        ("putenv=LD_PRELOAD=/evil.so", UNKNOWN_OPTION),
        ("putenv", UNKNOWN_OPTION),
        ("no-such-option=1", UNKNOWN_OPTION),
        ("grab", UNKNOWN_OPTION),
        // Blocked: they change who can unlock a key or how the cache behaves.
        ("pinentry-mode=loopback", FORBIDDEN),
        ("pinentry-mode=ask", FORBIDDEN),
        ("use-cache-for-signing=0", FORBIDDEN),
        ("cache-ttl-opt-preset=1", FORBIDDEN),
        ("s2k-count=65011712", FORBIDDEN),
        ("pretend-request-origin=remote", FORBIDDEN),
        ("ephemeral=1", FORBIDDEN),
        // Spellings libassuan accepts and the policy would read differently. (Leading spaces
        // are removed by the Assuan parser before the policy sees the line.)
        ("\tdisplay=:evil", FORBIDDEN),
        ("--display=:evil", UNKNOWN_OPTION),
        ("--lc-ctype=C", UNKNOWN_OPTION),
        ("display =:evil", FORBIDDEN),
        ("display= :evil", FORBIDDEN),
        ("display :evil", FORBIDDEN),
        ("DISPLAY=:evil", FORBIDDEN),
        ("Putenv=DISPLAY=:evil", FORBIDDEN),
        ("pinentry-mode%3Dloopback", FORBIDDEN),
        ("lc-ctype=C%0Aevil", BAD_VALUE),
        ("lc-ctype=", BAD_VALUE),
        ("lc-ctype", BAD_VALUE),
        ("lc-ctype=C D", BAD_VALUE),
        ("lc-ctype= C", FORBIDDEN),
        ("", FORBIDDEN),
    ];
    for &(option, want) in answers {
        assert_eq!(
            only(client.command(&format!("OPTION {option}"))),
            want,
            "OPTION {option}"
        );
    }
    assert_eq!(client.command("NOP"), ["OK"]);
    assert_eq!(pinentry.launches(), 0);
    gate.stop();
}

#[test]
fn client_supplied_display_and_xauthority_have_no_effect() {
    let Some(x) = Xvfb::start() else { return };
    let home = TestHome::with_key_protected(PASSPHRASE);
    let pinentry = StubPinentry::new(home.dir.path());
    let gate = gate(&home, &x.env(), Some(&pinentry));
    let grip = keygrips(&home).remove(0);
    let mut client = greeted(&gate);

    // Every way a client has to set the pinentry's session.
    for (option, want) in [
        ("display=:evil", "OK"),
        ("xauthority=/evil/xauthority", "OK"),
        ("ttyname=/dev/evil", "OK"),
        ("ttytype=evil", "OK"),
        ("pinentry-user-data=evil", "OK"),
        ("putenv=DISPLAY=:evil", UNKNOWN_OPTION),
        ("putenv=XAUTHORITY=/evil/xauthority", UNKNOWN_OPTION),
        ("putenv=WAYLAND_DISPLAY=evil", UNKNOWN_OPTION),
        ("putenv=XMODIFIERS=@im=evil", UNKNOWN_OPTION),
        (
            "putenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/evil",
            UNKNOWN_OPTION,
        ),
        ("pinentry-mode=loopback", FORBIDDEN),
    ] {
        assert_eq!(
            only(client.command(&format!("OPTION {option}"))),
            want,
            "{option}"
        );
    }
    assert_eq!(only(client.command("UPDATESTARTUPTTY")), FORBIDDEN);

    assert_eq!(client.command(&format!("SIGKEY {grip}")), ["OK"]);
    assert_eq!(client.command("SETKEYDESC Test"), ["OK"]);
    assert_eq!(
        client.command(&format!("SETHASH --hash=sha256 {}", "11".repeat(32))),
        ["OK"]
    );
    let signature = client.command("PKSIGN");
    assert!(signature[0].starts_with("D "), "{signature:?}");
    assert_eq!(signature.last().unwrap(), "OK", "{signature:?}");

    // The agent unlocked the key with the stub, not with a loopback inquiry.
    assert_eq!(pinentry.launches(), 1, "{}", pinentry.log());
    let log = pinentry.log();
    assert_no_evil(&log);
    let env = log.lines().find(|l| l.starts_with("ENV ")).unwrap();
    assert!(
        env.contains(&format!("DISPLAY={} ", x.display)),
        "the Gate's display is missing: {env}"
    );
    assert!(env.contains("XAUTHORITY=/gate/xauthority "), "{env}");
    assert!(env.contains("WAYLAND_DISPLAY=unset"), "{env}");
    assert!(env.contains("XMODIFIERS=unset"), "{env}");
    assert!(env.contains("DBUS_SESSION_BUS_ADDRESS=unset"), "{env}");
    assert!(env.contains("PINENTRY_USER_DATA=unset"), "{env}");
    // With `keep-display` the agent hands the display over in the environment, not in argv.
    assert!(!log.contains("--display"), "{log}");
    gate.stop();
}

#[test]
fn real_gpg_signs_and_decrypts_through_the_policy() {
    let Some(x) = Xvfb::start() else { return };
    let home = TestHome::with_key_protected(PASSPHRASE);
    let pinentry = StubPinentry::new(home.dir.path());
    let gate = gate(&home, &x.env(), Some(&pinentry));

    let plain = home.dir.path().join("plain");
    let signed = home.dir.path().join("plain.gpg");
    let cipher = home.dir.path().join("plain.enc");
    fs::write(&plain, "through the policy\n").unwrap();

    // `gpg` reports its own (hostile) DISPLAY, XAUTHORITY and friends to the agent.
    let out = gpg_with_evil_environment(
        &home,
        &[
            "--sign",
            "--output",
            signed.to_str().unwrap(),
            plain.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let out = home
        .gpg(&["--verify", signed.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));

    let out = home
        .gpg(&[
            "--encrypt",
            "--recipient",
            &home.fingerprint(),
            "--output",
            cipher.to_str().unwrap(),
            plain.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let out = gpg_with_evil_environment(&home, &["--decrypt", cipher.to_str().unwrap()]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(out.stdout, b"through the policy\n");

    // The agent asked the pinentry at least once, and the pinentry only saw the Gate's session.
    assert!(pinentry.launches() >= 1);
    let log = pinentry.log();
    assert_no_evil(&log);
    assert!(log.contains(&format!("DISPLAY={} ", x.display)), "{log}");
    gate.stop();
}

#[test]
fn real_gpg_works_with_an_unprotected_key_and_lists_keys() {
    let Some(x) = Xvfb::start() else { return };
    let home = TestHome::with_key();
    let gate = gate(&home, &x.env(), None);
    let plain = home.dir.path().join("plain");
    let signed = home.dir.path().join("plain.gpg");
    fs::write(&plain, "unprotected\n").unwrap();
    let out = home.gpg(&["--list-secret-keys"]).output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let out = home
        .gpg(&[
            "--sign",
            "--output",
            signed.to_str().unwrap(),
            plain.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    gate.stop();
}

#[test]
fn gated_commands_accept_options_and_reject_a_cache_nonce() {
    let Some(x) = Xvfb::start() else { return };
    let home = TestHome::empty();
    let gate = gate(&home, &x.env(), None);
    let mut client = greeted(&gate);

    // No key selected: the agent itself says so, which shows the command was forwarded.
    assert_eq!(only(client.command("PKSIGN")), NO_SECRET_KEY);
    assert_eq!(only(client.command("PKSIGN --hash=sha256")), NO_SECRET_KEY);
    assert_eq!(
        only(client.command("PKSIGN   --hash=sha256")),
        NO_SECRET_KEY
    );

    // A positional argument is a cache nonce, which unlocks a key without any dialog.
    for command in [
        "PKSIGN 0123456789abcdef",
        "PKSIGN --hash=sha256 0123456789abcdef",
        "PKSIGN -- 0123456789abcdef",
        "PKSIGN --",
        "PKSIGN -h",
        "PKSIGN --hash=sha256%20nonce",
        "PKDECRYPT nonce",
    ] {
        let reply = only(client.command(command));
        assert_eq!(reply, ONLY_OPTIONS, "{command}");
    }
    assert_eq!(client.command("NOP"), ["OK"]);
    gate.stop();
}

#[test]
fn a_gated_command_without_a_usable_display_fails_closed() {
    let Some(x) = Xvfb::start() else { return };
    let home = TestHome::with_key();
    let pinentry = StubPinentry::new(home.dir.path());
    let grip = keygrips_with(&home, &x);

    for (display, reason) in [
        (DisplayEnv::none(), "No X11 display"),
        (
            DisplayEnv::wayland("wayland-0"),
            "Wayland-only session: no X11 display",
        ),
        (DisplayEnv::x11("garbage", None), "Malformed X11 display"),
        // Nothing listens there.
        (DisplayEnv::x11(":58123", None), "X11 display unreachable"),
    ] {
        let gate = gate(&home, &display, Some(&pinentry));
        let mut client = greeted(&gate);
        assert_eq!(client.command(&format!("SIGKEY {grip}")), ["OK"]);
        assert_eq!(client.command("SETKEYDESC Test"), ["OK"]);
        assert_eq!(
            client.command(&format!("SETHASH --hash=sha256 {}", "22".repeat(32))),
            ["OK"]
        );
        let want = format!("ERR {} {reason}", 67_108_864 + 85);
        assert_eq!(only(client.command("PKSIGN")), want, "{display:?}");
        assert_eq!(only(client.command("PKDECRYPT")), want, "{display:?}");
        // Commands that need no dialog keep working.
        assert_eq!(client.command("NOP"), ["OK"]);
        assert_eq!(client.command("GETINFO version").last().unwrap(), "OK");
        drop(client);

        // `gpg` sees the error and does not sign.
        let plain = home.dir.path().join("plain");
        fs::write(&plain, "x\n").unwrap();
        let signed = home.dir.path().join("plain.gpg");
        let _ = fs::remove_file(&signed);
        let out = home
            .gpg(&[
                "--sign",
                "--output",
                signed.to_str().unwrap(),
                plain.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{display:?}: {}", text(&out));
        assert!(!signed.exists());
        gate.stop();
    }
    assert_eq!(pinentry.launches(), 0, "{}", pinentry.log());
}

/// The first keygrip, read through a Gate with a working display.
fn keygrips_with(home: &TestHome, x: &Xvfb) -> String {
    let gate = gate(home, &x.env(), None);
    let grip = keygrips(home).remove(0);
    gate.stop();
    grip
}

#[test]
fn the_display_is_checked_for_every_request() {
    let Some(mut x) = Xvfb::start() else { return };
    let home = TestHome::with_key();
    let gate = gate(&home, &x.env(), None);
    let mut client = greeted(&gate);
    let grip = keygrips(&home).remove(0);
    assert_eq!(client.command(&format!("SIGKEY {grip}")), ["OK"]);
    assert_eq!(client.command("SETKEYDESC Test"), ["OK"]);
    assert_eq!(
        client.command(&format!("SETHASH --hash=sha256 {}", "33".repeat(32))),
        ["OK"]
    );
    let first = client.command("PKSIGN");
    assert_eq!(first.last().unwrap(), "OK", "{first:?}");

    x.stop();
    assert_eq!(
        only(client.command("PKSIGN")),
        format!("ERR {} X11 display unreachable", 67_108_864 + 85)
    );
    gate.stop();
}

#[derive(Default)]
struct Recorder {
    seen: Mutex<Vec<GatedOperation>>,
}

struct DenyDecrypt(Arc<Recorder>);

impl GateDecision for DenyDecrypt {
    fn decide(&self, request: &GatedRequest) -> Verdict {
        self.0.seen.lock().unwrap().push(request.operation);
        match request.operation {
            GatedOperation::Sign => Verdict::Forward,
            GatedOperation::Decrypt => Verdict::DenyWith(
                sereno_assuan::ErrorCode::new(
                    sereno_assuan::Source::GPG_AGENT,
                    sereno_assuan::Code::FORBIDDEN,
                ),
                "Access PIN required",
            ),
        }
    }
}

#[test]
fn only_gated_commands_reach_the_gate_decision() {
    let Some(x) = Xvfb::start() else { return };
    let home = TestHome::empty();
    let recorder = Arc::new(Recorder::default());
    let display = x.env();
    let policy = CommandPolicy::new(display.clone())
        .with_gate_decision(Arc::new(DenyDecrypt(Arc::clone(&recorder))));
    let gate = gate_with(&home, display, None, policy);
    let mut client = greeted(&gate);

    assert_eq!(client.command("NOP"), ["OK"]);
    assert_eq!(client.command("RESET"), ["OK"]);
    assert_eq!(only(client.command("GET_PASSPHRASE x")), FORBIDDEN);
    assert_eq!(only(client.command("PKSIGN nonce")), ONLY_OPTIONS);
    assert!(recorder.seen.lock().unwrap().is_empty());

    // Forwarded: the agent answers about the missing key.
    assert_eq!(only(client.command("PKSIGN")), NO_SECRET_KEY);
    // Denied by the decision: the agent never hears of it.
    assert_eq!(
        only(client.command("PKDECRYPT")),
        "ERR 67109115 Access PIN required"
    );
    assert_eq!(
        *recorder.seen.lock().unwrap(),
        [GatedOperation::Sign, GatedOperation::Decrypt]
    );
    gate.stop();
}

#[test]
fn the_display_check_comes_before_the_gate_decision() {
    let home = TestHome::empty();
    let recorder = Arc::new(Recorder::default());
    let policy = CommandPolicy::new(DisplayEnv::none())
        .with_gate_decision(Arc::new(DenyDecrypt(Arc::clone(&recorder))));
    let gate = gate_with(&home, DisplayEnv::none(), None, policy);
    let mut client = greeted(&gate);
    let want = format!("ERR {} No X11 display", 67_108_864 + 85);
    assert_eq!(only(client.command("PKSIGN")), want);
    assert_eq!(only(client.command("PKDECRYPT")), want);
    assert!(recorder.seen.lock().unwrap().is_empty());
    gate.stop();
}

/// The agent's own `keep-display` and `keep-tty` already ignore a client's display and tty. The
/// Gate must not rely on that: nothing a client sends about its session may be forwarded.
#[test]
fn session_options_never_reach_the_agent() {
    let policy = CommandPolicy::new(DisplayEnv::none());
    let pid = std::process::id();
    let peer = sereno_gate::Peer {
        cred: sereno_gate::PeerCred { pid, uid: 0 },
        requester: sereno_gate::ProcFs::default().resolve(pid),
        socket: sereno_gate::SocketKind::OpenPgp,
    };
    let mut session = policy.open_session(&peer);
    let mut check = |params: &[u8]| {
        session.check(&Command {
            name: "OPTION",
            params,
        })
    };
    for option in [
        "display=:evil",
        "xauthority=/evil",
        "ttyname=/dev/evil",
        "ttytype=evil",
        "pinentry-user-data=evil",
        "allow-pinentry-notify",
    ] {
        assert_eq!(check(option.as_bytes()), Verdict::Swallow, "{option}");
    }
    for option in ["putenv=DISPLAY=:evil", "putenv=XAUTHORITY=/evil", "putenv"] {
        assert!(
            matches!(check(option.as_bytes()), Verdict::Deny(_)),
            "{option}"
        );
    }
}

#[derive(Default)]
struct Trail(Mutex<Vec<AuditEvent>>);

impl Audit for Trail {
    fn record(&self, event: &AuditEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

/// The Socket a connection came in on is what every journal entry about it names.
#[test]
fn every_decision_of_a_connection_names_the_socket_it_came_through() {
    let pid = std::process::id();
    for socket in [
        SocketKind::OpenPgp,
        SocketKind::Extra,
        SocketKind::Browser,
        SocketKind::Ssh,
    ] {
        let trail = Arc::new(Trail::default());
        let policy = CommandPolicy::new(DisplayEnv::none()).with_audit(Arc::clone(&trail) as _);
        let peer = sereno_gate::Peer {
            cred: sereno_gate::PeerCred { pid, uid: 0 },
            requester: sereno_gate::ProcFs::default().resolve(pid),
            socket,
        };
        let mut session = policy.open_session(&peer);
        let mut check = |name, params: &'static [u8]| session.check(&Command { name, params });
        // A blocked command, and a key use that the missing display refuses.
        assert!(matches!(check("OPTION", b"putenv"), Verdict::Deny(_)));
        assert!(matches!(check("PKSIGN", b""), Verdict::DenyWith(..)));
        let events = trail.0.lock().unwrap();
        let sockets: Vec<_> = events
            .iter()
            .map(|event| match event {
                AuditEvent::Blocked { socket, .. } | AuditEvent::Denied { socket, .. } => *socket,
                other => panic!("unexpected event {other:?}"),
            })
            .collect();
        assert_eq!(sockets, [socket, socket], "{socket:?}");
    }
}
