//! The extra Socket: its listener, and (with the differential harness) its command table.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::fs;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::{
    Launcher, RunningGate, TestHome, skipped, sockets_below, user_namespaces_available, wait_for,
};
use sereno_gate::{Error, SocketKind};

fn extra_path(home: &TestHome) -> std::path::PathBuf {
    let out = Command::new("gpgconf")
        .env("GNUPGHOME", &home.home)
        .args(["--list-dirs", "agent-extra-socket"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim_end().into()
}

#[test]
fn the_extra_socket_exists_only_when_enabled_and_at_the_gpgconf_path() {
    let home = TestHome::empty();
    let path = extra_path(&home);

    let gate = RunningGate::start(home.config(), Launcher::Unisolated).unwrap();
    assert!(!path.exists(), "no flag, no extra socket");
    assert_eq!(gate.socket(SocketKind::Extra), None);
    gate.stop();

    let mut config = home.config();
    config.extra_socket = true;
    let gate = RunningGate::start(config, Launcher::Unisolated).unwrap();
    assert_eq!(gate.socket(SocketKind::Extra), Some(path.as_path()));
    let mut client = gate.client_on(SocketKind::Extra);
    assert!(client.line().unwrap().starts_with("OK "));
    assert_eq!(client.command("NOP"), ["OK"]);
    gate.stop();
    assert!(!path.exists(), "the socket goes with the Gate");
}

#[test]
fn a_rival_on_the_extra_path_stops_the_gate_and_a_stale_file_is_replaced() {
    let home = TestHome::empty();
    let path = extra_path(&home);
    let mut config = home.config();
    config.extra_socket = true;

    let rival = UnixListener::bind(&path).unwrap();
    let err = RunningGate::start(config.clone(), Launcher::Unisolated)
        .err()
        .unwrap();
    assert!(
        matches!(err, Error::AlreadyListening(ref p) if *p == path),
        "{err}"
    );
    // Nothing was left behind for the OpenPGP socket either.
    assert!(!home.public_socket().exists());

    // A socket file nobody listens on is stale.
    drop(rival);
    assert!(path.exists());
    let gate = RunningGate::start(config.clone(), Launcher::Unisolated).unwrap();
    assert!(UnixStream::connect(&path).is_ok());
    gate.stop();

    fs::write(&path, "not a socket").unwrap();
    let err = RunningGate::start(config, Launcher::Unisolated)
        .err()
        .unwrap();
    assert!(matches!(err, Error::NotASocket(_)), "{err}");
}

#[test]
fn the_flag_is_documented_and_takes_no_value() {
    let bin = env!("CARGO_BIN_EXE_sereno-gate");
    let out = Command::new(bin).arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("--enable-extra-socket"), "{help}");
    let out = Command::new(bin)
        .arg("--enable-extra-socket=yes")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unexpected argument"),
        "{}",
        common::text(&out)
    );
}

#[test]
fn the_gate_program_listens_on_the_extra_socket_only_with_the_flag() {
    let test = "the_gate_program_listens_on_the_extra_socket_only_with_the_flag";
    if !user_namespaces_available() {
        skipped(
            test,
            "this host refuses unprivileged user namespaces; the real sereno-gate program is NOT verified",
        );
        return;
    }
    for flagged in [false, true] {
        let home = TestHome::empty();
        let extra = extra_path(&home);
        let mut command = Command::new(env!("CARGO_BIN_EXE_sereno-gate"));
        command
            .args(["--pinentry-program", "/bin/true"])
            .args(["--pin-prompt-program", "/bin/true"])
            .arg("--journal-socket")
            .arg(home.dir.path().join("journal"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GNUPGHOME", &home.home)
            .env("XDG_RUNTIME_DIR", &home.runtime)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if flagged {
            command.arg("--enable-extra-socket");
        }
        let mut child = command.spawn().unwrap();
        let up = wait_for(Duration::from_secs(20), || {
            UnixStream::connect(home.public_socket()).is_ok()
        });
        let offered = extra.exists();
        let reachable = UnixStream::connect(&extra).is_ok();
        let _ = child.kill();
        let _ = child.wait();
        assert!(up, "the Gate never listened");
        assert_eq!(offered, flagged, "flag {flagged}");
        assert_eq!(reachable, flagged, "flag {flagged}");
    }
}

#[test]
fn real_namespace_the_agent_gets_no_extra_socket_of_its_own() {
    if !user_namespaces_available() {
        skipped(
            "real_namespace_the_agent_gets_no_extra_socket_of_its_own",
            "this host refuses unprivileged user namespaces; the extra socket in real namespaces is NOT verified",
        );
        return;
    }
    let home = TestHome::empty();
    let mut config = home.config();
    config.extra_socket = true;
    let gate = RunningGate::start(config, Launcher::Namespace).unwrap();
    let mut client = gate.client_on(SocketKind::Extra);
    assert!(client.line().unwrap().starts_with("OK "));
    assert_eq!(client.command("GETINFO restricted"), ["OK"]);
    assert_eq!(
        sockets_below(home.dir.path()),
        [
            PathBuf::from("home/S.gpg-agent"),
            PathBuf::from("home/S.gpg-agent.extra"),
            gate.runtime_dir
                .strip_prefix(home.dir.path())
                .unwrap()
                .join("control"),
        ]
    );
    gate.stop();
}

// ---------------------------------------------------------------------------------------------
// The differential suite: the same scripted sessions on a stock agent's extra socket and on the
// Gate's, with the rules of `common::differential`.

use common::differential::{AssuanWire, Case, Deviation, Differential, Fixture, Reply};

const FORBIDDEN: &str = "67109115";
const NOT_SUPPORTED: &str = "67108924";
const UNKNOWN_COMMAND: &str = "67109139";
const SYNTAX: &str = "67109140";

/// The Sockets that share the restricted command table.
const RESTRICTED: &[SocketKind] = &[SocketKind::Extra];

/// What the spec's command table says the Gate answers.
#[derive(Clone, Copy)]
enum Expect {
    /// The same as the reference.
    Same,
    /// Any refusal.
    Refused,
    /// This refusal exactly.
    Code(&'static str),
    /// A refusal that the deviation list covers: the reference allows it.
    Deviates,
}

fn is_listing(case: &str) -> bool {
    case.starts_with("KEYINFO --list") || case.starts_with("KEYINFO --ssh-list")
}

fn is_other_getinfo(case: &str) -> bool {
    case.starts_with("GETINFO ") && !matches!(case, "GETINFO version" | "GETINFO restricted")
}

fn is_refused_by_the_table(case: &str) -> bool {
    ["ISTRUSTED", "HELP", "GET_PASSPHRASE"]
        .iter()
        .any(|name| case.split(' ').next() == Some(name))
}

fn is_card(case: &str) -> bool {
    case.starts_with("SCD")
}

fn is_several_keygrips(case: &str) -> bool {
    (case.starts_with("SIGKEY ") || case.starts_with("SETKEY ")) && case.split(' ').count() == 3
}

fn is_cache_nonce(case: &str) -> bool {
    case == "PKSIGN some-cache-nonce"
}

fn is_descriptor_command(case: &str) -> bool {
    case.starts_with("INPUT ") || case.starts_with("OUTPUT ")
}

fn is_tolerated_option(case: &str) -> bool {
    case.starts_with("OPTION ephemeral")
}

fn is_lower_case(case: &str) -> bool {
    case == "nop"
}

/// The deviation list of the spec, the rows that apply to the extra Socket, each with the
/// probes that show the Gate's refusal.
const DEVIATIONS: &[Deviation] = &[
    Deviation {
        name: "KEYINFO --list, --ssh-list",
        sockets: RESTRICTED,
        applies: is_listing,
        gate_code: FORBIDDEN,
        why: "The Gate cannot read the Remote-list attribute.",
    },
    Deviation {
        name: "GETINFO other than version, restricted",
        sockets: RESTRICTED,
        applies: is_other_getinfo,
        gate_code: FORBIDDEN,
        why: "The OpenPGP table refuses them: they leak agent state.",
    },
    Deviation {
        name: "ISTRUSTED, HELP, GET_PASSPHRASE",
        sockets: RESTRICTED,
        applies: is_refused_by_the_table,
        gate_code: FORBIDDEN,
        why: "The OpenPGP table refuses them.",
    },
    Deviation {
        name: "SCD",
        sockets: RESTRICTED,
        applies: is_card,
        gate_code: NOT_SUPPORTED,
        why: "The agent runs without a smartcard daemon.",
    },
    // Found by the harness: not in the spec's list yet.
    Deviation {
        name: "INPUT, OUTPUT",
        sockets: RESTRICTED,
        applies: is_descriptor_command,
        gate_code: FORBIDDEN,
        why: "The OpenPGP table refuses them.",
    },
    Deviation {
        name: "OPTION ephemeral",
        sockets: RESTRICTED,
        applies: is_tolerated_option,
        gate_code: FORBIDDEN,
        why: "Only agent-awareness is set on these Sockets; ephemeral changes how keys are kept.",
    },
    Deviation {
        name: "SIGKEY, SETKEY with several keygrips",
        sockets: RESTRICTED,
        applies: is_several_keygrips,
        gate_code: "67109144",
        why: "The Gate accepts exactly one keygrip, so the key it judges is the key the agent uses.",
    },
    Deviation {
        name: "PKSIGN with a cache nonce",
        sockets: RESTRICTED,
        applies: is_cache_nonce,
        gate_code: FORBIDDEN,
        why: "A nonce makes the agent unlock a key without asking anyone.",
    },
    Deviation {
        name: "Lower-case command names",
        sockets: RESTRICTED,
        applies: is_lower_case,
        gate_code: SYNTAX,
        why: "The Gate accepts one spelling of a command, so the text it checks is the text the agent acts on.",
    },
];

/// The probes that show each deviation of [`DEVIATIONS`] on the Gate.
const DEVIATION_PROBES: &[(&str, &[&str])] = &[
    (
        "KEYINFO --list, --ssh-list",
        &[
            "KEYINFO --list",
            "KEYINFO --ssh-list",
            "KEYINFO --list --with-ssh",
        ],
    ),
    (
        "GETINFO other than version, restricted",
        &[
            "GETINFO s2k_count",
            "GETINFO ephemeral",
            "GETINFO cmd_has_option PKSIGN foo",
            "GETINFO pid",
        ],
    ),
    (
        "ISTRUSTED, HELP, GET_PASSPHRASE",
        &[
            "ISTRUSTED 0123456789ABCDEF0123456789ABCDEF01234567",
            "HELP",
            "GET_PASSPHRASE --no-ask cache-id err prompt desc",
        ],
    ),
    (
        "SCD",
        &[
            "SCD SERIALNO",
            "SCD GETATTR KEY-FPR",
            "SCD KEYINFO --list=encr",
        ],
    ),
    ("INPUT, OUTPUT", &["INPUT FD=3", "OUTPUT FD=3"]),
    ("OPTION ephemeral", &["OPTION ephemeral=1"]),
    (
        "SIGKEY, SETKEY with several keygrips",
        &[
            "SIGKEY 0123456789ABCDEF0123456789ABCDEF01234567 0123456789ABCDEF0123456789ABCDEF01234567",
        ],
    ),
    ("PKSIGN with a cache nonce", &["PKSIGN some-cache-nonce"]),
    ("Lower-case command names", &["nop"]),
];

/// Every command of the reference's `HELP`, once, with scripts that try it. A script is its
/// requests joined by ` ; `, the last one the subject. `{grip}` is the signing key, `{enc}` the
/// encryption subkey, `{hash}` a SHA-256 digest. `OPTION` and `GETINFO` are tried name by name
/// from [`OPTIONS`] and [`GETINFO_NAMES`].
const COMMANDS: &[(&str, Expect, &[&str])] = &[
    ("NOP", Expect::Same, &["NOP", " NOP", "NOP extra"]),
    ("BYE", Expect::Same, &["BYE"]),
    ("RESET", Expect::Same, &["RESET"]),
    ("CANCEL", Expect::Refused, &["CANCEL"]),
    ("END", Expect::Refused, &["END"]),
    ("AUTH", Expect::Refused, &["AUTH"]),
    ("HELP", Expect::Code(FORBIDDEN), &["HELP", "HELP NOP"]),
    (
        "HAVEKEY",
        Expect::Same,
        &[
            "HAVEKEY {grip}",
            "HAVEKEY {grip} {enc}",
            "HAVEKEY --list",
            "HAVEKEY --list=100",
            "HAVEKEY",
        ],
    ),
    (
        "KEYINFO",
        Expect::Same,
        &["KEYINFO {grip}", "KEYINFO", "KEYINFO 0123"],
    ),
    ("SIGKEY", Expect::Same, &["SIGKEY {grip}", "SIGKEY"]),
    ("SETKEY", Expect::Same, &["SETKEY {grip}", "SETKEY"]),
    (
        "SETKEYDESC",
        Expect::Same,
        &["SETKEYDESC hello+world%0A", "SETKEYDESC"],
    ),
    (
        "SETHASH",
        Expect::Same,
        &[
            "SETHASH --hash=sha256 {hash}",
            "SETHASH 8 {hash}",
            "SETHASH --hash=sha256 zz",
        ],
    ),
    (
        "PKSIGN",
        Expect::Same,
        &[
            "SIGKEY {grip} ; SETKEYDESC test ; SETHASH --hash=sha256 {hash} ; PKSIGN",
            "SIGKEY {grip} ; SETHASH --hash=sha256 {hash} ; PKSIGN --hash=sha256",
            "PKSIGN",
        ],
    ),
    (
        "PKDECRYPT",
        Expect::Same,
        &[
            "SETKEY {enc} ; PKDECRYPT",
            "PKDECRYPT",
            "SETKEY {enc} ; PKDECRYPT --foo",
        ],
    ),
    (
        "SIGKEY (several keygrips)",
        Expect::Deviates,
        &["SIGKEY {grip} {enc}", "SETKEY {grip} {enc}"],
    ),
    (
        "PKSIGN (cache nonce)",
        Expect::Deviates,
        &["SIGKEY {grip} ; SETHASH --hash=sha256 {hash} ; PKSIGN some-cache-nonce"],
    ),
    (
        "READKEY",
        Expect::Code(FORBIDDEN),
        &["READKEY {grip}", "READKEY --no-data {grip}"],
    ),
    (
        "ISTRUSTED",
        Expect::Code(FORBIDDEN),
        &["ISTRUSTED 0123456789ABCDEF0123456789ABCDEF01234567"],
    ),
    (
        "GET_PASSPHRASE",
        Expect::Code(FORBIDDEN),
        &[
            "GET_PASSPHRASE --no-ask cache-id err prompt desc",
            "GET_PASSPHRASE",
        ],
    ),
    (
        "SCD",
        Expect::Code(NOT_SUPPORTED),
        &[
            "SCD SERIALNO",
            "SCD GETATTR KEY-FPR",
            "SCD KEYINFO --list=encr",
        ],
    ),
    (
        "GETEVENTCOUNTER",
        Expect::Code(FORBIDDEN),
        &["GETEVENTCOUNTER"],
    ),
    (
        "GENKEY",
        Expect::Code(FORBIDDEN),
        &["GENKEY", "GENKEY --no-protection"],
    ),
    (
        "PRESET_PASSPHRASE",
        Expect::Code(FORBIDDEN),
        &["PRESET_PASSPHRASE 0123456789ABCDEF0123456789ABCDEF01234567 -1 70617373"],
    ),
    (
        "CLEAR_PASSPHRASE",
        Expect::Code(FORBIDDEN),
        &[
            "CLEAR_PASSPHRASE 0123456789ABCDEF0123456789ABCDEF01234567",
            "CLEAR_PASSPHRASE n/{grip}",
        ],
    ),
    (
        "GET_CONFIRMATION",
        Expect::Code(FORBIDDEN),
        &["GET_CONFIRMATION really?"],
    ),
    ("LISTTRUSTED", Expect::Code(FORBIDDEN), &["LISTTRUSTED"]),
    (
        "MARKTRUSTED",
        Expect::Code(FORBIDDEN),
        &["MARKTRUSTED 0123456789ABCDEF0123456789ABCDEF01234567 S name"],
    ),
    (
        "LEARN",
        Expect::Code(FORBIDDEN),
        &["LEARN", "LEARN --force"],
    ),
    ("PASSWD", Expect::Code(FORBIDDEN), &["PASSWD {grip}"]),
    ("INPUT", Expect::Refused, &["INPUT FD=3", "INPUT"]),
    ("OUTPUT", Expect::Refused, &["OUTPUT FD=3", "OUTPUT"]),
    (
        "KEYWRAP_KEY",
        Expect::Code(FORBIDDEN),
        &["KEYWRAP_KEY --import"],
    ),
    ("IMPORT_KEY", Expect::Code(FORBIDDEN), &["IMPORT_KEY"]),
    (
        "EXPORT_KEY",
        Expect::Code(FORBIDDEN),
        &["EXPORT_KEY {grip}"],
    ),
    (
        "DELETE_KEY",
        Expect::Code(FORBIDDEN),
        &["DELETE_KEY {grip}", "DELETE_KEY --force {grip}"],
    ),
    ("GET_SECRET", Expect::Code(FORBIDDEN), &["GET_SECRET key"]),
    (
        "PUT_SECRET",
        Expect::Code(FORBIDDEN),
        &["PUT_SECRET key 100 value"],
    ),
    ("GETVAL", Expect::Code(FORBIDDEN), &["GETVAL key"]),
    ("PUTVAL", Expect::Code(FORBIDDEN), &["PUTVAL key value"]),
    (
        "UPDATESTARTUPTTY",
        Expect::Code(FORBIDDEN),
        &["UPDATESTARTUPTTY"],
    ),
    ("KILLAGENT", Expect::Code(FORBIDDEN), &["KILLAGENT"]),
    ("RELOADAGENT", Expect::Code(FORBIDDEN), &["RELOADAGENT"]),
    (
        "KEYTOCARD",
        Expect::Code(FORBIDDEN),
        &["KEYTOCARD {grip} 1 2"],
    ),
    ("KEYTOTPM", Expect::Code(FORBIDDEN), &["KEYTOTPM {grip}"]),
    (
        "KEYATTR",
        Expect::Code(FORBIDDEN),
        &["KEYATTR {grip} Remote-list yes"],
    ),
    (
        "NO_SUCH_COMMAND",
        Expect::Code(UNKNOWN_COMMAND),
        &["NO_SUCH_COMMAND"],
    ),
    ("NOP (lower case)", Expect::Code(SYNTAX), &["nop"]),
];

/// Every `OPTION` name the agent knows, as the request that sets it, and what the Gate answers.
const OPTIONS: &[(&str, Expect)] = &[
    ("agent-awareness=2.1.0", Expect::Same),
    ("putenv=A=B", Expect::Code(FORBIDDEN)),
    ("display=:0", Expect::Code(FORBIDDEN)),
    ("ttyname=/dev/null", Expect::Code(FORBIDDEN)),
    ("ttytype=dumb", Expect::Code(FORBIDDEN)),
    ("lc-ctype=C", Expect::Code(FORBIDDEN)),
    ("lc-messages=C", Expect::Code(FORBIDDEN)),
    ("xauthority=/tmp/none", Expect::Code(FORBIDDEN)),
    ("pinentry-user-data=x", Expect::Code(FORBIDDEN)),
    ("use-cache-for-signing=1", Expect::Code(FORBIDDEN)),
    ("allow-pinentry-notify", Expect::Code(FORBIDDEN)),
    ("pinentry-mode=ask", Expect::Code(FORBIDDEN)),
    ("cache-ttl-opt-preset=1", Expect::Code(FORBIDDEN)),
    ("s2k-count=100000", Expect::Code(FORBIDDEN)),
    ("pretend-request-origin=remote", Expect::Code(FORBIDDEN)),
    ("ephemeral=1", Expect::Code(FORBIDDEN)),
    ("no-such-option=1", Expect::Code(FORBIDDEN)),
];

/// Every `GETINFO` name the agent knows, and what the Gate answers.
const GETINFO_NAMES: &[(&str, Expect)] = &[
    ("version", Expect::Same),
    ("restricted", Expect::Same),
    ("pid", Expect::Code(FORBIDDEN)),
    ("socket_name", Expect::Code(FORBIDDEN)),
    ("ssh_socket_name", Expect::Code(FORBIDDEN)),
    ("scd_running", Expect::Code(FORBIDDEN)),
    ("s2k_count", Expect::Code(FORBIDDEN)),
    ("s2k_time", Expect::Code(FORBIDDEN)),
    ("s2k_count_cal", Expect::Code(FORBIDDEN)),
    ("std_session_env", Expect::Code(FORBIDDEN)),
    ("std_startup_env", Expect::Code(FORBIDDEN)),
    ("std_env_names", Expect::Code(FORBIDDEN)),
    ("cmd_has_option PKSIGN foo", Expect::Code(FORBIDDEN)),
    ("jent_active", Expect::Code(FORBIDDEN)),
    ("ephemeral", Expect::Code(FORBIDDEN)),
    ("getenv HOME", Expect::Code(FORBIDDEN)),
    ("connections", Expect::Code(FORBIDDEN)),
    ("no_such_name", Expect::Code(FORBIDDEN)),
];

/// The commands whose names are tried through [`OPTIONS`] and [`GETINFO_NAMES`].
const ENUMERATED: &[&str] = &["OPTION", "GETINFO"];

type Probe = (String, Vec<String>, Expect);

fn probes(grips: &[String]) -> Vec<Probe> {
    let fill = |line: &str| {
        line.replace("{grip}", &grips[0])
            .replace("{enc}", &grips[1])
            .replace("{hash}", &"00".repeat(32))
    };
    let mut out = Vec::new();
    for (_, expect, scripts) in COMMANDS {
        for script in *scripts {
            let id = script
                .rsplit(" ; ")
                .next()
                .unwrap()
                .replace("{grip}", "<keygrip>")
                .replace("{enc}", "<keygrip>");
            out.push((id, script.split(" ; ").map(&fill).collect(), *expect));
        }
    }
    for (setting, expect) in OPTIONS {
        let line = format!("OPTION {setting}");
        out.push((line.clone(), vec![line], *expect));
    }
    for (name, expect) in GETINFO_NAMES {
        let line = format!("GETINFO {name}");
        out.push((line.clone(), vec![line], *expect));
    }
    out
}

fn start(test: &str) -> Option<(Fixture, Differential<'static, AssuanWire>)> {
    let fixture = Fixture::start(test, RESTRICTED)?;
    let differential = fixture.differential::<AssuanWire>(SocketKind::Extra, DEVIATIONS);
    Some((fixture, differential))
}

#[test]
fn every_command_of_the_reference_is_classified_and_the_gate_is_no_more_permissive() {
    let Some((fixture, differential)) =
        start("every_command_of_the_reference_is_classified_and_the_gate_is_no_more_permissive")
    else {
        return;
    };
    // A command the table does not know is a command nobody decided about.
    let unclassified: Vec<_> = fixture
        .reference
        .help()
        .into_iter()
        .filter(|name| {
            !COMMANDS.iter().any(|(known, ..)| known == name)
                && !ENUMERATED.contains(&name.as_str())
        })
        .collect();
    assert!(
        unclassified.is_empty(),
        "commands of the reference's HELP the Gate has not classified: {unclassified:?}"
    );

    let mut failures = Vec::new();
    for (id, script, expect) in probes(&fixture.grips) {
        let case = Case::new(id.clone(), script);
        match differential.run(&case) {
            Err(failure) => failures.push(format!("{id}: {failure}")),
            Ok(outcome) => {
                let ok = match expect {
                    Expect::Same => {
                        matches!(outcome.row.verdict, common::differential::Verdict::Same)
                    }
                    Expect::Refused => {
                        matches!(outcome.gate, common::differential::Class::Refused(_))
                    }
                    Expect::Deviates => matches!(
                        outcome.row.verdict,
                        common::differential::Verdict::Stricter(_)
                    ),
                    Expect::Code(code) => {
                        outcome.gate == common::differential::Class::Refused(code.to_owned())
                    }
                };
                if !ok {
                    failures.push(format!(
                        "{id}: expected the table's answer, got {} (reference {}, Gate {})",
                        outcome.row.verdict, outcome.row.reference, outcome.row.gate
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn each_deviation_is_a_refusal_with_the_code_the_list_names() {
    let Some((_fixture, differential)) =
        start("each_deviation_is_a_refusal_with_the_code_the_list_names")
    else {
        return;
    };
    for deviation in DEVIATIONS {
        let (_, probes) = DEVIATION_PROBES
            .iter()
            .find(|(name, _)| *name == deviation.name)
            .unwrap_or_else(|| panic!("no probe for the deviation {}", deviation.name));
        for probe in *probes {
            assert!(
                (deviation.applies)(probe),
                "{probe} is not covered by {}",
                deviation.name
            );
            let reply = differential.on_gate(&Case::new(*probe, vec![(*probe).to_owned()]));
            assert_eq!(
                reply.class(),
                common::differential::Class::Refused(deviation.gate_code.to_owned()),
                "{probe}: {reply:?}"
            );
        }
    }
}

#[test]
fn the_forbidden_answer_is_the_agents_own_wire_value() {
    let Some((fixture, _)) = start("the_forbidden_answer_is_the_agents_own_wire_value") else {
        return;
    };
    let mut reference = common::Client::connect(&fixture.reference.socket(SocketKind::Extra));
    let mut gate = fixture.gate.client_on(SocketKind::Extra);
    reference.line().unwrap();
    gate.line().unwrap();
    for command in [
        "OPTION display=:0",
        "GETINFO pid",
        "READKEY 0123",
        "UPDATESTARTUPTTY",
    ] {
        let wanted = reference.command(command);
        assert_eq!(wanted, ["ERR 67109115 Forbidden <GPG Agent>"], "{command}");
        assert_eq!(gate.command(command), wanted, "{command}");
    }
}
