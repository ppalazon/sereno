//! The command table of the extra and browser Sockets, as scripted sessions: the spec's table, the
//! deviation list and the enumeration of everything the reference agent knows. Each of the two
//! Sockets runs the same checks through [`every_command_is_classified`],
//! [`each_deviation_is_a_refusal`] and [`the_forbidden_answer_is_the_agents_own_wire_value`].

use sereno_gate::SocketKind;

use super::Client;
use super::differential::{
    AssuanWire, Case, Class, Deviation, Differential, Fixture, Reply, Verdict,
};

pub const FORBIDDEN: &str = "67109115";
const NOT_SUPPORTED: &str = "67108924";
const UNKNOWN_COMMAND: &str = "67109139";
const SYNTAX: &str = "67109140";

/// The Sockets that share the restricted command table.
pub const RESTRICTED: &[SocketKind] = &[SocketKind::Extra, SocketKind::Browser];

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
    case.starts_with("PKSIGN some-cache-nonce")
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

/// The deviation list of the spec, the rows that apply to the extra and browser Sockets, each
/// with the probes that show the Gate's refusal.
pub const DEVIATIONS: &[Deviation] = &[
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
    (
        "KEYINFO (listing)",
        Expect::Deviates,
        &[
            "KEYINFO --list",
            "KEYINFO --ssh-list",
            "KEYINFO --list --with-ssh",
        ],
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
            // The last request names the case; the requests before it, when there are any, are
            // part of the name: `PKSIGN` alone and `PKSIGN` after a key is selected are two
            // cases with two answers.
            let requests: Vec<_> = script.split(" ; ").collect();
            let (subject, setup) = requests.split_last().unwrap();
            let mut id = subject
                .replace("{grip}", "<keygrip>")
                .replace("{enc}", "<keygrip>")
                .replace("{hash}", "<digest>");
            if !setup.is_empty() {
                let names: Vec<_> = setup
                    .iter()
                    .filter_map(|request| request.split(' ').next())
                    .collect();
                id = format!("{id} (after {})", names.join(", "));
            }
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

fn start(test: &str, socket: SocketKind) -> Option<(Fixture, Differential<'static, AssuanWire>)> {
    let fixture = Fixture::start(test, &[socket])?;
    let differential = fixture.differential::<AssuanWire>(socket, DEVIATIONS);
    Some((fixture, differential))
}

/// Every command of the reference's `HELP` is classified, and the Gate answers each as the
/// table says and is nowhere more permissive than the reference.
pub fn every_command_is_classified(test: &str, socket: SocketKind) {
    let Some((fixture, differential)) = start(test, socket) else {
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
                        matches!(outcome.row.verdict, Verdict::Same)
                    }
                    Expect::Refused => {
                        matches!(outcome.gate, Class::Refused(_))
                    }
                    Expect::Deviates => matches!(outcome.row.verdict, Verdict::Stricter(_)),
                    Expect::Code(code) => outcome.gate == Class::Refused(code.to_owned()),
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

/// Each deviation is a refusal with the code the list names.
pub fn each_deviation_is_a_refusal(test: &str, socket: SocketKind) {
    let Some((_fixture, differential)) = start(test, socket) else {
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
                Class::Refused(deviation.gate_code.to_owned()),
                "{probe}: {reply:?}"
            );
        }
    }
}

/// The agent's own restricted socket answers `Forbidden` with the value the Gate gives.
pub fn the_forbidden_answer_is_the_agents_own_wire_value(test: &str, socket: SocketKind) {
    let Some((fixture, _)) = start(test, socket) else {
        return;
    };
    let mut reference = Client::connect(&fixture.reference.socket(socket));
    let mut gate = fixture.gate.client_on(socket);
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
