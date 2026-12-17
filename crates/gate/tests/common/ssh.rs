//! The ssh Socket's side of the differential suite: the deviation list, the probes and the
//! scripted sessions that leave rows for the results matrix. `ssh_socket.rs` and
//! `security_doc.rs` both run them.

use sereno_gate::SocketKind;

use super::TestHome;
use super::differential::{
    Case, Class, Deviation, Differential, Fixture, SSH_AGENT_FAILURE, SSH_IDENTITIES_ANSWER,
    SSH_REQUEST_IDENTITIES, SshReply, SshRequest, SshWire, Verdict,
};

pub const SSH: &[SocketKind] = &[SocketKind::Ssh];

/// The message type of the sign request.
pub const SIGN_REQUEST: u8 = 13;

/// `SSH_AGENT_SIGN_RESPONSE`.
pub const SSH_SIGN_RESPONSE: u8 = 14;

/// The refusal the Gate gives: the one-byte `SSH_AGENT_FAILURE`.
pub const FAILURE: &str = "failure";

/// The message type in the id of a case, `ssh type N` or `ssh type N with a body`.
pub fn type_of(case: &str) -> Option<u8> {
    case.strip_prefix("ssh type ")?
        .split(' ')
        .next()?
        .parse()
        .ok()
}

pub fn changes_agent_state(case: &str) -> bool {
    // Add identity (17, 25), remove (18, 19), lock and unlock (22, 23), extensions (27).
    type_of(case).is_some_and(|kind| matches!(kind, 17 | 18 | 19 | 22 | 23 | 25 | 27))
}

pub fn lists_with_a_body(case: &str) -> bool {
    case == "ssh type 11 with a body"
}

/// The id of the sign request for a key that is in the key store but not an ssh key.
pub const UNLISTED_SIGN: &str = "ssh type 13 sign with a key that is not an ssh key";

pub fn signs_with_an_unlisted_key(case: &str) -> bool {
    case == UNLISTED_SIGN
}

/// The deviation list of the spec, the rows that apply to the ssh Socket, each with the probes
/// that show the Gate's refusal. Rows the harness found are marked.
pub const DEVIATIONS: &[Deviation] = &[
    Deviation {
        name: "ssh types 17, 18, 19, 22, 23, 25, 27",
        sockets: SSH,
        applies: changes_agent_state,
        gate_code: FAILURE,
        why: "They change agent state or its environment, or report success they did not earn.",
    },
    Deviation {
        name: "ssh sign with a key not listed as an ssh key",
        sockets: SSH,
        applies: signs_with_an_unlisted_key,
        gate_code: FAILURE,
        why: "Closes cross-protocol signing: the agent signs with any key in its store.",
    },
    // Found by the harness: not in the spec's list yet.
    Deviation {
        name: "request identities with bytes after the type",
        sockets: SSH,
        applies: lists_with_a_body,
        gate_code: FAILURE,
        why: "The agent ignores the bytes; the Gate forwards only the text it understood.",
    },
];

pub fn type_case(kind: u8, with_body: bool) -> (String, SshRequest) {
    if with_body {
        (
            format!("ssh type {kind} with a body"),
            SshRequest::with_body(kind, &[0, 0, 0, 0]),
        )
    } else {
        (format!("ssh type {kind}"), SshRequest::of_type(kind))
    }
}

/// An ssh-agent string: a length and the bytes.
pub fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// A sign request: the key's blob, the data and the flags.
pub fn sign_request(blob: &[u8], data: &[u8], flags: u32) -> SshRequest {
    let mut body = string(blob);
    body.extend(string(data));
    body.extend(flags.to_be_bytes());
    SshRequest::with_body(SIGN_REQUEST, &body)
}

/// A frame of a type that is not the sign request, with `size` bytes in the message.
pub fn big_frame(kind: u8, size: usize) -> SshRequest {
    SshRequest::with_body(kind, &vec![b'a'; size])
}

/// The probes that are not one message type: malformed frames, oversize frames, the extensions.
pub fn framing_probes() -> Vec<(String, SshRequest)> {
    let mut env_extension = vec![27];
    env_extension.extend(string(b"ssh-env@gnupg.org"));
    let mut env_with_value = env_extension.clone();
    env_with_value.extend(string(b"FOO=bar"));
    vec![
        ("ssh empty frame".to_owned(), SshRequest::Frame(vec![])),
        (
            "ssh type 11 with a body".to_owned(),
            SshRequest::with_body(SSH_REQUEST_IDENTITIES, b"xyz"),
        ),
        ("ssh frame of 65503 bytes".to_owned(), big_frame(99, 65502)),
        ("ssh frame of 65504 bytes".to_owned(), big_frame(99, 65503)),
        (
            "ssh oversize frame of type 99".to_owned(),
            big_frame(99, 70_000),
        ),
        (
            "ssh oversize frame of type 11".to_owned(),
            big_frame(SSH_REQUEST_IDENTITIES, 70_000),
        ),
        (
            "ssh oversize frame of type 17".to_owned(),
            big_frame(17, 300_000),
        ),
        (
            "ssh length of 4 GiB, then the end of the stream".to_owned(),
            SshRequest::Cut(vec![0xff, 0xff, 0xff, 0xff, SSH_REQUEST_IDENTITIES]),
        ),
        (
            "ssh truncated frame".to_owned(),
            SshRequest::Cut(vec![0, 0, 0, 10, SSH_REQUEST_IDENTITIES]),
        ),
        (
            "ssh truncated length".to_owned(),
            SshRequest::Cut(vec![0, 0]),
        ),
        (
            "ssh type 27 ssh-env@gnupg.org".to_owned(),
            SshRequest::Frame(env_extension),
        ),
        (
            "ssh type 27 ssh-env@gnupg.org with a value".to_owned(),
            SshRequest::Frame(env_with_value),
        ),
    ]
}

/// The requests that act on a key the agent lists, built from its blob.
pub fn key_probes(blob: &[u8]) -> Vec<(String, SshRequest)> {
    let mut remove = vec![18];
    remove.extend(string(blob));
    vec![(
        "ssh type 18 with a listed key".to_owned(),
        SshRequest::Frame(remove),
    )]
}

/// Every probe of the suite: each message type 0 to 255 except the sign request, bare and with a
/// body, the framing probes, and the requests that name a key the agent lists (`blob`).
pub fn probes(blob: &[u8]) -> Vec<(String, SshRequest)> {
    let mut out = Vec::new();
    for kind in (0..=255u8).filter(|kind| *kind != SIGN_REQUEST) {
        out.push(type_case(kind, false));
        out.push(type_case(kind, true));
    }
    out.extend(framing_probes());
    out.extend(key_probes(blob));
    out
}

/// The `(blob, comment)` of each key in an identities answer.
pub fn identities(reply: &SshReply) -> Vec<(Vec<u8>, Vec<u8>)> {
    let SshReply::Frame(payload) = reply else {
        panic!("no answer: {reply:?}");
    };
    assert_eq!(payload.first(), Some(&SSH_IDENTITIES_ANSWER), "{reply:?}");
    let mut rest = &payload[1..];
    let mut take = |len: usize| {
        let (head, tail) = rest.split_at(len);
        rest = tail;
        head.to_vec()
    };
    let number = |bytes: Vec<u8>| u32::from_be_bytes(bytes.try_into().unwrap()) as usize;
    let count = number(take(4));
    (0..count)
        .map(|_| {
            let blob_len = number(take(4));
            let blob = take(blob_len);
            let comment_len = number(take(4));
            (blob, take(comment_len))
        })
        .collect()
}

/// The blob of the one key the agent lists as an ssh key.
pub fn listed_blob(differential: &Differential<'_, SshWire>) -> Vec<u8> {
    let reply = differential.on_gate(&Case::new(
        "list",
        vec![SshRequest::of_type(SSH_REQUEST_IDENTITIES)],
    ));
    let keys = identities(&reply);
    assert_eq!(keys.len(), 1, "{reply:?}");
    keys[0].0.clone()
}

pub fn start(test: &str) -> Option<(Fixture, Differential<'static, SshWire>)> {
    let fixture = Fixture::start(test, SSH)?;
    let differential = fixture.differential::<SshWire>(SocketKind::Ssh, DEVIATIONS);
    Some((fixture, differential))
}

/// The id of the sign request for a key the agent lists as an ssh key.
const LISTED_SIGN: &str = "ssh type 13 sign with a listed key";

/// Every message type 0 to 255 and every malformed frame is no more permissive than the agent,
/// and only listing is forwarded.
pub fn every_message_type_and_malformed_frame(test: &str) {
    let Some((_fixture, differential)) = start(test) else {
        return;
    };
    let mut failures = Vec::new();
    for (id, request) in probes(&listed_blob(&differential)) {
        let case = Case::new(id.clone(), vec![request]);
        match differential.run(&case) {
            Err(failure) => failures.push(format!("{id}: {failure}")),
            Ok(outcome) => {
                // Only listing is forwarded: every other probe is refused by the Gate, one way
                // or the other.
                let listing = id == "ssh type 11";
                if listing != (outcome.gate == Class::Allowed) {
                    failures.push(format!(
                        "{id}: the Gate answered {} (reference {})",
                        outcome.row.gate, outcome.row.reference
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Listing gets the agent's own answer.
pub fn listing_gets_the_agents_own_answer(test: &str) {
    let Some((_fixture, differential)) = start(test) else {
        return;
    };
    let case = Case::new(
        "ssh type 11",
        vec![SshRequest::of_type(SSH_REQUEST_IDENTITIES)],
    );
    let outcome = differential.run(&case).unwrap();
    assert_eq!(outcome.row.verdict, Verdict::Same);
    let reply = differential.on_gate(&case);
    assert_eq!(reply.kind(), Some(SSH_IDENTITIES_ANSWER));
    // One key: the signing key. The encryption subkey is no ssh key.
    assert_eq!(outcome.row.gate, "IDENTITIES_ANSWER (1 keys)");
}

/// A sign request for a listed key gets the agent's own signature.
pub fn a_listed_key_gets_the_agents_own_signature(test: &str) {
    let Some((_fixture, differential)) = start(test) else {
        return;
    };
    let blob = listed_blob(&differential);
    let case = Case::new(LISTED_SIGN, vec![sign_request(&blob, b"data to sign", 0)]);
    let outcome = differential.run(&case).unwrap();
    // Ed25519 signs deterministically: the Gate's answer is the agent's, byte for byte.
    assert_eq!(outcome.row.verdict, Verdict::Same);
    assert_eq!(
        differential.on_gate(&case).kind(),
        Some(SSH_SIGN_RESPONSE),
        "{outcome:?}",
        outcome = outcome.row
    );
}

/// The RSA flags `0x02` and `0x04` pass through, and every other bit is the agent's refusal.
pub fn the_rsa_sign_flags(test: &str) {
    let Some((_fixture, differential)) =
        Fixture::start_in(test, SSH, TestHome::with_rsa_signing_key()).map(|fixture| {
            let differential = fixture.differential::<SshWire>(SocketKind::Ssh, DEVIATIONS);
            (fixture, differential)
        })
    else {
        return;
    };
    let blob = listed_blob(&differential);
    // The algorithm the signature names: the Gate did not change what the client asked for.
    let algorithm = |reply: &SshReply| {
        let SshReply::Frame(payload) = reply else {
            panic!("no answer: {reply:?}");
        };
        // The type, the length of the signature, then the length of the algorithm name.
        let name_len = u32::from_be_bytes(payload[5..9].try_into().unwrap()) as usize;
        String::from_utf8(payload[9..9 + name_len].to_vec()).unwrap()
    };
    for (flags, name) in [
        (0, "ssh-rsa"),
        (0x02, "rsa-sha2-256"),
        (0x04, "rsa-sha2-512"),
    ] {
        let case = Case::new(
            format!("ssh type 13 sign with rsa flags {flags:#04x}"),
            vec![sign_request(&blob, b"data to sign", flags)],
        );
        let outcome = differential.run(&case).unwrap();
        assert_eq!(outcome.row.verdict, Verdict::Same, "{flags:#x}");
        let reply = differential.on_gate(&case);
        assert_eq!(reply.kind(), Some(SSH_SIGN_RESPONSE), "{flags:#x}");
        assert_eq!(algorithm(&reply), name, "{flags:#x}");
    }
    // Bits the agent does not take: it refuses, and so does the Gate (by passing them on).
    for flags in [0x01, 0x03, 0x08, 0x8000_0000, u32::MAX] {
        let case = Case::new(
            format!("ssh type 13 sign with rsa flags {flags:#x}"),
            vec![sign_request(&blob, b"data to sign", flags)],
        );
        let outcome = differential.run(&case).unwrap();
        assert_eq!(
            outcome.gate,
            Class::Refused(FAILURE.to_owned()),
            "{flags:#x}"
        );
        assert_eq!(outcome.reference, outcome.gate, "{flags:#x}");
    }
}

/// The blob of a key that is not an ssh key gets the agent's signature and the Gate's failure.
pub fn the_blob_of_a_key_that_is_not_an_ssh_key(test: &str) {
    let Some((fixture, differential)) = start(test) else {
        return;
    };
    let blob = listed_blob(&differential);
    let request = || sign_request(&blob, b"crafted digest", 0);
    // Listed, the key signs on both sides.
    let listed = Case::new(LISTED_SIGN, vec![request()]);
    assert_eq!(
        differential.run(&listed).unwrap().row.verdict,
        Verdict::Same
    );
    // An OpenPGP key only: the agent signs with it, whatever the listing says, and the Gate
    // gives the client the failure and nothing else.
    fixture.unlist_for_ssh();
    let listing = differential.on_gate(&Case::new(
        "list",
        vec![SshRequest::of_type(SSH_REQUEST_IDENTITIES)],
    ));
    assert!(identities(&listing).is_empty(), "{listing:?}");
    let sign = Case::new(UNLISTED_SIGN, vec![request()]);
    let outcome = differential.run(&sign).unwrap();
    assert_eq!(outcome.reference, Class::Allowed, "the reference signs");
    assert_eq!(outcome.row.verdict, Verdict::Stricter(DEVIATIONS[1].name));
    assert_eq!(
        differential.on_gate(&sign),
        SshReply::Frame(vec![SSH_AGENT_FAILURE])
    );
}
