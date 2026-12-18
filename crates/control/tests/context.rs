#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use sereno_control::{DialogContext, SocketKind};
#[test]
fn context_roundtrip_bounds_and_removes_spoofing_characters() {
    let context = DialogContext {
        requester: "git\n\u{202e} <- bash".into(),
        weak: true,
        operation: "sign".into(),
        socket: SocketKind::Extra,
        uid: "Alice <alice@example.org>".into(),
        fingerprint: "0123456789ABCDEF".into(),
        cache: "42 s left".into(),
        description: "hostile\r\n\u{2066}Requester: root".into(),
    };
    let mut wire = Vec::new();
    context.write_to(&mut wire).unwrap();
    let got = DialogContext::read_from(&mut wire.as_slice()).unwrap();
    assert_eq!(got.requester, "git <- bash");
    assert_eq!(got.description, "hostileRequester: root");
    assert!(got.weak);
    assert_eq!(got.socket, SocketKind::Extra);
    assert_eq!(got.uid, "Alice <alice@example.org>");
    let mut huge = context;
    huge.description = "a".repeat(10000);
    let mut wire = Vec::new();
    huge.write_to(&mut wire).unwrap();
    assert_eq!(
        DialogContext::read_from(&mut wire.as_slice())
            .unwrap()
            .description
            .len(),
        240
    );
    assert!(DialogContext::read_from(&mut &[0xff, 0xff][..]).is_err());
}

/// A context on the wire: the weak flag, then seven length-prefixed fields, as `write_to` makes
/// it. `fields[index]` is replaced by `field`.
fn wire_with_field(index: usize, field: &[u8]) -> Vec<u8> {
    let mut fields: [&[u8]; 7] = [b"git", b"sign", b"extra", b"uid", b"fpr", b"cache", b"text"];
    fields[index] = field;
    let mut wire = vec![0];
    for field in fields {
        wire.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(field);
    }
    wire
}

#[test]
fn a_field_of_960_bytes_is_read_and_one_of_961_is_refused() {
    // 240 characters of four bytes each: the longest field `write_to` can send.
    let longest = "\u{1f600}".repeat(240);
    assert_eq!(longest.len(), 960);
    // Every field but the socket name (index 2), which must name a Socket.
    for index in [0, 1, 3, 4, 5, 6] {
        let wire = wire_with_field(index, longest.as_bytes());
        let got = DialogContext::read_from(&mut wire.as_slice()).unwrap();
        let fields = [
            &got.requester,
            &got.operation,
            &got.socket.as_str().to_owned(),
            &got.uid,
            &got.fingerprint,
            &got.cache,
            &got.description,
        ];
        assert_eq!(fields[index], &longest, "field {index}");

        let wire = wire_with_field(index, "a".repeat(961).as_bytes());
        let err = DialogContext::read_from(&mut wire.as_slice()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "field {index}");
    }
}

#[test]
fn the_longest_context_the_sender_makes_is_the_longest_the_reader_takes() {
    let longest = "\u{1f600}".repeat(240);
    let context = DialogContext {
        requester: longest.clone(),
        weak: false,
        operation: longest.clone(),
        socket: SocketKind::Ssh,
        uid: longest.clone(),
        fingerprint: longest.clone(),
        cache: longest.clone(),
        description: longest,
    };
    let mut wire = Vec::new();
    context.write_to(&mut wire).unwrap();
    let got = DialogContext::read_from(&mut wire.as_slice()).unwrap();
    assert_eq!(got, context);
}
