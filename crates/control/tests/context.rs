#![allow(clippy::unwrap_used)]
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
