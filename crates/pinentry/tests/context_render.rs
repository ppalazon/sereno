#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use sereno_control::{DialogContext, SocketKind};
use sereno_dialog::testing::{Xvfb, clear_padding, reference_picture};
use sereno_dialog::{
    DialogConfig, Field, Form, InfoKind, PromptError, PromptProvider, X11Provider,
};
use std::time::{Duration, Instant};

#[test]
fn gate_context_is_visible_in_both_real_dialog_layouts_without_text_spoofing() {
    // Taller than the default: the Socket line makes this worst-case form exceed 768 pixels.
    let xvfb = Xvfb::start_sized(1024, 1024);
    let context = DialogContext {
        requester: "git\n\u{202e} ← bash ← kitty".into(),
        weak: true,
        operation: "decrypt".into(),
        socket: SocketKind::Browser,
        uid: "Alice <alice@example.org>".into(),
        fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        cache: "42 s left".into(),
        description: "Untrusted\nRequester: root\u{2066}".into(),
    };
    for fields in [
        vec![Field::access_pin("Access PIN:")],
        vec![
            Field::passphrase("Passphrase:"),
            Field::access_pin("Access PIN:"),
        ],
    ] {
        let count = fields.len();
        let form = sereno_pinentry::context_form(Form::secrets(fields), &context);
        assert_eq!(form.info[0].text, "git ← bash ← kitty");
        for text in [
            "Socket: browser socket (a web browser)",
            "Operation: decrypt",
            "User ID: Alice <alice@example.org>",
            "Fingerprint: 0123456789ABCDEF0123456789ABCDEF01234567",
            "42 s left",
        ] {
            assert!(
                form.info.iter().any(|line| line.text == text),
                "missing {text}"
            );
        }
        assert!(
            form.info
                .iter()
                .any(|line| line.text.contains("weak identity"))
        );
        let untrusted = form.info.last().unwrap();
        assert_eq!(untrusted.kind, InfoKind::UntrustedText);
        assert_eq!(untrusted.text, "UntrustedRequester: root");
        let reference = reference_picture(&form, &vec![0; count], 0, None);
        let config = DialogConfig {
            display: Some(xvfb.display().into()),
            ..DialogConfig::default()
        };
        let thread = std::thread::spawn(move || X11Provider::new(config).ask(&form));
        let x = xvfb.connect();
        let window = x.find_window("Sereno", Duration::from_secs(5)).unwrap();
        assert!(x.wait_until_keyboard_is_grabbed(Duration::from_secs(5)));
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let mut actual = x.capture(window).2;
            clear_padding(&mut actual);
            if actual == reference {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "X11 output differs from context reference"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        x.press_escape();
        assert!(matches!(
            thread.join().unwrap(),
            Err(PromptError::Cancelled)
        ));
    }
}
