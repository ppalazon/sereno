#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use sereno_dialog::{Answer, Form, PromptError, PromptProvider};
use sereno_secmem::SecretBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
const PHRASE: &[u8] = b"moonlit otter watches";
const GRIP: &str = "D1B10964EEF440C171B08245F67E9240C4DDD145";
fn context() -> sereno_control::DialogContext {
    sereno_control::DialogContext {
        requester: "git".into(),
        operation: "sign".into(),
        uid: "Alice <alice@example.org>".into(),
        fingerprint: "ABCDEF0123456789".into(),
        cache: "42 s left".into(),
        socket: sereno_control::SocketKind::OpenPgp,
        weak: false,
        description: String::new(),
    }
}
struct Sink;
impl sereno_pinentry::PendingPinSink for Sink {
    fn send(
        &mut self,
        _: &sereno_control::Keygrip,
        _: &[u8],
    ) -> Result<(), sereno_control::SendError> {
        Ok(())
    }
    fn verification_phrase(&mut self) -> std::io::Result<Option<SecretBuf>> {
        Ok(Some(SecretBuf::from_slice(PHRASE).unwrap()))
    }
}
struct Observer(usize);
impl PromptProvider for Observer {
    fn ask(&mut self, form: &Form) -> Result<Answer, PromptError> {
        assert_eq!(
            form.verification_phrase.as_ref().unwrap().as_bytes(),
            PHRASE
        );
        assert!(!format!("{form:?}").contains(std::str::from_utf8(PHRASE).unwrap()));
        self.0 += 1;
        if form.fields.is_empty() {
            Ok(Answer::Confirmed)
        } else {
            Ok(Answer::Secrets {
                secrets: vec![
                    SecretBuf::from_slice(b"pass").unwrap(),
                    SecretBuf::from_slice(b"1234").unwrap(),
                ],
                pasted: false,
            })
        }
    }
}
#[test]
fn every_pinentry_question_has_the_phrase_but_assuan_never_does() {
    let input = format!("SETKEYINFO n/{GRIP}\nGETPIN\nCONFIRM\nMESSAGE\nBYE\n");
    let mut output = Vec::new();
    sereno_pinentry::serve_with(
        input.as_bytes(),
        &mut output,
        sereno_pinentry::Prompter::new(Observer(0)).with_control(Sink),
    )
    .unwrap();
    assert!(output.windows(6).any(|s| s == b"D pass"));
    assert!(!output.windows(PHRASE.len()).any(|s| s == PHRASE));
}
#[test]
fn real_passphrase_dialog_renders_the_phrase_received_from_private_control() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    let path = std::env::temp_dir().join(format!("sereno-phrase-control-{}", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut query = [0; 41];
        std::io::Read::read_exact(&mut stream, &mut query).unwrap();
        assert_eq!(query[0], sereno_control::CONTEXT_REQUEST);
        context().write_to(&mut stream).unwrap();
        drop(stream);
        let (mut stream, _) = listener.accept().unwrap();
        let mut kind = [0];
        std::io::Read::read_exact(&mut stream, &mut kind).unwrap();
        assert_eq!(kind, [sereno_control::PHRASE_REQUEST]);
        sereno_control::write_phrase(&mut stream, Some(&SecretBuf::from_slice(PHRASE).unwrap()))
            .unwrap();
        drop(stream);
        let (mut stream, _) = listener.accept().unwrap();
        let pin = sereno_control::read_pending_pin(&mut stream).unwrap();
        assert_eq!(pin.pin.as_bytes(), b"1234");
        sereno_control::write_reply(&mut stream, sereno_control::Reply::Accepted).unwrap();
    });
    // Taller than the default: with the Socket line this form is 818 pixels high.
    let xvfb = sereno_dialog::testing::Xvfb::start_sized(1024, 1024);
    let mut child = Command::new(env!("CARGO_BIN_EXE_sereno-pinentry"))
        .env_clear()
        .env("DISPLAY", xvfb.display())
        .env(sereno_control::ENV_SOCKET, &path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut replies = String::new();
    output.read_line(&mut replies).unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "SETKEYINFO n/{GRIP}\nGETPIN").unwrap();
    output.read_line(&mut replies).unwrap();
    let x = xvfb.connect();
    let window = x.find_window("Sereno", Duration::from_secs(5)).unwrap();
    assert!(x.wait_until_keyboard_is_grabbed(Duration::from_secs(5)));
    let mut form = sereno_pinentry::context_form(
        Form::secrets(vec![
            sereno_dialog::Field::passphrase("Passphrase:"),
            sereno_dialog::Field::access_pin("Access PIN (4 digits):"),
        ]),
        &context(),
    )
    .with_info(sereno_dialog::InfoKind::Key, format!("keygrip {GRIP}"))
    .with_info(
        sereno_dialog::InfoKind::Notice,
        "Choose an Access PIN. Any other program that uses this key must enter it.",
    );
    form.verification_phrase = Some(Arc::new(SecretBuf::from_slice(PHRASE).unwrap()));
    let reference = sereno_dialog::testing::reference_picture(&form, &[0, 0], 0, None);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut pixels = x.capture(window).2;
        sereno_dialog::testing::clear_padding(&mut pixels);
        if pixels == reference {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the passphrase window shows the phrase: {} vs {} bytes, first diff row {:?}",
            pixels.len(),
            reference.len(),
            pixels
                .iter()
                .zip(&reference)
                .position(|(a, b)| a != b)
                .map(|i| i / (640 * 4))
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    x.type_text("pass");
    x.press_enter();
    x.type_text("1234");
    x.press_enter();
    output.read_line(&mut replies).unwrap();
    output.read_line(&mut replies).unwrap();
    writeln!(input, "BYE").unwrap();
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(replies.contains("D pass"));
    assert!(
        !replies
            .as_bytes()
            .windows(PHRASE.len())
            .any(|s| s == PHRASE)
    );
    server.join().unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn real_helper_renders_private_phrase_without_argv_or_environment_leakage() {
    let xvfb = sereno_dialog::testing::Xvfb::start();
    let args = [
        "--operation",
        "sign",
        "--socket",
        "openpgp",
        "--requester",
        "git",
        "--keygrip",
        GRIP,
        "--verification-phrase-stdin",
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_sereno-pin-prompt"))
        .args(args)
        .env_clear()
        .env("DISPLAY", xvfb.display())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The pipe stays open: the Gate's verdict on the PIN comes through it.
    let mut gate = child.stdin.take().unwrap();
    sereno_control::write_phrase(&mut gate, Some(&SecretBuf::from_slice(PHRASE).unwrap())).unwrap();
    let x = xvfb.connect();
    let window = x.find_window("Sereno", Duration::from_secs(5)).unwrap();
    assert!(x.wait_until_keyboard_is_grabbed(Duration::from_secs(5)));
    let mut parsed = sereno_pinentry::pin_prompt::parse_arguments(args.map(str::to_owned)).unwrap();
    parsed.verification_phrase = Some(Arc::new(SecretBuf::from_slice(PHRASE).unwrap()));
    let form = sereno_pinentry::pin_prompt::form(&parsed);
    let expected = sereno_dialog::testing::reference_picture(&form, &[0], 0, None);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut picture = x.capture(window).2;
        sereno_dialog::testing::clear_padding(&mut picture);
        if picture == expected {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "phrase is visibly rasterized"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let cmdline = std::fs::read(format!("/proc/{}/cmdline", child.id())).unwrap();
    assert!(!cmdline.windows(PHRASE.len()).any(|s| s == PHRASE));
    // Non-dumpable helpers deny environ inspection; if readable, it must contain no phrase.
    if let Ok(env) = std::fs::read(format!("/proc/{}/environ", child.id())) {
        assert!(!env.windows(PHRASE.len()).any(|s| s == PHRASE));
    }
    x.type_text("1234");
    x.press_enter();
    std::io::Write::write_all(&mut gate, b"accepted\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"1234\n");
    assert!(!output.stderr.windows(PHRASE.len()).any(|s| s == PHRASE));
}
