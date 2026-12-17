//! Seam 3: the paste policy of the dialog, against a scripted clipboard owner on a headless X
//! server. Keys are real `XTest` events; the owner is a separate X client.
//!
//! What a user can see is the picture of the window, so the tests compare captures with the
//! picture the renderer makes for an exact state (`reference_picture`). That also shows that the
//! window depends on the number of pasted characters and never on their value.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use sp_dialog::testing::{X, Xvfb, clear_padding, reference_picture};
use sp_dialog::{
    Answer, DialogConfig, Field, Form, InfoKind, PromptError, PromptProvider, X11Provider,
};
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ConnectionExt, CreateWindowAux, EventMask, KeyButMask, KeyPressEvent, PropMode,
    Property, SELECTION_NOTIFY_EVENT, SelectionNotifyEvent, Window, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

const TITLE: &str = "Secure Pinentry";
const WAIT: Duration = Duration::from_secs(10);

const CONTROL_L: u32 = 0xffe3;
const SHIFT_L: u32 = 0xffe1;
const ALT_L: u32 = 0xffe9;
const KEY_V: u32 = 0x76;
const KEY_C: u32 = 0x63;
const INSERT: u32 = 0xff63;
const TAB: u32 = 0xff09;

type Outcome = Result<Answer, PromptError>;

// ---- The dialog under test --------------------------------------------------------------

struct Dialog {
    thread: JoinHandle<Outcome>,
    x: X,
    window: Window,
    form: Form,
    props_before: Vec<String>,
}

fn passphrase_form() -> Form {
    Form::secrets(vec![Field::passphrase("Passphrase:")])
        .with_info(InfoKind::UntrustedText, "Please unlock the key")
}

fn open(xvfb: &Xvfb, form: Form) -> Dialog {
    let config = DialogConfig {
        display: Some(xvfb.display().to_owned()),
        grab_attempts: 5,
        grab_retry_interval: Duration::from_millis(40),
        ..DialogConfig::default()
    };
    let asked = form.clone();
    let thread = std::thread::spawn(move || X11Provider::new(config).ask(&asked));
    let x = xvfb.connect();
    let window = x.find_window(TITLE, WAIT).expect("the dialog window");
    assert!(
        x.wait_until_keyboard_is_grabbed(WAIT),
        "the dialog never grabbed the keyboard"
    );
    let props_before = x.property_names(window);
    let dialog = Dialog {
        thread,
        x,
        window,
        form,
        props_before,
    };
    // The first picture is on screen before any key is sent.
    dialog.wait_picture(&[0, 0][..dialog.form.fields.len()], 0, None);
    dialog
}

impl Dialog {
    fn picture(&self) -> Vec<u8> {
        let mut bytes = self.x.capture(self.window).2;
        clear_padding(&mut bytes);
        bytes
    }

    /// Waits until the window shows exactly this state.
    fn wait_picture(&self, lengths: &[usize], focus: usize, note: Option<&str>) {
        let expected = reference_picture(&self.form, lengths, focus, note);
        let deadline = Instant::now() + WAIT;
        while self.picture() != expected {
            assert!(
                Instant::now() < deadline,
                "the window never showed lengths {lengths:?}, focus {focus}, note {note:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Asserts that the window keeps showing this state for a while.
    fn stays_at(&self, lengths: &[usize], focus: usize, note: Option<&str>) {
        let expected = reference_picture(&self.form, lengths, focus, note);
        let until = Instant::now() + Duration::from_millis(400);
        while Instant::now() < until {
            assert!(
                self.picture() == expected,
                "the window changed: expected lengths {lengths:?}, note {note:?}"
            );
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    /// Waits until the transfer property is gone from the dialog window again.
    fn wait_property_deleted(&self) {
        let deadline = Instant::now() + WAIT;
        loop {
            let now = self.x.property_names(self.window);
            if now == self.props_before {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "a property stayed on the dialog window: {now:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn ctrl_v(&self) {
        self.x.press_chord(&[CONTROL_L], KEY_V);
    }

    fn shift_insert(&self) {
        self.x.press_chord(&[SHIFT_L], INSERT);
    }

    fn submit(self) -> Vec<String> {
        self.x.press_enter();
        secrets(self.thread.join().unwrap())
    }

    fn submit_pasted(self) -> bool {
        self.x.press_enter();
        answer(self.thread.join().unwrap()).1
    }

    /// Enter on every field but the last moves on; the last one submits.
    fn submit_all(self) -> Vec<String> {
        for _ in 1..self.form.fields.len() {
            self.x.press_enter();
        }
        self.submit()
    }
}

fn secrets(outcome: Outcome) -> Vec<String> {
    answer(outcome).0
}

/// The secrets and whether the answer says text was pasted.
fn answer(outcome: Outcome) -> (Vec<String>, bool) {
    match outcome.expect("an answer") {
        Answer::Secrets { secrets, pasted } => (
            secrets
                .iter()
                .map(|v| String::from_utf8(v.as_bytes().to_vec()).unwrap())
                .collect(),
            pasted,
        ),
        Answer::Confirmed => panic!("expected secrets"),
    }
}

// ---- The clipboard owner ----------------------------------------------------------------

#[derive(Clone)]
enum Serve {
    /// Answer with the property set to `None`: the owner cannot convert to this target.
    Refuse,
    Data {
        type_name: &'static str,
        format: u8,
        bytes: Vec<u8>,
    },
    /// Announce an incremental transfer and then keep serving chunks as the property is deleted.
    Incr,
}

fn utf8(text: &str) -> Serve {
    Serve::Data {
        type_name: "UTF8_STRING",
        format: 8,
        bytes: text.as_bytes().to_vec(),
    }
}

#[derive(Clone)]
struct Spec {
    utf8: Serve,
    string: Serve,
    /// How long the owner waits before it answers.
    delay: Duration,
    /// Own `CLIPBOARD` (the usual) or only `PRIMARY`.
    clipboard: bool,
    /// Text on `PRIMARY` (the selected text). It must never be asked for.
    primary: Option<&'static str>,
}

impl Spec {
    fn text(text: &str) -> Self {
        Self {
            utf8: utf8(text),
            string: Serve::Refuse,
            delay: Duration::ZERO,
            clipboard: true,
            primary: Some("SELECTED-TEXT"),
        }
    }

    fn utf8_bytes(bytes: &[u8]) -> Self {
        Self {
            utf8: Serve::Data {
                type_name: "UTF8_STRING",
                format: 8,
                bytes: bytes.to_vec(),
            },
            ..Self::text("")
        }
    }

    fn with(utf8: Serve, string: Serve) -> Self {
        Self {
            utf8,
            string,
            ..Self::text("")
        }
    }
}

struct Owner {
    /// `(selection, target)` of every request the owner received.
    requests: Arc<Mutex<Vec<(String, String)>>>,
    /// Requests answered completely.
    served: Arc<AtomicUsize>,
    /// Chunks sent after an `INCR` announcement.
    chunks: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Owner {
    fn start(xvfb: &Xvfb, spec: Spec) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let served = Arc::new(AtomicUsize::new(0));
        let chunks = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel();
        let display = xvfb.display().to_owned();
        let shared = (
            requests.clone(),
            served.clone(),
            chunks.clone(),
            stop.clone(),
        );
        let thread = std::thread::spawn(move || {
            let (requests, served, chunks, stop) = shared;
            owner_main(
                &display, &spec, &requests, &served, &chunks, &stop, &ready_tx,
            );
        });
        ready_rx.recv_timeout(WAIT).expect("the owner is ready");
        Self {
            requests,
            served,
            chunks,
            stop,
            thread: Some(thread),
        }
    }

    fn requests(&self) -> Vec<(String, String)> {
        self.requests.lock().unwrap().clone()
    }

    fn served(&self) -> usize {
        self.served.load(Ordering::SeqCst)
    }

    fn wait_served(&self, count: usize) {
        let deadline = Instant::now() + WAIT;
        while self.served() < count {
            assert!(Instant::now() < deadline, "the owner never answered");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn atom(conn: &RustConnection, name: &str) -> Atom {
    conn.intern_atom(false, name.as_bytes())
        .unwrap()
        .reply()
        .unwrap()
        .atom
}

fn atom_name(conn: &RustConnection, atom: Atom) -> String {
    let reply = conn.get_atom_name(atom).unwrap().reply().unwrap();
    String::from_utf8(reply.name).unwrap()
}

#[allow(clippy::too_many_lines)]
fn owner_main(
    display: &str,
    spec: &Spec,
    requests: &Mutex<Vec<(String, String)>>,
    served: &AtomicUsize,
    chunks: &AtomicUsize,
    stop: &AtomicBool,
    ready: &mpsc::Sender<()>,
) {
    let (conn, screen) = RustConnection::connect(Some(display)).unwrap();
    let root = conn.setup().roots[screen].root;
    let window = conn.generate_id().unwrap();
    conn.create_window(
        0,
        window,
        root,
        0,
        0,
        1,
        1,
        0,
        WindowClass::INPUT_ONLY,
        0,
        &CreateWindowAux::new(),
    )
    .unwrap();
    let clipboard = atom(&conn, "CLIPBOARD");
    let utf8_atom = atom(&conn, "UTF8_STRING");
    let incr = atom(&conn, "INCR");
    if spec.clipboard {
        conn.set_selection_owner(window, clipboard, x11rb::CURRENT_TIME)
            .unwrap();
    }
    if spec.primary.is_some() {
        conn.set_selection_owner(window, AtomEnum::PRIMARY.into(), x11rb::CURRENT_TIME)
            .unwrap();
    }
    conn.flush().unwrap();
    conn.get_input_focus().unwrap().reply().unwrap();
    ready.send(()).unwrap();

    // Incremental transfers in progress: (requestor, property, chunks still to send).
    let mut transfers: Vec<(Window, Atom, u8)> = Vec::new();
    while !stop.load(Ordering::SeqCst) {
        let Some(event) = conn.poll_for_event().unwrap() else {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        };
        match event {
            Event::SelectionRequest(e) => {
                let selection = atom_name(&conn, e.selection);
                let target = atom_name(&conn, e.target);
                requests.lock().unwrap().push((selection, target.clone()));
                std::thread::sleep(spec.delay);
                let serve = if e.selection == clipboard {
                    match target.as_str() {
                        "UTF8_STRING" => spec.utf8.clone(),
                        "STRING" => spec.string.clone(),
                        _ => Serve::Refuse,
                    }
                } else if let Some(text) = spec.primary {
                    // What a click on the middle button would paste.
                    utf8(text)
                } else {
                    Serve::Refuse
                };
                let mut answered = e.property;
                match serve {
                    Serve::Refuse => answered = x11rb::NONE,
                    Serve::Data {
                        type_name,
                        format,
                        bytes,
                    } => {
                        let type_ = atom(&conn, type_name);
                        let items = u32::try_from(bytes.len()).unwrap() / u32::from(format / 8);
                        conn.change_property(
                            PropMode::REPLACE,
                            e.requestor,
                            e.property,
                            type_,
                            format,
                            items,
                            &bytes,
                        )
                        .unwrap();
                    }
                    Serve::Incr => {
                        conn.change_window_attributes(
                            e.requestor,
                            &x11rb::protocol::xproto::ChangeWindowAttributesAux::new()
                                .event_mask(EventMask::PROPERTY_CHANGE),
                        )
                        .unwrap();
                        conn.change_property32(
                            PropMode::REPLACE,
                            e.requestor,
                            e.property,
                            incr,
                            &[4096],
                        )
                        .unwrap();
                        transfers.push((e.requestor, e.property, 2));
                    }
                }
                conn.send_event(
                    false,
                    e.requestor,
                    EventMask::NO_EVENT,
                    SelectionNotifyEvent {
                        response_type: SELECTION_NOTIFY_EVENT,
                        sequence: 0,
                        time: e.time,
                        requestor: e.requestor,
                        selection: e.selection,
                        target: e.target,
                        property: answered,
                    },
                )
                .unwrap();
                conn.flush().unwrap();
                served.fetch_add(1, Ordering::SeqCst);
            }
            Event::PropertyNotify(e) if e.state == Property::DELETE => {
                if let Some(entry) = transfers
                    .iter_mut()
                    .find(|(window, property, _)| *window == e.window && *property == e.atom)
                {
                    let data: &[u8] = if entry.2 == 2 { b"INCR-CHUNK" } else { b"" };
                    if entry.2 > 0 {
                        conn.change_property8(PropMode::REPLACE, e.window, e.atom, utf8_atom, data)
                            .unwrap();
                        conn.flush().unwrap();
                        chunks.fetch_add(1, Ordering::SeqCst);
                        entry.2 -= 1;
                    }
                }
            }
            _ => {}
        }
    }
}

// ---- Accepted pastes ----------------------------------------------------------------------

#[test]
fn ctrl_v_pastes_text_and_the_window_shows_only_the_count() {
    let xvfb = Xvfb::start();
    let owner = Owner::start(&xvfb, Spec::text("pässwörd €"));
    let dialog = open(&xvfb, passphrase_form());
    dialog.x.type_text("ab");
    dialog.ctrl_v();
    // 10 characters, 13 bytes; the window shows a count of characters, not the text.
    dialog.wait_picture(&[12], 0, Some("Pasted 10 characters"));
    dialog.wait_property_deleted();
    assert_eq!(
        owner.requests(),
        [("CLIPBOARD".to_owned(), "UTF8_STRING".to_owned())]
    );
    // Typing goes on after the paste, and Backspace removes whole pasted characters.
    dialog.x.type_text("x");
    dialog.wait_picture(&[13], 0, None);
    dialog.x.press_keysym(0xff08);
    dialog.x.press_keysym(0xff08);
    dialog.wait_picture(&[11], 0, None);
    assert_eq!(dialog.submit(), ["abpässwörd "]);
}

#[test]
fn two_pastes_with_the_same_length_look_the_same() {
    let xvfb = Xvfb::start();
    let picture = |text: &str| {
        let _owner = Owner::start(&xvfb, Spec::text(text));
        let dialog = open(&xvfb, passphrase_form());
        dialog.ctrl_v();
        dialog.wait_picture(&[9], 0, Some("Pasted 9 characters"));
        let picture = dialog.picture();
        dialog.x.press_escape();
        assert!(matches!(
            dialog.thread.join().unwrap(),
            Err(PromptError::Cancelled)
        ));
        picture
    };
    assert_eq!(picture("S3cr3t!Pw"), picture("zzzzzzzzz"));
}

#[test]
fn shift_insert_pastes_too() {
    let xvfb = Xvfb::start();
    let owner = Owner::start(&xvfb, Spec::text("from clipboard"));
    let dialog = open(&xvfb, passphrase_form());
    dialog.shift_insert();
    dialog.wait_picture(&[14], 0, Some("Pasted 14 characters"));
    dialog.wait_property_deleted();
    assert_eq!(owner.requests().len(), 1);
    assert_eq!(dialog.submit(), ["from clipboard"]);
}

#[test]
fn one_character_and_exactly_the_cap_are_accepted() {
    let xvfb = Xvfb::start();
    let _owner = Owner::start(&xvfb, Spec::text("x"));
    let dialog = open(&xvfb, passphrase_form());
    dialog.ctrl_v();
    dialog.wait_picture(&[1], 0, Some("Pasted 1 character"));
    assert_eq!(dialog.submit(), ["x"]);

    let at_cap = "k".repeat(256);
    let _owner = Owner::start(&xvfb, Spec::text(&at_cap));
    let dialog = open(&xvfb, passphrase_form());
    dialog.ctrl_v();
    dialog.wait_picture(&[256], 0, Some("Pasted 256 characters"));
    assert_eq!(dialog.submit(), [at_cap]);
}

#[test]
fn a_string_only_owner_is_served_through_the_latin1_fallback() {
    let xvfb = Xvfb::start();
    let owner = Owner::start(
        &xvfb,
        Spec::with(
            Serve::Refuse,
            Serve::Data {
                type_name: "STRING",
                format: 8,
                bytes: vec![b'p', 0xe4, b's', b's'],
            },
        ),
    );
    let dialog = open(&xvfb, passphrase_form());
    dialog.ctrl_v();
    dialog.wait_picture(&[4], 0, Some("Pasted 4 characters"));
    dialog.wait_property_deleted();
    assert_eq!(
        owner.requests(),
        [
            ("CLIPBOARD".to_owned(), "UTF8_STRING".to_owned()),
            ("CLIPBOARD".to_owned(), "STRING".to_owned())
        ]
    );
    assert_eq!(dialog.submit(), ["päss"]);
}

#[test]
fn the_answer_says_whether_text_was_pasted() {
    let xvfb = Xvfb::start();
    // Typing only.
    let dialog = open(&xvfb, passphrase_form());
    dialog.x.type_text("typed");
    dialog.wait_picture(&[5], 0, None);
    assert!(!dialog.submit_pasted());
    // An accepted paste, even when typing follows it.
    let _owner = Owner::start(&xvfb, Spec::text("from clipboard"));
    let dialog = open(&xvfb, passphrase_form());
    dialog.ctrl_v();
    dialog.wait_picture(&[14], 0, Some("Pasted 14 characters"));
    dialog.x.type_text("!");
    dialog.wait_picture(&[15], 0, None);
    assert!(dialog.submit_pasted());
    // A refused paste puts nothing in the field, so nothing was pasted.
    let _owner = Owner::start(&xvfb, Spec::text("bad\u{7}text"));
    let dialog = open(&xvfb, passphrase_form());
    dialog.ctrl_v();
    dialog.wait_picture(
        &[0],
        0,
        Some("Paste refused: the text has control characters"),
    );
    dialog.x.type_text("k");
    dialog.wait_picture(&[1], 0, None);
    assert!(!dialog.submit_pasted());
}

// ---- Refused pastes -----------------------------------------------------------------------

struct Refused {
    name: &'static str,
    spec: Spec,
    notice: &'static str,
}

#[allow(clippy::too_many_lines)]
fn refused_cases() -> Vec<Refused> {
    let case = |name, spec, notice| Refused { name, spec, notice };
    let no_text = "Nothing to paste: the clipboard has no text";
    let not_plain = "Paste refused: the clipboard data is not plain text";
    let control = "Paste refused: the text has control characters";
    vec![
        case(
            "a type that is no text",
            Spec::with(
                Serve::Data {
                    type_name: "text/html",
                    format: 8,
                    bytes: b"<b>x</b>".to_vec(),
                },
                Serve::Refuse,
            ),
            not_plain,
        ),
        case(
            "an ATOM list",
            Spec::with(
                Serve::Data {
                    type_name: "ATOM",
                    format: 32,
                    bytes: vec![1, 0, 0, 0],
                },
                Serve::Refuse,
            ),
            not_plain,
        ),
        case(
            "32-bit data typed as text",
            Spec::with(
                Serve::Data {
                    type_name: "UTF8_STRING",
                    format: 32,
                    bytes: b"abcd".to_vec(),
                },
                Serve::Refuse,
            ),
            not_plain,
        ),
        case(
            "STRING data for a UTF8_STRING request",
            Spec::with(
                Serve::Data {
                    type_name: "STRING",
                    format: 8,
                    bytes: b"abcd".to_vec(),
                },
                Serve::Refuse,
            ),
            not_plain,
        ),
        case(
            "invalid UTF-8",
            Spec::utf8_bytes(&[b'a', 0xff, 0xfe]),
            not_plain,
        ),
        case(
            "an owner with no text at all",
            Spec::with(Serve::Refuse, Serve::Refuse),
            no_text,
        ),
        case(
            "an incremental transfer",
            Spec::with(Serve::Incr, Serve::Refuse),
            "Paste refused: the clipboard data is too large",
        ),
        case(
            "257 bytes",
            Spec::text(&"a".repeat(257)),
            "Paste refused: more than 256 bytes",
        ),
        case(
            "a long text, not cut",
            Spec::text(&"b".repeat(5000)),
            "Paste refused: more than 256 bytes",
        ),
        case("a line feed", Spec::text("pass\nword"), control),
        case("a trailing newline", Spec::text("password\n"), control),
        case("a carriage return", Spec::text("pass\rword"), control),
        case("a tab", Spec::text("pass\tword"), control),
        case("a NUL", Spec::utf8_bytes(b"pass\0word"), control),
        case("an escape sequence", Spec::text("\u{1b}[2Jx"), control),
        case("a C1 control", Spec::text("a\u{85}b"), control),
        case("a line separator", Spec::text("a\u{2028}b"), control),
        case(
            "an empty text",
            Spec::text(""),
            "Nothing to paste: the clipboard text is empty",
        ),
        case(
            "a STRING fallback with a control",
            Spec::with(
                Serve::Refuse,
                Serve::Data {
                    type_name: "STRING",
                    format: 8,
                    bytes: b"a\nb".to_vec(),
                },
            ),
            control,
        ),
    ]
}

#[test]
fn every_refused_paste_shows_a_notice_and_changes_nothing() {
    let xvfb = Xvfb::start();
    for case in refused_cases() {
        let owner = Owner::start(&xvfb, case.spec.clone());
        let dialog = open(&xvfb, passphrase_form());
        dialog.x.type_text("k");
        dialog.wait_picture(&[1], 0, None);
        dialog.ctrl_v();
        dialog.wait_picture(&[1], 0, Some(case.notice));
        dialog.wait_property_deleted();
        assert!(
            owner.requests().iter().all(|(s, _)| s == "CLIPBOARD"),
            "{}: only CLIPBOARD may be asked",
            case.name
        );
        // The notice goes with the next key, and the field holds only what was typed.
        dialog.x.type_text("m");
        dialog.wait_picture(&[2], 0, None);
        assert_eq!(dialog.submit(), ["km"], "{}", case.name);
    }
}

#[test]
fn an_incremental_transfer_is_cut_off_and_leaves_no_data_behind() {
    let xvfb = Xvfb::start();
    let owner = Owner::start(&xvfb, Spec::with(Serve::Incr, Serve::Refuse));
    let dialog = open(&xvfb, passphrase_form());
    dialog.ctrl_v();
    dialog.wait_picture(
        &[0],
        0,
        Some("Paste refused: the clipboard data is too large"),
    );
    // The owner sends its chunks as the property is deleted; they are deleted unread.
    let deadline = Instant::now() + WAIT;
    while owner.chunks.load(Ordering::SeqCst) < 2 {
        assert!(Instant::now() < deadline, "the owner never finished");
        std::thread::sleep(Duration::from_millis(10));
    }
    dialog.wait_property_deleted();
    dialog.stays_at(
        &[0],
        0,
        Some("Paste refused: the clipboard data is too large"),
    );
    assert_eq!(dialog.submit(), [""]);
}

// ---- Owners that do not answer ------------------------------------------------------------

#[test]
fn no_clipboard_owner_is_refused_at_once() {
    let xvfb = Xvfb::start();
    let dialog = open(&xvfb, passphrase_form());
    let started = Instant::now();
    dialog.ctrl_v();
    dialog.wait_picture(&[0], 0, Some("Nothing to paste: the clipboard has no text"));
    assert!(started.elapsed() < Duration::from_millis(900));
    dialog.wait_property_deleted();
    assert_eq!(dialog.submit(), [""]);
}

#[test]
fn a_slow_owner_gets_about_one_second_and_its_late_answer_is_discarded() {
    let xvfb = Xvfb::start();
    let mut spec = Spec::text("too late");
    spec.delay = Duration::from_millis(1800);
    let owner = Owner::start(&xvfb, spec);
    let dialog = open(&xvfb, passphrase_form());
    let started = Instant::now();
    dialog.ctrl_v();
    dialog.wait_picture(
        &[0],
        0,
        Some("Paste refused: the clipboard owner did not answer"),
    );
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_millis(1700),
        "waited {waited:?}"
    );
    // The owner answers after the dialog gave up: nothing is pasted, nothing stays behind.
    owner.wait_served(1);
    dialog.wait_property_deleted();
    dialog.stays_at(
        &[0],
        0,
        Some("Paste refused: the clipboard owner did not answer"),
    );
    assert_eq!(dialog.submit(), [""]);
}

#[test]
fn a_dialog_waiting_for_the_owner_does_not_take_typing_into_the_wrong_place() {
    let xvfb = Xvfb::start();
    let mut spec = Spec::text("pasted");
    spec.delay = Duration::from_millis(500);
    let _owner = Owner::start(&xvfb, spec);
    let dialog = open(&xvfb, passphrase_form());
    dialog.ctrl_v();
    dialog.x.type_text("zz");
    dialog.wait_picture(&[6], 0, Some("Pasted 6 characters"));
    assert_eq!(dialog.submit(), ["pasted"]);
}

// ---- What does not paste ------------------------------------------------------------------

#[test]
fn middle_click_and_selected_text_never_paste() {
    let xvfb = Xvfb::start();
    // `PRIMARY` has text; `CLIPBOARD` has an owner too.
    let owner = Owner::start(&xvfb, Spec::text("clipboard text"));
    let dialog = open(&xvfb, passphrase_form());
    dialog.x.click(2);
    dialog.x.click(1);
    dialog.stays_at(&[0], 0, None);
    assert!(owner.requests().is_empty(), "{:?}", owner.requests());
    assert_eq!(dialog.submit(), [""]);
}

#[test]
fn only_the_clipboard_is_asked_never_primary() {
    let xvfb = Xvfb::start();
    let mut spec = Spec::text("unused");
    spec.clipboard = false;
    let owner = Owner::start(&xvfb, spec);
    let dialog = open(&xvfb, passphrase_form());
    dialog.ctrl_v();
    dialog.wait_picture(&[0], 0, Some("Nothing to paste: the clipboard has no text"));
    assert!(owner.requests().is_empty(), "{:?}", owner.requests());
    assert_eq!(dialog.submit(), [""]);
}

#[test]
fn other_keys_do_not_paste() {
    let xvfb = Xvfb::start();
    let owner = Owner::start(&xvfb, Spec::text("clipboard text"));
    let dialog = open(&xvfb, passphrase_form());
    dialog.x.press_chord(&[CONTROL_L, SHIFT_L], KEY_V);
    dialog.x.press_chord(&[CONTROL_L], KEY_C);
    dialog.x.press_chord(&[ALT_L], KEY_V);
    dialog.x.press_chord(&[CONTROL_L], INSERT);
    dialog.x.press_chord(&[CONTROL_L, SHIFT_L], INSERT);
    dialog.x.press_chord(&[ALT_L, SHIFT_L], INSERT);
    dialog.x.press_keysym(INSERT);
    dialog.x.press_keysym(KEY_V); // a plain `v` types a `v`
    dialog.wait_picture(&[1], 0, None);
    dialog.stays_at(&[1], 0, None);
    assert!(owner.requests().is_empty(), "{:?}", owner.requests());
    assert_eq!(dialog.submit(), ["v"]);
}

#[test]
fn a_paste_key_sent_with_send_event_is_ignored() {
    let xvfb = Xvfb::start();
    let owner = Owner::start(&xvfb, Spec::text("clipboard text"));
    let dialog = open(&xvfb, passphrase_form());
    // The keycode of `v`, from the server's own mapping.
    let setup = dialog.x.conn.setup();
    let (min, max) = (setup.min_keycode, setup.max_keycode);
    let map = dialog
        .x
        .conn
        .get_keyboard_mapping(min, max - min + 1)
        .unwrap()
        .reply()
        .unwrap();
    let per = usize::from(map.keysyms_per_keycode);
    let row = map
        .keysyms
        .chunks(per)
        .position(|row| row.first() == Some(&KEY_V))
        .unwrap();
    let event = KeyPressEvent {
        response_type: 2,
        detail: min + u8::try_from(row).unwrap(),
        sequence: 0,
        time: 0,
        root: dialog.x.root,
        event: dialog.window,
        child: 0,
        root_x: 0,
        root_y: 0,
        event_x: 0,
        event_y: 0,
        state: KeyButMask::CONTROL,
        same_screen: true,
    };
    dialog
        .x
        .conn
        .send_event(false, dialog.window, EventMask::NO_EVENT, event)
        .unwrap();
    dialog.x.conn.flush().unwrap();
    dialog.x.conn.get_input_focus().unwrap().reply().unwrap();
    dialog.stays_at(&[0], 0, None);
    assert!(owner.requests().is_empty(), "{:?}", owner.requests());
    assert_eq!(dialog.submit(), [""]);
}

#[test]
fn the_access_pin_field_refuses_paste_without_asking_the_clipboard() {
    let xvfb = Xvfb::start();
    let owner = Owner::start(&xvfb, Spec::text("1234"));
    let form = Form::secrets(vec![
        Field::passphrase("Passphrase:"),
        Field::access_pin("Access PIN:"),
    ]);
    let dialog = open(&xvfb, form);
    dialog.x.press_keysym(TAB);
    dialog.wait_picture(&[0, 0], 1, None);
    dialog.ctrl_v();
    dialog.wait_picture(&[0, 0], 1, Some("Paste works only in the passphrase field"));
    dialog.shift_insert();
    dialog.stays_at(&[0, 0], 1, Some("Paste works only in the passphrase field"));
    assert!(owner.requests().is_empty(), "{:?}", owner.requests());
    // Typing a PIN still works, and the passphrase field still takes a paste.
    dialog.x.type_text("5678");
    dialog.wait_picture(&[0, 4], 1, None);
    dialog.x.press_chord(&[SHIFT_L], TAB);
    dialog.wait_picture(&[0, 4], 0, None);
    dialog.ctrl_v();
    dialog.wait_picture(&[4, 4], 0, Some("Pasted 4 characters"));
    assert_eq!(dialog.submit_all(), ["1234", "5678"]);
}

// ---- Answers nobody asked for -------------------------------------------------------------

#[test]
fn an_unrequested_selection_notify_and_property_write_are_ignored_and_swept() {
    let xvfb = Xvfb::start();
    let dialog = open(&xvfb, passphrase_form());
    let rogue = xvfb.connect();
    let clipboard = atom(&rogue.conn, "CLIPBOARD");
    let utf8_atom = atom(&rogue.conn, "UTF8_STRING");
    let property = atom(&rogue.conn, "_SP_PINENTRY_PASTE");
    rogue
        .conn
        .change_property8(
            PropMode::REPLACE,
            dialog.window,
            property,
            utf8_atom,
            b"rogue text",
        )
        .unwrap();
    rogue
        .conn
        .send_event(
            false,
            dialog.window,
            EventMask::NO_EVENT,
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 0,
                requestor: dialog.window,
                selection: clipboard,
                target: utf8_atom,
                property,
            },
        )
        .unwrap();
    rogue.conn.flush().unwrap();
    rogue.conn.get_input_focus().unwrap().reply().unwrap();
    dialog.wait_property_deleted();
    dialog.stays_at(&[0], 0, None);
    dialog.x.type_text("a");
    assert_eq!(dialog.submit(), ["a"]);
}

#[test]
fn a_selection_notify_for_another_selection_does_not_answer_the_request() {
    let xvfb = Xvfb::start();
    let mut spec = Spec::text("real answer");
    spec.delay = Duration::from_millis(400);
    let _owner = Owner::start(&xvfb, spec);
    let dialog = open(&xvfb, passphrase_form());
    let rogue = xvfb.connect();
    let utf8_atom = atom(&rogue.conn, "UTF8_STRING");
    let property = atom(&rogue.conn, "_SP_PINENTRY_PASTE");
    dialog.ctrl_v();
    // While the dialog waits, a stranger writes the property and claims it is the answer for
    // `PRIMARY`.
    rogue
        .conn
        .change_property8(
            PropMode::REPLACE,
            dialog.window,
            property,
            utf8_atom,
            b"rogue text!",
        )
        .unwrap();
    rogue
        .conn
        .send_event(
            false,
            dialog.window,
            EventMask::NO_EVENT,
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 0,
                requestor: dialog.window,
                selection: AtomEnum::PRIMARY.into(),
                target: utf8_atom,
                property,
            },
        )
        .unwrap();
    rogue.conn.flush().unwrap();
    rogue.conn.get_input_focus().unwrap().reply().unwrap();
    // The owner's answer (11 characters) is the one that counts; the rogue text had 11 too, so
    // check the value as well.
    dialog.wait_picture(&[11], 0, Some("Pasted 11 characters"));
    assert_eq!(dialog.submit(), ["real answer"]);
}
