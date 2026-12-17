//! Seam 3: the dialog under a headless X server, driven with real (`XTest`) key events.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use sereno_dialog::testing::{
    X, Xvfb, clear_padding, reference_picture, reference_picture_rejected,
};
use sereno_dialog::{
    Answer, DialogConfig, Field, Form, InfoKind, PromptError, PromptProvider, Review, X11Provider,
};
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{ConnectionExt, EventMask, GrabStatus, Window};

const TITLE: &str = "Sereno";
const WAIT: Duration = Duration::from_secs(10);

type Outcome = Result<Answer, PromptError>;

struct Dialog {
    thread: JoinHandle<Outcome>,
    x: X,
    window: Window,
}

fn config(xvfb: &Xvfb) -> DialogConfig {
    DialogConfig {
        display: Some(xvfb.display().to_owned()),
        grab_attempts: 5,
        grab_retry_interval: Duration::from_millis(40),
        ..DialogConfig::default()
    }
}

fn passphrase_form() -> Form {
    Form::secrets(vec![Field::passphrase("Passphrase:")])
        .with_info(InfoKind::UntrustedText, "Please unlock the key")
}

/// Opens the dialog on its own thread and waits until it holds the grabs.
fn open(xvfb: &Xvfb, form: Form, config: DialogConfig) -> Dialog {
    let thread = std::thread::spawn(move || X11Provider::new(config).ask_owned(&form));
    let x = xvfb.connect();
    let window = x.find_window(TITLE, WAIT).expect("the dialog window");
    assert!(
        x.wait_until_keyboard_is_grabbed(WAIT),
        "the dialog never grabbed the keyboard"
    );
    Dialog { thread, x, window }
}

trait AskOwned {
    fn ask_owned(&mut self, form: &Form) -> Outcome;
}

impl AskOwned for X11Provider {
    fn ask_owned(&mut self, form: &Form) -> Outcome {
        self.ask(form)
    }
}

impl Dialog {
    fn finish(self) -> Outcome {
        self.thread.join().unwrap()
    }

    /// The window pixels once they stop changing.
    fn settled_capture(&self) -> Vec<u8> {
        let mut last = self.x.capture(self.window).2;
        let mut stable_since = Instant::now();
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(40));
            let now = self.x.capture(self.window).2;
            if now == last {
                if stable_since.elapsed() >= Duration::from_millis(200) {
                    return now;
                }
            } else {
                last = now;
                stable_since = Instant::now();
            }
        }
        panic!("the dialog kept changing");
    }
}

fn secrets(outcome: Outcome) -> Vec<String> {
    match outcome.expect("an answer") {
        Answer::Secrets { secrets, .. } => secrets
            .iter()
            .map(|v| String::from_utf8(v.as_bytes().to_vec()).unwrap())
            .collect(),
        Answer::Confirmed => panic!("expected secrets"),
    }
}

#[test]
fn typed_text_comes_back_with_shift_and_backspace() {
    let xvfb = Xvfb::start();
    let dialog = open(&xvfb, passphrase_form(), config(&xvfb));
    dialog.x.type_text("Hx!3");
    dialog.x.press_keysym(0xff08); // BackSpace
    dialog.x.type_text("y q");
    dialog.x.press_enter();
    assert_eq!(secrets(dialog.finish()), ["Hx!y q"]);
    // The window is gone once the dialog returns.
    let x = xvfb.connect();
    assert!(!x.window_exists(TITLE));
}

#[test]
fn the_window_shows_dots_and_never_the_typed_characters() {
    let xvfb = Xvfb::start();
    let capture = |text: &str| {
        let dialog = open(&xvfb, passphrase_form(), config(&xvfb));
        let empty = dialog.settled_capture();
        dialog.x.type_text(text);
        // Wait for the picture to change, then for it to settle.
        let deadline = Instant::now() + WAIT;
        while dialog.x.capture(dialog.window).2 == empty {
            assert!(Instant::now() < deadline, "the dialog never redrew");
            std::thread::sleep(Duration::from_millis(20));
        }
        let typed = dialog.settled_capture();
        dialog.x.press_escape();
        assert!(matches!(dialog.finish(), Err(PromptError::Cancelled)));
        (empty, typed)
    };
    let (empty, secret) = capture("S3cr3t!Pw");
    let (_, other) = capture("zzzzzzzzz");
    assert_ne!(empty, secret, "typing must show something");
    assert_eq!(
        secret, other,
        "the window content depends on what was typed, not only on how much"
    );
}

#[test]
fn other_clients_get_no_keys_and_cannot_grab_while_the_dialog_is_open() {
    let xvfb = Xvfb::start();
    let dialog = open(&xvfb, passphrase_form(), config(&xvfb));

    // An observer that asks for every key press on the root window.
    let observer = xvfb.connect();
    observer
        .conn
        .change_window_attributes(
            observer.root,
            &x11rb::protocol::xproto::ChangeWindowAttributesAux::new()
                .event_mask(EventMask::KEY_PRESS | EventMask::KEY_RELEASE),
        )
        .unwrap();
    observer.conn.flush().unwrap();
    assert_eq!(observer.try_grab_keyboard(), GrabStatus::ALREADY_GRABBED);
    assert_eq!(observer.try_grab_pointer(), GrabStatus::ALREADY_GRABBED);

    dialog.x.type_text("abc");
    std::thread::sleep(Duration::from_millis(300));
    while let Some(event) = observer.conn.poll_for_event().unwrap() {
        assert!(
            !matches!(event, Event::KeyPress(_) | Event::KeyRelease(_)),
            "another client received a key event: {event:?}"
        );
    }
    dialog.x.press_enter();
    assert_eq!(secrets(dialog.finish()), ["abc"]);
}

#[test]
fn a_refused_keyboard_grab_fails_closed_after_retrying() {
    let xvfb = Xvfb::start();
    let holder = xvfb.connect();
    assert_eq!(holder.try_grab_keyboard(), GrabStatus::SUCCESS);
    let mut provider = X11Provider::new(config(&xvfb));
    let started = Instant::now();
    let outcome = provider.ask(&passphrase_form());
    assert!(
        matches!(outcome, Err(PromptError::GrabFailed(_))),
        "{outcome:?}"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(100),
        "it must retry before giving up"
    );
    assert!(!holder.window_exists(TITLE), "no dialog may stay behind");
}

#[test]
fn a_refused_pointer_grab_fails_closed_and_releases_the_keyboard() {
    let xvfb = Xvfb::start();
    let holder = xvfb.connect();
    assert_eq!(holder.try_grab_pointer(), GrabStatus::SUCCESS);
    let mut provider = X11Provider::new(config(&xvfb));
    let outcome = provider.ask(&passphrase_form());
    assert!(
        matches!(outcome, Err(PromptError::GrabFailed(_))),
        "{outcome:?}"
    );
    assert!(
        holder.wait_until_keyboard_is_free(WAIT),
        "a half grab must not stay behind"
    );
}

#[test]
fn a_grab_that_frees_up_in_time_is_taken() {
    let xvfb = Xvfb::start();
    let holder = xvfb.connect();
    assert_eq!(holder.try_grab_keyboard(), GrabStatus::SUCCESS);
    let mut config = config(&xvfb);
    config.grab_attempts = 50;
    let thread = std::thread::spawn(move || X11Provider::new(config).ask(&passphrase_form()));
    std::thread::sleep(Duration::from_millis(300));
    holder.release_grabs();
    assert!(holder.wait_until_keyboard_is_grabbed(WAIT));
    holder.type_text("late");
    holder.press_enter();
    assert_eq!(secrets(thread.join().unwrap()), ["late"]);
}

#[test]
fn no_input_for_the_whole_timeout_is_a_cancel_and_input_restarts_the_clock() {
    let xvfb = Xvfb::start();
    let mut config = config(&xvfb);
    config.inactivity_timeout = Duration::from_millis(1500);
    let dialog = open(&xvfb, passphrase_form(), config);
    let opened = Instant::now();
    std::thread::sleep(Duration::from_millis(1000));
    dialog.x.type_text("a");
    // 1 s after the key: past the original deadline, before the restarted one.
    std::thread::sleep(Duration::from_millis(1000));
    assert!(
        !dialog.thread.is_finished(),
        "a key press must restart the timeout"
    );
    let outcome = dialog.thread.join().unwrap();
    assert!(matches!(outcome, Err(PromptError::TimedOut)), "{outcome:?}");
    assert!(opened.elapsed() >= Duration::from_millis(2500));
    assert!(!xvfb.connect().window_exists(TITLE));
}

#[test]
fn keys_sent_with_send_event_are_ignored() {
    let xvfb = Xvfb::start();
    let dialog = open(&xvfb, passphrase_form(), config(&xvfb));
    for _ in 0..3 {
        dialog.x.send_key(dialog.window, 0x61);
    }
    // An injected Enter must not submit either.
    dialog.x.send_key(dialog.window, 0xff0d);
    std::thread::sleep(Duration::from_millis(200));
    assert!(!dialog.thread.is_finished());
    dialog.x.type_text("b");
    dialog.x.press_enter();
    assert_eq!(secrets(dialog.finish()), ["b"]);
}

#[test]
fn escape_cancels_and_a_confirm_form_answers_yes_or_no() {
    let xvfb = Xvfb::start();
    let dialog = open(&xvfb, passphrase_form(), config(&xvfb));
    dialog.x.type_text("abc");
    dialog.x.press_escape();
    assert!(matches!(dialog.finish(), Err(PromptError::Cancelled)));

    let confirm = || Form::confirm().with_info(InfoKind::UntrustedText, "Delete it?");
    let dialog = open(&xvfb, confirm(), config(&xvfb));
    dialog.x.press_enter();
    assert!(matches!(dialog.finish(), Ok(Answer::Confirmed)));
    let dialog = open(&xvfb, confirm(), config(&xvfb));
    dialog.x.press_escape();
    assert!(matches!(dialog.finish(), Err(PromptError::NotConfirmed)));
}

#[test]
fn the_yield_key_frees_the_grabs_for_auto_type_and_takes_them_back() {
    let xvfb = Xvfb::start();
    let mut config = config(&xvfb);
    config.yield_duration = Duration::from_millis(1500);
    let dialog = open(&xvfb, passphrase_form(), config);

    // A global hotkey, as KeePassXC registers one: a passive grab of key `a` on the root.
    let hotkey = xvfb.connect();
    hotkey
        .conn
        .change_window_attributes(
            hotkey.root,
            &x11rb::protocol::xproto::ChangeWindowAttributesAux::new()
                .event_mask(EventMask::KEY_PRESS),
        )
        .unwrap();
    // Every key, so the test does not depend on the keymap.
    hotkey
        .conn
        .grab_key(
            false,
            hotkey.root,
            x11rb::protocol::xproto::ModMask::ANY,
            x11rb::protocol::xproto::Grab::ANY,
            x11rb::protocol::xproto::GrabMode::ASYNC,
            x11rb::protocol::xproto::GrabMode::ASYNC,
        )
        .unwrap();
    hotkey.conn.flush().unwrap();
    let pressed = |expect: bool, what: &str| {
        let deadline = Instant::now() + Duration::from_millis(400);
        let mut got = false;
        while Instant::now() < deadline && !got {
            while let Some(event) = hotkey.conn.poll_for_event().unwrap() {
                got |= matches!(event, Event::KeyPress(_));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(got, expect, "{what}");
    };

    dialog.x.type_text("p");
    pressed(false, "the hotkey must not fire while the grab is held");

    dialog.x.press_keysym(0xffbf); // F2
    assert!(
        dialog.x.wait_until_keyboard_is_free(WAIT),
        "F2 must release the keyboard grab"
    );
    dialog.x.type_text("p");
    pressed(true, "the hotkey fires while the grabs are released");
    hotkey
        .conn
        .ungrab_key(
            x11rb::protocol::xproto::Grab::ANY,
            hotkey.root,
            x11rb::protocol::xproto::ModMask::ANY,
        )
        .unwrap();
    hotkey.conn.flush().unwrap();

    // The grabs come back on their own.
    assert!(dialog.x.wait_until_keyboard_is_grabbed(WAIT));
    dialog.x.type_text("w");
    dialog.x.press_enter();
    assert_eq!(secrets(dialog.finish()), ["pw"]);
}

#[test]
fn two_fields_are_filled_in_turn() {
    let xvfb = Xvfb::start();
    let form = Form::secrets(vec![
        Field::passphrase("Passphrase:"),
        Field::access_pin("Access PIN:"),
    ]);
    let dialog = open(&xvfb, form, config(&xvfb));
    dialog.x.type_text("long passphrase");
    dialog.x.press_enter(); // moves to the PIN field
    dialog.x.type_text("12x34567");
    dialog.x.press_enter();
    assert_eq!(secrets(dialog.finish()), ["long passphrase", "1234"]);
}

#[test]
fn an_unreachable_display_is_a_connect_error() {
    let mut provider = X11Provider::new(DialogConfig {
        display: Some(":2147".to_owned()),
        ..DialogConfig::default()
    });
    assert!(matches!(
        provider.ask(&passphrase_form()),
        Err(PromptError::Connect(_))
    ));
}

#[test]
fn the_dialog_opens_on_the_monitor_of_the_pointer_not_across_the_seam() {
    use x11rb::protocol::randr::{ConnectionExt as _, MonitorInfo};

    let xvfb = Xvfb::start_sized(3200, 1000);
    let x = xvfb.connect();
    let monitor = |name: &[u8], primary, left| MonitorInfo {
        name: x
            .conn
            .intern_atom(false, name)
            .unwrap()
            .reply()
            .unwrap()
            .atom,
        primary,
        automatic: false,
        x: left,
        y: 0,
        width: 1600,
        height: 1000,
        width_in_millimeters: 400,
        height_in_millimeters: 250,
        outputs: vec![],
    };
    for info in [monitor(b"LEFT", true, 0), monitor(b"RIGHT", false, 1600)] {
        x.conn.randr_set_monitor(x.root, info).unwrap();
    }
    x.conn.flush().unwrap();
    // The pointer is on the right-hand monitor.
    x.conn
        .warp_pointer(x11rb::NONE, x.root, 0, 0, 0, 0, 2400, 500)
        .unwrap();
    let pointer = x.conn.query_pointer(x.root).unwrap().reply().unwrap();
    assert_eq!(
        (pointer.root_x, pointer.root_y),
        (2400, 500),
        "the pointer did not reach the right monitor"
    );

    let dialog = open(&xvfb, passphrase_form(), config(&xvfb));
    let geometry = x.conn.get_geometry(dialog.window).unwrap().reply().unwrap();
    let origin = x
        .conn
        .translate_coordinates(dialog.window, x.root, 0, 0)
        .unwrap()
        .reply()
        .unwrap();
    let (left, right) = (
        i32::from(origin.dst_x),
        i32::from(origin.dst_x) + i32::from(geometry.width),
    );
    assert!(
        left >= 1600 && right <= 3200,
        "the dialog spans x {left}..{right}, outside the right monitor 1600..3200"
    );
    dialog.x.press_escape();
    assert!(matches!(dialog.finish(), Err(PromptError::Cancelled)));
}

fn pin_form() -> Form {
    Form::secrets(vec![Field::access_pin("Access PIN:")])
        .with_info(InfoKind::Requester, "git \u{2190} bash")
}

/// What `review` was handed, in order, as text.
type Seen = Arc<Mutex<Vec<String>>>;

/// Opens the dialog with `ask_until` on its own thread. `review` refuses every answer but
/// `right` with `Retry(why)`.
fn open_retrying(
    xvfb: &Xvfb,
    form: Form,
    config: DialogConfig,
    right: &'static str,
    why: &'static str,
) -> (Dialog, Seen) {
    let seen = Seen::default();
    let record = Arc::clone(&seen);
    let thread = std::thread::spawn(move || {
        X11Provider::new(config).ask_until(&form, &mut |answer| {
            let Answer::Secrets { secrets, .. } = answer else {
                panic!("expected secrets");
            };
            let text = String::from_utf8(secrets[0].as_bytes().to_vec()).unwrap();
            let verdict = if text == right {
                Review::Done
            } else {
                Review::Retry(why.to_owned())
            };
            record.lock().unwrap().push(text);
            verdict
        })
    });
    let x = xvfb.connect();
    let window = x.find_window(TITLE, WAIT).expect("the dialog window");
    assert!(
        x.wait_until_keyboard_is_grabbed(WAIT),
        "the dialog never grabbed the keyboard"
    );
    (Dialog { thread, x, window }, seen)
}

/// Waits until the window shows exactly `expected`.
fn wait_for_picture(dialog: &Dialog, expected: &[u8], what: &str) {
    let deadline = Instant::now() + WAIT;
    loop {
        let mut now = dialog.x.capture(dialog.window).2;
        clear_padding(&mut now);
        if now == expected {
            return;
        }
        assert!(Instant::now() < deadline, "the window never showed {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn origin(dialog: &Dialog) -> (i16, i16) {
    let at = dialog
        .x
        .conn
        .translate_coordinates(dialog.window, dialog.x.root, 0, 0)
        .unwrap()
        .reply()
        .unwrap();
    (at.dst_x, at.dst_y)
}

#[test]
fn a_refused_answer_keeps_the_window_and_the_grabs_shows_why_and_empties_the_field() {
    const WHY: &str = "Wrong Access PIN. 2 attempts left.";
    let xvfb = Xvfb::start();
    let form = pin_form();
    let (dialog, seen) = open_retrying(&xvfb, form.clone(), config(&xvfb), "2222", WHY);
    let place = origin(&dialog);

    dialog.x.type_text("1111");
    wait_for_picture(
        &dialog,
        &reference_picture(&form, &[4], 0, None),
        "four dots",
    );
    dialog.x.press_enter();
    // The field is empty again and the reason is on screen.
    wait_for_picture(
        &dialog,
        &reference_picture_rejected(&form, &[0], 0, WHY),
        "the refusal and an empty field",
    );

    // The same window, in the same place, still holding both grabs.
    assert!(!dialog.thread.is_finished());
    assert_eq!(dialog.x.find_window(TITLE, WAIT), Some(dialog.window));
    assert_eq!(origin(&dialog), place);
    assert_eq!(
        dialog.x.try_grab_keyboard(),
        GrabStatus::ALREADY_GRABBED,
        "the keyboard grab must survive the refusal"
    );
    assert_eq!(
        dialog.x.try_grab_pointer(),
        GrabStatus::ALREADY_GRABBED,
        "the pointer grab must survive the refusal"
    );

    // The next submission is delivered; nothing of the first one is left in the field.
    dialog.x.type_text("2222");
    dialog.x.press_enter();
    assert_eq!(secrets(dialog.finish()), ["2222"]);
    assert_eq!(*seen.lock().unwrap(), ["1111", "2222"]);
    assert!(!xvfb.connect().window_exists(TITLE));
}

#[test]
fn a_field_that_is_refused_takes_four_new_digits_not_four_more() {
    let xvfb = Xvfb::start();
    let (dialog, seen) = open_retrying(&xvfb, pin_form(), config(&xvfb), "3333", "no");
    for (delivered, pin) in ["1111", "2222"].into_iter().enumerate() {
        dialog.x.type_text(pin);
        dialog.x.press_enter();
        let deadline = Instant::now() + WAIT;
        while seen.lock().unwrap().len() <= delivered {
            assert!(Instant::now() < deadline, "{pin} was never delivered");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    dialog.x.type_text("3333");
    dialog.x.press_enter();
    assert_eq!(secrets(dialog.finish()), ["3333"]);
    assert_eq!(*seen.lock().unwrap(), ["1111", "2222", "3333"]);
}

#[test]
fn cancel_after_a_refused_answer_is_a_cancel() {
    let xvfb = Xvfb::start();
    let form = pin_form();
    let (dialog, seen) = open_retrying(&xvfb, form.clone(), config(&xvfb), "2222", "Wrong.");
    dialog.x.type_text("1111");
    dialog.x.press_enter();
    wait_for_picture(
        &dialog,
        &reference_picture_rejected(&form, &[0], 0, "Wrong."),
        "the refusal",
    );
    dialog.x.press_escape();
    let outcome = dialog.finish();
    assert!(
        matches!(outcome, Err(PromptError::Cancelled)),
        "{outcome:?}"
    );
    assert_eq!(*seen.lock().unwrap(), ["1111"], "no second answer");
    assert!(!xvfb.connect().window_exists(TITLE));
}

#[test]
fn a_refused_answer_restarts_the_inactivity_timeout() {
    let xvfb = Xvfb::start();
    let mut config = config(&xvfb);
    config.inactivity_timeout = Duration::from_millis(2000);
    let (dialog, _) = open_retrying(&xvfb, pin_form(), config, "2222", "Wrong.");
    let opened = Instant::now();
    std::thread::sleep(Duration::from_millis(1200));
    dialog.x.type_text("1111");
    dialog.x.press_enter();
    // 1.2 s after the refusal: past the first deadline, before the restarted one.
    std::thread::sleep(Duration::from_millis(1200));
    assert!(
        !dialog.thread.is_finished(),
        "a refusal must restart the timeout"
    );
    let outcome = dialog.thread.join().unwrap();
    assert!(matches!(outcome, Err(PromptError::TimedOut)), "{outcome:?}");
    assert!(opened.elapsed() >= Duration::from_millis(3000));
    assert!(!xvfb.connect().window_exists(TITLE));
}
