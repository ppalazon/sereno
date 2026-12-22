//! Test support: a headless X server, injected key events and window capture.
//!
//! Only built with the `test-support` feature. Everything here panics on failure, which is what a
//! test wants. Nothing here is used by the shipping programs.
#![allow(
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    unreachable_pub
)]

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use x11rb::connection::Connection;
use x11rb::protocol::xproto::{
    AtomEnum, ConnectionExt, EventMask, ImageFormat, KeyPressEvent, MapState, Window,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;
use xkeysym::Keysym;

/// A private `Xvfb`, killed on drop. Each one picks its own free display number.
pub struct Xvfb {
    display: String,
    child: Child,
    /// Owns the CRTC mode made by [`start_sized`](Xvfb::start_sized): the server deletes a mode,
    /// and puts the CRTC back, when the client that created it disconnects.
    _mode_owner: X,
}

impl Xvfb {
    /// Starts `Xvfb` with a 1024x768, 24-bit screen and waits until it accepts connections.
    pub fn start() -> Self {
        Self::start_sized(1024, 768)
    }

    /// Like [`start`](Self::start) with a screen of `width` x `height`.
    pub fn start_sized(width: u32, height: u32) -> Self {
        let geometry = format!("{width}x{height}x24");
        let mut child = Command::new("Xvfb")
            .args([
                "-displayfd",
                "1",
                "-screen",
                "0",
                &geometry,
                "-nolisten",
                "tcp",
                "-ac",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("cannot start Xvfb (is it installed?)");
        let stdout = child.stdout.take().expect("Xvfb stdout");
        let mut line = String::new();
        BufReader::new(stdout)
            .read_line(&mut line)
            .expect("Xvfb did not report a display");
        let number: u32 = line.trim().parse().expect("Xvfb display number");
        let display = format!(":{number}");
        let owner = X::connect(&display);
        owner.fit_crtc_to_screen(width, height);
        Self {
            display,
            child,
            _mode_owner: owner,
        }
    }

    /// The display name, for `DISPLAY`.
    pub fn display(&self) -> &str {
        &self.display
    }

    /// A new connection to the server.
    pub fn connect(&self) -> X {
        X::connect(&self.display)
    }
}

impl Drop for Xvfb {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A client connection with the helpers tests need.
pub struct X {
    pub conn: RustConnection,
    pub root: Window,
}

impl X {
    pub fn connect(display: &str) -> Self {
        let (conn, screen) = RustConnection::connect(Some(display)).expect("connect to X");
        let root = conn.setup().roots[screen].root;
        Self { conn, root }
    }

    /// Makes the one `RandR` CRTC cover the whole `width` x `height` screen.
    ///
    /// `Xvfb` gives its output a fixed 1280x1024 mode whatever `-screen` says, and the server
    /// confines the pointer to the CRTCs, so on a wider screen the pointer could never leave the
    /// first 1280 pixels. A real multi-monitor desktop has CRTCs over all of its screen.
    fn fit_crtc_to_screen(&self, width: u32, height: u32) {
        use x11rb::protocol::randr::{ConnectionExt as _, ModeFlag, ModeInfo, Rotation};
        let size = |value: u32| u16::try_from(value).expect("screen size fits a CARD16");
        let resources = self
            .conn
            .randr_get_screen_resources(self.root)
            .unwrap()
            .reply()
            .unwrap();
        let (crtc, output) = (resources.crtcs[0], resources.outputs[0]);
        // A name of its own: some `Xvfb` builds already hold a mode called `{width}x{height}`, and
        // `RandR` answers `BadName` to a second mode with the same name.
        let name = format!("sereno-{width}x{height}");
        let mode = ModeInfo {
            id: 0,
            width: size(width),
            height: size(height),
            dot_clock: 0,
            hsync_start: 0,
            hsync_end: 0,
            htotal: 0,
            hskew: 0,
            vsync_start: 0,
            vsync_end: 0,
            vtotal: 0,
            name_len: u16::try_from(name.len()).unwrap(),
            mode_flags: ModeFlag::from(0_u8),
        };
        let mode = self
            .conn
            .randr_create_mode(self.root, mode, name.as_bytes())
            .unwrap()
            .reply()
            .unwrap()
            .mode;
        self.conn
            .randr_add_output_mode(output, mode)
            .unwrap()
            .check()
            .unwrap();
        self.conn
            .randr_set_crtc_config(
                crtc,
                x11rb::CURRENT_TIME,
                resources.config_timestamp,
                0,
                0,
                mode,
                Rotation::ROTATE0,
                &[output],
            )
            .unwrap()
            .reply()
            .unwrap();
    }

    /// The viewable top-level window whose `_NET_WM_NAME` is `title`, waiting up to `timeout`.
    pub fn find_window(&self, title: &str, timeout: Duration) -> Option<Window> {
        let net_wm_name = self
            .conn
            .intern_atom(false, b"_NET_WM_NAME")
            .unwrap()
            .reply()
            .unwrap()
            .atom;
        let deadline = Instant::now() + timeout;
        loop {
            let tree = self.conn.query_tree(self.root).unwrap().reply().unwrap();
            for window in tree.children {
                let Ok(cookie) =
                    self.conn
                        .get_property(false, window, net_wm_name, AtomEnum::ANY, 0, 256)
                else {
                    continue;
                };
                let Ok(reply) = cookie.reply() else { continue };
                if reply.value != title.as_bytes() {
                    continue;
                }
                let viewable = self
                    .conn
                    .get_window_attributes(window)
                    .unwrap()
                    .reply()
                    .is_ok_and(|a| a.map_state == MapState::VIEWABLE);
                if viewable {
                    return Some(window);
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Whether any viewable window with this title exists right now.
    pub fn window_exists(&self, title: &str) -> bool {
        self.find_window(title, Duration::ZERO).is_some()
    }

    /// The keycode and whether Shift is needed to type `keysym` on the server's keyboard.
    fn keycode_for(&self, keysym: u32) -> (u8, bool) {
        let setup = self.conn.setup();
        let (min, max) = (setup.min_keycode, setup.max_keycode);
        let map = self
            .conn
            .get_keyboard_mapping(min, max - min + 1)
            .unwrap()
            .reply()
            .unwrap();
        let per = usize::from(map.keysyms_per_keycode);
        for (index, row) in map.keysyms.chunks(per).enumerate() {
            for (column, sym) in row.iter().take(2).enumerate() {
                if *sym == keysym {
                    return (min + u8::try_from(index).unwrap(), column == 1);
                }
            }
        }
        panic!("no key for keysym {keysym:#x}");
    }

    fn fake(&self, kind: u8, keycode: u8) {
        self.conn
            .xtest_fake_input(kind, keycode, 0, self.root, 0, 0, 0)
            .unwrap();
    }

    /// Presses and releases the key for `keysym` through the `XTest` extension, so the event
    /// comes from the server's own input path (`send_event` is clear).
    pub fn press_keysym(&self, keysym: u32) {
        let (keycode, shifted) = self.keycode_for(keysym);
        let (shift, _) = self.keycode_for(0xffe1);
        if shifted {
            self.fake(2, shift);
        }
        self.fake(2, keycode);
        self.fake(3, keycode);
        if shifted {
            self.fake(3, shift);
        }
        self.conn.flush().unwrap();
        // Let the dialog see the event before the next one.
        self.conn.get_input_focus().unwrap().reply().unwrap();
    }

    /// Types `text`, one `XTest` key per character.
    pub fn type_text(&self, text: &str) {
        for c in text.chars() {
            self.press_keysym(Keysym::from_char(c).raw());
        }
    }

    pub fn press_enter(&self) {
        self.press_keysym(0xff0d);
    }

    pub fn press_escape(&self) {
        self.press_keysym(0xff1b);
    }

    /// Presses `keysym` while holding the `modifiers` (keysyms such as `Control_L`), through
    /// `XTest`. The key must be on the keyboard without Shift.
    pub fn press_chord(&self, modifiers: &[u32], keysym: u32) {
        let (keycode, _) = self.keycode_for(keysym);
        let held: Vec<u8> = modifiers.iter().map(|m| self.keycode_for(*m).0).collect();
        for code in &held {
            self.fake(2, *code);
        }
        self.fake(2, keycode);
        self.fake(3, keycode);
        for code in held.iter().rev() {
            self.fake(3, *code);
        }
        self.conn.flush().unwrap();
        self.conn.get_input_focus().unwrap().reply().unwrap();
    }

    /// Clicks pointer button `button` (2 is the middle button) where the pointer is.
    pub fn click(&self, button: u8) {
        self.fake(4, button);
        self.fake(5, button);
        self.conn.flush().unwrap();
        self.conn.get_input_focus().unwrap().reply().unwrap();
    }

    /// The names of the properties set on `window`, sorted.
    pub fn property_names(&self, window: Window) -> Vec<String> {
        let atoms = self
            .conn
            .list_properties(window)
            .unwrap()
            .reply()
            .unwrap()
            .atoms;
        let mut names: Vec<String> = atoms
            .into_iter()
            .map(|atom| {
                let reply = self.conn.get_atom_name(atom).unwrap().reply().unwrap();
                String::from_utf8(reply.name).unwrap()
            })
            .collect();
        names.sort();
        names
    }

    /// Delivers a key press to `window` with `SendEvent`: the event arrives with `send_event` set.
    pub fn send_key(&self, window: Window, keysym: u32) {
        let (keycode, shifted) = self.keycode_for(keysym);
        let event = KeyPressEvent {
            response_type: 2,
            detail: keycode,
            sequence: 0,
            time: 0,
            root: self.root,
            event: window,
            child: 0,
            root_x: 0,
            root_y: 0,
            event_x: 0,
            event_y: 0,
            state: if shifted {
                x11rb::protocol::xproto::KeyButMask::SHIFT
            } else {
                x11rb::protocol::xproto::KeyButMask::from(0u16)
            },
            same_screen: true,
        };
        self.conn
            .send_event(false, window, EventMask::NO_EVENT, event)
            .unwrap();
        self.conn.flush().unwrap();
        self.conn.get_input_focus().unwrap().reply().unwrap();
    }

    /// The pixels of `window`: width, height and 4 bytes per pixel.
    pub fn capture(&self, window: Window) -> (u16, u16, Vec<u8>) {
        let geometry = self.conn.get_geometry(window).unwrap().reply().unwrap();
        let image = self
            .conn
            .get_image(
                ImageFormat::Z_PIXMAP,
                window,
                0,
                0,
                geometry.width,
                geometry.height,
                u32::MAX,
            )
            .unwrap()
            .reply()
            .unwrap();
        (geometry.width, geometry.height, image.data)
    }
}

/// What the dialog window shows for `form` in a given state, in the byte layout of
/// [`X::capture`] with the unused fourth byte of each pixel cleared. Compare it with a capture
/// through [`clear_padding`].
pub fn reference_picture(
    form: &crate::Form,
    lengths: &[usize],
    focus: usize,
    note: Option<&str>,
) -> Vec<u8> {
    picture(form, lengths, focus, note, None)
}

/// Like [`reference_picture`], for a dialog that refused the last answer and shows `rejection`
/// (see [`PromptProvider::ask_until`](crate::PromptProvider::ask_until)).
pub fn reference_picture_rejected(
    form: &crate::Form,
    lengths: &[usize],
    focus: usize,
    rejection: &str,
) -> Vec<u8> {
    picture(form, lengths, focus, None, Some(rejection))
}

fn picture(
    form: &crate::Form,
    lengths: &[usize],
    focus: usize,
    note: Option<&str>,
    rejection: Option<&str>,
) -> Vec<u8> {
    let mut renderer = crate::render::Renderer::new(form).unwrap();
    let frame = renderer.draw(&crate::render::Dynamic {
        lengths,
        focus,
        released_secs: None,
        note,
        rejection,
    });
    let mut bytes: Vec<u8> = frame.pixels.iter().flat_map(|p| p.to_le_bytes()).collect();
    clear_padding(&mut bytes);
    bytes
}

/// Clears the unused fourth byte of every pixel of a capture.
pub fn clear_padding(bytes: &mut [u8]) {
    for pixel in bytes.as_chunks_mut::<4>().0 {
        pixel[3] = 0;
    }
}

impl X {
    /// Tries to take the keyboard grab on the root window. On success the grab is held until
    /// [`release_grabs`](Self::release_grabs).
    pub fn try_grab_keyboard(&self) -> x11rb::protocol::xproto::GrabStatus {
        use x11rb::protocol::xproto::GrabMode;
        self.conn
            .grab_keyboard(
                false,
                self.root,
                x11rb::CURRENT_TIME,
                GrabMode::ASYNC,
                GrabMode::ASYNC,
            )
            .unwrap()
            .reply()
            .unwrap()
            .status
    }

    /// Tries to take the pointer grab on the root window.
    pub fn try_grab_pointer(&self) -> x11rb::protocol::xproto::GrabStatus {
        use x11rb::protocol::xproto::GrabMode;
        self.conn
            .grab_pointer(
                false,
                self.root,
                EventMask::BUTTON_PRESS,
                GrabMode::ASYNC,
                GrabMode::ASYNC,
                x11rb::NONE,
                x11rb::NONE,
                x11rb::CURRENT_TIME,
            )
            .unwrap()
            .reply()
            .unwrap()
            .status
    }

    pub fn release_grabs(&self) {
        self.conn.ungrab_keyboard(x11rb::CURRENT_TIME).unwrap();
        self.conn.ungrab_pointer(x11rb::CURRENT_TIME).unwrap();
        self.conn.flush().unwrap();
    }

    /// Waits until some other client holds the keyboard grab. Returns whether it did in time.
    pub fn wait_until_keyboard_is_grabbed(&self, timeout: Duration) -> bool {
        use x11rb::protocol::xproto::GrabStatus;
        let deadline = Instant::now() + timeout;
        loop {
            match self.try_grab_keyboard() {
                GrabStatus::ALREADY_GRABBED => return true,
                GrabStatus::SUCCESS => self.release_grabs(),
                _ => {}
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Waits until no other client holds the keyboard grab. The grab is released again.
    pub fn wait_until_keyboard_is_free(&self, timeout: Duration) -> bool {
        use x11rb::protocol::xproto::GrabStatus;
        let deadline = Instant::now() + timeout;
        loop {
            if self.try_grab_keyboard() == GrabStatus::SUCCESS {
                self.release_grabs();
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
