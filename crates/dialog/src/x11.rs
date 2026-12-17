//! The X11 dialog: window, grabs, event loop.

use std::fmt::Display;
use std::thread::sleep;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use x11rb::connection::{Connection, RequestConnection};
use x11rb::properties::WmSizeHints;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ClientMessageEvent, ConnectionExt, CreateGCAux, CreateWindowAux, EventMask,
    GrabMode, GrabStatus, ImageFormat, ImageOrder, InputFocus, Mapping, PropMode, VisualClass,
    Window, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;
use x11rb::{CURRENT_TIME, NONE};

use crate::display::display_from_env;
use crate::form::{Answer, Form, Mode, PromptError, PromptProvider, Review};
use crate::input::{Entry, Key, Step};
use crate::keymap::Keymap;
use crate::paste::{Clipboard, Refusal, Verdict, pasted_notice};
use crate::placement::{Area, dialog_area, position};
use crate::render::{Dynamic, Frame, Renderer};

/// The time without a key press after which a dialog counts as cancelled, unless configured.
const DEFAULT_INACTIVITY_TIMEOUT: Duration = Duration::from_mins(1);

/// How the dialog behaves.
#[derive(Debug, Clone)]
pub struct DialogConfig {
    /// The display to connect to. `None` reads `DISPLAY` from this process's environment (never
    /// from a client request).
    pub display: Option<String>,
    /// Time without a key press after which the dialog counts as cancelled.
    pub inactivity_timeout: Duration,
    /// How often a refused keyboard or pointer grab is tried before the dialog gives up.
    pub grab_attempts: u32,
    /// Pause between two grab attempts.
    pub grab_retry_interval: Duration,
    /// How long the grabs stay released after the user asked for it (for auto-type).
    pub yield_duration: Duration,
    /// The window title. Auto-type tools match on it.
    pub window_title: String,
}

impl Default for DialogConfig {
    fn default() -> Self {
        Self {
            display: None,
            inactivity_timeout: DEFAULT_INACTIVITY_TIMEOUT,
            grab_attempts: 20,
            grab_retry_interval: Duration::from_millis(100),
            yield_duration: Duration::from_secs(12),
            window_title: "Secure Pinentry".to_owned(),
        }
    }
}

/// Shows each [`Form`] in its own X11 window, with the keyboard and pointer grabbed.
#[derive(Debug, Clone, Default)]
pub struct X11Provider {
    config: DialogConfig,
    confined: bool,
}

impl X11Provider {
    /// A provider with the given behaviour.
    #[must_use]
    pub const fn new(config: DialogConfig) -> Self {
        Self {
            config,
            confined: false,
        }
    }

    /// A PIN helper provider. After opening X11 and loading the bundled fonts, irreversibly
    /// installs the syscall filter before processing the first event. The caller must be
    /// single-threaded and exit after this question, which may take several tries
    /// ([`PromptProvider::ask_until`]).
    #[must_use]
    pub const fn confined(config: DialogConfig) -> Self {
        Self {
            config,
            confined: true,
        }
    }

    fn show(
        &self,
        form: &Form,
        review: &mut dyn FnMut(&Answer) -> Review,
    ) -> Result<Answer, PromptError> {
        let display = match &self.config.display {
            Some(display) => display.clone(),
            None => display_from_env(|name| std::env::var(name).ok())?,
        };
        let mut session = Session::open(&self.config, &display, form)?;
        if self.confined {
            sp_secmem::confine_pin_prompt().map_err(fail)?;
        }
        let result = session.run(form, review);
        session.close();
        result
    }
}

impl PromptProvider for X11Provider {
    fn ask(&mut self, form: &Form) -> Result<Answer, PromptError> {
        self.show(form, &mut |_| Review::Done)
    }

    /// One window for all the tries: the grabs and the place stay, and only the picture changes.
    fn ask_until(
        &mut self,
        form: &Form,
        review: &mut dyn FnMut(&Answer) -> Review,
    ) -> Result<Answer, PromptError> {
        self.show(form, review)
    }
}

fn fail(error: impl Display) -> PromptError {
    PromptError::Failed(error.to_string())
}

struct Atoms {
    wm_protocols: Atom,
    wm_delete_window: Atom,
    net_wm_name: Atom,
    utf8_string: Atom,
    net_wm_window_type: Atom,
    net_wm_window_type_dialog: Atom,
    net_wm_state: Atom,
    net_wm_state_above: Atom,
    net_active_window: Atom,
}

impl Atoms {
    fn intern(conn: &RustConnection) -> Result<Self, PromptError> {
        let names: [&[u8]; 9] = [
            b"WM_PROTOCOLS",
            b"WM_DELETE_WINDOW",
            b"_NET_WM_NAME",
            b"UTF8_STRING",
            b"_NET_WM_WINDOW_TYPE",
            b"_NET_WM_WINDOW_TYPE_DIALOG",
            b"_NET_WM_STATE",
            b"_NET_WM_STATE_ABOVE",
            b"_NET_ACTIVE_WINDOW",
        ];
        let cookies = names
            .iter()
            .map(|name| conn.intern_atom(false, name))
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        let atoms = cookies
            .into_iter()
            .map(|cookie| cookie.reply().map(|reply| reply.atom))
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        let mut it = atoms.into_iter();
        let mut next = || it.next().ok_or_else(|| fail("missing atom"));
        Ok(Self {
            wm_protocols: next()?,
            wm_delete_window: next()?,
            net_wm_name: next()?,
            utf8_string: next()?,
            net_wm_window_type: next()?,
            net_wm_window_type_dialog: next()?,
            net_wm_state: next()?,
            net_wm_state_above: next()?,
            net_active_window: next()?,
        })
    }
}

/// What changes while the event loop runs.
struct LoopState {
    /// When the dialog counts as abandoned.
    deadline: Instant,
    /// Until when the grabs stay released, if the user released them.
    released_until: Option<Instant>,
    /// When the countdown on screen is next redrawn.
    next_tick: Instant,
}

struct Session<'a> {
    config: &'a DialogConfig,
    conn: RustConnection,
    window: Window,
    gc: u32,
    depth: u8,
    little_endian: bool,
    atoms: Atoms,
    keymap: Keymap,
    renderer: Renderer,
    entry: Entry,
    clipboard: Clipboard,
    /// The short line under the fields: the result of the last paste.
    note: Option<String>,
    /// Why the last answer was refused, shown until the dialog ends or the next refusal.
    rejection: Option<String>,
    grabbed: bool,
    closed: bool,
}

impl<'a> Session<'a> {
    /// Connects, creates the window and maps it. The grabs are taken in [`run`](Self::run).
    fn open(config: &'a DialogConfig, display: &str, form: &Form) -> Result<Self, PromptError> {
        let entry = Entry::new(form)?;
        let renderer = Renderer::new(form).map_err(PromptError::Failed)?;
        let (conn, screen_num) = RustConnection::connect(Some(display))
            .map_err(|e| PromptError::Connect(e.to_string()))?;
        let setup = conn.setup();
        let screen = setup
            .roots
            .get(screen_num)
            .ok_or_else(|| PromptError::Connect("no such screen".to_owned()))?;
        let root = screen.root;
        let depth = screen.root_depth;
        // A truecolor visual with the usual masks and 32 bits per pixel: the only layout the
        // renderer writes.
        let visual = screen
            .allowed_depths
            .iter()
            .flat_map(|d| d.visuals.iter())
            .find(|v| v.visual_id == screen.root_visual)
            .ok_or_else(|| PromptError::Unsupported("no root visual".to_owned()))?;
        if visual.class != VisualClass::TRUE_COLOR
            || (visual.red_mask, visual.green_mask, visual.blue_mask) != (0x00ff_0000, 0xff00, 0xff)
        {
            return Err(PromptError::Unsupported(
                "the root visual is not 24-bit truecolor".to_owned(),
            ));
        }
        let format_ok = setup
            .pixmap_formats
            .iter()
            .any(|f| f.depth == depth && f.bits_per_pixel == 32);
        if !format_ok {
            return Err(PromptError::Unsupported(
                "no 32 bits per pixel format for the root depth".to_owned(),
            ));
        }
        let little_endian = setup.image_byte_order == ImageOrder::LSB_FIRST;

        let (width, height) = renderer.size();
        let atoms = Atoms::intern(&conn)?;
        let whole_screen = Area {
            x: 0,
            y: 0,
            width: u32::from(screen.width_in_pixels),
            height: u32::from(screen.height_in_pixels),
        };
        let area = dialog_area(&conn, root, whole_screen, atoms.net_active_window);
        let (x, y) = position(area, width, height);
        let clipboard = Clipboard::new(&conn)?;
        let window = conn.generate_id().map_err(fail)?;
        let gc = conn.generate_id().map_err(fail)?;
        let (min_keycode, max_keycode) = (setup.min_keycode, setup.max_keycode);
        conn.create_window(
            u8::try_from(x11rb::COPY_FROM_PARENT).unwrap_or(0),
            window,
            root,
            x,
            y,
            u16::try_from(width).map_err(fail)?,
            u16::try_from(height).map_err(fail)?,
            0,
            WindowClass::INPUT_OUTPUT,
            0,
            &CreateWindowAux::new()
                .background_pixel(0x0016_325c)
                .event_mask(
                    EventMask::EXPOSURE
                        | EventMask::KEY_PRESS
                        | EventMask::STRUCTURE_NOTIFY
                        | EventMask::BUTTON_PRESS
                        | EventMask::FOCUS_CHANGE
                        // To delete what a clipboard owner writes to our window unasked.
                        | EventMask::PROPERTY_CHANGE,
                ),
        )
        .map_err(fail)?;
        conn.create_gc(gc, window, &CreateGCAux::new())
            .map_err(fail)?;
        set_properties(&conn, window, &atoms, &config.window_title, width, height)?;

        let keymap = fetch_keymap(&conn, min_keycode, max_keycode)?;
        conn.map_window(window).map_err(fail)?;
        conn.flush().map_err(fail)?;
        Ok(Self {
            config,
            conn,
            window,
            gc,
            depth,
            little_endian,
            atoms,
            keymap,
            renderer,
            entry,
            clipboard,
            note: None,
            rejection: None,
            grabbed: false,
            closed: false,
        })
    }

    /// Waits until the window is viewable. A grab on an unmapped window fails.
    fn wait_mapped(&self) -> Result<(), PromptError> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.next_event(remaining)? {
                Some(Event::MapNotify(e)) if e.window == self.window => return Ok(()),
                None if Instant::now() >= deadline => {
                    return Err(PromptError::Failed(
                        "the dialog window was never mapped".to_owned(),
                    ));
                }
                Some(_) | None => {}
            }
        }
    }

    /// Takes the keyboard and then the pointer, trying again when the server refuses. Both or
    /// neither: a half grab is released.
    fn grab(&mut self) -> Result<(), PromptError> {
        let mut last = "no attempt was made".to_owned();
        for attempt in 0..self.config.grab_attempts.max(1) {
            if attempt > 0 {
                sleep(self.config.grab_retry_interval);
            }
            let keyboard = self
                .conn
                .grab_keyboard(
                    false,
                    self.window,
                    CURRENT_TIME,
                    GrabMode::ASYNC,
                    GrabMode::ASYNC,
                )
                .map_err(fail)?
                .reply()
                .map_err(fail)?
                .status;
            if keyboard != GrabStatus::SUCCESS {
                last = format!("keyboard grab: {keyboard:?}");
                continue;
            }
            let pointer = self
                .conn
                .grab_pointer(
                    false,
                    self.window,
                    EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE,
                    GrabMode::ASYNC,
                    GrabMode::ASYNC,
                    NONE,
                    NONE,
                    CURRENT_TIME,
                )
                .map_err(fail)?
                .reply()
                .map_err(fail)?
                .status;
            if pointer != GrabStatus::SUCCESS {
                let _ = self.conn.ungrab_keyboard(CURRENT_TIME);
                let _ = self.conn.flush();
                last = format!("pointer grab: {pointer:?}");
                continue;
            }
            self.conn
                .set_input_focus(InputFocus::PARENT, self.window, CURRENT_TIME)
                .map_err(fail)?;
            self.grabbed = true;
            return Ok(());
        }
        Err(PromptError::GrabFailed(last))
    }

    fn release(&mut self) {
        let _ = self.conn.ungrab_keyboard(CURRENT_TIME);
        let _ = self.conn.ungrab_pointer(CURRENT_TIME);
        let _ = self.conn.flush();
        self.grabbed = false;
    }

    fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.release();
        let _ = self.conn.destroy_window(self.window);
        let _ = self.conn.flush();
    }

    /// The next event, waiting at most `timeout`.
    ///
    /// Sending requests and waiting for replies can queue events inside the connection without
    /// the socket becoming readable again, so the queue is checked after the flush and before
    /// the wait. Otherwise a key press could sit unseen until the timeout.
    fn next_event(&self, timeout: Duration) -> Result<Option<Event>, PromptError> {
        self.conn.flush().map_err(fail)?;
        if let Some(event) = self.conn.poll_for_event().map_err(fail)? {
            return Ok(Some(event));
        }
        let timeout = Timespec {
            tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(timeout.subsec_nanos()),
        };
        let mut fds = [PollFd::new(self.conn.stream(), PollFlags::IN)];
        // A signal or a timeout only makes the caller look again.
        let _ = poll(&mut fds, Some(&timeout));
        self.conn.poll_for_event().map_err(fail)
    }

    fn present(&self, frame: &Frame) -> Result<(), PromptError> {
        let row_bytes = frame.width as usize * 4;
        let limit = self.conn.maximum_request_bytes().saturating_sub(64);
        let rows_per_request = (limit / row_bytes.max(1)).max(1);
        let width = u16::try_from(frame.width).map_err(fail)?;
        let mut y = 0usize;
        for chunk in frame.pixels.chunks(rows_per_request * frame.width as usize) {
            let rows = chunk.len() / frame.width as usize;
            let mut data = Vec::with_capacity(chunk.len() * 4);
            for pixel in chunk {
                data.extend_from_slice(&if self.little_endian {
                    pixel.to_le_bytes()
                } else {
                    pixel.to_be_bytes()
                });
            }
            self.conn
                .put_image(
                    ImageFormat::Z_PIXMAP,
                    self.window,
                    self.gc,
                    width,
                    u16::try_from(rows).map_err(fail)?,
                    0,
                    i16::try_from(y).map_err(fail)?,
                    0,
                    self.depth,
                    &data,
                )
                .map_err(fail)?;
            y += rows;
        }
        self.conn.flush().map_err(fail)
    }

    fn redraw(&mut self, released_until: Option<Instant>) -> Result<(), PromptError> {
        let lengths = self.entry.lengths();
        let released_secs = released_until
            .map(|until| until.saturating_duration_since(Instant::now()).as_secs() + 1);
        let frame = self.renderer.draw(&Dynamic {
            lengths: &lengths,
            focus: self.entry.focus(),
            released_secs,
            note: self.note.as_deref(),
            rejection: self.rejection.as_deref(),
        });
        self.present(&frame)
    }

    fn run(
        &mut self,
        form: &Form,
        review: &mut dyn FnMut(&Answer) -> Review,
    ) -> Result<Answer, PromptError> {
        self.wait_mapped()?;
        self.grab()?;
        self.redraw(None)?;

        let mut state = LoopState {
            deadline: Instant::now() + self.config.inactivity_timeout,
            released_until: None,
            next_tick: Instant::now(),
        };
        loop {
            let now = Instant::now();
            if now >= state.deadline {
                return Err(PromptError::TimedOut);
            }
            let mut wake = state.deadline;
            if let Some(until) = state.released_until {
                if now >= until {
                    state.released_until = None;
                    self.grab()?;
                    self.redraw(None)?;
                } else {
                    if now >= state.next_tick {
                        state.next_tick = now + Duration::from_secs(1);
                        self.redraw(state.released_until)?;
                    }
                    wake = wake.min(until).min(state.next_tick);
                }
            }
            if let Some(deadline) = self.clipboard.deadline() {
                wake = wake.min(deadline);
            }
            let wait = wake.saturating_duration_since(Instant::now());
            let event = self.next_event(wait)?;
            let verdict = self
                .clipboard
                .expire(&self.conn, self.window, Instant::now());
            self.apply_paste(verdict, &state)?;
            if let Some(event) = event
                && let Some(answer) = self.handle(&event, form, &mut state, review)?
            {
                return Ok(answer);
            }
        }
    }

    /// Handles one event. `Ok(Some(_))` ends the dialog with an answer.
    fn handle(
        &mut self,
        event: &Event,
        form: &Form,
        state: &mut LoopState,
        review: &mut dyn FnMut(&Answer) -> Review,
    ) -> Result<Option<Answer>, PromptError> {
        match event {
            Event::KeyPress(press) => {
                // A key sent with `SendEvent` is delivered to a grabbing window with the flag
                // set. Only keys from the server's own input count.
                if press.response_type & 0x80 != 0 || press.event != self.window {
                    return Ok(None);
                }
                state.deadline = Instant::now() + self.config.inactivity_timeout;
                let key = self.keymap.decode(press.detail, u16::from(press.state));
                // While the owner is asked, the focus must not move and nothing is typed: the
                // text would land in whatever field has the focus when it arrives.
                if self.clipboard.is_pending() && key != Key::Escape {
                    return Ok(None);
                }
                let had_note = self.note.take().is_some();
                match self.entry.key(key) {
                    Step::Redraw => self.redraw(state.released_until)?,
                    Step::Paste => {
                        if had_note {
                            self.redraw(state.released_until)?;
                        }
                        self.clipboard
                            .request(&self.conn, self.window, press.time)?;
                    }
                    Step::PasteRefused(why) => {
                        self.note = Some(why.notice().into_owned());
                        self.redraw(state.released_until)?;
                    }
                    Step::Submit => {
                        let answer = self.finish(form.mode);
                        match review(&answer) {
                            Review::Done => return Ok(Some(answer)),
                            Review::Retry(why) => self.retry(answer, why, state)?,
                        }
                    }
                    Step::Cancel => {
                        return match form.mode {
                            Mode::Secrets => Err(PromptError::Cancelled),
                            Mode::Confirm => Err(PromptError::NotConfirmed),
                            Mode::Message => Ok(Some(Answer::Confirmed)),
                        };
                    }
                    Step::ToggleYield if form.mode == Mode::Secrets => {
                        if state.released_until.is_some() {
                            state.released_until = None;
                            self.grab()?;
                        } else {
                            self.release();
                            state.released_until =
                                Some(Instant::now() + self.config.yield_duration);
                        }
                        state.next_tick = Instant::now();
                        self.redraw(state.released_until)?;
                    }
                    Step::Idle | Step::ToggleYield => {
                        if had_note {
                            self.redraw(state.released_until)?;
                        }
                    }
                }
            }
            Event::SelectionNotify(e) => {
                let verdict = self
                    .clipboard
                    .selection_notify(&self.conn, self.window, e)?;
                self.apply_paste(verdict, state)?;
            }
            Event::PropertyNotify(e) => self.clipboard.sweep(&self.conn, self.window, e),
            Event::Expose(e) if e.window == self.window && e.count == 0 => {
                self.redraw(state.released_until)?;
            }
            Event::MappingNotify(e) if e.request == Mapping::KEYBOARD => {
                let setup = self.conn.setup();
                let (min, max) = (setup.min_keycode, setup.max_keycode);
                self.keymap = fetch_keymap(&self.conn, min, max)?;
            }
            Event::ClientMessage(message) if self.is_close_request(message) => {
                return Err(PromptError::Cancelled);
            }
            _ => {}
        }
        Ok(None)
    }

    /// Puts the clipboard text into the focused field and shows the result, or shows why not.
    fn apply_paste(&mut self, verdict: Verdict, state: &LoopState) -> Result<(), PromptError> {
        let Some(result) = verdict else {
            return Ok(());
        };
        let outcome = result.and_then(|pasted| self.entry.paste(&pasted));
        self.note = Some(match outcome {
            Ok(chars) => pasted_notice(chars),
            Err(why) => Refusal::notice(why).into_owned(),
        });
        self.redraw(state.released_until)
    }

    fn is_close_request(&self, message: &ClientMessageEvent) -> bool {
        message.type_ == self.atoms.wm_protocols
            && message.format == 32
            && message.data.as_data32().first() == Some(&self.atoms.wm_delete_window)
    }

    /// The answer was refused: keeps the window and the grabs, empties the fields, shows `why`
    /// and gives the user the whole inactivity timeout again.
    fn retry(
        &mut self,
        answer: Answer,
        why: String,
        state: &mut LoopState,
    ) -> Result<(), PromptError> {
        if let Answer::Secrets { secrets, .. } = answer {
            self.entry.restore(secrets);
        }
        self.note = None;
        self.rejection = Some(why);
        state.deadline = Instant::now() + self.config.inactivity_timeout;
        self.redraw(state.released_until)
    }

    fn finish(&mut self, mode: Mode) -> Answer {
        if mode == Mode::Secrets {
            Answer::Secrets {
                secrets: self.entry.take_secrets(),
                pasted: self.entry.pasted(),
            }
        } else {
            Answer::Confirmed
        }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.close();
    }
}

fn fetch_keymap(
    conn: &RustConnection,
    min_keycode: u8,
    max_keycode: u8,
) -> Result<Keymap, PromptError> {
    let count = max_keycode.saturating_sub(min_keycode).saturating_add(1);
    let reply = conn
        .get_keyboard_mapping(min_keycode, count)
        .map_err(fail)?
        .reply()
        .map_err(fail)?;
    Ok(Keymap::new(
        min_keycode,
        reply.keysyms_per_keycode,
        reply.keysyms,
    ))
}

fn set_properties(
    conn: &RustConnection,
    window: Window,
    atoms: &Atoms,
    title: &str,
    width: u32,
    height: u32,
) -> Result<(), PromptError> {
    conn.change_property8(
        PropMode::REPLACE,
        window,
        AtomEnum::WM_NAME,
        AtomEnum::STRING,
        title.as_bytes(),
    )
    .map_err(fail)?;
    conn.change_property8(
        PropMode::REPLACE,
        window,
        atoms.net_wm_name,
        atoms.utf8_string,
        title.as_bytes(),
    )
    .map_err(fail)?;
    conn.change_property8(
        PropMode::REPLACE,
        window,
        AtomEnum::WM_CLASS,
        AtomEnum::STRING,
        b"sp-pinentry\0SecurePinentry\0",
    )
    .map_err(fail)?;
    conn.change_property32(
        PropMode::REPLACE,
        window,
        atoms.wm_protocols,
        AtomEnum::ATOM,
        &[atoms.wm_delete_window],
    )
    .map_err(fail)?;
    conn.change_property32(
        PropMode::REPLACE,
        window,
        atoms.net_wm_window_type,
        AtomEnum::ATOM,
        &[atoms.net_wm_window_type_dialog],
    )
    .map_err(fail)?;
    conn.change_property32(
        PropMode::REPLACE,
        window,
        atoms.net_wm_state,
        AtomEnum::ATOM,
        &[atoms.net_wm_state_above],
    )
    .map_err(fail)?;
    // A fixed size: the renderer lays out for exactly this window.
    let size = (
        i32::try_from(width).map_err(fail)?,
        i32::try_from(height).map_err(fail)?,
    );
    WmSizeHints {
        min_size: Some(size),
        max_size: Some(size),
        ..WmSizeHints::new()
    }
    .set_normal_hints(conn, window)
    .map_err(fail)?;
    Ok(())
}
