//! Layout and rasterization of the dialog.
//!
//! Input fields expose only their character counts. The optional Verification Phrase is borrowed
//! from locked memory and rasterized without allocating plaintext layout strings.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]

use std::collections::HashMap;

use fontdue::{Font, FontSettings, Metrics};

use crate::form::{Form, InfoKind, Mode};

const FONT_REGULAR: &[u8] = include_bytes!("../assets/DejaVuSans.ttf");
const FONT_BOLD: &[u8] = include_bytes!("../assets/DejaVuSans-Bold.ttf");

/// Width of the window in pixels.
pub(crate) const WIDTH: u32 = 640;
const FRAME: u32 = 6;
const MARGIN: u32 = 28;
const HEADER: u32 = 52;

const FRAME_COLOR: u32 = 0x0016_325c;
const BG: u32 = 0x00f7_f7f2;
const TEXT: u32 = 0x001a_1a1a;
const MUTED: u32 = 0x0050_5a68;
const WHITE: u32 = 0x00ff_ffff;
const UNTRUSTED_BG: u32 = 0x00ff_f1cc;
const UNTRUSTED_EDGE: u32 = 0x00c8_8a00;
const PHRASE_BG: u32 = 0x00dd_f1df;
const PHRASE_EDGE: u32 = 0x002e_7d32;
const ERROR_COLOR: u32 = 0x00b0_0020;
const FIELD_EDGE: u32 = 0x0088_8888;
const FIELD_FOCUS: u32 = 0x001a_5fb4;
const DOT: u32 = 0x0011_1111;
const GOOD: u32 = 0x002e_7d32;
const WARN: u32 = 0x00b2_4a00;

const CAPTION_PX: f32 = 13.0;
const TEXT_PX: f32 = 16.0;
const LABEL_PX: f32 = 15.0;
const TITLE_PX: f32 = 21.0;
const HINT_PX: f32 = 13.0;
const LINE_HEIGHT: u32 = 21;
const FIELD_HEIGHT: u32 = 40;
const DOT_RADIUS: f32 = 5.5;
const DOT_STEP: u32 = 18;
const CARET_WIDTH: u32 = 2;
const CARET_HEIGHT: u32 = 24;
/// The most text the renderer looks at per block; the rest is cut.
const MAX_TEXT_CHARS: usize = 4000;

#[derive(Debug, Clone, Copy)]
struct Rect {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
}

#[derive(Debug)]
enum Op {
    Phrase {
        phrase: std::sync::Arc<sp_secmem::SecretBuf>,
        y: u32,
    },
    Fill(Rect, u32),
    Border(Rect, u32, u32),
    Text {
        x: u32,
        baseline: u32,
        text: String,
        px: f32,
        bold: bool,
        color: u32,
    },
}

/// A picture of the dialog, `0x00RRGGBB` per pixel.
pub(crate) struct Frame {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) pixels: Vec<u32>,
}

impl Frame {
    fn new(width: u32, height: u32, color: u32) -> Self {
        Self {
            width,
            height,
            pixels: vec![color; width as usize * height as usize],
        }
    }

    fn blend(&mut self, x: i64, y: i64, color: u32, coverage: u32) {
        if x < 0 || y < 0 || x >= i64::from(self.width) || y >= i64::from(self.height) {
            return;
        }
        let index = (y as usize) * self.width as usize + x as usize;
        let Some(pixel) = self.pixels.get_mut(index) else {
            return;
        };
        let coverage = coverage.min(255);
        let mix = |fg: u32, bg: u32| (fg * coverage + bg * (255 - coverage)) / 255;
        let r = mix((color >> 16) & 0xff, (*pixel >> 16) & 0xff);
        let g = mix((color >> 8) & 0xff, (*pixel >> 8) & 0xff);
        let b = mix(color & 0xff, *pixel & 0xff);
        *pixel = (r << 16) | (g << 8) | b;
    }

    fn fill(&mut self, rect: Rect, color: u32) {
        for y in rect.y..(rect.y + rect.h).min(self.height) {
            for x in rect.x..(rect.x + rect.w).min(self.width) {
                self.blend(i64::from(x), i64::from(y), color, 255);
            }
        }
    }

    fn border(&mut self, rect: Rect, thickness: u32, color: u32) {
        let t = thickness.min(rect.w / 2).min(rect.h / 2);
        self.fill(Rect { h: t, ..rect }, color);
        self.fill(
            Rect {
                y: rect.y + rect.h - t,
                h: t,
                ..rect
            },
            color,
        );
        self.fill(Rect { w: t, ..rect }, color);
        self.fill(
            Rect {
                x: rect.x + rect.w - t,
                w: t,
                ..rect
            },
            color,
        );
    }

    fn dot(&mut self, cx: f32, cy: f32, radius: f32, color: u32) {
        let reach = radius.ceil() as i64 + 1;
        for dy in -reach..=reach {
            for dx in -reach..=reach {
                let x = cx.floor() as i64 + dx;
                let y = cy.floor() as i64 + dy;
                let px = x as f32 + 0.5 - cx;
                let py = y as f32 + 0.5 - cy;
                let distance = (px * px + py * py).sqrt();
                let coverage = (radius + 0.5 - distance).clamp(0.0, 1.0);
                if coverage > 0.0 {
                    self.blend(x, y, color, (coverage * 255.0) as u32);
                }
            }
        }
    }
}

/// What changes while the dialog is open.
pub(crate) struct Dynamic<'a> {
    /// Characters per field.
    pub(crate) lengths: &'a [usize],
    pub(crate) focus: usize,
    /// Seconds left of a grab release, or `None` while the grabs are held.
    pub(crate) released_secs: Option<u64>,
    /// A short note under the fields, for example the result of a paste.
    pub(crate) note: Option<&'a str>,
    /// Why the last answer was refused. Shown on the line of the note, in the error colour, while
    /// no note is shown.
    pub(crate) rejection: Option<&'a str>,
}

type GlyphKey = (char, u32, bool);

/// Lays out a form once and draws it as often as needed.
pub(crate) struct Renderer {
    regular: Font,
    bold: Font,
    glyphs: HashMap<GlyphKey, (Metrics, Vec<u8>)>,
    ops: Vec<Op>,
    field_boxes: Vec<Rect>,
    note_line: u32,
    status_line: u32,
    height: u32,
    field_count: usize,
}

impl Renderer {
    /// Lays `form` out.
    pub(crate) fn new(form: &Form) -> Result<Self, String> {
        let load = |data: &[u8]| {
            Font::from_bytes(data, FontSettings::default()).map_err(|e| format!("font: {e}"))
        };
        let mut this = Self {
            regular: load(FONT_REGULAR)?,
            bold: load(FONT_BOLD)?,
            glyphs: HashMap::new(),
            ops: Vec::new(),
            field_boxes: Vec::new(),
            note_line: 0,
            status_line: 0,
            height: 0,
            field_count: form.fields.len(),
        };
        this.layout(form);
        Ok(this)
    }

    pub(crate) const fn size(&self) -> (u32, u32) {
        (WIDTH, self.height)
    }

    /// Where the phrase line that starts at `start` ends: as many characters as fit the width,
    /// and at least one.
    fn phrase_line_end(&mut self, bytes: &[u8], start: usize) -> usize {
        let limit = (WIDTH - 2 * MARGIN - 20) as f32;
        let mut width = 0.0;
        for (i, &byte) in bytes.iter().enumerate().skip(start) {
            width += self.glyph(char::from(byte), TEXT_PX, false).0.advance_width;
            if width > limit && i > start {
                return i;
            }
        }
        bytes.len()
    }

    /// How many lines the phrase takes.
    fn phrase_lines(&mut self, bytes: &[u8]) -> u32 {
        let mut start = 0;
        let mut lines = 0;
        while start < bytes.len() {
            start = self.phrase_line_end(bytes, start);
            lines += 1;
        }
        lines.max(1)
    }

    fn glyph(&mut self, c: char, px: f32, bold: bool) -> &(Metrics, Vec<u8>) {
        let key = (c, px.to_bits(), bold);
        self.glyphs.entry(key).or_insert_with(|| {
            let font = if bold { &self.bold } else { &self.regular };
            font.rasterize(c, px)
        })
    }

    fn advance(&mut self, c: char, px: f32, bold: bool) -> f32 {
        self.glyph(c, px, bold).0.advance_width
    }

    /// Breaks `clean` into lines of at most `width` pixels.
    fn break_lines(&mut self, clean: &str, px: f32, width: u32) -> Vec<String> {
        let limit = width as f32;
        let space = self.advance(' ', px, false);
        let mut lines: Vec<String> = Vec::new();
        for paragraph in clean.split('\n') {
            let mut line = String::new();
            let mut line_width = 0.0f32;
            for word in paragraph.split(' ').filter(|w| !w.is_empty()) {
                let word_width: f32 = word.chars().map(|c| self.advance(c, px, false)).sum();
                let needed = if line.is_empty() {
                    word_width
                } else {
                    line_width + space + word_width
                };
                if needed <= limit {
                    if !line.is_empty() {
                        line.push(' ');
                    }
                    line.push_str(word);
                    line_width = needed;
                    continue;
                }
                if !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                    line_width = 0.0;
                }
                // A word longer than a line breaks at the width.
                for c in word.chars() {
                    let advance = self.advance(c, px, false);
                    if line_width + advance > limit && !line.is_empty() {
                        lines.push(std::mem::take(&mut line));
                        line_width = 0.0;
                    }
                    line.push(c);
                    line_width += advance;
                }
            }
            lines.push(line);
        }
        lines
    }

    /// Wraps `text` into at most `max_lines` lines of at most `width` pixels; text that does not
    /// fit ends in an ellipsis.
    fn wrap(&mut self, text: &str, px: f32, width: u32, max_lines: usize) -> Vec<String> {
        let mut lines = self.break_lines(&sanitize(text), px, width);
        while lines.len() > 1 && lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        if lines.len() > max_lines {
            lines.truncate(max_lines);
            if let Some(last) = lines.last_mut() {
                let ellipsis = self.advance('\u{2026}', px, false);
                let mut used: f32 = last.chars().map(|c| self.advance(c, px, false)).sum();
                while used + ellipsis > width as f32 {
                    let Some(c) = last.pop() else { break };
                    used -= self.advance(c, px, false);
                }
                last.push('\u{2026}');
            }
        }
        lines
    }

    fn layout(&mut self, form: &Form) {
        let inner = WIDTH - 2 * MARGIN;
        let mut y = FRAME;

        // Header band.
        self.ops.push(Op::Fill(
            Rect {
                x: 0,
                y: 0,
                w: WIDTH,
                h: FRAME + HEADER,
            },
            FRAME_COLOR,
        ));
        let title = match form.mode {
            Mode::Secrets => "SECURE PINENTRY",
            Mode::Confirm => "SECURE PINENTRY: CONFIRM",
            Mode::Message => "SECURE PINENTRY: MESSAGE",
        };
        self.ops.push(Op::Text {
            x: MARGIN,
            baseline: FRAME + HEADER / 2 + 8,
            text: title.to_owned(),
            px: TITLE_PX,
            bold: true,
            color: WHITE,
        });
        y += HEADER + 18;

        // Information, error and fields.
        if let Some(phrase) = &form.verification_phrase {
            let height = 30 + self.phrase_lines(phrase.as_bytes()) * LINE_HEIGHT;
            self.ops.push(Op::Fill(
                Rect {
                    x: MARGIN - 6,
                    y,
                    w: inner + 12,
                    h: height,
                },
                PHRASE_BG,
            ));
            self.ops.push(Op::Border(
                Rect {
                    x: MARGIN - 6,
                    y,
                    w: inner + 12,
                    h: height,
                },
                2,
                PHRASE_EDGE,
            ));
            self.ops.push(Op::Text {
                x: MARGIN + 10,
                baseline: y + 20,
                text: InfoKind::VerificationPhrase.caption().to_owned(),
                px: CAPTION_PX,
                bold: true,
                color: PHRASE_EDGE,
            });
            self.ops.push(Op::Phrase {
                phrase: phrase.clone(),
                y: y + 40,
            });
            y += height + 12;
        }
        for info in &form.info {
            y = self.info_block(info.kind, &info.text, y, inner);
        }
        if let Some(error) = &form.error {
            let lines = self.wrap(error, TEXT_PX, inner - 16, 3);
            self.ops.push(Op::Text {
                x: MARGIN,
                baseline: y + 12,
                text: "Message from the program (untrusted)".to_owned(),
                px: CAPTION_PX,
                bold: true,
                color: ERROR_COLOR,
            });
            y += 18;
            for line in lines {
                self.ops.push(Op::Text {
                    x: MARGIN,
                    baseline: y + 15,
                    text: line,
                    px: TEXT_PX,
                    bold: false,
                    color: ERROR_COLOR,
                });
                y += LINE_HEIGHT;
            }
            y += 12;
        }
        for field in &form.fields {
            self.ops.push(Op::Text {
                x: MARGIN,
                baseline: y + 14,
                text: sanitize(&field.label).replace('\n', " "),
                px: LABEL_PX,
                bold: true,
                color: TEXT,
            });
            y += 22;
            self.field_boxes.push(Rect {
                x: MARGIN,
                y,
                w: inner,
                h: FIELD_HEIGHT,
            });
            y += FIELD_HEIGHT + 16;
        }

        // A line for notes, a line for the grab status, then the key hints.
        self.note_line = y + 14;
        y += 24;
        self.status_line = y + 14;
        y += 24;
        let hints = match (form.mode, self.field_count) {
            (Mode::Secrets, n) if n > 1 => {
                "Enter: next / OK    Tab: switch field    Esc: cancel    F2: let auto-type in"
            }
            (Mode::Secrets, _) => "Enter: OK    Esc: cancel    F2: let auto-type in",
            (Mode::Confirm, _) => "Enter: OK    Esc: cancel",
            (Mode::Message, _) => "Enter: OK",
        };
        self.ops.push(Op::Fill(
            Rect {
                x: FRAME,
                y,
                w: WIDTH - 2 * FRAME,
                h: 1,
            },
            0x00cc_ccc4,
        ));
        y += 10;
        self.ops.push(Op::Text {
            x: MARGIN,
            baseline: y + 13,
            text: hints.to_owned(),
            px: HINT_PX,
            bold: false,
            color: MUTED,
        });
        y += 30;
        self.height = y + FRAME;
    }

    fn info_block(&mut self, kind: InfoKind, text: &str, mut y: u32, inner: u32) -> u32 {
        let (bg, edge) = match kind {
            InfoKind::UntrustedText => (Some(UNTRUSTED_BG), UNTRUSTED_EDGE),
            InfoKind::VerificationPhrase => (Some(PHRASE_BG), PHRASE_EDGE),
            _ => (None, MUTED),
        };
        let pad = if bg.is_some() { 10 } else { 0 };
        let lines = self.wrap(text, TEXT_PX, inner - 2 * pad, kind.max_lines());
        let height = 18 + lines.len() as u32 * LINE_HEIGHT + 2 * pad;
        if let Some(bg) = bg {
            let rect = Rect {
                x: MARGIN - 6,
                y,
                w: inner + 12,
                h: height,
            };
            self.ops.push(Op::Fill(rect, bg));
            self.ops.push(Op::Border(rect, 2, edge));
        }
        let x = MARGIN + pad;
        let top = y + pad;
        self.ops.push(Op::Text {
            x,
            baseline: top + 12,
            text: kind.caption().to_owned(),
            px: CAPTION_PX,
            bold: true,
            color: if bg.is_some() { edge } else { MUTED },
        });
        for (i, line) in lines.into_iter().enumerate() {
            self.ops.push(Op::Text {
                x,
                baseline: top + 18 + i as u32 * LINE_HEIGHT + 15,
                text: line,
                px: TEXT_PX,
                bold: false,
                color: TEXT,
            });
        }
        y += height + 12;
        y
    }

    fn draw_text(
        &mut self,
        frame: &mut Frame,
        x: u32,
        baseline: u32,
        text: &str,
        px: f32,
        bold: bool,
        color: u32,
    ) {
        let mut pen = x as f32;
        for c in text.chars() {
            let (metrics, coverage) = self.glyph(c, px, bold);
            let metrics = *metrics;
            let left = pen.round() as i64 + i64::from(metrics.xmin);
            let top = i64::from(baseline) - i64::from(metrics.ymin) - metrics.height as i64;
            for row in 0..metrics.height {
                for col in 0..metrics.width {
                    let value = coverage
                        .get(row * metrics.width + col)
                        .copied()
                        .unwrap_or(0);
                    if value != 0 {
                        frame.blend(left + col as i64, top + row as i64, color, u32::from(value));
                    }
                }
            }
            pen += metrics.advance_width;
        }
    }

    /// Draws the dialog.
    pub(crate) fn draw(&mut self, state: &Dynamic<'_>) -> Frame {
        let (width, height) = self.size();
        let mut frame = Frame::new(width, height, BG);
        let ops = std::mem::take(&mut self.ops);
        for op in &ops {
            match op {
                Op::Phrase { phrase, y } => {
                    // Draw borrowed ASCII slices, without plaintext copies.
                    let bytes = phrase.as_bytes();
                    let mut start = 0;
                    let mut baseline = *y;
                    while start < bytes.len() {
                        let end = self.phrase_line_end(bytes, start);
                        if let Ok(text) =
                            std::str::from_utf8(bytes.get(start..end).unwrap_or_default())
                        {
                            self.draw_text(
                                &mut frame,
                                MARGIN + 10,
                                baseline,
                                text,
                                TEXT_PX,
                                false,
                                TEXT,
                            );
                        }
                        start = end;
                        baseline += LINE_HEIGHT;
                    }
                }
                Op::Fill(rect, color) => frame.fill(*rect, *color),
                Op::Border(rect, thickness, color) => frame.border(*rect, *thickness, *color),
                Op::Text {
                    x,
                    baseline,
                    text,
                    px,
                    bold,
                    color,
                } => self.draw_text(&mut frame, *x, *baseline, text, *px, *bold, *color),
            }
        }
        self.ops = ops;
        self.dynamic(&mut frame, state);
        let outline = Rect {
            x: 0,
            y: 0,
            w: width,
            h: height,
        };
        frame.border(outline, FRAME, FRAME_COLOR);
        frame
    }

    fn dynamic(&mut self, frame: &mut Frame, state: &Dynamic<'_>) {
        for (i, rect) in self.field_boxes.iter().enumerate() {
            frame.fill(*rect, WHITE);
            let focused = i == state.focus;
            frame.border(
                *rect,
                if focused { 3 } else { 1 },
                if focused { FIELD_FOCUS } else { FIELD_EDGE },
            );
            let count = state.lengths.get(i).copied().unwrap_or(0);
            let room = (rect.w.saturating_sub(24) / DOT_STEP) as usize;
            let shown = count.min(room);
            let cy = rect.y + rect.h / 2;
            for n in 0..shown {
                let cx = rect.x + 16 + n as u32 * DOT_STEP + DOT_STEP / 2;
                frame.dot(cx as f32, cy as f32, DOT_RADIUS, DOT);
            }
            if focused {
                // The text cursor: where the next character goes. It depends only on the count
                // of characters, like the dots.
                frame.fill(
                    Rect {
                        x: rect.x + 16 + shown as u32 * DOT_STEP + 1,
                        y: cy.saturating_sub(CARET_HEIGHT / 2),
                        w: CARET_WIDTH,
                        h: CARET_HEIGHT,
                    },
                    DOT,
                );
            }
        }
        let shown = state
            .note
            .map(|note| (note, TEXT, false))
            .or_else(|| state.rejection.map(|why| (why, ERROR_COLOR, true)));
        if let Some((text, color, bold)) = shown {
            let size = HINT_PX + 1.0;
            let lines = self.wrap(text, size, WIDTH - 2 * MARGIN, 1);
            if let Some(line) = lines.first() {
                self.draw_text(frame, MARGIN, self.note_line, line, size, bold, color);
            }
        }
        let (text, color) = match state.released_secs {
            None => ("Keyboard and pointer are grabbed.".to_owned(), GOOD),
            Some(secs) => (
                format!("Grabs released for {secs} s: auto-type can reach this window."),
                WARN,
            ),
        };
        let lines = self.wrap(&text, HINT_PX, WIDTH - 2 * MARGIN, 1);
        if let Some(line) = lines.first() {
            self.draw_text(frame, MARGIN, self.status_line, line, HINT_PX, true, color);
        }
    }
}

/// Text from a client made safe to draw: control and bidirectional formatting characters are
/// dropped or replaced, so it cannot rearrange what the user reads.
fn sanitize(text: &str) -> String {
    text.chars()
        .take(MAX_TEXT_CHARS)
        .filter_map(|c| match c {
            '\n' => Some('\n'),
            '\t' | '\r' => Some(' '),
            c if c.is_control() => Some(' '),
            '\u{00ad}'
            | '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}' => None,
            c => Some(c),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;
    use crate::form::{Field, InfoKind};

    fn state(lengths: &[usize]) -> Dynamic<'_> {
        Dynamic {
            lengths,
            focus: 0,
            released_secs: None,
            note: None,
            rejection: None,
        }
    }

    fn form() -> Form {
        Form::secrets(vec![Field::passphrase("Passphrase:")]).with_info(
            InfoKind::UntrustedText,
            "Please enter the passphrase to unlock the key",
        )
    }

    #[test]
    fn the_picture_depends_on_the_count_of_characters_only() {
        let mut renderer = Renderer::new(&form()).unwrap();
        let empty = renderer.draw(&state(&[0]));
        let six = renderer.draw(&state(&[6]));
        let again = renderer.draw(&state(&[6]));
        assert_ne!(empty.pixels, six.pixels);
        assert_eq!(six.pixels, again.pixels);
        assert_eq!(six.pixels.len(), (six.width * six.height) as usize);
    }

    #[test]
    fn only_the_focused_field_shows_a_text_cursor() {
        let two = Form::secrets(vec![
            Field::passphrase("Passphrase:"),
            Field::passphrase("PIN:"),
        ]);
        let mut renderer = Renderer::new(&two).unwrap();
        let dark_pixels = |frame: &Frame, rect: Rect| {
            (rect.y..rect.y + rect.h)
                .flat_map(|y| (rect.x..rect.x + rect.w).map(move |x| (x, y)))
                .filter(|(x, y)| frame.pixels[(y * frame.width + x) as usize] == DOT)
                .count()
        };
        let boxes = renderer.field_boxes.clone();
        let first = renderer.draw(&state(&[0, 0]));
        assert!(
            dark_pixels(&first, boxes[0]) > 0,
            "no cursor in the focused field"
        );
        assert_eq!(
            dark_pixels(&first, boxes[1]),
            0,
            "cursor in an unfocused field"
        );
    }

    #[test]
    fn long_text_is_cut_to_the_line_budget_and_controls_are_dropped() {
        let mut renderer = Renderer::new(&form()).unwrap();
        let long = "word ".repeat(2000);
        let lines = renderer.wrap(&long, TEXT_PX, 400, 3);
        assert_eq!(lines.len(), 3);
        assert!(lines[2].ends_with('…'));
        assert_eq!(sanitize("a\u{202e}b\u{7}c\u{200b}d\te"), "ab cd e");
    }

    #[test]
    fn an_unbreakable_word_is_broken_at_the_width() {
        let mut renderer = Renderer::new(&form()).unwrap();
        let lines = renderer.wrap(&"W".repeat(200), TEXT_PX, 200, 20);
        assert!(lines.len() > 3);
        for line in &lines {
            let width: f32 = line
                .chars()
                .map(|c| renderer.advance(c, TEXT_PX, false))
                .sum();
            assert!(width <= 200.0);
        }
    }
}
