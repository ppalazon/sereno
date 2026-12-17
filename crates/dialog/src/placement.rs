//! Where the dialog window goes: on the monitor that has the user's attention, not across the
//! seam of a multi-monitor desktop.
//!
//! The anchor point is the centre of the window that has focus (`_NET_ACTIVE_WINDOW`), else the
//! pointer. Monitors come from `RandR` 1.5. Any failure falls back to the whole screen, which is
//! what a single monitor reports anyway. The anchor only picks a monitor; it never reaches the
//! window's content, so a client that lies about it can only move the dialog.

use x11rb::protocol::randr::ConnectionExt as _;
use x11rb::protocol::xproto::{Atom, AtomEnum, ConnectionExt, Window};
use x11rb::rust_connection::RustConnection;

/// A rectangle of screen pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Area {
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) width: u32,
    pub(crate) height: u32,
}

impl Area {
    fn contains(&self, (x, y): (i32, i32)) -> bool {
        let right = i64::from(self.x) + i64::from(self.width);
        let bottom = i64::from(self.y) + i64::from(self.height);
        x >= self.x && y >= self.y && i64::from(x) < right && i64::from(y) < bottom
    }
}

/// The monitor that holds `anchor`, or `screen` when none does.
pub(crate) fn area_for(monitors: &[Area], anchor: Option<(i32, i32)>, screen: Area) -> Area {
    anchor
        .and_then(|point| monitors.iter().copied().find(|m| m.contains(point)))
        .unwrap_or(screen)
}

/// The top-left corner of a `width` x `height` window centred horizontally in `area` and at a
/// third of its height. Clamped so the window stays inside `area` when it fits.
pub(crate) fn position(area: Area, width: u32, height: u32) -> (i16, i16) {
    let offset =
        |size: u32, window: u32, divisor: u32| i64::from(size.saturating_sub(window) / divisor);
    let x = i64::from(area.x) + offset(area.width, width, 2);
    let y = i64::from(area.y) + offset(area.height, height, 3);
    (i16::try_from(x).unwrap_or(0), i16::try_from(y).unwrap_or(0))
}

/// Chooses the area for the dialog on `root`'s screen.
pub(crate) fn dialog_area(
    conn: &RustConnection,
    root: Window,
    screen: Area,
    net_active_window: Atom,
) -> Area {
    let monitors = monitors(conn, root).unwrap_or_default();
    let anchor =
        focused_window_centre(conn, root, net_active_window).or_else(|| pointer(conn, root));
    area_for(&monitors, anchor, screen)
}

fn monitors(conn: &RustConnection, root: Window) -> Option<Vec<Area>> {
    let reply = conn.randr_get_monitors(root, true).ok()?.reply().ok()?;
    Some(
        reply
            .monitors
            .iter()
            .map(|m| Area {
                x: i32::from(m.x),
                y: i32::from(m.y),
                width: u32::from(m.width),
                height: u32::from(m.height),
            })
            .collect(),
    )
}

fn pointer(conn: &RustConnection, root: Window) -> Option<(i32, i32)> {
    let reply = conn.query_pointer(root).ok()?.reply().ok()?;
    Some((i32::from(reply.root_x), i32::from(reply.root_y)))
}

fn focused_window_centre(
    conn: &RustConnection,
    root: Window,
    net_active_window: Atom,
) -> Option<(i32, i32)> {
    let property = conn
        .get_property(false, root, net_active_window, AtomEnum::WINDOW, 0, 1)
        .ok()?
        .reply()
        .ok()?;
    let window = property.value32()?.next().filter(|w| *w != 0)?;
    let geometry = conn.get_geometry(window).ok()?.reply().ok()?;
    let origin = conn
        .translate_coordinates(window, root, 0, 0)
        .ok()?
        .reply()
        .ok()?;
    Some((
        i32::from(origin.dst_x) + i32::from(geometry.width) / 2,
        i32::from(origin.dst_y) + i32::from(geometry.height) / 2,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEFT: Area = Area {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
    };
    const RIGHT: Area = Area {
        x: 1920,
        y: 0,
        width: 2560,
        height: 1440,
    };
    const SCREEN: Area = Area {
        x: 0,
        y: 0,
        width: 4480,
        height: 1440,
    };

    #[test]
    fn the_monitor_holding_the_anchor_wins() {
        assert_eq!(area_for(&[LEFT, RIGHT], Some((2000, 10)), SCREEN), RIGHT);
        assert_eq!(area_for(&[LEFT, RIGHT], Some((1919, 10)), SCREEN), LEFT);
    }

    #[test]
    fn without_a_monitor_or_anchor_the_whole_screen_is_used() {
        assert_eq!(area_for(&[], Some((5, 5)), SCREEN), SCREEN);
        assert_eq!(area_for(&[LEFT, RIGHT], None, SCREEN), SCREEN);
        assert_eq!(area_for(&[LEFT], Some((3000, 5)), SCREEN), SCREEN);
    }

    #[test]
    fn the_window_is_centred_in_the_chosen_monitor() {
        assert_eq!(position(RIGHT, 600, 300), (1920 + 980, 380));
        assert_eq!(position(LEFT, 600, 300), (660, 260));
    }

    #[test]
    fn a_window_larger_than_the_monitor_sits_at_its_corner() {
        assert_eq!(position(RIGHT, 5000, 2000), (1920, 0));
    }
}
