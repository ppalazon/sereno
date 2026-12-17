//! Finding the X11 display.

use crate::form::PromptError;

/// The display to use, from the environment of this process.
///
/// `get` reads an environment variable. A session with `WAYLAND_DISPLAY` and no `DISPLAY` is
/// Wayland-only, which is refused instead of falling back to something weaker.
pub fn display_from_env(get: impl Fn(&str) -> Option<String>) -> Result<String, PromptError> {
    let non_empty = |name: &str| get(name).filter(|value| !value.is_empty());
    match non_empty("DISPLAY") {
        Some(display) => Ok(display),
        None if non_empty("WAYLAND_DISPLAY").is_some() => Err(PromptError::WaylandOnly),
        None => Err(PromptError::NoDisplay),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn display_wins_over_wayland() {
        let got = display_from_env(env(&[("DISPLAY", ":3"), ("WAYLAND_DISPLAY", "wayland-0")]));
        assert_eq!(got.unwrap_or_default(), ":3");
    }

    #[test]
    fn wayland_only_and_no_session_fail_closed() {
        assert!(matches!(
            display_from_env(env(&[("WAYLAND_DISPLAY", "wayland-0")])),
            Err(PromptError::WaylandOnly)
        ));
        assert!(matches!(
            display_from_env(env(&[("DISPLAY", "")])),
            Err(PromptError::NoDisplay)
        ));
        assert!(matches!(
            display_from_env(env(&[])),
            Err(PromptError::NoDisplay)
        ));
    }
}
