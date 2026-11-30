//! Which windowing system the event loop connects to on Linux.
//!
//! winit prefers Wayland when `WAYLAND_DISPLAY` or `WAYLAND_SOCKET` is non-empty and falls back
//! to X11 on `DISPLAY`. Wayland gives a client no window position, so the opt-in "use X11"
//! setting asks the vendored `iced_winit` for an X11 (XWayland) connection instead. The app
//! stores the choice with [`DisplayBackend::set_global`] before the event loop starts.

use std::ffi::OsStr;
use std::sync::OnceLock;

/// The windowing system the event loop is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DisplayBackend {
    /// winit's own order (Wayland first when a Wayland session is advertised).
    #[default]
    Default,
    /// An X11 connection, through XWayland on a Wayland session.
    X11,
}

/// The session variables the choice depends on; only whether each is non-empty matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DisplayEnv {
    /// `WAYLAND_DISPLAY` is non-empty.
    pub wayland_display: bool,
    /// `WAYLAND_SOCKET` is non-empty (its value is never read into the log).
    pub wayland_socket: bool,
    /// `DISPLAY` is non-empty.
    pub x11_display: bool,
}

/// The outcome of [`DisplayBackend::select`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplaySelection {
    /// The backend to build the event loop for.
    pub backend: DisplayBackend,
    /// X11 was requested but `DISPLAY` is empty, so the default was kept.
    pub x11_unavailable: bool,
}

impl DisplayEnv {
    /// Reads the current process environment.
    pub fn capture() -> Self {
        let non_empty = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        Self {
            wayland_display: non_empty("WAYLAND_DISPLAY"),
            wayland_socket: non_empty("WAYLAND_SOCKET"),
            x11_display: non_empty("DISPLAY"),
        }
    }

    /// Builds the snapshot from raw values (tests, and callers that already hold them).
    pub fn from_values(
        wayland_display: Option<&OsStr>,
        wayland_socket: Option<&OsStr>,
        display: Option<&OsStr>,
    ) -> Self {
        let non_empty = |v: Option<&OsStr>| v.is_some_and(|v| !v.is_empty());
        Self {
            wayland_display: non_empty(wayland_display),
            wayland_socket: non_empty(wayland_socket),
            x11_display: non_empty(display),
        }
    }

    /// Whether winit would pick Wayland for this environment.
    pub fn wayland_advertised(self) -> bool {
        self.wayland_display || self.wayland_socket
    }
}

static GLOBAL: OnceLock<DisplayBackend> = OnceLock::new();

impl DisplayBackend {
    /// The backend for the setting and the environment: X11 only when asked for and `DISPLAY` is
    /// set, else winit's default.
    pub fn select(use_x11: bool, env: DisplayEnv) -> DisplaySelection {
        if use_x11 && !env.x11_display {
            return DisplaySelection {
                backend: Self::Default,
                x11_unavailable: true,
            };
        }
        DisplaySelection {
            backend: if use_x11 { Self::X11 } else { Self::Default },
            x11_unavailable: false,
        }
    }

    /// What the event loop will actually connect to, for the start-up log.
    pub fn describe(self, env: DisplayEnv) -> &'static str {
        match self {
            Self::X11 => "x11",
            Self::Default if env.wayland_advertised() => "wayland",
            Self::Default if env.x11_display => "x11",
            Self::Default => "none",
        }
    }

    /// Stores the choice the event loop uses. Only the first call counts; returns whether this
    /// one was stored.
    pub fn set_global(self) -> bool {
        GLOBAL.set(self).is_ok()
    }

    /// The stored choice, else the default.
    pub fn global() -> Self {
        GLOBAL.get().copied().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::{DisplayBackend, DisplayEnv};

    fn env(wayland: bool, socket: bool, x11: bool) -> DisplayEnv {
        DisplayEnv {
            wayland_display: wayland,
            wayland_socket: socket,
            x11_display: x11,
        }
    }

    #[test]
    fn the_setting_off_keeps_the_default_whatever_the_environment() {
        for wayland in [false, true] {
            for x11 in [false, true] {
                let chosen = DisplayBackend::select(false, env(wayland, false, x11));
                assert_eq!(chosen.backend, DisplayBackend::Default);
                assert!(!chosen.x11_unavailable);
            }
        }
    }

    #[test]
    fn the_setting_on_picks_x11_when_display_is_set() {
        let chosen = DisplayBackend::select(true, env(true, false, true));
        assert_eq!(chosen.backend, DisplayBackend::X11);
        assert!(!chosen.x11_unavailable);
        let chosen = DisplayBackend::select(true, env(false, true, true));
        assert_eq!(chosen.backend, DisplayBackend::X11);
    }

    #[test]
    fn the_setting_on_without_display_falls_back_and_says_so() {
        let chosen = DisplayBackend::select(true, env(true, false, false));
        assert_eq!(chosen.backend, DisplayBackend::Default);
        assert!(chosen.x11_unavailable);
    }

    #[test]
    fn empty_values_count_as_unset() {
        let empty = OsStr::new("");
        let set = OsStr::new(":0");
        let snapshot = DisplayEnv::from_values(Some(empty), Some(empty), Some(set));
        assert_eq!(snapshot, env(false, false, true));
        assert!(!snapshot.wayland_advertised());
        let snapshot = DisplayEnv::from_values(None, Some(set), None);
        assert!(snapshot.wayland_advertised());
    }

    #[test]
    fn describe_names_the_connection_winit_makes() {
        assert_eq!(DisplayBackend::X11.describe(env(true, false, true)), "x11");
        assert_eq!(
            DisplayBackend::Default.describe(env(true, false, true)),
            "wayland"
        );
        assert_eq!(
            DisplayBackend::Default.describe(env(false, true, true)),
            "wayland"
        );
        assert_eq!(
            DisplayBackend::Default.describe(env(false, false, true)),
            "x11"
        );
        assert_eq!(
            DisplayBackend::Default.describe(env(false, false, false)),
            "none"
        );
    }
}
