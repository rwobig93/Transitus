//! The operating system's high-contrast setting, for `ThemeChoice::SystemHighContrast`.
//!
//! iced's `system::theme()` / `theme_changes()` report only light or dark, so the app asks the
//! OS itself, and only while that choice is selected (opt-in; every other choice never calls the
//! OS and never starts a process).
//!
//! | Platform | Source | Brightness |
//! | --- | --- | --- |
//! | Windows | `SystemParametersInfoW(SPI_GETHIGHCONTRAST)`, flag `HCF_HIGHCONTRASTON` | luminance of the `COLOR_WINDOW` system color |
//! | Linux | the portal key `org.freedesktop.appearance contrast` (value 1) through `gdbus`, else `gsettings org.gnome.desktop.a11y.interface high-contrast` | the OS light/dark mode |
//! | other | not detected, always [`SystemContrast::Normal`] | |
//!
//! Detection degrades silently: a missing tool, a failed call or an unreadable answer means
//! [`SystemContrast::Normal`]. It is read at start, whenever the OS light/dark mode changes and
//! whenever the theme choice changes. There is no push notification for the high-contrast flag
//! itself, so while the choice is `SystemHighContrast` a [`ContrastWatch`] reads it again every
//! few seconds, and a toggle made while the app runs shows up within that time.

use std::time::Duration;

use iced::Subscription;
use iced::time::Instant;
use transitus_core::settings::ThemeChoice;

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) mod linux;
#[cfg(windows)]
mod windows;

/// What the OS says about contrast.
#[allow(
    dead_code,
    reason = "each platform's detection builds only some of the variants (Windows knows the \
              brightness, Linux does not)"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SystemContrast {
    /// High contrast is off, or the OS could not be asked.
    #[default]
    Normal,
    /// High contrast is on with a dark page.
    HighDark,
    /// High contrast is on with a light page.
    HighLight,
    /// High contrast is on and the OS does not say which brightness; the light/dark mode decides.
    High,
}

impl SystemContrast {
    /// Reads the OS now. Prefer [`Self::refresh`], which skips the OS unless the user opted in.
    pub fn detect() -> Self {
        #[cfg(windows)]
        {
            windows::detect()
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            linux::detect()
        }
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        {
            Self::Normal
        }
    }

    /// Takes a reading made by the watch; whether it differs from what the app has.
    pub fn adopt(&mut self, read: Self) -> bool {
        let changed = *self != read;
        *self = read;
        changed
    }

    /// Brings `self` up to date for `choice`: asks the OS only for
    /// [`ThemeChoice::SystemHighContrast`], otherwise resets to [`Self::Normal`].
    pub fn refresh(&mut self, choice: ThemeChoice) {
        self.refresh_with(choice, Self::detect);
    }

    /// [`Self::refresh`] with the OS read injected.
    fn refresh_with(&mut self, choice: ThemeChoice, detect: impl FnOnce() -> Self) {
        *self = if choice == ThemeChoice::SystemHighContrast {
            detect()
        } else {
            Self::Normal
        };
    }
}

/// When the app asks the OS for the high-contrast flag again while it runs: only for the choice
/// that follows it (the opt-in rule), on a timer, since the OS sends no notification.
pub struct ContrastWatch;

impl ContrastWatch {
    /// Windows answers from the process itself; Linux starts tools, so it asks less often.
    #[cfg(windows)]
    pub const INTERVAL: Duration = Duration::from_secs(2);
    #[cfg(not(windows))]
    pub const INTERVAL: Duration = Duration::from_secs(10);

    /// Whether the flag is watched for `choice`.
    pub fn active(choice: ThemeChoice) -> bool {
        choice == ThemeChoice::SystemHighContrast
    }

    /// The ticks on which to read the flag again; none unless the watch is [`Self::active`].
    pub fn subscription(choice: ThemeChoice) -> Subscription<Instant> {
        if Self::active(choice) {
            iced::time::every(Self::INTERVAL)
        } else {
            Subscription::none()
        }
    }

    /// Reads the OS off the UI thread (the Linux tools may take their time limit to answer).
    pub async fn read() -> SystemContrast {
        tokio::task::spawn_blocking(SystemContrast::detect)
            .await
            .unwrap_or_default()
    }
}

/// Maps the Windows high-contrast flag and the `COLOR_WINDOW` color (a `COLORREF`, `0x00bbggrr`)
/// to a [`SystemContrast`]: the window color of the active high-contrast scheme is the page.
#[cfg(any(windows, test))]
fn from_windows(high_contrast_on: bool, window_color: u32) -> SystemContrast {
    if !high_contrast_on {
        return SystemContrast::Normal;
    }
    let channel = |shift: u32| f32::from(u8::try_from((window_color >> shift) & 0xff).unwrap_or(0));
    let luma = 0.2126 * channel(0) + 0.7152 * channel(8) + 0.0722 * channel(16);
    if luma > 127.5 {
        SystemContrast::HighLight
    } else {
        SystemContrast::HighDark
    }
}

/// The value of a `gdbus call ... Settings.Read(One)` answer for a portal key of type `u`
/// (`contrast`, and `reduced-motion` for `os_motion`): `(<uint32 1>,)` or the nested
/// `(<<uint32 1>>,)`. `Some(true)` is "more contrast" or "reduced motion"; anything else the
/// portal may send (0, or values newer than the spec) is "no preference".
#[cfg(any(all(unix, not(target_os = "macos")), test))]
pub(crate) fn parse_portal_flag(output: &str) -> Option<bool> {
    let rest = output.split("uint32").nth(1)?;
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    Some(digits.parse::<u32>().ok()? == 1)
}

/// The answer of `gsettings get org.gnome.desktop.a11y.interface high-contrast`: `true` or
/// `false` on a line of its own.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
pub(crate) fn parse_gsettings_bool(output: &str) -> Option<bool> {
    match output.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_flag_and_window_color_pick_the_high_contrast_flavour() {
        // COLORREF is 0x00bbggrr: black and white page, and a flag that is off.
        assert_eq!(from_windows(true, 0x0000_0000), SystemContrast::HighDark);
        assert_eq!(from_windows(true, 0x00ff_ffff), SystemContrast::HighLight);
        assert_eq!(from_windows(false, 0x00ff_ffff), SystemContrast::Normal);
        assert_eq!(from_windows(false, 0), SystemContrast::Normal);
        // "High Contrast #1" has a black window; a saturated blue page is still dark, a yellow
        // one is light (the green channel carries most of the luminance).
        assert_eq!(from_windows(true, 0x00ff_0000), SystemContrast::HighDark);
        assert_eq!(from_windows(true, 0x0000_ffff), SystemContrast::HighLight);
    }

    #[test]
    fn portal_answers_are_parsed_for_both_reply_shapes() {
        assert_eq!(parse_portal_flag("(<uint32 1>,)\n"), Some(true));
        assert_eq!(parse_portal_flag("(<<uint32 1>>,)\n"), Some(true));
        assert_eq!(parse_portal_flag("(<uint32 0>,)\n"), Some(false));
        assert_eq!(parse_portal_flag("(<uint32 7>,)\n"), Some(false));
        assert_eq!(parse_portal_flag(""), None);
        assert_eq!(parse_portal_flag("Error: no such key"), None);
        assert_eq!(parse_portal_flag("(<uint32 >,)"), None);
    }

    #[test]
    fn gsettings_answers_are_parsed() {
        assert_eq!(parse_gsettings_bool("true\n"), Some(true));
        assert_eq!(parse_gsettings_bool("false\n"), Some(false));
        assert_eq!(parse_gsettings_bool("'true'"), None);
        assert_eq!(parse_gsettings_bool(""), None);
    }

    #[test]
    fn the_os_is_asked_only_when_the_user_opted_in() {
        let choices = [
            ThemeChoice::Dark,
            ThemeChoice::Light,
            ThemeChoice::System,
            ThemeChoice::HighContrastDark,
            ThemeChoice::HighContrastLight,
        ];
        for choice in choices {
            let mut contrast = SystemContrast::HighDark;
            contrast.refresh_with(choice, || panic!("{choice:?} must not read the OS"));
            assert_eq!(contrast, SystemContrast::Normal);
        }

        let mut contrast = SystemContrast::Normal;
        contrast.refresh_with(ThemeChoice::SystemHighContrast, || {
            SystemContrast::HighLight
        });
        assert_eq!(contrast, SystemContrast::HighLight);
    }

    #[test]
    fn a_reading_is_news_only_when_it_differs() {
        let mut contrast = SystemContrast::Normal;
        assert!(!contrast.adopt(SystemContrast::Normal));
        assert!(contrast.adopt(SystemContrast::HighDark));
        assert_eq!(contrast, SystemContrast::HighDark);
        assert!(!contrast.adopt(SystemContrast::HighDark));
        assert!(contrast.adopt(SystemContrast::Normal), "turned off again");
    }

    #[test]
    fn only_the_choice_that_follows_the_os_is_watched() {
        for choice in [
            ThemeChoice::Dark,
            ThemeChoice::Light,
            ThemeChoice::System,
            ThemeChoice::HighContrastDark,
            ThemeChoice::HighContrastLight,
        ] {
            assert!(!ContrastWatch::active(choice), "{choice:?}");
            assert_eq!(ContrastWatch::subscription(choice).units(), 0, "{choice:?}");
        }
        assert!(ContrastWatch::active(ThemeChoice::SystemHighContrast));
        assert_eq!(
            ContrastWatch::subscription(ThemeChoice::SystemHighContrast).units(),
            1
        );
    }

    /// Calls the real OS. The answer depends on the machine, so this only proves the call works
    /// and degrades (no panic, no hang); on a CI runner high contrast is off.
    #[test]
    fn detecting_on_this_machine_returns_an_answer() {
        let _ = SystemContrast::detect();
    }
}
