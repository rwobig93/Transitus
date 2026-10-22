//! The operating system's reduced-motion setting, for blinking terminal text.
//!
//! | Platform | Source | Reduced motion |
//! | --- | --- | --- |
//! | Windows | `SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION)` | client area animations are off |
//! | Linux | the portal key `org.freedesktop.appearance reduced-motion` (value 1) through `gdbus`, else `gsettings org.gnome.desktop.interface enable-animations` | the portal says 1, or GNOME has animations off |
//! | other | not detected, always [`SystemMotion::Allowed`] | |
//!
//! Detection degrades silently: a missing tool, a failed call or an unreadable answer means
//! [`SystemMotion::Allowed`]. It is read at start and whenever the OS light/dark mode changes
//! (there is no push notification for it), never per frame, and off the UI thread because the
//! Linux tools may take their time limit to answer. Reduced motion makes blinking text steady; it does
//! not touch the cursor blink.

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[cfg(windows)]
mod windows;

/// What the OS says about motion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SystemMotion {
    /// Nothing asks for less motion, or the OS could not be asked.
    #[default]
    Allowed,
    /// The OS asks for reduced motion.
    Reduced,
}

impl SystemMotion {
    /// Reads the OS now.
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
            Self::Allowed
        }
    }

    pub fn is_reduced(self) -> bool {
        self == Self::Reduced
    }
}

/// Maps the Windows client area animation flag: `read` is false when the call failed (motion is
/// then allowed), `animations` is the flag it returned.
#[cfg(any(windows, test))]
fn from_windows(read: bool, animations: bool) -> SystemMotion {
    if read && !animations {
        SystemMotion::Reduced
    } else {
        SystemMotion::Allowed
    }
}

/// The portal answer wins when it is there (GNOME and KDE proxy their own switch through it);
/// otherwise GNOME's `enable-animations` set to false means reduced motion.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn from_linux(portal_reduced: Option<bool>, gnome_animations: Option<bool>) -> SystemMotion {
    let reduced = portal_reduced.unwrap_or_else(|| gnome_animations == Some(false));
    if reduced {
        SystemMotion::Reduced
    } else {
        SystemMotion::Allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os_contrast::{parse_gsettings_bool, parse_portal_flag};

    #[test]
    fn windows_animations_off_is_reduced_motion_and_a_failed_call_allows_motion() {
        assert_eq!(from_windows(true, false), SystemMotion::Reduced);
        assert_eq!(from_windows(true, true), SystemMotion::Allowed);
        assert_eq!(from_windows(false, false), SystemMotion::Allowed);
        assert_eq!(from_windows(false, true), SystemMotion::Allowed);
    }

    #[test]
    fn the_portal_answer_wins_and_gnome_animations_off_is_the_fallback() {
        assert_eq!(from_linux(Some(true), None), SystemMotion::Reduced);
        assert_eq!(from_linux(Some(true), Some(true)), SystemMotion::Reduced);
        assert_eq!(from_linux(Some(false), Some(false)), SystemMotion::Allowed);
        assert_eq!(from_linux(None, Some(false)), SystemMotion::Reduced);
        assert_eq!(from_linux(None, Some(true)), SystemMotion::Allowed);
        assert_eq!(from_linux(None, None), SystemMotion::Allowed);
    }

    #[test]
    fn the_linux_answers_parse_to_the_inputs_of_the_mapping() {
        let portal = parse_portal_flag("(<uint32 1>,)\n");
        let gnome = parse_gsettings_bool("false\n");
        assert_eq!(from_linux(portal, gnome), SystemMotion::Reduced);
        let portal = parse_portal_flag("(<<uint32 0>>,)\n");
        assert_eq!(from_linux(portal, gnome), SystemMotion::Allowed);
        assert_eq!(
            from_linux(parse_portal_flag("Error"), None),
            SystemMotion::Allowed
        );
    }

    #[test]
    fn only_the_reduced_answer_reduces() {
        assert!(SystemMotion::Reduced.is_reduced());
        assert!(!SystemMotion::Allowed.is_reduced());
        assert!(!SystemMotion::default().is_reduced());
    }

    /// Calls the real OS. The answer depends on the machine, so this only proves the call works
    /// and degrades (no panic, no hang).
    #[test]
    fn detecting_on_this_machine_returns_an_answer() {
        let _ = SystemMotion::detect();
    }
}
