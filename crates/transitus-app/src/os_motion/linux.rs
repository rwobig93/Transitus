//! Linux reduced-motion detection (see `os_motion`): the portal first, then GNOME's setting.
//! Both run through the time-limited tool runner of `os_contrast`, so a missing tool, a missing
//! session bus or a hung portal ends as "not detected".

use super::{SystemMotion, from_linux};
use crate::os_contrast::linux::run;
use crate::os_contrast::{parse_gsettings_bool, parse_portal_flag};

/// Reduced motion when the portal or GNOME says so, else allowed.
pub fn detect() -> SystemMotion {
    from_linux(portal_reduced_motion(), gnome_animations())
}

/// `org.freedesktop.appearance reduced-motion` (`u`, 1 = reduced) through the settings portal:
/// `ReadOne` (portal v2, plain value) and, for older portals, `Read` (value wrapped in a variant).
fn portal_reduced_motion() -> Option<bool> {
    ["ReadOne", "Read"].into_iter().find_map(|method| {
        let method = format!("org.freedesktop.portal.Settings.{method}");
        let output = run(
            "gdbus",
            &[
                "call",
                "--session",
                "--dest",
                "org.freedesktop.portal.Desktop",
                "--object-path",
                "/org/freedesktop/portal/desktop",
                "--method",
                &method,
                "org.freedesktop.appearance",
                "reduced-motion",
            ],
        )?;
        parse_portal_flag(&output)
    })
}

/// GNOME's `org.gnome.desktop.interface enable-animations`.
fn gnome_animations() -> Option<bool> {
    let output = run(
        "gsettings",
        &["get", "org.gnome.desktop.interface", "enable-animations"],
    )?;
    parse_gsettings_bool(&output)
}
