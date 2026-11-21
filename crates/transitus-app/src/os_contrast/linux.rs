//! Linux high-contrast detection (see `os_contrast`): the portal first, then GNOME's setting.

use super::SystemContrast;
use crate::os_portal::{Gsettings, PortalSettings};

/// `High` when the portal or GNOME says high contrast is on, else `Normal`. The brightness is not
/// known on this platform; the light/dark mode picks it.
pub fn detect() -> SystemContrast {
    let on = PortalSettings::read_flag("org.freedesktop.appearance", "contrast")
        .or_else(|| Gsettings::read_bool("org.gnome.desktop.a11y.interface", "high-contrast"))
        .unwrap_or(false);
    if on {
        SystemContrast::High
    } else {
        SystemContrast::Normal
    }
}
