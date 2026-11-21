//! Linux reduced-motion detection (see `os_motion`): the portal first, then GNOME's setting.

use super::{SystemMotion, from_linux};
use crate::os_portal::{Gsettings, PortalSettings};

/// Reduced motion when the portal or GNOME says so, else allowed.
pub fn detect() -> SystemMotion {
    from_linux(
        PortalSettings::read_flag("org.freedesktop.appearance", "reduced-motion"),
        Gsettings::read_bool("org.gnome.desktop.interface", "enable-animations"),
    )
}
