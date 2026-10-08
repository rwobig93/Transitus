//! The local keyboard layout, announced to RDP servers as a Windows keyboard layout identifier
//! (KLID) so scancodes typed here produce the same characters there.
//!
//! | Platform | Source | Layout |
//! | --- | --- | --- |
//! | Windows | `GetKeyboardLayoutNameW` (the active layout's KLID), else the language of `GetKeyboardLayout` | the KLID itself |
//! | Linux | the X11/XWayland root property `_XKB_RULES_NAMES`, else `XKB_DEFAULT_LAYOUT`, else `XKBLAYOUT` in `/etc/default/keyboard` | [`XkbLayout::klid`] |
//! | other | not detected | [`DEFAULT_KEYBOARD_LAYOUT`] |
//!
//! Anything unknown falls back to [`DEFAULT_KEYBOARD_LAYOUT`] (US). The layout is read once when a
//! session starts: the server keeps the one it was told until the next connect.

use transitus_rdp::DEFAULT_KEYBOARD_LAYOUT;

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[cfg(windows)]
mod windows;

/// XKB layout names with the KLID of the Windows layout that types the same characters. The KLIDs
/// are from Microsoft's "Keyboard identifiers and input method editors for Windows"
/// (learn.microsoft.com/windows-hardware/manufacture/desktop/windows-language-pack-default-values);
/// the pairing follows FreeRDP's `libfreerdp/locale/xkb_layout_ids.c`. Austria types on the German
/// layout; Ireland has its own (Irish).
#[cfg_attr(
    windows,
    allow(dead_code, reason = "only the Linux detection reads XKB sources")
)]
const XKB_LAYOUTS: &[(&str, u32)] = &[
    ("us", 0x0409),
    ("gb", 0x0809),
    ("ie", 0x1809),
    ("de", 0x0407),
    ("at", 0x0407),
    ("ch", 0x0807),
    ("fr", 0x040C),
    ("be", 0x080C),
    ("es", 0x040A),
    ("latam", 0x080A),
    ("it", 0x0410),
    ("pt", 0x0816),
    ("br", 0x0416),
    ("nl", 0x0413),
    ("se", 0x041D),
    ("no", 0x0414),
    ("dk", 0x0406),
    ("fi", 0x040B),
    ("is", 0x040F),
    ("pl", 0x0415),
    ("cz", 0x0405),
    ("sk", 0x041B),
    ("hu", 0x040E),
    ("ro", 0x0418),
    ("hr", 0x041A),
    ("si", 0x0424),
    ("ee", 0x0425),
    ("lv", 0x0426),
    ("ru", 0x0419),
    ("ua", 0x0422),
    ("by", 0x0423),
    ("mk", 0x042F),
    ("gr", 0x0408),
    ("tr", 0x041F),
    ("il", 0x040D),
    ("kz", 0x043F),
    ("th", 0x041E),
    ("vn", 0x042A),
    ("jp", 0x0411),
    ("kr", 0x0412),
];

/// Variants that are a different Windows layout than their base (same sources as
/// [`XKB_LAYOUTS`]). Every other variant, such as `nodeadkeys`, keeps the base layout's KLID.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "only the Linux detection reads XKB sources")
)]
const XKB_VARIANTS: &[(&str, &str, u32)] = &[
    ("us", "intl", 0x0002_0409),
    ("us", "alt-intl", 0x0002_0409),
    ("us", "altgr-intl", 0x0002_0409),
    ("us", "dvorak", 0x0001_0409),
    ("us", "dvorak-intl", 0x0001_0409),
    ("us", "dvorak-classic", 0x0001_0409),
    ("us", "dvorak-l", 0x0003_0409),
    ("us", "dvorak-r", 0x0004_0409),
    ("gb", "extd", 0x0452),
    ("gb", "intl", 0x0452),
    ("ch", "fr", 0x100C),
    ("ch", "fr_nodeadkeys", 0x100C),
    ("ch", "fr_sundeadkeys", 0x100C),
    ("ch", "fr_mac", 0x100C),
];

/// Where a [`KeyboardLayoutChoice`] came from, for the log.
#[allow(
    dead_code,
    reason = "each platform's detection builds only some of the variants"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The active Windows layout.
    Windows,
    /// The X server's XKB rules names.
    X11,
    /// `XKB_DEFAULT_LAYOUT` and `XKB_DEFAULT_VARIANT`.
    Environment,
    /// `/etc/default/keyboard`.
    KeyboardFile,
    /// Nothing was detected: US English.
    Default,
}

/// The KLID to announce and where it came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyboardLayoutChoice {
    pub klid: u32,
    pub source: Source,
}

impl KeyboardLayoutChoice {
    /// Asks the OS; never fails, and never returns zero.
    pub fn detect() -> Self {
        #[cfg(windows)]
        let found = windows::detect();
        #[cfg(all(unix, not(target_os = "macos")))]
        let found = linux::detect();
        #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
        let found: Option<Self> = None;
        let choice = found.unwrap_or(Self {
            klid: DEFAULT_KEYBOARD_LAYOUT,
            source: Source::Default,
        });
        tracing::debug!(
            klid = %format_args!("{:#010x}", choice.klid),
            source = ?choice.source,
            "RDP keyboard layout"
        );
        choice
    }
}

/// A layout read from an XKB source: the first layout of the list and its variant.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "only the Linux detection reads XKB sources")
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XkbLayout {
    layout: String,
    variant: Option<String>,
}

#[cfg_attr(
    windows,
    allow(dead_code, reason = "only the Linux detection reads XKB sources")
)]
impl XkbLayout {
    /// The first entry of the comma lists `layout` and `variant` (`de,us` / `nodeadkeys,`).
    pub fn new(layout: &str, variant: Option<&str>) -> Option<Self> {
        let layout = Self::first(layout)?;
        let variant = variant.and_then(Self::first);
        Some(Self { layout, variant })
    }

    /// The value of the root window property `_XKB_RULES_NAMES`: NUL-separated rules, model,
    /// layout, variant and options.
    pub fn from_rules_names(bytes: &[u8]) -> Option<Self> {
        let mut fields = bytes
            .split(|byte| *byte == 0)
            .map(|field| std::str::from_utf8(field).ok());
        let layout = fields.nth(2)??;
        let variant = fields.next().flatten();
        Self::new(layout, variant)
    }

    /// `XKBLAYOUT` and `XKBVARIANT` of `/etc/default/keyboard` (shell assignments, values
    /// optionally quoted).
    pub fn from_keyboard_file(text: &str) -> Option<Self> {
        let value = |name: &str| {
            text.lines().find_map(|line| {
                let (key, value) = line.trim().split_once('=')?;
                (key.trim() == name).then(|| value.trim().trim_matches(['"', '\'']).to_owned())
            })
        };
        Self::new(&value("XKBLAYOUT")?, value("XKBVARIANT").as_deref())
    }

    /// The Windows layout that types the same characters, when this one is in the tables.
    pub fn klid(&self) -> Option<u32> {
        let variant = self.variant.as_deref();
        let special = XKB_VARIANTS
            .iter()
            .find(|(layout, name, _)| *layout == self.layout && Some(*name) == variant);
        match special {
            Some((_, _, klid)) => Some(*klid),
            None => XKB_LAYOUTS
                .iter()
                .find(|(layout, _)| *layout == self.layout)
                .map(|(_, klid)| *klid),
        }
    }

    fn first(list: &str) -> Option<String> {
        let first = list.split(',').next()?.trim();
        let valid = !first.is_empty()
            && first
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        valid.then(|| first.to_ascii_lowercase())
    }
}

/// A KLID as `GetKeyboardLayoutNameW` writes it: eight hex digits.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows detection reads layout names")
)]
pub fn klid_from_windows_name(name: &str) -> Option<u32> {
    if name.len() != 8 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let klid = u32::from_str_radix(name, 16).ok()?;
    // Custom (A...) and IME (E...) layouts exist only on this machine: the server knows their
    // language, so that is what it is told.
    let klid = if klid >> 28 == 0 { klid } else { klid & 0xFFFF };
    (klid != 0).then_some(klid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_names_are_hex_klids() {
        assert_eq!(klid_from_windows_name("00000407"), Some(0x0407));
        assert_eq!(klid_from_windows_name("0000040C"), Some(0x040C));
        assert_eq!(klid_from_windows_name("00020409"), Some(0x0002_0409));
        assert_eq!(klid_from_windows_name("0000040c"), Some(0x040C));
    }

    #[test]
    fn custom_and_ime_windows_layouts_fall_back_to_their_language() {
        assert_eq!(klid_from_windows_name("A0010409"), Some(0x0409));
        assert_eq!(klid_from_windows_name("E0010411"), Some(0x0411));
    }

    #[test]
    fn garbage_windows_names_are_rejected() {
        for name in [
            "",
            "407",
            "0000040",
            "000004070",
            "0000040G",
            "00000000",
            "+0000407",
        ] {
            assert_eq!(klid_from_windows_name(name), None, "{name:?}");
        }
    }

    #[test]
    fn rules_names_give_the_first_layout_and_variant() {
        let layout = XkbLayout::from_rules_names(b"evdev\0pc105\0de,us\0nodeadkeys,\0").unwrap();
        assert_eq!(layout, XkbLayout::new("de", Some("nodeadkeys")).unwrap());
        assert_eq!(layout.klid(), Some(0x0407));
    }

    #[test]
    fn rules_names_without_a_variant_or_options() {
        let layout = XkbLayout::from_rules_names(b"evdev\0pc105\0fr").unwrap();
        assert_eq!(layout.variant, None);
        assert_eq!(layout.klid(), Some(0x040C));
        let empty_variant =
            XkbLayout::from_rules_names(b"evdev\0pc105\0fr\0\0terminate:x\0").unwrap();
        assert_eq!(empty_variant, layout);
    }

    #[test]
    fn rules_names_without_a_layout_are_rejected() {
        for bytes in [
            &b""[..],
            b"evdev\0pc105\0",
            b"evdev\0pc105\0\0",
            b"\xff\xfe\0\0\xff",
            b"a\0b\0 ,us\0",
        ] {
            assert_eq!(XkbLayout::from_rules_names(bytes), None, "{bytes:?}");
        }
    }

    #[test]
    fn the_us_variants_pick_their_windows_layouts() {
        let klid = |variant| XkbLayout::new("us", variant).unwrap().klid();
        assert_eq!(klid(None), Some(0x0409));
        assert_eq!(klid(Some("intl")), Some(0x0002_0409));
        assert_eq!(klid(Some("dvorak")), Some(0x0001_0409));
        assert_eq!(klid(Some("colemak")), Some(0x0409));
    }

    #[test]
    fn variants_of_other_layouts_follow_the_table() {
        let klid = |layout, variant| XkbLayout::new(layout, variant).unwrap().klid();
        assert_eq!(klid("ch", Some("fr")), Some(0x100C));
        assert_eq!(klid("ch", None), Some(0x0807));
        assert_eq!(klid("gb", Some("extd")), Some(0x0452));
        assert_eq!(klid("DE", Some("neo")), Some(0x0407));
    }

    #[test]
    fn unknown_layouts_have_no_klid() {
        assert_eq!(XkbLayout::new("zz", None).unwrap().klid(), None);
        assert_eq!(XkbLayout::new("", None), None);
        assert_eq!(XkbLayout::new("de(nodeadkeys)", None), None);
    }

    #[test]
    fn the_keyboard_file_gives_layout_and_variant() {
        let text = "# KEYBOARD CONFIGURATION FILE\nXKBMODEL=\"pc105\"\nXKBLAYOUT=\"de,us\"\nXKBVARIANT=\"nodeadkeys,\"\nBACKSPACE=\"guess\"\n";
        let layout = XkbLayout::from_keyboard_file(text).unwrap();
        assert_eq!(layout, XkbLayout::new("de", Some("nodeadkeys")).unwrap());
        let plain = XkbLayout::from_keyboard_file("XKBLAYOUT=gb\n").unwrap();
        assert_eq!(plain.klid(), Some(0x0809));
        assert_eq!(XkbLayout::from_keyboard_file("XKBMODEL=\"pc105\"\n"), None);
        assert_eq!(XkbLayout::from_keyboard_file("XKBLAYOUT=\"\"\n"), None);
    }

    #[test]
    fn the_tables_have_no_duplicates_or_zero_klids() {
        for (index, (layout, klid)) in XKB_LAYOUTS.iter().enumerate() {
            assert_ne!(*klid, 0, "{layout}");
            let earlier = &XKB_LAYOUTS[..index];
            assert!(earlier.iter().all(|(other, _)| other != layout), "{layout}");
        }
        for (layout, variant, klid) in XKB_VARIANTS {
            assert_ne!(*klid, 0, "{layout}/{variant}");
            assert!(
                XKB_LAYOUTS.iter().any(|(base, _)| base == layout),
                "{layout}"
            );
        }
    }

    #[test]
    fn detection_always_yields_a_klid() {
        assert_ne!(KeyboardLayoutChoice::detect().klid, 0);
    }
}
