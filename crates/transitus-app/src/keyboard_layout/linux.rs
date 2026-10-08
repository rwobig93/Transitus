//! Linux keyboard layout detection (see `keyboard_layout`): the X server first (also XWayland),
//! then the environment, then the system keyboard file. A source that is missing, or whose layout
//! is not in the tables, hands over to the next.

use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _};

use super::{KeyboardLayoutChoice, Source, XkbLayout};

/// The file Debian-family systems keep the console and X keyboard in.
const KEYBOARD_FILE: &str = "/etc/default/keyboard";
/// The most the property is read for (4-byte units); real values are far shorter.
const PROPERTY_LIMIT: u32 = 256;

/// Reads one source's layout; `None` hands over to the next source.
type LayoutReader = fn() -> Option<XkbLayout>;

pub fn detect() -> Option<KeyboardLayoutChoice> {
    let sources: [(Source, LayoutReader); 3] = [
        (Source::X11, x11_layout),
        (Source::Environment, environment_layout),
        (Source::KeyboardFile, file_layout),
    ];
    sources.into_iter().find_map(|(source, read)| {
        let klid = read()?.klid()?;
        Some(KeyboardLayoutChoice { klid, source })
    })
}

fn x11_layout() -> Option<XkbLayout> {
    std::env::var_os("DISPLAY")?;
    let (conn, screen) = x11rb::connect(None).ok()?;
    let root = conn.setup().roots.get(screen)?.root;
    let atom = conn
        .intern_atom(true, b"_XKB_RULES_NAMES")
        .ok()?
        .reply()
        .ok()?
        .atom;
    let property = conn
        .get_property(false, root, atom, AtomEnum::STRING, 0, PROPERTY_LIMIT)
        .ok()?
        .reply()
        .ok()?;
    XkbLayout::from_rules_names(&property.value)
}

fn environment_layout() -> Option<XkbLayout> {
    let layout = std::env::var("XKB_DEFAULT_LAYOUT").ok()?;
    let variant = std::env::var("XKB_DEFAULT_VARIANT").ok();
    XkbLayout::new(&layout, variant.as_deref())
}

fn file_layout() -> Option<XkbLayout> {
    XkbLayout::from_keyboard_file(&std::fs::read_to_string(KEYBOARD_FILE).ok()?)
}
