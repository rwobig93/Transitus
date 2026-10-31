//! Icons drawn from the bundled Lucide icon font.
//!
//! The font is lucide-static 1.55.0 (`assets/fonts/lucide.ttf`, family "lucide"). Codepoints
//! change between releases, so [`Icon::glyph`] is pinned to that version and the tests check
//! every one against the bundled font file. It is registered with iced at startup next to the
//! UI font, but kept out of [`crate::theme::FONT_FILES`], which also feeds the terminal.

#![allow(
    dead_code,
    reason = "the controls that draw these icons are added separately"
)]

use iced::widget::{Text, text};
use iced::{Font, Pixels};

/// The bundled icon font.
pub const ICON_FONT: Font = Font::with_name("lucide");

/// The icon font file handed to iced at startup.
pub const ICON_FONT_FILE: &[u8] = include_bytes!("../../assets/fonts/lucide.ttf");

/// An icon of the bundled font.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Pin,
    PinOff,
    FolderPlus,
    ChevronRight,
    ChevronDown,
    ChevronsDown,
    ChevronsUp,
    Plus,
    Folder,
    FolderOpen,
    Copy,
    Trash,
    Close,
    Minus,
    Square,
    Info,
    Settings,
    Sliders,
    KeyRound,
    Lock,
    LockOpen,
    ShieldPlus,
    TriangleAlert,
    Eye,
    Expand,
    Shrink,
}

impl Icon {
    /// Every icon, for tests that check them against the font.
    pub const ALL: [Self; 26] = [
        Self::Pin,
        Self::PinOff,
        Self::FolderPlus,
        Self::ChevronRight,
        Self::ChevronDown,
        Self::ChevronsDown,
        Self::ChevronsUp,
        Self::Plus,
        Self::Folder,
        Self::FolderOpen,
        Self::Copy,
        Self::Trash,
        Self::Close,
        Self::Minus,
        Self::Square,
        Self::Info,
        Self::Settings,
        Self::Sliders,
        Self::KeyRound,
        Self::Lock,
        Self::LockOpen,
        Self::ShieldPlus,
        Self::TriangleAlert,
        Self::Eye,
        Self::Expand,
        Self::Shrink,
    ];

    /// The icon's codepoint in the bundled font.
    #[must_use]
    pub const fn glyph(self) -> char {
        match self {
            Self::Pin => '\u{e259}',
            Self::PinOff => '\u{e2b6}',
            Self::FolderPlus => '\u{e0d9}',
            Self::ChevronRight => '\u{e06f}',
            Self::ChevronDown => '\u{e06d}',
            Self::ChevronsDown => '\u{e071}',
            Self::ChevronsUp => '\u{e074}',
            Self::Plus => '\u{e13d}',
            Self::Folder => '\u{e0d7}',
            Self::FolderOpen => '\u{e247}',
            Self::Copy => '\u{e09e}',
            Self::Trash => '\u{e18e}',
            Self::Close => '\u{e1b2}',
            Self::Minus => '\u{e11c}',
            Self::Square => '\u{e167}',
            Self::Info => '\u{e0f9}',
            Self::Settings => '\u{e154}',
            Self::Sliders => '\u{e29a}',
            Self::KeyRound => '\u{e4a3}',
            Self::Lock => '\u{e10b}',
            Self::LockOpen => '\u{e10c}',
            Self::ShieldPlus => '\u{e519}',
            Self::TriangleAlert => '\u{e193}',
            Self::Eye => '\u{e0ba}',
            Self::Expand => '\u{e21a}',
            Self::Shrink => '\u{e220}',
        }
    }

    /// The icon as a text widget of the given size, in [`ICON_FONT`].
    pub fn view<'a>(self, size: impl Into<Pixels>) -> Text<'a> {
        text(self.glyph().to_string())
            .font(ICON_FONT)
            .size(size)
            .shaping(text::Shaping::Basic)
    }
}

#[cfg(test)]
mod tests {
    use cosmic_text::{Font, fontdb};

    use super::*;

    /// The bundled icon font as cosmic-text loads it.
    fn loaded() -> Font {
        let mut db = fontdb::Database::new();
        db.load_font_data(ICON_FONT_FILE.to_vec());
        let face = db.faces().next().expect("the icon font has a face");
        assert_eq!(face.families[0].0, "lucide", "family name iced looks up");
        Font::new(&db, face.id, fontdb::Weight::NORMAL).expect("the icon font loads")
    }

    #[test]
    fn every_icon_codepoint_has_a_glyph_in_the_bundled_font() {
        let font = loaded();
        let charmap = font.as_swash().charmap();
        for icon in Icon::ALL {
            assert_ne!(
                charmap.map(icon.glyph()),
                0,
                "{icon:?} (U+{:04X}) is missing from the font",
                icon.glyph() as u32
            );
        }
    }

    #[test]
    fn a_codepoint_the_font_lacks_maps_to_no_glyph() {
        let font = loaded();
        assert_eq!(font.as_swash().charmap().map('\u{e000}'), 0);
    }

    #[test]
    fn codepoints_are_distinct() {
        for (i, a) in Icon::ALL.iter().enumerate() {
            for b in &Icon::ALL[i + 1..] {
                assert_ne!(a.glyph(), b.glyph(), "{a:?} and {b:?}");
            }
        }
    }
}
