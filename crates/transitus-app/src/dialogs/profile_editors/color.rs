//! The color profile editor: the 16 ANSI colors plus background, foreground and cursor, edited
//! as hex text with a live preview, and optional import of a scheme file (`color_import`).
//!
//! The preview is a small [`Terminal`] fed a fixed sample, the same widget the workspace draws,
//! so what it shows is what a session will look like. Every edit is applied to it at once, before
//! anything is saved. The 256-color cube and greyscale ramp are not part of a profile (the model
//! stores 16 colors), so the preview draws them as the terminal does by default.

use std::path::Path;

use iced::widget::{column, container, row, space, text};
use iced::{Background, Color, Element, Length};
use transitus_core::model::{ColorProfile, Rgb};
use transitus_term::gate::DenyAll;
use transitus_term::osc::{ColorSlot, Rgb as TermRgb};
use transitus_term::reply::NullReply;

use super::color_import::{self, ImportError, Scheme};
use super::shell::ProfileEditor;
use crate::dialogs::focus::inert;
use crate::strings;
use crate::style;
use crate::widgets::key_button::key_button;
use crate::widgets::terminal::{self, Terminal, TerminalConfig, TerminalTheme};

/// Rows and columns of the preview terminal before the widget resizes it to its space.
const PREVIEW_ROWS: usize = 9;
const PREVIEW_COLS: usize = 60;
const PREVIEW_HEIGHT: f32 = 190.0;
const SWATCH_SIZE: f32 = 20.0;

/// One editable color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Ansi(u8),
    Background,
    Foreground,
    Cursor,
}

impl Slot {
    pub const ALL: [Slot; 19] = [
        Slot::Ansi(0),
        Slot::Ansi(1),
        Slot::Ansi(2),
        Slot::Ansi(3),
        Slot::Ansi(4),
        Slot::Ansi(5),
        Slot::Ansi(6),
        Slot::Ansi(7),
        Slot::Ansi(8),
        Slot::Ansi(9),
        Slot::Ansi(10),
        Slot::Ansi(11),
        Slot::Ansi(12),
        Slot::Ansi(13),
        Slot::Ansi(14),
        Slot::Ansi(15),
        Slot::Background,
        Slot::Foreground,
        Slot::Cursor,
    ];

    fn index(self) -> usize {
        match self {
            Slot::Ansi(n) => usize::from(n.min(15)),
            Slot::Background => 16,
            Slot::Foreground => 17,
            Slot::Cursor => 18,
        }
    }
}

/// The colors of a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Colors {
    palette: [Rgb; 16],
    background: Rgb,
    foreground: Rgb,
    cursor: Rgb,
}

impl Colors {
    fn of(profile: &ColorProfile) -> Self {
        Self {
            palette: profile.palette,
            background: profile.background,
            foreground: profile.foreground,
            cursor: profile.cursor,
        }
    }

    fn get(&self, slot: Slot) -> Rgb {
        match slot {
            Slot::Ansi(n) => self.palette[usize::from(n.min(15))],
            Slot::Background => self.background,
            Slot::Foreground => self.foreground,
            Slot::Cursor => self.cursor,
        }
    }

    fn set(&mut self, slot: Slot, color: Rgb) {
        match slot {
            Slot::Ansi(n) => self.palette[usize::from(n.min(15))] = color,
            Slot::Background => self.background = color,
            Slot::Foreground => self.foreground = color,
            Slot::Cursor => self.cursor = color,
        }
    }
}

impl From<&Scheme> for Colors {
    fn from(scheme: &Scheme) -> Self {
        Self {
            palette: scheme.palette,
            background: scheme.background,
            foreground: scheme.foreground,
            cursor: scheme.cursor,
        }
    }
}

const fn term_rgb(color: Rgb) -> TermRgb {
    TermRgb::new(color.r, color.g, color.b)
}

fn iced_color(color: Rgb) -> Color {
    Color::from_rgb8(color.r, color.g, color.b)
}

/// One change made in the editor.
#[derive(Clone, Debug)]
pub enum Edit {
    /// The text of a color's field. It applies as soon as it is a valid color.
    Hex(Slot, String),
    ImportPath(String),
    Import,
    /// A message of the preview terminal (it reports its size and theme through these).
    Preview(terminal::Message),
}

/// How the last import ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportStatus {
    /// Applied; the scheme's own name, if it had one.
    Imported(Option<String>),
    Failed(ImportError),
}

pub struct ColorEditor {
    saved: Colors,
    draft: Colors,
    /// What each field shows; differs from `draft` while its text is not a valid color.
    texts: [String; 19],
    preview: Terminal,
    import_path: String,
    import_status: Option<ImportStatus>,
}

impl ColorEditor {
    fn text_of(colors: &Colors) -> [String; 19] {
        Slot::ALL.map(|slot| color_import::format_hex(colors.get(slot)))
    }

    /// Whether the field of `slot` holds text that is not a color.
    pub fn is_invalid(&self, slot: Slot) -> bool {
        color_import::parse_hex(&self.texts[slot.index()]).is_none()
    }

    #[cfg(test)]
    pub fn import_status(&self) -> Option<&ImportStatus> {
        self.import_status.as_ref()
    }

    fn theme(&self) -> TerminalTheme {
        TerminalTheme {
            background: term_rgb(self.draft.background),
            foreground: term_rgb(self.draft.foreground),
            cursor: term_rgb(self.draft.cursor),
            ..TerminalTheme::default()
        }
    }

    /// Pushes the draft into the preview terminal.
    fn sync_preview(&mut self) {
        let draft = self.draft;
        let palette = self.preview.parser_mut().palette_mut();
        for (n, color) in (0u8..).zip(draft.palette) {
            palette.set_base(ColorSlot::Indexed(n), term_rgb(color));
        }
        palette.set_base(ColorSlot::Background, term_rgb(draft.background));
        palette.set_base(ColorSlot::Foreground, term_rgb(draft.foreground));
        palette.set_base(ColorSlot::Cursor, term_rgb(draft.cursor));
    }

    /// What the preview terminal resolves `slot` to.
    #[cfg(test)]
    pub fn preview_color(&self, slot: Slot) -> Rgb {
        let palette = self.preview.parser().palette();
        let color = match slot {
            Slot::Ansi(n) => palette.get(ColorSlot::Indexed(n)),
            Slot::Background => palette.get(ColorSlot::Background),
            Slot::Foreground => palette.get(ColorSlot::Foreground),
            Slot::Cursor => palette.get(ColorSlot::Cursor),
        };
        Rgb {
            r: color.r,
            g: color.g,
            b: color.b,
        }
    }

    #[cfg(test)]
    pub fn draft_color(&self, slot: Slot) -> Rgb {
        self.draft.get(slot)
    }

    fn apply_scheme(&mut self, scheme: &Scheme) {
        self.draft = Colors::from(scheme);
        self.texts = Self::text_of(&self.draft);
        self.sync_preview();
    }
}

impl ProfileEditor for ColorEditor {
    type Profile = ColorProfile;
    type Edit = Edit;

    fn new_profile_name() -> &'static str {
        strings::COLOR_NEW_NAME
    }

    fn open(profile: &ColorProfile) -> Self {
        let colors = Colors::of(profile);
        let mut preview = Terminal::new(
            TerminalConfig {
                rows: PREVIEW_ROWS,
                cols: PREVIEW_COLS,
                ..TerminalConfig::default()
            },
            Box::new(DenyAll),
            Box::new(NullReply),
        );
        preview.set_focused(false);
        preview.feed(strings::COLOR_PREVIEW_SAMPLE.as_bytes());
        let mut editor = Self {
            saved: colors,
            draft: colors,
            texts: Self::text_of(&colors),
            preview,
            import_path: String::new(),
            import_status: None,
        };
        editor.sync_preview();
        editor
    }

    fn edit(&mut self, edit: Edit) {
        match edit {
            Edit::Hex(slot, typed) => {
                if let Some(color) = color_import::parse_hex(&typed) {
                    self.draft.set(slot, color);
                    self.sync_preview();
                }
                self.texts[slot.index()] = typed;
            }
            Edit::ImportPath(path) => self.import_path = path,
            Edit::Import => {
                self.import_status = Some(
                    match color_import::read_file(Path::new(self.import_path.trim())) {
                        Ok(scheme) => {
                            self.apply_scheme(&scheme);
                            ImportStatus::Imported(scheme.name)
                        }
                        Err(err) => ImportStatus::Failed(err),
                    },
                );
            }
            Edit::Preview(message) => {
                // The terminal only reports a resize to its host, and this host has no remote
                // side to tell.
                let _ = self.preview.update(message);
            }
        }
    }

    fn build(&self, base: &ColorProfile) -> Result<ColorProfile, Vec<String>> {
        let invalid: Vec<String> = Slot::ALL
            .iter()
            .filter(|slot| self.is_invalid(**slot))
            .map(|slot| strings::color_invalid_hex(*slot))
            .collect();
        if !invalid.is_empty() {
            return Err(invalid);
        }
        let mut profile = base.clone();
        profile.palette = self.draft.palette;
        profile.background = self.draft.background;
        profile.foreground = self.draft.foreground;
        profile.cursor = self.draft.cursor;
        Ok(profile)
    }

    fn is_dirty(&self) -> bool {
        self.draft != self.saved || self.texts != Self::text_of(&self.draft)
    }

    fn mark_saved(&mut self, saved: &ColorProfile) {
        self.saved = Colors::of(saved);
        // Typed text such as `#F0F` is shown in its canonical form, so it reads as clean.
        self.texts = Self::text_of(&self.saved);
    }

    fn view(&self) -> Element<'_, Edit> {
        // The preview is a terminal widget, which would take Tab for its (absent) host and keep
        // the keyboard: Tab traversal passes it by.
        let preview = container(inert(self.preview.view(self.theme()).map(Edit::Preview)))
            .height(PREVIEW_HEIGHT)
            .width(Length::Fill)
            .style(style::card);

        let field = |slot: Slot| -> Element<'_, Edit> {
            let color = iced_color(self.draft.get(slot));
            let swatch = container(space())
                .width(SWATCH_SIZE)
                .height(SWATCH_SIZE)
                .style(move |_theme| container::Style {
                    background: Some(Background::Color(color)),
                    border: iced::Border {
                        color: Color::from_rgb(0.5, 0.5, 0.5),
                        width: 1.0,
                        radius: 3.0.into(),
                    },
                    ..container::Style::default()
                });
            let mut line = row![
                swatch,
                text(strings::color_slot_label(slot)).width(110),
                style::text_field(strings::COLOR_PLACEHOLDER_HEX, &self.texts[slot.index()])
                    .on_input(move |typed| Edit::Hex(slot, typed))
                    .width(100),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center);
            if self.is_invalid(slot) {
                line = line.push(
                    text(strings::COLOR_HEX_INVALID)
                        .size(12)
                        .style(text::danger),
                );
            }
            line.into()
        };
        let ansi =
            |range: std::ops::Range<u8>| column(range.map(|n| field(Slot::Ansi(n)))).spacing(4);
        let palette = row![
            ansi(0..8),
            ansi(8..16),
            column![
                field(Slot::Background),
                field(Slot::Foreground),
                field(Slot::Cursor)
            ]
            .spacing(4),
        ]
        .spacing(24);

        let mut import = column![
            text(strings::COLOR_IMPORT_TITLE),
            row![
                style::text_field(strings::COLOR_IMPORT_PLACEHOLDER, &self.import_path)
                    .on_input(Edit::ImportPath)
                    .on_submit(Edit::Import),
                key_button(text(strings::COLOR_IMPORT_BUTTON)).on_press(Edit::Import),
            ]
            .spacing(8),
            text(strings::COLOR_IMPORT_FORMATS)
                .size(12)
                .style(crate::theme::secondary_text),
        ]
        .spacing(4);
        match &self.import_status {
            Some(ImportStatus::Imported(name)) => {
                import = import
                    .push(text(strings::color_imported(name.as_deref())).style(text::success));
            }
            Some(ImportStatus::Failed(error)) => {
                import = import.push(text(strings::color_import_error(error)).style(text::danger));
            }
            None => {}
        }

        column![preview, palette, import].spacing(12).into()
    }
}

#[cfg(test)]
mod tests {
    use super::super::kind::ProfileKind;
    use super::*;

    fn editor() -> ColorEditor {
        ColorEditor::open(&ColorProfile::blank("Test".to_owned()))
    }

    fn rgb(r: u8, g: u8, b: u8) -> Rgb {
        Rgb { r, g, b }
    }

    #[test]
    fn a_new_editor_shows_the_profiles_colors_in_the_preview() {
        let profile = ColorProfile::blank("Test".to_owned());

        let editor = ColorEditor::open(&profile);

        for slot in Slot::ALL {
            assert_eq!(editor.preview_color(slot), Colors::of(&profile).get(slot));
        }
        assert!(!editor.is_dirty());
    }

    #[test]
    fn a_palette_edit_reaches_the_preview_before_anything_is_saved() {
        let mut editor = editor();

        editor.edit(Edit::Hex(Slot::Ansi(1), "#123456".to_owned()));
        editor.edit(Edit::Hex(Slot::Background, "202020".to_owned()));
        editor.edit(Edit::Hex(Slot::Cursor, "#f0f".to_owned()));

        assert_eq!(editor.preview_color(Slot::Ansi(1)), rgb(0x12, 0x34, 0x56));
        assert_eq!(
            editor.preview_color(Slot::Background),
            rgb(0x20, 0x20, 0x20)
        );
        assert_eq!(editor.preview_color(Slot::Cursor), rgb(0xff, 0, 0xff));
        assert!(editor.is_dirty());
    }

    #[test]
    fn text_that_is_not_yet_a_color_keeps_the_last_good_color() {
        let mut editor = editor();
        editor.edit(Edit::Hex(Slot::Ansi(2), "#0a0b0c".to_owned()));

        editor.edit(Edit::Hex(Slot::Ansi(2), "#0a0b".to_owned()));

        assert_eq!(editor.preview_color(Slot::Ansi(2)), rgb(0x0a, 0x0b, 0x0c));
        assert!(editor.is_invalid(Slot::Ansi(2)));
        assert!(editor.is_dirty(), "the typed text is an unsaved change");
        let base = ColorProfile::blank("Test".to_owned());
        assert_eq!(editor.build(&base).expect_err("blocked").len(), 1);
    }

    #[test]
    fn building_applies_every_edit_to_the_base_profile() {
        let mut editor = editor();
        editor.edit(Edit::Hex(Slot::Ansi(15), "#eeeeee".to_owned()));
        editor.edit(Edit::Hex(Slot::Foreground, "#abcdef".to_owned()));
        let base = ColorProfile::blank("Test".to_owned());

        let built = editor.build(&base).expect("valid");

        assert_eq!(built.id, base.id);
        assert_eq!(built.palette[15], rgb(0xee, 0xee, 0xee));
        assert_eq!(built.foreground, rgb(0xab, 0xcd, 0xef));
        assert_eq!(built.palette[0], base.palette[0], "untouched colors stay");
    }

    #[test]
    fn saving_makes_the_draft_clean_and_reverting_the_text_makes_it_clean_too() {
        let mut editor = editor();
        let base = ColorProfile::blank("Test".to_owned());
        editor.edit(Edit::Hex(Slot::Ansi(3), "#010203".to_owned()));
        let built = editor.build(&base).expect("valid");

        editor.mark_saved(&built);
        assert!(!editor.is_dirty());

        editor.edit(Edit::Hex(Slot::Ansi(3), "#020304".to_owned()));
        assert!(editor.is_dirty());
        editor.edit(Edit::Hex(Slot::Ansi(3), "#010203".to_owned()));
        assert!(!editor.is_dirty());
    }

    #[test]
    fn importing_a_scheme_file_replaces_the_colors_and_updates_the_preview() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("scheme.yaml");
        let mut yaml = String::from("scheme: \"Tiny\"\n");
        for n in 0..16 {
            yaml.push_str(&format!("base{n:02X}: \"{n:02x}{n:02x}{n:02x}\"\n"));
        }
        std::fs::write(&file, yaml).expect("write");
        let mut editor = editor();

        editor.edit(Edit::ImportPath(file.display().to_string()));
        editor.edit(Edit::Import);

        assert_eq!(
            editor.import_status(),
            Some(&ImportStatus::Imported(Some("Tiny".to_owned())))
        );
        assert_eq!(editor.preview_color(Slot::Ansi(1)), rgb(8, 8, 8));
        assert_eq!(editor.draft_color(Slot::Background), rgb(0, 0, 0));
        assert!(!editor.is_invalid(Slot::Ansi(1)));
        assert!(editor.is_dirty());
    }

    #[test]
    fn a_failed_import_changes_nothing_and_says_why() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("junk.txt");
        std::fs::write(&file, "not a color scheme").expect("write");
        let mut editor = editor();
        let before = editor.draft;

        editor.edit(Edit::ImportPath(file.display().to_string()));
        editor.edit(Edit::Import);

        assert!(matches!(
            editor.import_status(),
            Some(ImportStatus::Failed(ImportError::Unrecognized(_)))
        ));
        assert_eq!(editor.draft, before);
        assert!(!editor.is_dirty());
    }

    #[test]
    fn the_view_builds_with_an_invalid_field_and_an_import_result() {
        let mut editor = editor();
        editor.edit(Edit::Hex(Slot::Ansi(4), "zz".to_owned()));
        editor.edit(Edit::ImportPath(String::new()));
        editor.edit(Edit::Import);

        drop(editor.view());
    }
}
