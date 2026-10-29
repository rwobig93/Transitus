//! The draft of a custom theme: its name, eight palette colors and, optionally, the 16 terminal
//! ANSI colors, each as the text the user typed.
//!
//! The draft keeps two copies of the colors. `shown` is what every field holds, valid or not;
//! `applied` is the last valid color of each field, so the preview never goes blank while a
//! field is mid-edit. [`ThemeForm::build`] reads `shown` only and ends in
//! [`ThemeSpec::validate`], so the editor and the loader agree on what a theme is.

use iced::Color;
use transitus_core::model::Rgb;
use transitus_term::osc::{ColorSlot as TermSlot, Palette};

use crate::dialogs::profile_editors::color::Slot;
use crate::dialogs::profile_editors::color_import::{format_hex, parse_hex};
use crate::strings;
use crate::theme::{PaletteSpec, TerminalSpec, ThemeCatalog, ThemeSpec};
use crate::theme_store::ThemeStore;

/// The terminal colors a theme can set.
pub const ANSI_COUNT: usize = 16;
/// The id and name of the theme the preview is built from.
const PREVIEW: &str = "preview";

/// One of the eight palette colors every theme sets (the last two may be omitted in a file).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Background,
    Text,
    Primary,
    Success,
    Warning,
    Danger,
    Inactive,
    Running,
}

impl Key {
    pub const ALL: [Key; 8] = [
        Key::Background,
        Key::Text,
        Key::Primary,
        Key::Success,
        Key::Warning,
        Key::Danger,
        Key::Inactive,
        Key::Running,
    ];

    fn index(self) -> usize {
        self as usize
    }
}

/// One editable color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Palette(Key),
    Ansi(u8),
}

impl Field {
    pub fn label(self) -> String {
        match self {
            Field::Palette(key) => strings::theme_key_label(key).to_owned(),
            Field::Ansi(n) => strings::color_slot_label(Slot::Ansi(n)),
        }
    }

    /// The palette colors, then the ANSI ones.
    fn all(with_ansi: bool) -> impl Iterator<Item = Field> {
        let ansi = if with_ansi { 0..ANSI_COUNT as u8 } else { 0..0 };
        Key::ALL
            .into_iter()
            .map(Field::Palette)
            .chain(ansi.map(Field::Ansi))
    }
}

/// What the fields hold.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Content {
    name: String,
    palette: [String; 8],
    ansi_enabled: bool,
    ansi: [String; ANSI_COUNT],
}

impl Content {
    /// The fields of `spec` under `name`. A theme without terminal colors starts its ANSI
    /// fields at the usual xterm colors, for the user who switches them on.
    fn of(spec: &ThemeSpec, name: &str) -> Self {
        let p = &spec.palette;
        let ansi = match &spec.terminal {
            Some(terminal) if terminal.ansi.len() == ANSI_COUNT => {
                std::array::from_fn(|n| terminal.ansi[n].clone())
            }
            _ => xterm_ansi(),
        };
        Self {
            name: name.to_owned(),
            palette: [
                p.background.clone(),
                p.text.clone(),
                p.primary.clone(),
                p.success.clone(),
                p.warning.clone(),
                p.danger.clone(),
                p.inactive_hex(),
                p.running_hex(),
            ],
            ansi_enabled: spec.terminal.is_some(),
            ansi,
        }
    }

    fn text(&self, field: Field) -> &str {
        match field {
            Field::Palette(key) => &self.palette[key.index()],
            Field::Ansi(n) => &self.ansi[usize::from(n).min(ANSI_COUNT - 1)],
        }
    }

    fn text_mut(&mut self, field: Field) -> &mut String {
        match field {
            Field::Palette(key) => &mut self.palette[key.index()],
            Field::Ansi(n) => &mut self.ansi[usize::from(n).min(ANSI_COUNT - 1)],
        }
    }

    /// The same fields with every text that is a color written as lowercase `#rrggbb`.
    fn canonical(&self) -> Self {
        let mut content = self.clone();
        for field in Field::all(true) {
            let text = content.text_mut(field);
            if let Some(color) = parse_hex(text) {
                *text = format_hex(color);
            }
        }
        content
    }

    fn spec(&self, id: &str, name: &str) -> ThemeSpec {
        let [
            background,
            text,
            primary,
            success,
            warning,
            danger,
            inactive,
            running,
        ] = self.palette.clone();
        ThemeSpec {
            id: id.to_owned(),
            name: name.to_owned(),
            palette: PaletteSpec {
                background,
                text,
                primary,
                success,
                warning,
                danger,
                inactive: Some(inactive),
                running: Some(running),
            },
            terminal: self.ansi_enabled.then(|| TerminalSpec {
                ansi: self.ansi.to_vec(),
            }),
        }
    }
}

/// The xterm colors the terminal uses where a theme sets none.
fn xterm_ansi() -> [String; ANSI_COUNT] {
    let xterm = Palette::default();
    std::array::from_fn(|n| {
        let color = xterm.get(TermSlot::Indexed(u8::try_from(n).unwrap_or(0)));
        format_hex(Rgb {
            r: color.r,
            g: color.g,
            b: color.b,
        })
    })
}

/// A theme being created or edited.
#[derive(Clone, Debug)]
pub struct ThemeForm {
    /// The id of the theme being edited; `None` for a new one, whose id is made at save.
    id: Option<String>,
    initial: Content,
    shown: Content,
    applied: Content,
}

impl ThemeForm {
    /// A new theme that starts as a copy of `base`, the theme in use, so its contrast is sane.
    pub fn new(base: &ThemeSpec) -> Self {
        Self::of(None, Content::of(base, strings::THEME_NEW_NAME))
    }

    /// The theme `spec`, keeping its id.
    pub fn edit(spec: &ThemeSpec) -> Self {
        Self::of(Some(spec.id.clone()), Content::of(spec, &spec.name))
    }

    fn of(id: Option<String>, content: Content) -> Self {
        Self {
            id,
            initial: content.clone(),
            applied: content.clone(),
            shown: content,
        }
    }

    pub fn is_new(&self) -> bool {
        self.id.is_none()
    }

    /// The id of the theme being edited, which the user cannot change.
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    pub fn name(&self) -> &str {
        &self.shown.name
    }

    pub fn name_is_blank(&self) -> bool {
        self.shown.name.trim().is_empty()
    }

    pub fn text(&self, field: Field) -> &str {
        self.shown.text(field)
    }

    pub fn ansi_enabled(&self) -> bool {
        self.shown.ansi_enabled
    }

    pub fn set_name(&mut self, name: String) {
        self.shown.name = name;
    }

    /// Types `typed` into a field. It reaches the preview as soon as it is a color.
    pub fn set_text(&mut self, field: Field, typed: String) {
        if let Some(color) = parse_hex(&typed) {
            *self.applied.text_mut(field) = format_hex(color);
        }
        *self.shown.text_mut(field) = typed;
    }

    pub fn set_ansi_enabled(&mut self, enabled: bool) {
        self.shown.ansi_enabled = enabled;
        self.applied.ansi_enabled = enabled;
    }

    /// Whether the field holds text that is not a color. A switched-off ANSI field never does.
    pub fn is_invalid(&self, field: Field) -> bool {
        let used = matches!(field, Field::Palette(_)) || self.shown.ansi_enabled;
        used && parse_hex(self.shown.text(field)).is_none()
    }

    /// The color in force for the field: its last valid one.
    pub fn swatch(&self, field: Field) -> Color {
        let color = parse_hex(self.applied.text(field)).unwrap_or_default();
        Color::from_rgb8(color.r, color.g, color.b)
    }

    /// Whether anything differs from where the draft started. Typing a color in another
    /// notation (`F80` for `#ff8800`) is no change.
    pub fn is_dirty(&self) -> bool {
        let (now, then) = (self.shown.canonical(), self.initial.canonical());
        now.name != then.name
            || now.palette != then.palette
            || now.ansi_enabled != then.ansi_enabled
            || (now.ansi_enabled && now.ansi != then.ansi)
    }

    /// The theme the preview draws: the last valid color of every field. Always loadable.
    pub fn preview_spec(&self) -> ThemeSpec {
        self.applied
            .spec(self.id.as_deref().unwrap_or(PREVIEW), PREVIEW)
    }

    /// The theme to save, or every problem that stops it. A blank name and any text that is not
    /// a color are reported together; a new theme gets its id here, once.
    pub fn build(&self, catalog: &ThemeCatalog) -> Result<ThemeSpec, Vec<String>> {
        let mut problems = Vec::new();
        if self.name_is_blank() {
            problems.push(strings::THEME_EDITOR_NAME_BLANK.to_owned());
        }
        problems.extend(
            Field::all(self.shown.ansi_enabled)
                .filter(|field| self.is_invalid(*field))
                .map(|field| strings::theme_invalid_field(&field.label())),
        );
        if !problems.is_empty() {
            return Err(problems);
        }
        let name = self.shown.name.trim();
        let id = match &self.id {
            Some(id) => id.clone(),
            None => ThemeStore::new_id(name, catalog),
        };
        let spec = self.shown.canonical().spec(&id, name);
        spec.validate()
            .map_err(|error| vec![strings::theme_error(&error)])?;
        Ok(spec)
    }
}

/// A valid theme for the tests of the editor and of the app.
#[cfg(test)]
pub(super) fn sample_spec(id: &str, name: &str) -> ThemeSpec {
    ThemeSpec {
        id: id.to_owned(),
        name: name.to_owned(),
        palette: PaletteSpec {
            background: "#102030".to_owned(),
            text: "#f0e0d0".to_owned(),
            primary: "#ff8800".to_owned(),
            success: "#00cc66".to_owned(),
            warning: "#ffcc00".to_owned(),
            danger: "#ff6b81".to_owned(),
            inactive: Some("#304050".to_owned()),
            running: Some("#8855cc".to_owned()),
        },
        terminal: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> (tempfile::TempDir, ThemeCatalog) {
        let dir = tempfile::tempdir().expect("tempdir");
        let catalog = ThemeCatalog::load(dir.path());
        (dir, catalog)
    }

    const TEXT: Field = Field::Palette(Key::Text);
    const BACKGROUND: Field = Field::Palette(Key::Background);
    const INACTIVE: Field = Field::Palette(Key::Inactive);
    const RUNNING: Field = Field::Palette(Key::Running);

    #[test]
    fn a_new_theme_starts_from_the_active_theme() {
        let (_dir, catalog) = catalog();
        let active = catalog.get("light").expect("built in").spec();

        let form = ThemeForm::new(&active);

        assert!(form.is_new());
        assert_eq!(form.name(), strings::THEME_NEW_NAME);
        assert_eq!(form.text(BACKGROUND), active.palette.background);
        assert_eq!(form.text(TEXT), active.palette.text);
        assert_eq!(
            form.text(Field::Palette(Key::Danger)),
            active.palette.danger
        );
        assert!(!form.is_dirty(), "nothing typed yet");
        let built = form.build(&catalog).expect("a copy of a valid theme");
        assert_eq!(built.palette, active.palette);
        assert_eq!(built.id, "new-theme", "the id comes from the name");
        assert_eq!(built.name, strings::THEME_NEW_NAME);
    }

    #[test]
    fn every_invalid_field_is_reported_together() {
        let (_dir, catalog) = catalog();
        let mut form = ThemeForm::new(&sample_spec("base", "Base"));
        form.set_name("   ".to_owned());
        form.set_text(BACKGROUND, "blue".to_owned());
        form.set_text(Field::Palette(Key::Danger), "#12".to_owned());
        form.set_ansi_enabled(true);
        form.set_text(Field::Ansi(3), "nope".to_owned());

        let problems = form.build(&catalog).expect_err("blocked");

        assert_eq!(problems.len(), 4, "{problems:?}");
        assert!(problems.contains(&strings::THEME_EDITOR_NAME_BLANK.to_owned()));
        for field in [BACKGROUND, Field::Palette(Key::Danger), Field::Ansi(3)] {
            assert!(
                problems.contains(&strings::theme_invalid_field(&field.label())),
                "{field:?}: {problems:?}"
            );
        }
        assert!(form.is_invalid(BACKGROUND));
        assert!(!form.is_invalid(TEXT));
    }

    #[test]
    fn a_theme_without_pill_colors_opens_with_the_derived_ones_and_is_not_dirty() {
        let mut spec = sample_spec("old", "Old");
        spec.palette.inactive = None;
        spec.palette.running = None;
        let (inactive, running) = (spec.palette.inactive_hex(), spec.palette.running_hex());

        let form = ThemeForm::edit(&spec);

        assert_eq!(form.text(INACTIVE), inactive);
        assert_eq!(form.text(RUNNING), running);
        assert!(parse_hex(&inactive).is_some() && parse_hex(&running).is_some());
        assert!(!form.is_dirty());
        assert!(!form.is_invalid(INACTIVE) && !form.is_invalid(RUNNING));
    }

    #[test]
    fn editing_the_pill_colors_saves_them() {
        let (_dir, catalog) = catalog();
        let mut form = ThemeForm::edit(&sample_spec("sunset", "Sunset"));

        form.set_text(INACTIVE, "#112233".to_owned());
        form.set_text(RUNNING, "#445566".to_owned());

        assert!(form.is_dirty());
        let built = form.build(&catalog).expect("valid");
        assert_eq!(built.palette.inactive.as_deref(), Some("#112233"));
        assert_eq!(built.palette.running.as_deref(), Some("#445566"));
        assert_eq!(form.swatch(RUNNING), Color::from_rgb8(0x44, 0x55, 0x66));
    }

    #[test]
    fn invalid_pill_colors_are_reported_with_the_others() {
        let (_dir, catalog) = catalog();
        let mut form = ThemeForm::new(&sample_spec("base", "Base"));
        form.set_text(INACTIVE, "grey".to_owned());
        form.set_text(RUNNING, "#12".to_owned());

        let problems = form.build(&catalog).expect_err("blocked");

        assert_eq!(problems.len(), 2, "{problems:?}");
        for field in [INACTIVE, RUNNING] {
            assert!(problems.contains(&strings::theme_invalid_field(&field.label())));
        }
    }

    #[test]
    fn ansi_off_saves_no_terminal_table() {
        let (_dir, catalog) = catalog();
        let mut form = ThemeForm::new(&sample_spec("base", "Base"));
        form.set_ansi_enabled(true);
        form.set_text(Field::Ansi(0), "garbage".to_owned());
        form.set_ansi_enabled(false);

        let built = form
            .build(&catalog)
            .expect("an unused ANSI field blocks nothing");

        assert_eq!(built.terminal, None);
        assert!(!built.to_toml().contains("terminal"));
        assert!(!form.is_invalid(Field::Ansi(0)));
    }

    #[test]
    fn ansi_on_requires_sixteen_valid_colors() {
        let (_dir, catalog) = catalog();
        let mut form = ThemeForm::new(&sample_spec("base", "Base"));
        form.set_ansi_enabled(true);
        assert!(form.is_dirty());

        let built = form.build(&catalog).expect("starts at the xterm colors");
        let ansi = built.terminal.expect("a terminal table").ansi;
        assert_eq!(ansi.len(), ANSI_COUNT);
        assert_eq!(ansi[1], "#cd0000", "xterm red");

        form.set_text(Field::Ansi(15), "#abc".to_owned());
        let built = form.build(&catalog).expect("short notation is accepted");
        assert_eq!(built.terminal.expect("table").ansi[15], "#aabbcc");

        form.set_text(Field::Ansi(15), String::new());
        assert_eq!(form.build(&catalog).expect_err("blocked").len(), 1);
    }

    #[test]
    fn the_id_is_read_only_when_editing() {
        let (_dir, catalog) = catalog();
        let mut form = ThemeForm::edit(&sample_spec("sunset", "Sunset"));
        assert_eq!(form.id(), Some("sunset"));
        assert!(!form.is_new());

        form.set_name("Dark".to_owned());
        let renamed = form.build(&catalog).expect("valid");
        assert_eq!(renamed.id, "sunset", "a new name never changes the id");

        form.set_name("Quite Another Name".to_owned());
        assert_eq!(form.build(&catalog).expect("valid").id, "sunset");
        assert_eq!(form.id(), Some("sunset"));
    }

    #[test]
    fn a_color_in_another_notation_is_saved_canonical_and_is_no_change() {
        let (_dir, catalog) = catalog();
        let mut form = ThemeForm::edit(&sample_spec("sunset", "Sunset"));

        form.set_text(Field::Palette(Key::Primary), "F81".to_owned());
        assert!(form.is_dirty());
        form.set_text(Field::Palette(Key::Primary), "F80".to_owned());
        assert!(!form.is_dirty(), "F80 is #ff8800 again");
        form.set_text(Field::Palette(Key::Primary), "FF8800".to_owned());
        assert!(!form.is_dirty());

        form.set_text(TEXT, "e0e0e0".to_owned());
        let built = form.build(&catalog).expect("valid");
        assert_eq!(built.palette.text, "#e0e0e0");
    }

    #[test]
    fn a_half_typed_color_keeps_the_last_valid_one_in_the_preview() {
        let mut form = ThemeForm::edit(&sample_spec("sunset", "Sunset"));
        form.set_text(BACKGROUND, "#223344".to_owned());

        form.set_text(BACKGROUND, "#2233".to_owned());

        assert_eq!(form.preview_spec().palette.background, "#223344");
        assert!(form.preview_spec().validate().is_ok());
        assert_eq!(form.swatch(BACKGROUND), Color::from_rgb8(0x22, 0x33, 0x44));
        assert_eq!(form.text(BACKGROUND), "#2233");
        let mut blank = form.clone();
        blank.set_name(String::new());
        assert!(
            blank.preview_spec().validate().is_ok(),
            "a blank name does not break the preview"
        );
    }
}
