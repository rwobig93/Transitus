use iced::keyboard::key::Named;

use super::form::{ANSI_COUNT, sample_spec};
use super::*;
use crate::dialogs::keys::harness::{Ui, press};

const PRIMARY: Field = Field::Palette(Key::Primary);
const BACKGROUND: Field = Field::Palette(Key::Background);
const TEXT: Field = Field::Palette(Key::Text);
const DANGER: Field = Field::Palette(Key::Danger);

/// A config folder with a theme store and the catalog loaded from it.
struct Fixture {
    dir: tempfile::TempDir,
    store: ThemeStore,
    catalog: ThemeCatalog,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        Self {
            store: ThemeStore::new(dir.path()),
            catalog: ThemeCatalog::load(dir.path()),
            dir,
        }
    }

    fn env(&self) -> Env<'_> {
        Env {
            store: &self.store,
            catalog: &self.catalog,
        }
    }

    fn themes_dir(&self) -> PathBuf {
        ThemeCatalog::user_dir(self.dir.path())
    }

    fn reload(&mut self) {
        self.catalog.reload(self.dir.path());
    }
}

fn new_theme() -> Subject {
    Subject::New {
        base: sample_spec("base", "Base"),
    }
}

fn open(subject: Subject) -> ThemeEditors {
    let mut editors = ThemeEditors::default();
    let _ = editors.show(subject, true);
    editors
}

fn edit(editors: &mut ThemeEditors, fx: &Fixture, edit: Edit) {
    let _ = editors.update(Message::Edit(edit), &fx.env());
}

fn type_in(editors: &mut ThemeEditors, fx: &Fixture, field: Field, text: &str) {
    edit(editors, fx, Edit::Hex(field, text.to_owned()));
}

fn editor(editors: &ThemeEditors) -> &ThemeEditor {
    editors.editor.as_ref().expect("an open editor")
}

/// A saved copy of `spec` in the fixture's themes folder.
fn stored(fx: &mut Fixture, spec: &ThemeSpec) -> PathBuf {
    let path = fx.store.save(spec, None, None, &fx.catalog).expect("save");
    fx.reload();
    path
}

fn names(messages: &[Message]) -> Vec<String> {
    messages
        .iter()
        .map(|message| format!("{message:?}"))
        .collect()
}

#[test]
fn saving_a_new_theme_writes_a_loadable_file() {
    let fx = Fixture::new();
    let mut editors = open(new_theme());
    edit(&mut editors, &fx, Edit::Name("Sunset Glow".to_owned()));
    type_in(&mut editors, &fx, PRIMARY, "#112233");

    let update = editors.update(Message::Save, &fx.env());

    assert_eq!(
        update.saved,
        Some(Saved {
            id: "sunset-glow".to_owned(),
            select: false
        })
    );
    assert!(!editors.is_open());
    let loaded = ThemeCatalog::load(fx.dir.path());
    assert!(loaded.errors.is_empty(), "{:?}", loaded.errors);
    let theme = loaded.get("sunset-glow").expect("the file loads");
    assert_eq!(theme.name, "Sunset Glow");
    assert_eq!(theme.spec().palette.primary, "#112233");
    assert_eq!(theme.spec().palette.background, "#102030");
    assert_eq!(theme.spec().terminal, None);
    assert_eq!(loaded.custom().count(), 1);
}

#[test]
fn saving_an_edit_keeps_id_and_file() {
    let mut fx = Fixture::new();
    std::fs::create_dir_all(fx.themes_dir()).expect("mkdir");
    let hand_made = fx.themes_dir().join("my-colors.toml");
    std::fs::write(&hand_made, sample_spec("sunset", "Sunset").to_toml()).expect("write");
    fx.reload();
    let spec = fx.catalog.get("sunset").expect("loaded").spec();
    let mut editors = open(Subject::Edit {
        spec,
        path: hand_made.clone(),
    });
    edit(&mut editors, &fx, Edit::Name("Sunrise".to_owned()));
    edit(&mut editors, &fx, Edit::AnsiToggled(true));

    let update = editors.update(Message::Save, &fx.env());

    assert_eq!(
        update.saved,
        Some(Saved {
            id: "sunset".to_owned(),
            select: false
        })
    );
    assert!(
        !fx.themes_dir().join("sunset.toml").exists(),
        "no second file"
    );
    let loaded = ThemeCatalog::load(fx.dir.path());
    assert!(loaded.errors.is_empty(), "{:?}", loaded.errors);
    let theme = loaded.get("sunset").expect("kept");
    assert_eq!(theme.name, "Sunrise");
    assert_eq!(theme.path.as_deref(), Some(hand_made.as_path()));
    assert_eq!(theme.spec().terminal.expect("table").ansi.len(), ANSI_COUNT);
    assert_eq!(loaded.custom().count(), 1);
}

/// An editor on a stored custom theme, renamed and ready to save.
fn editing_stored(fx: &mut Fixture) -> (ThemeEditors, PathBuf) {
    let path = stored(fx, &sample_spec("sunset", "Sunset"));
    let spec = fx.catalog.get("sunset").expect("loaded").spec();
    let mut editors = open(Subject::Edit {
        spec,
        path: path.clone(),
    });
    edit(&mut editors, fx, Edit::Name("Sunrise".to_owned()));
    (editors, path)
}

#[test]
fn saving_over_a_file_edited_by_hand_is_refused() {
    let mut fx = Fixture::new();
    let (mut editors, path) = editing_stored(&mut fx);
    let by_hand = std::fs::read_to_string(&path).expect("read") + "# my note\n";
    std::fs::write(&path, &by_hand).expect("edit by hand");

    let update = editors.update(Message::Save, &fx.env());

    assert_eq!(update.saved, None);
    assert!(editors.is_open());
    assert_eq!(
        editor(&editors).errors,
        vec![strings::theme_not_saved(&strings::theme_store_error(
            &crate::theme_store::ThemeStoreError::ChangedOnDisk
        ))]
    );
    assert_eq!(std::fs::read_to_string(&path).expect("read"), by_hand);
}

#[test]
fn saving_an_untouched_file_still_works() {
    let mut fx = Fixture::new();
    let (mut editors, path) = editing_stored(&mut fx);

    let update = editors.update(Message::Save, &fx.env());

    assert_eq!(
        update.saved,
        Some(Saved {
            id: "sunset".to_owned(),
            select: false
        })
    );
    let loaded = ThemeCatalog::load(fx.dir.path());
    let theme = loaded.get("sunset").expect("kept");
    assert_eq!(theme.name, "Sunrise");
    assert_eq!(theme.path.as_deref(), Some(path.as_path()));
}

#[test]
fn a_new_theme_is_selected_only_when_asked_and_allowed() {
    let fx = Fixture::new();
    let save_with = |tick: bool, can_use: bool| {
        let mut editors = ThemeEditors::default();
        let _ = editors.show(new_theme(), can_use);
        edit(&mut editors, &fx, Edit::UseToggled(tick));
        let saved = editors.update(Message::Save, &fx.env()).saved;
        // The next save needs a free id.
        std::fs::remove_dir_all(fx.themes_dir()).ok();
        saved.expect("saved").select
    };

    assert!(save_with(true, true));
    assert!(!save_with(false, true));
    assert!(!save_with(true, false), "a locked theme cannot be selected");
}

#[test]
fn invalid_input_never_reaches_disk() {
    let fx = Fixture::new();
    let mut editors = open(new_theme());
    type_in(&mut editors, &fx, BACKGROUND, "not a color");
    edit(&mut editors, &fx, Edit::Name(" ".to_owned()));

    let update = editors.update(Message::Save, &fx.env());

    assert_eq!(update.saved, None);
    assert!(editors.is_open(), "the editor stays for a fix");
    assert_eq!(editor(&editors).errors.len(), 2);
    assert!(!fx.themes_dir().exists(), "nothing was written");

    edit(&mut editors, &fx, Edit::Name("Fixed".to_owned()));
    assert!(
        editor(&editors).errors.is_empty(),
        "an edit clears the old reasons"
    );
}

#[test]
fn a_store_failure_stays_in_the_editor() {
    let mut fx = Fixture::new();
    let other = sample_spec("taken", "Taken");
    stored(&mut fx, &other);
    let mut editors = open(Subject::Edit {
        spec: other.clone(),
        path: fx.themes_dir().join("taken.toml"),
    });
    // The catalog the editor saves against no longer knows the theme, as after an outside
    // edit: saving would now clash with a file it cannot see.
    let stale = ThemeCatalog::builtin();
    std::fs::remove_file(fx.themes_dir().join("taken.toml")).expect("remove");
    let outside = fx.themes_dir().join("elsewhere.toml");
    std::fs::write(&outside, "keep").expect("write");
    editors.editor.as_mut().expect("open").path = Some(fx.dir.path().join("settings.toml"));

    let update = editors.update(
        Message::Save,
        &Env {
            store: &fx.store,
            catalog: &stale,
        },
    );

    assert_eq!(update.saved, None);
    assert!(editors.is_open());
    assert_eq!(editor(&editors).errors.len(), 1);
    assert!(editor(&editors).errors[0].starts_with("The theme was not saved"));
}

#[test]
fn a_low_contrast_draft_reports_failures_but_still_saves() {
    let fx = Fixture::new();
    let mut editors = open(new_theme());
    assert!(
        editor(&editors).preview.advice.is_empty(),
        "the sample theme is readable: {:?}",
        editor(&editors).preview.advice
    );

    type_in(&mut editors, &fx, TEXT, "#132333");

    let advice = &editor(&editors).preview.advice;
    assert!(
        advice.iter().any(|line| line.starts_with("body text")),
        "{advice:?}"
    );
    let update = editors.update(Message::Save, &fx.env());
    assert!(update.saved.is_some(), "advice never blocks a save");
    assert!(ThemeCatalog::load(fx.dir.path()).get("new-theme").is_some());
}

#[test]
fn a_high_contrast_draft_is_checked_against_the_high_contrast_floors() {
    let fx = Fixture::new();
    let mut editors = open(new_theme());
    // Red is 5.3:1 on black: enough for a normal theme, short of the 7:1 of a high contrast one.
    type_in(&mut editors, &fx, DANGER, "#ff0000");
    type_in(&mut editors, &fx, BACKGROUND, "#101010");
    type_in(&mut editors, &fx, TEXT, "#e0e0e0");
    let normal = editor(&editors).preview.advice.clone();
    assert!(
        !normal.iter().any(|line| line.starts_with("failure text")),
        "{normal:?}"
    );

    type_in(&mut editors, &fx, BACKGROUND, "#000000");
    type_in(&mut editors, &fx, TEXT, "#ffffff");

    let high = &editor(&editors).preview.advice;
    assert!(
        high.iter().any(|line| line.starts_with("failure text")),
        "{high:?}"
    );
}

#[test]
fn the_terminal_colors_are_advised_on_only_when_switched_on() {
    let fx = Fixture::new();
    let mut editors = open(new_theme());
    edit(&mut editors, &fx, Edit::AnsiToggled(true));
    // Near black on a near black page, in a slot that is held to the text floor.
    type_in(&mut editors, &fx, Field::Ansi(2), "#101010");

    let advice = &editor(&editors).preview.advice;
    assert!(
        advice.iter().any(|line| line.starts_with("ansi 2:")),
        "{advice:?}"
    );

    edit(&mut editors, &fx, Edit::AnsiToggled(false));
    let advice = &editor(&editors).preview.advice;
    assert!(
        !advice.iter().any(|line| line.starts_with("ansi")),
        "{advice:?}"
    );
}

#[test]
fn a_request_for_another_theme_asks_only_when_there_are_unsaved_edits() {
    let fx = Fixture::new();
    let first = || Subject::Edit {
        spec: sample_spec("first", "First"),
        path: fx.themes_dir().join("first.toml"),
    };
    let second = || Subject::Edit {
        spec: sample_spec("second", "Second"),
        path: fx.themes_dir().join("second.toml"),
    };
    let mut editors = open(first());

    let _ = editors.show(first(), true);
    assert_eq!(
        editors.edited_id(),
        Some("first"),
        "the same theme changes nothing"
    );
    assert!(!editors.is_asking());

    let _ = editors.show(second(), true);
    assert_eq!(
        editors.edited_id(),
        Some("second"),
        "a clean editor is simply replaced"
    );

    edit(&mut editors, &fx, Edit::Name("Changed".to_owned()));
    let _ = editors.show(new_theme(), true);
    assert!(editors.is_asking());
    assert_eq!(editors.edited_id(), Some("second"), "still the old one");
    assert_eq!(editor(&editors).form.name(), "Changed");

    let _ = editors.update(Message::KeepEditing, &fx.env());
    assert!(!editors.is_asking());
    assert_eq!(editor(&editors).form.name(), "Changed", "nothing was lost");

    let _ = editors.show(new_theme(), true);
    let _ = editors.update(Message::Discard, &fx.env());
    assert!(editors.is_open());
    assert_eq!(editors.edited_id(), None, "the new theme replaced it");
    assert_eq!(editor(&editors).form.name(), strings::THEME_NEW_NAME);
}

#[test]
fn closing_a_dirty_editor_asks_first() {
    let fx = Fixture::new();
    let mut editors = open(new_theme());

    let _ = editors.update(Message::CloseRequested, &fx.env());
    assert!(!editors.is_open(), "a clean editor closes at once");

    let mut editors = open(new_theme());
    edit(&mut editors, &fx, Edit::Name("Changed".to_owned()));
    for close in [Message::Cancel, Message::CloseRequested] {
        let _ = editors.update(close, &fx.env());
        assert!(editors.is_open());
        assert!(editors.is_asking());
    }
    let _ = editors.update(Message::KeepEditing, &fx.env());
    assert!(editors.is_open() && !editors.is_asking());

    let _ = editors.update(Message::Discard, &fx.env());
    assert!(
        editors.is_open(),
        "Discard without a question discards nothing"
    );

    let _ = editors.update(Message::Cancel, &fx.env());
    let _ = editors.update(Message::Discard, &fx.env());
    assert!(!editors.is_open());
}

#[test]
fn a_deleted_theme_closes_only_its_own_editor() {
    let mut editors = open(Subject::Edit {
        spec: sample_spec("first", "First"),
        path: PathBuf::from("first.toml"),
    });

    editors.theme_deleted("second");
    assert!(editors.is_open());

    editors.theme_deleted("first");
    assert!(!editors.is_open());
}

#[test]
fn the_editor_view_builds_for_a_new_and_an_existing_theme() {
    let fx = Fixture::new();
    let existing = Subject::Edit {
        spec: sample_spec("sunset", "Sunset"),
        path: fx.themes_dir().join("sunset.toml"),
    };
    for subject in [new_theme(), existing] {
        let mut editors = open(subject);
        drop(Ui::new(editors.view().expect("a view")));

        edit(&mut editors, &fx, Edit::AnsiToggled(true));
        type_in(&mut editors, &fx, Field::Ansi(4), "zz");
        type_in(&mut editors, &fx, PRIMARY, "#12");
        let _ = editors.update(Message::Save, &fx.env());
        drop(Ui::new(editors.view().expect("still open with errors")));
        edit(&mut editors, &fx, Edit::Name("Changed".to_owned()));
        let _ = editors.update(Message::Cancel, &fx.env());
        drop(Ui::new(editors.view().expect("asking")));
    }
}

#[test]
fn tab_reaches_every_control_in_order() {
    let fx = Fixture::new();
    let existing = Subject::Edit {
        spec: sample_spec("sunset", "Sunset"),
        path: fx.themes_dir().join("sunset.toml"),
    };
    // Name, eight colors, the ANSI switch, the "use" box of a new theme, Cancel and Save.
    let mut new = open(new_theme());
    // No "use" box on a stored theme.
    let mut stored = open(existing);
    let mut with_ansi = open(new_theme());
    edit(&mut with_ansi, &fx, Edit::AnsiToggled(true));

    for (editors, controls) in [
        (&mut new, 1 + 8 + 1 + 1 + 2),
        (&mut stored, 1 + 8 + 1 + 2),
        (&mut with_ansi, 1 + 8 + 1 + ANSI_COUNT + 1 + 2),
    ] {
        let mut ui = Ui::new(editors.view().expect("a view"));
        let focusables = ui.focusables();
        assert_eq!(focusables.len(), controls, "every control takes focus");
        assert_eq!(focusables[0].0, Some(Ui::<Message>::named(NAME_ID)));
        assert_eq!(
            focusables[controls - 1].0,
            Some(Ui::<Message>::named(SAVE_ID))
        );

        ui.focus(Id::new(NAME_ID));
        for position in 0..controls {
            assert_eq!(ui.focused_position(), Some(position), "Tab step {position}");
            if position + 1 < controls {
                ui.tab();
            }
        }
        assert_eq!(ui.focused(), Some(Ui::<Message>::named(SAVE_ID)));
        ui.shift_tab();
        assert_eq!(ui.focused_position(), Some(controls - 2));
    }
}

#[test]
fn escape_cancels_and_enter_saves() {
    let fx = Fixture::new();
    let mut editors = open(new_theme());

    {
        let mut ui = Ui::new(editors.view().expect("a view"));
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["Cancel"]
        );
        let mut ui = Ui::new(editors.view().expect("a view"));
        assert_eq!(names(&ui.tap(Named::Enter)), ["Save"]);
        let mut ui = Ui::new(editors.view().expect("a view"));
        ui.focus(Id::new(NAME_ID));
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["Cancel"],
            "Escape backs out from inside a field"
        );
    }

    // With edits, Cancel asks; then both keys keep editing and nothing discards.
    edit(&mut editors, &fx, Edit::Name("Changed".to_owned()));
    let _ = editors.update(Message::Cancel, &fx.env());
    assert!(editors.is_asking());
    {
        let mut ui = Ui::new(editors.view().expect("a view"));
        assert_eq!(names(&ui.tap(Named::Enter)), ["KeepEditing"]);
        let mut ui = Ui::new(editors.view().expect("a view"));
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["KeepEditing"]
        );
        let mut ui = Ui::new(editors.view().expect("a view"));
        ui.focus(popup::focus_id(QUESTION_POPUP));
        assert_eq!(names(&ui.tap(Named::Enter)), ["KeepEditing"]);
        let mut ui = Ui::new(editors.view().expect("a view"));
        ui.focus(popup::focus_id(QUESTION_POPUP));
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Discard"]);
    }
    assert!(
        editors.is_open(),
        "none of that closed or discarded anything"
    );
}

#[test]
fn only_an_edited_editor_counts_as_holding_unsaved_changes() {
    let fx = Fixture::new();
    let mut editors = ThemeEditors::default();
    assert_eq!(editors.dirty_count(), 0, "no editor");

    let _ = editors.show(new_theme(), true);
    assert_eq!(editors.dirty_count(), 0, "a fresh editor is clean");

    edit(&mut editors, &fx, Edit::Name("Changed".to_owned()));
    assert_eq!(editors.dirty_count(), 1);

    edit(
        &mut editors,
        &fx,
        Edit::Name(strings::THEME_NEW_NAME.to_owned()),
    );
    assert_eq!(editors.dirty_count(), 0, "typed back to where it started");
}

mod caption {
    use iced::advanced::graphics::layer::{Layer, Stack};
    use iced::{Color, Point, Rectangle, Size};

    use super::*;
    use crate::child_window::ChildWindows;
    use crate::panels::row_cues::paint::{self, LayerContent};
    use crate::title_bar::{self, SLIM_HEIGHT, TitleBar};

    const SIZE: Size<u32> = Size::new(900, 700);
    /// The width of the minimize, maximize and close buttons together.
    const BUTTONS_WIDTH: f32 = 120.0;

    /// Where the buttons are, at the right end of the bar.
    fn buttons() -> Rectangle {
        Rectangle::new(
            Point::new(SIZE.width as f32 - BUTTONS_WIDTH, 0.0),
            Size::new(BUTTONS_WIDTH, SLIM_HEIGHT),
        )
    }

    /// The pointer on the close button.
    fn on_close() -> Point {
        Point::new(SIZE.width as f32 - BUTTONS_WIDTH / 6.0, SLIM_HEIGHT / 2.0)
    }

    fn theme() -> iced::Theme {
        ThemeCatalog::builtin().themes()[0].iced()
    }

    /// A child window around `body`, framed as the app frames the theme editor's window.
    fn window(body: Element<'_, title_bar::Message>) -> Element<'_, title_bar::Message> {
        TitleBar::new(false, false).drag_on_top(true).frame(
            ChildWindows::frame(TitleBar::slim(String::new()), body),
            SLIM_HEIGHT,
            std::convert::identity,
        )
    }

    fn editor_window(editors: &ThemeEditors) -> Element<'_, title_bar::Message> {
        window(
            editors
                .view()
                .expect("the editor")
                .map(|_| title_bar::Message::Close),
        )
    }

    /// The pixels of the buttons with the pointer at `pointer`.
    fn button_pixels(
        view: Element<'_, title_bar::Message>,
        pointer: Option<Point>,
    ) -> Vec<[u8; 3]> {
        let theme = theme();
        let image = paint::render_settled(view, &theme, SIZE, theme.palette().background, pointer);
        let area = buttons();
        let mut pixels = Vec::new();
        for y in area.y as u32..(area.y + area.height) as u32 {
            for x in area.x as u32..(area.x + area.width) as u32 {
                pixels.push(image.rgb(x, y));
            }
        }
        pixels
    }

    #[test]
    fn the_buttons_are_drawn_at_rest_and_hovered_as_in_an_empty_window() {
        let editors = open(new_theme());
        let bar = crate::theme::Derived::panel_fill(&theme());
        for pointer in [None, Some(on_close())] {
            let empty = button_pixels(window(iced::widget::space().into()), pointer);
            // At rest the buttons have no fill, so anything standing out from the bar is a glyph.
            let glyph = empty
                .iter()
                .map(|&[r, g, b]| Color::from_rgb8(r, g, b).relative_contrast(bar))
                .fold(1.0, f32::max);
            assert!(glyph >= 3.0, "{pointer:?}: the glyphs stand out ({glyph})");
            assert_eq!(
                button_pixels(editor_window(&editors), pointer),
                empty,
                "{pointer:?}: the editor's body changes nothing in the buttons"
            );
        }
    }

    /// One layer as the wgpu renderer orders what it draws in it: quads, meshes, shader
    /// primitives, images, then text. Merging follows the renderer's: the merged layer's
    /// content moves into the one below.
    #[derive(Clone, Copy, Debug)]
    struct Levels {
        bounds: Rectangle,
        used: [bool; 5],
        holds_buttons: bool,
    }

    impl Default for Levels {
        fn default() -> Self {
            Self {
                bounds: Rectangle::INFINITE,
                used: [false; 5],
                holds_buttons: false,
            }
        }
    }

    impl Layer for Levels {
        fn with_bounds(bounds: Rectangle) -> Self {
            Self {
                bounds,
                ..Self::default()
            }
        }

        fn bounds(&self) -> Rectangle {
            self.bounds
        }

        fn flush(&mut self) {}

        fn resize(&mut self, bounds: Rectangle) {
            self.bounds = bounds;
        }

        fn reset(&mut self) {
            *self = Self::default();
        }

        fn start(&self) -> usize {
            self.used
                .iter()
                .position(|used| *used)
                .map_or(usize::MAX, |level| level + 1)
        }

        fn end(&self) -> usize {
            self.used
                .iter()
                .rposition(|used| *used)
                .map_or(0, |level| level + 1)
        }

        fn merge(&mut self, layer: &mut Self) {
            for (used, theirs) in self.used.iter_mut().zip(layer.used) {
                *used |= theirs;
            }
            self.holds_buttons |= layer.holds_buttons;
            layer.used = [false; 5];
            layer.holds_buttons = false;
        }
    }

    impl Levels {
        fn of(content: &LayerContent) -> Self {
            let area = buttons();
            Self {
                bounds: content.bounds,
                used: [
                    content.quads > 0,
                    content.meshes > 0,
                    false,
                    content.images > 0,
                    !content.text.is_empty(),
                ],
                holds_buttons: content.text.iter().any(|text| text.intersects(&area)),
            }
        }

        fn is_empty(&self) -> bool {
            self.end() == 0
        }
    }

    /// The layers of `content` after the renderer's merge (`iced_graphics` `Stack::merge`).
    fn merged(content: &[LayerContent]) -> Vec<Levels> {
        let mut stack = Stack::<Levels>::new();
        stack.reset(content[0].bounds);
        for (index, layer) in content.iter().enumerate() {
            if index > 0 {
                stack.push_clip(layer.bounds);
            }
            *stack.current_mut().0 = Levels::of(layer);
            if index > 0 {
                stack.pop_clip();
            }
        }
        stack.merge();
        stack.iter().copied().collect()
    }

    #[test]
    fn the_button_glyphs_stay_in_the_topmost_layer_after_merging() {
        let editors = open(new_theme());
        for pointer in [None, Some(on_close())] {
            let content = paint::layers_settled(editor_window(&editors), &theme(), SIZE, pointer);
            let layers = merged(&content);
            let holder = layers
                .iter()
                .rposition(|layer| layer.holds_buttons)
                .expect("a layer holds the button glyphs");
            let area = buttons();
            let over: Vec<_> = layers[holder + 1..]
                .iter()
                .filter(|layer| !layer.is_empty() && layer.bounds.intersects(&area))
                .collect();
            assert!(
                over.is_empty(),
                "{pointer:?}: drawn over the buttons: {over:?}"
            );
        }
    }
}
