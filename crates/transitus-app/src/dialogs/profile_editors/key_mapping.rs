//! The key mapping profile editor: a list of bindings, each a key with Ctrl, Alt and Shift
//! choices and what the terminal gets instead of the key's usual encoding - the text written in
//! the raw send syntax (`{key:ctrl-h}`, `{key:esc}b`) built with the Insert key list, or nothing.
//!
//! The rows are held as typed; the limits (readable send text, at most one binding per chord,
//! bounded size) are the core validator's, which the automation API applies to the same
//! profiles, and are listed as the user edits. Built-ins are shown read-only.

use iced::widget::{Column, column, row, rule, space, text};
use iced::{Alignment, Element, Length};
use transitus_core::button_bar::KeyToken;
use transitus_core::model::{ChordKey, KeyAction, KeyBinding, KeyChord, KeyMappingProfile};
use transitus_core::profiles::{KeyMappingValidator, ProfileValidator};

use super::kind::ProfileKind;
use super::shell::ProfileEditor;
use crate::strings;
use crate::style;
use crate::theme::MONO_FONT;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;
use crate::widgets::ui::ButtonKind;

/// The Insert key list sizes itself to its widest label, and the open menu is as wide as the
/// closed list, so a fixed width would cut off the longer group headings.
const INSERT_KEY_WIDTH: Length = Length::Shrink;

/// What a binding does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    Send,
    Ignore,
}

impl ActionKind {
    pub const ALL: [ActionKind; 2] = [ActionKind::Send, ActionKind::Ignore];
}

impl std::fmt::Display for ActionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(strings::key_mapping_action_label(*self))
    }
}

/// One change made in the editor; rows are addressed by position.
#[derive(Clone, Debug)]
pub enum Edit {
    Add,
    Remove(usize),
    Key(usize, ChordKey),
    Ctrl(usize, bool),
    Alt(usize, bool),
    Shift(usize, bool),
    Action(usize, ActionKind),
    Text(usize, String),
    /// Appends the key as `{key:..}` at the end of the row's text.
    InsertToken(usize, KeyToken),
    /// A heading of the Insert key list was picked.
    Skip,
}

/// One binding as typed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    chord: KeyChord,
    action: ActionKind,
    text: String,
}

impl Row {
    fn of(binding: &KeyBinding) -> Self {
        let (action, text) = match &binding.action {
            KeyAction::Send(spec) => (ActionKind::Send, spec.clone()),
            KeyAction::Ignore => (ActionKind::Ignore, String::new()),
        };
        Self {
            chord: binding.chord,
            action,
            text,
        }
    }

    fn binding(&self) -> KeyBinding {
        KeyBinding {
            chord: self.chord,
            action: match self.action {
                ActionKind::Send => KeyAction::Send(self.text.clone()),
                ActionKind::Ignore => KeyAction::Ignore,
            },
        }
    }

    /// What the row does as a person reads it: `Nothing is sent`, `Esc, b`, or the text itself
    /// when it cannot be read as keys.
    fn sends(&self) -> String {
        match self.action {
            ActionKind::Ignore => strings::KEY_MAPPING_IGNORED.to_owned(),
            ActionKind::Send => self
                .binding()
                .action
                .describe()
                .unwrap_or_else(|| self.text.clone()),
        }
    }

    /// The row as one line, such as `Ctrl+Up -> Ctrl+P`.
    fn line(&self) -> String {
        strings::key_mapping_line(self.chord, &self.sends())
    }
}

/// An entry of the Insert key list: a heading that picks nothing, or a key that is appended to
/// the row's text as `{key:..}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InsertChoice {
    Heading(&'static str),
    Key { label: String, token: KeyToken },
}

impl InsertChoice {
    fn key(token: KeyToken) -> Self {
        Self::Key {
            label: token.label(),
            token,
        }
    }

    fn named(label: &str, token: KeyToken) -> Self {
        Self::Key {
            label: label.to_owned(),
            token,
        }
    }

    /// Every entry, under its group heading: control letters, navigation, editing, function
    /// keys, then Enter, Tab and Esc.
    pub fn all() -> Vec<Self> {
        let mut choices = vec![Self::Heading(strings::KEY_MAPPING_GROUP_CONTROL)];
        choices.extend(('a'..='z').map(|letter| Self::key(KeyToken::Ctrl(letter))));
        choices.push(Self::Heading(strings::KEY_MAPPING_GROUP_NAVIGATION));
        choices.extend(
            [
                KeyToken::Up,
                KeyToken::Down,
                KeyToken::Left,
                KeyToken::Right,
                KeyToken::Home,
                KeyToken::End,
                KeyToken::PageUp,
                KeyToken::PageDown,
            ]
            .map(Self::key),
        );
        choices.push(Self::Heading(strings::KEY_MAPPING_GROUP_EDITING));
        choices.push(Self::named(
            strings::KEY_MAPPING_BACKSPACE_DEL,
            KeyToken::Backspace,
        ));
        choices.push(Self::named(
            strings::KEY_MAPPING_BACKSPACE_CTRL_H,
            KeyToken::Ctrl('h'),
        ));
        choices.extend(
            [
                KeyToken::Delete,
                KeyToken::Insert,
                KeyToken::Space,
                KeyToken::Nul,
            ]
            .map(Self::key),
        );
        choices.push(Self::Heading(strings::KEY_MAPPING_GROUP_FUNCTION));
        choices.extend((1..=12).map(|number| Self::key(KeyToken::Function(number))));
        choices.push(Self::Heading(strings::KEY_MAPPING_GROUP_COMMON));
        choices.extend([KeyToken::Enter, KeyToken::Tab, KeyToken::Esc].map(Self::key));
        choices
    }
}

impl std::fmt::Display for InsertChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Heading(title) => write!(f, "- {title} -"),
            Self::Key { label, .. } => f.write_str(label),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Draft {
    rows: Vec<Row>,
}

impl Draft {
    fn of(profile: &KeyMappingProfile) -> Self {
        Self {
            rows: profile.bindings.iter().map(Row::of).collect(),
        }
    }

    fn bindings(&self) -> Vec<KeyBinding> {
        self.rows.iter().map(Row::binding).collect()
    }

    /// What the core validator finds wrong with the rows.
    fn problems(&self) -> Vec<String> {
        let profile = KeyMappingProfile {
            bindings: self.bindings(),
            ..KeyMappingProfile::blank(String::new())
        };
        KeyMappingValidator
            .validate(&profile)
            .err()
            .unwrap_or_default()
    }

    /// A new row: the first key with no modifier that no row binds yet.
    fn new_row(&self) -> Row {
        let key = ChordKey::all()
            .find(|key| {
                self.rows
                    .iter()
                    .all(|row| row.chord != KeyChord::plain(*key))
            })
            .unwrap_or(ChordKey::Backspace);
        Row {
            chord: KeyChord::plain(key),
            action: ActionKind::Send,
            text: String::new(),
        }
    }
}

pub struct KeyMappingEditor {
    saved: Vec<KeyBinding>,
    draft: Draft,
    read_only: bool,
}

impl KeyMappingEditor {
    #[cfg(test)]
    pub fn problems(&self) -> Vec<String> {
        self.draft.problems()
    }

    #[cfg(test)]
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn row_view(&self, index: usize, row_state: &Row) -> Element<'_, Edit> {
        let chord = row_state.chord;
        if self.read_only {
            return text(row_state.line()).into();
        }
        let label = |title: &'static str| {
            text(title)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text)
                .width(90)
        };
        let when_pressed = row![
            label(strings::KEY_MAPPING_WHEN_PRESSED),
            key_select(
                ChordKey::all().collect::<Vec<_>>(),
                Some(chord.key),
                move |key| Edit::Key(index, key)
            )
            .width(110),
            key_check(chord.ctrl)
                .label(strings::KEY_MAPPING_CTRL)
                .on_toggle(move |on| Edit::Ctrl(index, on)),
            key_check(chord.alt)
                .label(strings::KEY_MAPPING_ALT)
                .on_toggle(move |on| Edit::Alt(index, on)),
            key_check(chord.shift)
                .label(strings::KEY_MAPPING_SHIFT)
                .on_toggle(move |on| Edit::Shift(index, on)),
            rule::vertical(1),
            text(chord.to_string())
                .font(MONO_FONT)
                .style(crate::theme::secondary_text),
            space::horizontal(),
            ButtonKind::Danger
                .button(strings::KEY_MAPPING_REMOVE)
                .on_press(Edit::Remove(index)),
        ]
        .spacing(8)
        .align_y(Alignment::Center);
        let mut send = row![
            label(strings::KEY_MAPPING_SEND),
            key_select(
                ActionKind::ALL.to_vec(),
                Some(row_state.action),
                move |kind| Edit::Action(index, kind)
            )
            .width(90),
        ]
        .spacing(8)
        .align_y(Alignment::Center);
        let mut lines = column![].spacing(6);
        if row_state.action == ActionKind::Send {
            send = send
                .push(
                    style::text_field(strings::KEY_MAPPING_PLACEHOLDER_SEND, &row_state.text)
                        .on_input(move |text| Edit::Text(index, text))
                        .width(Length::Fill),
                )
                .push(
                    key_select(
                        InsertChoice::all(),
                        None::<InsertChoice>,
                        move |choice| match choice {
                            InsertChoice::Key { token, .. } => Edit::InsertToken(index, token),
                            InsertChoice::Heading(_) => Edit::Skip,
                        },
                    )
                    .placeholder(strings::KEY_MAPPING_INSERT_KEY)
                    .width(INSERT_KEY_WIDTH),
                );
        }
        lines = lines.push(when_pressed).push(send).push(
            row![
                space::horizontal().width(98),
                text(strings::key_mapping_preview(&row_state.sends()))
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text),
            ]
            .spacing(0),
        );
        lines.push(rule::horizontal(1)).spacing(6).into()
    }
}

impl ProfileEditor for KeyMappingEditor {
    type Profile = KeyMappingProfile;
    type Edit = Edit;

    fn new_profile_name() -> &'static str {
        strings::KEY_MAPPING_NEW_NAME
    }

    fn open(profile: &KeyMappingProfile) -> Self {
        Self {
            saved: profile.bindings.clone(),
            draft: Draft::of(profile),
            read_only: false,
        }
    }

    fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    fn edit(&mut self, edit: Edit) {
        if matches!(edit, Edit::Add) {
            let row = self.draft.new_row();
            self.draft.rows.push(row);
            return;
        }
        let rows = &mut self.draft.rows;
        match edit {
            Edit::Add => {}
            Edit::Remove(index) if index < rows.len() => {
                rows.remove(index);
            }
            Edit::Key(index, key) => {
                if let Some(row) = rows.get_mut(index) {
                    row.chord.key = key;
                }
            }
            Edit::Ctrl(index, on) => {
                if let Some(row) = rows.get_mut(index) {
                    row.chord.ctrl = on;
                }
            }
            Edit::Alt(index, on) => {
                if let Some(row) = rows.get_mut(index) {
                    row.chord.alt = on;
                }
            }
            Edit::Shift(index, on) => {
                if let Some(row) = rows.get_mut(index) {
                    row.chord.shift = on;
                }
            }
            Edit::Action(index, action) => {
                if let Some(row) = rows.get_mut(index) {
                    row.action = action;
                }
            }
            Edit::Text(index, text) => {
                if let Some(row) = rows.get_mut(index) {
                    row.text = text;
                }
            }
            Edit::InsertToken(index, token) => {
                if let Some(row) = rows.get_mut(index) {
                    row.text.push_str(&format!("{{key:{token}}}"));
                }
            }
            Edit::Remove(_) | Edit::Skip => {}
        }
    }

    fn build(&self, base: &KeyMappingProfile) -> Result<KeyMappingProfile, Vec<String>> {
        let problems = self.draft.problems();
        if !problems.is_empty() {
            return Err(problems);
        }
        let mut profile = base.clone();
        profile.bindings = self.draft.bindings();
        Ok(profile)
    }

    fn validator() -> &'static dyn ProfileValidator<Self::Profile> {
        &KeyMappingValidator
    }

    fn is_dirty(&self) -> bool {
        self.draft.bindings() != self.saved
    }

    fn mark_saved(&mut self, saved: &KeyMappingProfile) {
        self.saved = saved.bindings.clone();
        self.draft = Draft::of(saved);
    }

    fn view(&self) -> Element<'_, Edit> {
        let mut content = column![
            text(strings::KEY_MAPPING_NOTE)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
        ]
        .spacing(12);
        if self.draft.rows.is_empty() {
            content = content.push(text(strings::KEY_MAPPING_EMPTY));
        }
        let mut rows = Column::new().spacing(6);
        for (index, row_state) in self.draft.rows.iter().enumerate() {
            rows = rows.push(self.row_view(index, row_state));
        }
        content = content.push(rows);
        if !self.read_only {
            content = content.push(
                ButtonKind::Secondary
                    .button(strings::KEY_MAPPING_ADD)
                    .on_press(Edit::Add),
            );
            for problem in self.draft.problems() {
                content = content.push(text(problem).size(style::TEXT_SM).style(text::danger));
            }
        }
        content.into()
    }
}

#[cfg(test)]
mod tests {
    use super::super::shell::{Problem as ShellProblem, save_new_after};
    use super::*;

    fn base() -> KeyMappingProfile {
        KeyMappingProfile::blank("Test".to_owned())
    }

    fn gear() -> KeyMappingProfile {
        KeyMappingProfile::builtins()
            .into_iter()
            .find(|profile| !profile.bindings.is_empty())
            .expect("a built-in with bindings")
    }

    #[test]
    fn the_insert_key_list_is_as_wide_as_its_widest_label() {
        assert_eq!(INSERT_KEY_WIDTH, Length::Shrink);
        assert!(
            InsertChoice::all()
                .iter()
                .any(|choice| choice.to_string().len() > 20),
            "the longest headings are what a fixed width would cut off"
        );
    }

    #[test]
    fn a_blank_profile_is_clean_and_valid() {
        let base = base();
        let editor = KeyMappingEditor::open(&base);

        assert!(!editor.is_dirty());
        assert!(editor.problems().is_empty());
        assert_eq!(editor.build(&base).expect("valid"), base);
    }

    #[test]
    fn rows_are_added_edited_and_removed() {
        let base = base();
        let mut editor = KeyMappingEditor::open(&base);

        editor.edit(Edit::Add);
        editor.edit(Edit::Key(0, ChordKey::Left));
        editor.edit(Edit::Ctrl(0, true));
        editor.edit(Edit::Text(0, "{key:esc}b".to_owned()));
        editor.edit(Edit::Add);
        editor.edit(Edit::Action(1, ActionKind::Ignore));

        assert!(editor.is_dirty());
        let built = editor.build(&base).expect("valid");
        assert_eq!(
            built.bindings,
            vec![
                KeyBinding::send(KeyChord::ctrl(ChordKey::Left), "{key:esc}b"),
                KeyBinding {
                    chord: KeyChord::plain(ChordKey::Backspace),
                    action: KeyAction::Ignore,
                },
            ]
        );
        assert_eq!(built.id, base.id);

        editor.edit(Edit::Remove(1));
        editor.edit(Edit::Remove(7));
        assert_eq!(editor.build(&base).expect("valid").bindings.len(), 1);
        editor.edit(Edit::Remove(0));
        assert!(!editor.is_dirty());
    }

    #[test]
    fn a_new_row_takes_a_key_no_row_binds() {
        let mut editor = KeyMappingEditor::open(&base());
        editor.edit(Edit::Add);
        editor.edit(Edit::Add);
        editor.edit(Edit::Text(0, "{key:ctrl-a}".to_owned()));
        editor.edit(Edit::Text(1, "{key:ctrl-a}".to_owned()));

        assert!(editor.problems().is_empty(), "{:?}", editor.problems());
    }

    #[test]
    fn the_core_validator_problems_are_listed_and_block_the_build() {
        let mut editor = KeyMappingEditor::open(&base());
        editor.edit(Edit::Add);
        assert_eq!(editor.problems().len(), 1, "a send with no text");
        editor.edit(Edit::Text(0, "{key:nope}".to_owned()));
        assert_eq!(editor.problems().len(), 1, "unreadable send text");
        editor.edit(Edit::Text(0, "{key:ctrl-a}".to_owned()));
        assert!(editor.problems().is_empty());

        editor.edit(Edit::Add);
        editor.edit(Edit::Key(1, ChordKey::Backspace));
        editor.edit(Edit::Action(1, ActionKind::Ignore));
        assert_eq!(editor.problems().len(), 1, "bound twice");
        assert_eq!(editor.build(&base()).expect_err("blocked").len(), 1);
        drop(editor.view());
    }

    #[test]
    fn saving_with_problems_stores_nothing() {
        let (problems, stored) = save_new_after::<KeyMappingEditor>(vec![Edit::Add]);

        assert_eq!(problems.len(), 1);
        assert!(matches!(problems[0], ShellProblem::Editor(_)));
        assert_eq!(stored, 0);
    }

    #[test]
    fn a_stored_profile_round_trips_through_the_editor_unchanged() {
        let profile = gear();
        let editor = KeyMappingEditor::open(&profile);

        assert!(!editor.is_dirty());
        assert_eq!(editor.build(&profile).expect("valid"), profile);
    }

    #[test]
    fn a_built_in_is_shown_read_only_and_its_view_builds() {
        let mut editor = KeyMappingEditor::open(&gear());
        editor.set_read_only(true);

        assert!(editor.is_read_only());
        drop(editor.view());
    }

    #[test]
    fn inserting_a_key_appends_its_token_to_the_row_text() {
        let base = base();
        let mut editor = KeyMappingEditor::open(&base);
        editor.edit(Edit::Add);
        editor.edit(Edit::InsertToken(0, KeyToken::Esc));
        editor.edit(Edit::Text(0, "{key:esc}b".to_owned()));
        editor.edit(Edit::InsertToken(0, KeyToken::Ctrl('p')));
        editor.edit(Edit::InsertToken(9, KeyToken::Up));
        editor.edit(Edit::Skip);

        let built = editor.build(&base).expect("valid");
        assert_eq!(
            built.bindings,
            vec![KeyBinding::send(
                KeyChord::plain(ChordKey::Backspace),
                "{key:esc}b{key:ctrl-p}"
            )]
        );
    }

    #[test]
    fn every_insert_choice_is_text_the_send_syntax_reads() {
        let choices = InsertChoice::all();
        assert!(matches!(choices[0], InsertChoice::Heading(_)));
        let mut keys = 0;
        for choice in &choices {
            if let InsertChoice::Key { token, label } = choice {
                keys += 1;
                assert!(!label.is_empty());
                let spec = format!("{{key:{token}}}");
                assert!(KeyAction::Send(spec).bytes().is_ok(), "{token}");
            }
        }
        assert_eq!(choices.len() - keys, 5, "five groups");
        for number in 1..=12 {
            assert!(choices.contains(&InsertChoice::key(KeyToken::Function(number))));
        }
        let backspaces: Vec<_> = choices
            .iter()
            .filter(
                |c| matches!(c, InsertChoice::Key { label, .. } if label.starts_with("Backspace")),
            )
            .collect();
        assert_eq!(backspaces.len(), 2, "DEL and ^H");
    }

    #[test]
    fn built_in_rows_read_as_key_names_not_tokens() {
        let profile = gear();
        let lines: Vec<String> = Draft::of(&profile).rows.iter().map(Row::line).collect();

        assert!(
            lines.iter().any(|line| line == "Ctrl+Up -> Ctrl+P"),
            "{lines:?}"
        );
        assert!(
            lines.iter().all(|line| !line.contains("{key:")),
            "{lines:?}"
        );
    }

    #[test]
    fn an_ignored_row_says_nothing_is_sent() {
        let row = Row {
            chord: KeyChord::plain(ChordKey::Insert),
            action: ActionKind::Ignore,
            text: String::new(),
        };
        assert_eq!(row.line(), "Insert -> Nothing is sent");
    }

    #[test]
    fn equal_bindings_save_the_same_toml_whatever_built_them() {
        let base = base();
        let mut editor = KeyMappingEditor::open(&base);
        editor.edit(Edit::Add);
        editor.edit(Edit::Key(0, ChordKey::Up));
        editor.edit(Edit::Ctrl(0, true));
        editor.edit(Edit::InsertToken(0, KeyToken::Ctrl('p')));
        let picked = editor.build(&base).expect("valid");

        let typed = KeyMappingProfile {
            bindings: vec![KeyBinding::send(
                KeyChord::ctrl(ChordKey::Up),
                "{key:ctrl-p}",
            )],
            ..base.clone()
        };
        assert_eq!(
            toml::to_string(&picked).expect("toml"),
            toml::to_string(&typed).expect("toml")
        );
    }

    #[test]
    fn the_editable_view_builds_with_every_kind_of_row() {
        let mut editor = KeyMappingEditor::open(&gear());
        editor.edit(Edit::Add);
        editor.edit(Edit::Add);
        editor.edit(Edit::Action(1, ActionKind::Ignore));
        drop(editor.view());
    }

    #[test]
    fn dirtiness_follows_the_saved_profile() {
        let mut editor = KeyMappingEditor::open(&base());
        editor.edit(Edit::Add);
        editor.edit(Edit::Text(0, "{key:ctrl-a}".to_owned()));
        assert!(editor.is_dirty());

        let built = editor.build(&base()).expect("valid");
        editor.mark_saved(&built);
        assert!(!editor.is_dirty());
    }
}
