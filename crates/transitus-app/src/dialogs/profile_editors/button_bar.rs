//! The button bar tab: bars are created, renamed, duplicated, deleted and made the default here,
//! and their buttons are added, edited, reordered and removed.
//!
//! The shell owns the name, the list, "Duplicate", delete and "Set as default" (the default bar
//! and the sessions' overrides live in the bar assignments, see `kind::BarUsage` and
//! `defaults::BarDefaults`). This editor owns the buttons: each is a label plus either a text to
//! send (the syntax of `transitus_core::button_bar`, checked while typing) or a script of the
//! library to run. Nothing here resolves a variable or reads the vault: the preview shows
//! variables and keys by name. A send button also offers a picker over the vault's credentials
//! (handed in as names, never secrets) that writes the `{vault:<id>}` and `{vault-user:<id>}`
//! tokens, so no credential id is typed by hand.
//!
//! A save needs every button valid, and a script hook has to name a script the library has (the
//! rule an import applies), so a bar cannot be saved with a button that does nothing.

use std::fmt;
use std::sync::Arc;

use iced::advanced::widget::Id;
use iced::keyboard::{self, key::Named};
use iced::widget::text_editor::{Action, Binding, Edit as TextEdit, KeyPress};
use iced::widget::{column, container, row, text, text_editor, tooltip};
use iced::{Alignment, Element, Length};
use transitus_core::button_bar::{
    ButtonAction, EscapedString, HookArg, HookArgError, HookArgs, Positioned, ScriptHookId, Segment,
};
use transitus_core::model::{Button, ButtonBar, CredentialRef};
use transitus_core::profiles::{AcceptAll, ProfileValidator};
use transitus_core::variables::Variable;

use super::shell::ProfileEditor;
use crate::automation::parameters::{ParamChoice, ParamHint, ScriptParams};
use crate::panels::send_fit::EditorHeight;
use crate::panels::send_text::{EditAction, SendText};
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::theme::{MONO_FONT, secondary_text};
use crate::widgets::filter_select::{contains_ignore_case, filter_select};
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;
use crate::widgets::named_button::{tip, tip_element};
use crate::widgets::ui::{ButtonKind, SectionHeader};

/// The most buttons a bar holds.
pub const MAX_BUTTONS: usize = 64;
/// The longest label, in characters.
pub const MAX_LABEL_CHARS: usize = 40;
/// The longest text a button sends, in bytes.
pub const MAX_TEXT_BYTES: usize = 4096;

/// The "Add button" control, focused again when the last row is removed.
const ADD_ID: &str = "bar-button-add";
const LABEL_WIDTH: f32 = 180.0;
const KIND_WIDTH: f32 = 130.0;
const CREDENTIAL_WIDTH: f32 = 260.0;
/// Most lines the text box of a send button grows to before it scrolls.
const SEND_BOX_MAX_LINES: f32 = 10.0;
const SEND_BOX_PADDING: f32 = 5.0;
/// The height of one line of text in the box; the padding is added around the lines.
const SEND_BOX_LINE: f32 = style::TEXT_BASE * EditorHeight::LINE_HEIGHT;

/// A vault credential offered by the picker. `Debug` leaves the name out: it is the user's
/// label and username, which stay out of logs.
#[derive(Clone, PartialEq, Eq)]
struct CredentialChoice {
    id: CredentialRef,
    name: String,
}

impl CredentialChoice {
    fn of(credential: &CredentialName) -> Self {
        Self {
            id: credential.id,
            name: credential.display(),
        }
    }
}

impl fmt::Debug for CredentialChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialChoice")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for CredentialChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// What a button does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Send,
    Script,
}

impl Kind {
    pub const ALL: [Kind; 2] = [Kind::Send, Kind::Script];
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::bar_kind_label(*self == Kind::Script))
    }
}

/// What is wrong with a button.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ButtonProblem {
    LabelEmpty,
    LabelTooLong,
    LabelControl,
    TextTooLong,
    Escape(Positioned),
    NoScript,
    /// Argument `position` (from 1) is not valid.
    ScriptArg {
        position: usize,
        error: HookArgError,
    },
    /// The arguments together are not valid (a name given twice).
    ScriptArgs(HookArgError),
    /// The hook names no script of the library.
    ScriptMissing(String),
    /// The library cannot be read, so the hook is not checked; a warning, the save goes on.
    ScriptUnverified(String),
}

impl ButtonProblem {
    /// Whether the problem stops a save (a warning does not).
    pub fn blocks(&self) -> bool {
        !matches!(self, Self::ScriptUnverified(_))
    }
}

/// One change made in the button list.
#[derive(Clone, Debug)]
pub enum Edit {
    AddButton,
    RemoveButton(usize),
    MoveUp(usize),
    MoveDown(usize),
    Label(usize, String),
    Kind(usize, Kind),
    /// What the user did in the text box of a send button (typing, a paste, the caret or the
    /// selection moving).
    TextAction(usize, EditAction),
    /// Types the text at the caret of the send button with this uid, or at the end of its text
    /// when the box was never clicked or typed in.
    InsertText(u64, String),
    /// Asks for the options window of the send button at this index. The editor only notes the
    /// request ([`ButtonBarEditor::take_options_request`]); the app opens the window.
    OpenOptions(usize),
    /// A script picked from the library.
    Hook(usize, String),
    /// What is typed in the script box; it selects a script only when it names one.
    HookQuery(usize, String),
    /// Adds an empty argument to the script button.
    AddArg(usize),
    /// Removes argument `.1` of the button.
    RemoveArg(usize, usize),
    ArgName(usize, usize, String),
    /// A declared argument name picked from the list: sets the name and moves to the value.
    ArgPick(usize, usize, String),
    ArgValue(usize, usize, String),
    /// Whether the script button asks for values when pressed.
    Ask(usize, bool),
    /// The credential the row's insert buttons act on (not part of the bar).
    PickCredential(usize, CredentialRef),
    /// Replaces the text with the picked credential's password and Enter.
    PasswordEnter(usize),
}

/// The parts of a row that take focus.
#[derive(Clone, Copy)]
enum Part {
    Label,
    Kind,
    Text,
    Up,
    Down,
    Remove,
    Credential,
    InsertPassword,
    InsertUsername,
    PasswordEnter,
    Options,
    AddArg,
    Ask,
}

impl Part {
    fn name(self) -> &'static str {
        match self {
            Self::Label => "label",
            Self::Kind => "kind",
            Self::Text => "text",
            Self::Up => "up",
            Self::Down => "down",
            Self::Remove => "remove",
            Self::Credential => "credential",
            Self::InsertPassword => "insert-password",
            Self::InsertUsername => "insert-username",
            Self::PasswordEnter => "password-enter",
            Self::Options => "options",
            Self::AddArg => "add-arg",
            Self::Ask => "ask",
        }
    }
}

/// One argument of a script button as typed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ArgDraft {
    name: String,
    value: String,
}

/// A button as typed. Both kinds keep what was typed for them, so switching the kind back and
/// forth loses nothing.
#[derive(Clone, Debug)]
struct ButtonDraft {
    /// Names the row's controls; stays with the button when it moves.
    uid: u64,
    label: String,
    kind: Kind,
    /// What the button sends as typed, always one line (a line break is written `\r`); the
    /// source of truth for the checks and the save, with `input` kept in step.
    text: String,
    /// `text` parsed, kept so typing parses once and the view and the save only read it.
    parsed: Result<EscapedString, Positioned>,
    /// The text box of a send button: `text` and the caret in it.
    input: SendText,
    /// Whether the box has had a caret since it was made (a click, a key or a selection), so
    /// an insertion goes to the caret; until then it goes to the end of the text.
    caret_known: bool,
    hook: Option<String>,
    /// What the script box shows: the hook after a pick, else what was typed.
    hook_query: String,
    /// The arguments of a script button; empty for a send button.
    args: Vec<ArgDraft>,
    /// A script button shows the script's parameter form when pressed; false for a send button.
    ask: bool,
    /// The credential picked for the insert buttons: a helper of the editor, never saved.
    pick: Option<CredentialRef>,
}

impl ButtonDraft {
    fn blank(uid: u64) -> Self {
        Self {
            uid,
            label: String::new(),
            kind: Kind::Send,
            text: String::new(),
            parsed: EscapedString::parse_positioned(""),
            input: SendText::default(),
            caret_known: false,
            hook: None,
            hook_query: String::new(),
            args: Vec::new(),
            ask: false,
            pick: None,
        }
    }

    /// Makes the button send the picked credential's password and Enter; an empty label takes
    /// the credential's name.
    fn password_enter(&mut self, name: &str) {
        if let Some(id) = self.pick {
            self.set_text(&format!("{{vault:{}}}\\r", id.0));
            if self.label.trim().is_empty() {
                self.label = name.chars().take(MAX_LABEL_CHARS).collect();
            }
        }
    }

    fn of(uid: u64, button: &Button) -> Self {
        let mut draft = Self::blank(uid);
        draft.label.clone_from(&button.label);
        match &button.action {
            ButtonAction::SendString(string) => draft.set_text(string.source()),
            ButtonAction::RunScriptHook(hook) => {
                draft.kind = Kind::Script;
                draft.hook = Some(hook.0.clone());
                draft.hook_query.clone_from(&hook.0);
                draft.args = button
                    .hook_args
                    .iter()
                    .map(|arg| ArgDraft {
                        name: arg.name().to_owned(),
                        value: arg.value().to_owned(),
                    })
                    .collect();
                draft.ask = button.hook_ask;
            }
        }
        draft
    }

    /// The typed arguments, each checked, then together.
    fn parsed_args(&self) -> Result<HookArgs, Vec<ButtonProblem>> {
        let mut problems = Vec::new();
        let mut parsed = Vec::new();
        for (index, arg) in self.args.iter().enumerate() {
            match HookArg::new(&arg.name, &arg.value) {
                Ok(arg) => parsed.push(arg),
                Err(error) => problems.push(ButtonProblem::ScriptArg {
                    position: index + 1,
                    error,
                }),
            }
        }
        if !problems.is_empty() {
            return Err(problems);
        }
        HookArgs::new(parsed).map_err(|error| vec![ButtonProblem::ScriptArgs(error)])
    }

    /// Replaces the text; a line break in it becomes the escape `\r`, and the caret goes to the
    /// end.
    fn set_text(&mut self, text: &str) {
        self.input.set(&one_line(text));
        self.reparse();
    }

    /// Takes the text and its checks from the box after it changed.
    fn reparse(&mut self) {
        self.text = self.input.as_str().to_owned();
        self.parsed = EscapedString::parse_positioned(&self.text);
    }

    /// Applies what the user did in the text box.
    fn act(&mut self, action: Action) {
        let action = match action {
            // Enter saves the dialog; a line break is typed as `\r`.
            Action::Edit(TextEdit::Enter) => return,
            Action::Edit(TextEdit::Paste(text)) => {
                Action::Edit(TextEdit::Paste(Arc::new(one_line(&text))))
            }
            other => other,
        };
        self.caret_known |= !matches!(action, Action::Scroll { .. });
        self.input.edit(action);
        self.reparse();
    }

    /// Types `text` at the caret, or at the end when the box never had one.
    fn insert(&mut self, text: &str) {
        if self.caret_known {
            self.input.insert(text);
        } else {
            self.input.append(text);
        }
        self.reparse();
    }

    /// The same button, whatever the unused kind holds.
    fn same_as(&self, other: &Self) -> bool {
        self.label == other.label
            && self.kind == other.kind
            && match self.kind {
                Kind::Send => self.text == other.text,
                Kind::Script => {
                    self.hook == other.hook && self.args == other.args && self.ask == other.ask
                }
            }
    }

    fn id(&self, part: Part) -> Id {
        Id::from(format!("bar-button-{}-{}", self.uid, part.name()))
    }

    /// The id of the `field` (`name` or `value`) of argument `arg`.
    fn arg_id(&self, arg: usize, field: &str) -> Id {
        Id::from(format!("bar-button-{}-arg-{arg}-{field}", self.uid))
    }

    /// What is wrong with the button, warnings included (see [`ButtonProblem::blocks`]); `scripts`
    /// is `None` while the library cannot be read, and `hidden` are scripts a hook may name
    /// that the pickers do not list.
    fn problems(&self, scripts: Option<&[String]>, hidden: &[String]) -> Vec<ButtonProblem> {
        let mut problems = Vec::new();
        if self.label.trim().is_empty() {
            problems.push(ButtonProblem::LabelEmpty);
        } else if self.label.chars().count() > MAX_LABEL_CHARS {
            problems.push(ButtonProblem::LabelTooLong);
        }
        if self.label.chars().any(char::is_control) {
            problems.push(ButtonProblem::LabelControl);
        }
        match self.kind {
            Kind::Send => {
                if self.text.len() > MAX_TEXT_BYTES {
                    problems.push(ButtonProblem::TextTooLong);
                }
                if let Err(error) = &self.parsed {
                    problems.push(ButtonProblem::Escape(error.clone()));
                }
            }
            Kind::Script => {
                match (&self.hook, scripts) {
                    (None, _) => problems.push(ButtonProblem::NoScript),
                    (Some(hook), None) => {
                        problems.push(ButtonProblem::ScriptUnverified(hook.clone()));
                    }
                    (Some(hook), Some(scripts))
                        if !scripts.contains(hook) && !hidden.contains(hook) =>
                    {
                        problems.push(ButtonProblem::ScriptMissing(hook.clone()));
                    }
                    (Some(_), Some(_)) => {}
                }
                if let Err(found) = self.parsed_args() {
                    problems.extend(found);
                }
            }
        }
        problems
    }

    /// The button, when the draft describes one (see [`Self::problems`] for what is missing).
    fn button(&self) -> Option<Button> {
        let (action, hook_args, hook_ask) = match self.kind {
            Kind::Send => (
                ButtonAction::SendString(self.parsed.clone().ok()?),
                HookArgs::default(),
                false,
            ),
            Kind::Script => (
                ButtonAction::RunScriptHook(ScriptHookId(self.hook.clone()?)),
                self.parsed_args().ok()?,
                self.ask,
            ),
        };
        Some(Button {
            label: self.label.clone(),
            action,
            hook_args,
            hook_ask,
        })
    }

    /// What the button sends, with variables and keys by name: nothing is resolved and the vault
    /// is never read. A credential among `credentials` is named, any other is anonymous.
    fn preview(&self, credentials: &[CredentialChoice]) -> Option<String> {
        let named = |id: &CredentialRef| credentials.iter().find(|choice| choice.id == *id);
        let string = self
            .parsed
            .as_ref()
            .ok()
            .filter(|_| self.kind == Kind::Send)?;
        if string.segments().is_empty() {
            return None;
        }
        Some(
            string
                .segments()
                .iter()
                .map(|segment| match segment {
                    Segment::Text(text) => visible(text),
                    Segment::Key(key) => strings::bar_preview_name(key),
                    Segment::Delay(delay) => strings::bar_preview_delay(*delay),
                    Segment::Variable(Variable::Builtin(builtin)) => {
                        strings::bar_preview_name(builtin.name())
                    }
                    Segment::Variable(Variable::Prompt(prompt)) => {
                        strings::bar_preview_prompt(&prompt.label)
                    }
                    Segment::Variable(Variable::Vault(id)) => named(id).map_or_else(
                        || strings::BAR_PREVIEW_VAULT.to_owned(),
                        |choice| strings::bar_preview_password(&choice.name),
                    ),
                    Segment::Variable(Variable::VaultUser(id)) => named(id).map_or_else(
                        || strings::BAR_PREVIEW_VAULT_USER.to_owned(),
                        |choice| strings::bar_preview_username(&choice.name),
                    ),
                })
                .collect(),
        )
    }
}

/// `text` with each line break (`\r\n`, `\n` or `\r`) written as the escape `\r`, a terminal
/// Enter: a button text is one line.
fn one_line(text: &str) -> String {
    text.replace("\r\n", "\\r").replace(['\n', '\r'], "\\r")
}

/// The keys of the text box of a send button: the editor's own, except Enter, which is left
/// unhandled so the dialog saves (a line break is typed as `\r`).
fn binding(press: KeyPress) -> Option<Binding<Edit>> {
    if matches!(press.key, keyboard::Key::Named(Named::Enter)) {
        return None;
    }
    Binding::from_key_press(press)
}

/// `text` with its control characters written as the escapes that produce them.
fn visible(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\r' => "\\r".to_owned(),
            '\n' => "\\n".to_owned(),
            '\t' => "\\t".to_owned(),
            '\x1b' => "\\e".to_owned(),
            '\0' => "\\0".to_owned(),
            other => other.to_string(),
        })
        .collect()
}

/// The draft of a bar: its buttons, as typed.
pub struct ButtonBarEditor {
    saved: Vec<ButtonDraft>,
    buttons: Vec<ButtonDraft>,
    /// The names of the library scripts a button can run; `None` while the library cannot be
    /// read, which leaves hooks unchecked.
    scripts: Option<Arc<[String]>>,
    /// Scripts a hook may name although the pickers do not list them (the built-in ones while
    /// they are turned off, which still run from a button).
    hidden_scripts: Arc<[String]>,
    /// The parameters those scripts declare, offered as argument names and values.
    script_params: Arc<ScriptParams>,
    /// The vault's credentials the picker offers, by name only.
    credentials: Arc<[CredentialChoice]>,
    /// The vault could not be opened, so there is nothing to pick.
    vault_unopened: bool,
    next_uid: u64,
    /// The control that gets focus after the last edit, until [`ProfileEditor::take_focus`].
    focus: Option<Id>,
    /// The uid of the send button whose Options button was pressed, until
    /// [`Self::take_options_request`].
    options_request: Option<u64>,
}

impl ButtonBarEditor {
    /// The send button whose Options button was pressed since the last call; the app then opens
    /// the options window for it.
    pub fn take_options_request(&mut self) -> Option<u64> {
        self.options_request.take()
    }

    /// Whether a send button with this uid is in the list.
    pub fn has_send_button(&self, uid: u64) -> bool {
        self.buttons
            .iter()
            .any(|draft| draft.uid == uid && draft.kind == Kind::Send)
    }

    /// The label of the send button with this uid, or its place in the list while it has none.
    pub fn send_button_name(&self, uid: u64) -> Option<String> {
        let (index, draft) = self
            .buttons
            .iter()
            .enumerate()
            .find(|(_, draft)| draft.uid == uid && draft.kind == Kind::Send)?;
        let label = draft.label.trim();
        Some(if label.is_empty() {
            strings::send_options_unnamed(index + 1)
        } else {
            label.to_owned()
        })
    }

    fn drafts(&mut self, buttons: &[Button]) -> Vec<ButtonDraft> {
        buttons
            .iter()
            .map(|button| {
                self.next_uid += 1;
                ButtonDraft::of(self.next_uid, button)
            })
            .collect()
    }

    /// The scripts the pickers list and hooks are checked against.
    fn script_names(&self) -> Option<&[String]> {
        self.scripts.as_deref()
    }

    /// What is wrong with `draft`: a hook may name a script the pickers do not list.
    fn draft_problems(&self, draft: &ButtonDraft) -> Vec<ButtonProblem> {
        draft.problems(self.script_names(), &self.hidden_scripts)
    }

    /// The names the credential picker shows.
    #[cfg(test)]
    pub(super) fn credential_names(&self) -> Vec<String> {
        self.credentials
            .iter()
            .map(|choice| choice.name.clone())
            .collect()
    }

    /// What each button sends, as typed.
    #[cfg(test)]
    pub(super) fn texts(&self) -> Vec<String> {
        self.buttons
            .iter()
            .map(|draft| draft.text.clone())
            .collect()
    }

    #[cfg(test)]
    fn problems(&self, index: usize) -> Vec<ButtonProblem> {
        self.buttons
            .get(index)
            .map(|draft| self.draft_problems(draft))
            .unwrap_or_default()
    }

    fn arg_mut(&mut self, index: usize, arg: usize) -> Option<&mut ArgDraft> {
        self.buttons.get_mut(index)?.args.get_mut(arg)
    }

    /// The button with this uid and its place in the list.
    fn draft_by_uid(&mut self, uid: u64) -> Option<(usize, &mut ButtonDraft)> {
        self.buttons
            .iter_mut()
            .enumerate()
            .find(|(_, draft)| draft.uid == uid)
    }

    fn focus_part(&mut self, index: usize, part: Part) {
        self.focus = self.buttons.get(index).map(|draft| draft.id(part));
    }
}

impl ProfileEditor for ButtonBarEditor {
    type Profile = ButtonBar;
    type Edit = Edit;

    fn new_profile_name() -> &'static str {
        strings::BAR_NEW_NAME
    }

    fn open(profile: &ButtonBar) -> Self {
        let mut editor = Self {
            saved: Vec::new(),
            buttons: Vec::new(),
            scripts: Some(Arc::default()),
            hidden_scripts: Arc::default(),
            script_params: Arc::default(),
            credentials: Arc::default(),
            vault_unopened: false,
            next_uid: 0,
            focus: None,
            options_request: None,
        };
        editor.buttons = editor.drafts(&profile.buttons);
        editor.saved.clone_from(&editor.buttons);
        editor
    }

    fn set_scripts(&mut self, scripts: Option<Arc<[String]>>) {
        self.scripts = scripts;
    }

    fn set_hidden_scripts(&mut self, hidden: Arc<[String]>) {
        self.hidden_scripts = hidden;
    }

    fn set_script_params(&mut self, params: Arc<ScriptParams>) {
        self.script_params = params;
    }

    fn set_credentials(&mut self, credentials: Arc<[CredentialName]>) {
        self.credentials = credentials.iter().map(CredentialChoice::of).collect();
    }

    fn set_vault_unopened(&mut self, unopened: bool) {
        self.vault_unopened = unopened;
    }

    fn take_focus(&mut self) -> Option<Id> {
        self.focus.take()
    }

    fn edit(&mut self, edit: Edit) {
        self.focus = None;
        let len = self.buttons.len();
        match edit {
            Edit::AddButton if self.buttons.len() < MAX_BUTTONS => {
                self.next_uid += 1;
                self.buttons.push(ButtonDraft::blank(self.next_uid));
                self.focus_part(self.buttons.len() - 1, Part::Label);
            }
            Edit::AddButton => {}
            Edit::RemoveButton(index) if index < len => {
                self.buttons.remove(index);
                // Focus stays at the same place in the list: the row that took its place, else
                // the one before, else the Add control.
                let neighbour = index.min(self.buttons.len().saturating_sub(1));
                if self.buttons.is_empty() {
                    self.focus = Some(Id::new(ADD_ID));
                } else {
                    self.focus_part(neighbour, Part::Remove);
                }
            }
            Edit::MoveUp(index) if index > 0 && index < len => {
                self.buttons.swap(index - 1, index);
                // A row at the top has no Up control left.
                self.focus_part(index - 1, if index > 1 { Part::Up } else { Part::Down });
            }
            Edit::MoveDown(index) if index + 1 < len => {
                self.buttons.swap(index, index + 1);
                self.focus_part(
                    index + 1,
                    if index + 2 < len {
                        Part::Down
                    } else {
                        Part::Up
                    },
                );
            }
            Edit::Label(index, label) => {
                if let Some(draft) = self.buttons.get_mut(index) {
                    draft.label = label;
                }
            }
            Edit::Kind(index, kind) => {
                if let Some(draft) = self.buttons.get_mut(index) {
                    draft.kind = kind;
                    if kind == Kind::Send {
                        draft.args.clear();
                        draft.ask = false;
                    }
                }
            }
            Edit::TextAction(index, EditAction(action)) => {
                if let Some(draft) = self.buttons.get_mut(index) {
                    draft.act(action);
                }
            }
            Edit::InsertText(uid, text) => {
                if let Some((index, draft)) = self.draft_by_uid(uid)
                    && draft.kind == Kind::Send
                {
                    draft.insert(&text);
                    self.focus_part(index, Part::Text);
                }
            }
            Edit::OpenOptions(index) => {
                self.options_request = self
                    .buttons
                    .get(index)
                    .filter(|draft| draft.kind == Kind::Send)
                    .map(|draft| draft.uid);
            }
            Edit::Hook(index, hook) => {
                if let Some(draft) = self.buttons.get_mut(index) {
                    draft.hook_query.clone_from(&hook);
                    draft.hook = Some(hook);
                }
            }
            Edit::HookQuery(index, query) => {
                // Only a name the library lists selects a script; while the library cannot be
                // read the box is a plain field and any text is the hook.
                let hook = match self.scripts.as_deref() {
                    Some(names) => names.contains(&query).then(|| query.clone()),
                    None => (!query.is_empty()).then(|| query.clone()),
                };
                if let Some(draft) = self.buttons.get_mut(index) {
                    draft.hook = hook;
                    draft.hook_query = query;
                }
            }
            Edit::AddArg(index) => {
                if let Some(draft) = self.buttons.get_mut(index)
                    && draft.args.len() < HookArgs::MAX
                {
                    draft.args.push(ArgDraft::default());
                    let added = draft.args.len() - 1;
                    self.focus = Some(draft.arg_id(added, "name"));
                }
            }
            Edit::RemoveArg(index, arg) => {
                if let Some(draft) = self.buttons.get_mut(index)
                    && arg < draft.args.len()
                {
                    draft.args.remove(arg);
                    self.focus_part(index, Part::AddArg);
                }
            }
            Edit::ArgName(index, arg, name) => {
                if let Some(slot) = self.arg_mut(index, arg) {
                    slot.name = name;
                }
            }
            Edit::ArgPick(index, arg, name) => {
                if let Some(slot) = self.arg_mut(index, arg) {
                    slot.name = name;
                }
                if let Some(draft) = self.buttons.get(index) {
                    self.focus = Some(draft.arg_id(arg, "value"));
                }
            }
            Edit::ArgValue(index, arg, value) => {
                if let Some(slot) = self.arg_mut(index, arg) {
                    slot.value = value;
                }
            }
            Edit::Ask(index, ask) => {
                if let Some(draft) = self.buttons.get_mut(index) {
                    draft.ask = ask;
                }
            }
            Edit::PickCredential(index, id) => {
                if let Some(draft) = self.buttons.get_mut(index) {
                    draft.pick = Some(id);
                }
            }
            Edit::PasswordEnter(index) => {
                let credentials = Arc::clone(&self.credentials);
                if let Some(draft) = self.buttons.get_mut(index) {
                    let name = draft
                        .pick
                        .and_then(|id| credentials.iter().find(|choice| choice.id == id))
                        .map_or("", |choice| choice.name.as_str());
                    draft.password_enter(name);
                }
                self.focus_part(index, Part::Text);
            }
            Edit::RemoveButton(_) | Edit::MoveUp(_) | Edit::MoveDown(_) => {}
        }
    }

    fn build(&self, base: &ButtonBar) -> Result<ButtonBar, Vec<String>> {
        let mut problems = Vec::new();
        if self.buttons.len() > MAX_BUTTONS {
            problems.push(strings::bar_too_many_buttons(MAX_BUTTONS));
        }
        let mut buttons = Vec::with_capacity(self.buttons.len());
        for (index, draft) in self.buttons.iter().enumerate() {
            let found = self.draft_problems(draft);
            match draft.button() {
                Some(button) if !found.iter().any(ButtonProblem::blocks) => buttons.push(button),
                _ => problems.extend(
                    found
                        .iter()
                        .filter(|problem| problem.blocks())
                        .map(|problem| strings::bar_save_problem(index + 1, &draft.label, problem)),
                ),
            }
        }
        if !problems.is_empty() {
            return Err(problems);
        }
        Ok(ButtonBar {
            buttons,
            ..base.clone()
        })
    }

    fn validator() -> &'static dyn ProfileValidator<Self::Profile> {
        &AcceptAll
    }

    fn is_dirty(&self) -> bool {
        self.buttons.len() != self.saved.len()
            || self
                .buttons
                .iter()
                .zip(&self.saved)
                .any(|(draft, saved)| !draft.same_as(saved))
    }

    fn mark_saved(&mut self, saved: &ButtonBar) {
        self.buttons = self.drafts(&saved.buttons);
        self.saved.clone_from(&self.buttons);
    }

    fn view(&self) -> Element<'_, Edit> {
        let count = self.buttons.len();
        let mut list = column![
            SectionHeader::new(strings::BAR_BUTTONS_HEADING),
            text(strings::bar_button_count(count, MAX_BUTTONS))
                .size(style::TEXT_SM)
                .style(secondary_text),
        ]
        .spacing(8);
        if self.buttons.is_empty() {
            list = list.push(text(strings::BUTTON_BARS_EMPTY_BAR).style(secondary_text));
        }
        for (index, draft) in self.buttons.iter().enumerate() {
            list = list.push(self.row_view(index, draft));
        }
        list.push(
            ButtonKind::Secondary
                .button(strings::BAR_BUTTON_ADD)
                .id(ADD_ID)
                .on_press_maybe((count < MAX_BUTTONS).then_some(Edit::AddButton)),
        )
        .into()
    }
}

impl ButtonBarEditor {
    /// The Options button of a send row, which opens the window of what the text can contain.
    fn options_button<'a>(&self, index: usize, draft: &ButtonDraft) -> Element<'a, Edit> {
        ButtonKind::Secondary
            .button(strings::BUTTON_OPTIONS)
            .id(draft.id(Part::Options))
            .on_press(Edit::OpenOptions(index))
            .into()
    }

    /// The credential picker of a send row and the buttons that write its tokens, then the
    /// Options button; a hint instead of the picker when the vault has nothing to pick.
    fn credential_row<'a>(&'a self, index: usize, draft: &'a ButtonDraft) -> Element<'a, Edit> {
        if self.credentials.is_empty() {
            let hint = if self.vault_unopened {
                strings::EDITOR_VAULT_UNOPENED
            } else {
                strings::BAR_NO_CREDENTIALS
            };
            return row![
                text(hint).size(style::TEXT_SM).style(secondary_text),
                self.options_button(index, draft),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .into();
        }
        let picked = draft
            .pick
            .and_then(|id| self.credentials.iter().find(|choice| choice.id == id));
        let acts = |edit: Edit| picked.map(|_| edit);
        let token = |kind: &str| {
            picked.map(|choice| Edit::InsertText(draft.uid, format!("{{{kind}:{}}}", choice.id.0)))
        };
        row![
            key_select(
                &*self.credentials,
                picked,
                move |choice: CredentialChoice| { Edit::PickCredential(index, choice.id) }
            )
            .placeholder(strings::BAR_PLACEHOLDER_CREDENTIAL)
            .id(draft.id(Part::Credential))
            .width(CREDENTIAL_WIDTH),
            ButtonKind::Secondary
                .button(strings::BAR_INSERT_PASSWORD)
                .id(draft.id(Part::InsertPassword))
                .on_press_maybe(token("vault")),
            ButtonKind::Secondary
                .button(strings::BAR_INSERT_USERNAME)
                .id(draft.id(Part::InsertUsername))
                .on_press_maybe(token("vault-user")),
            ButtonKind::Secondary
                .button(strings::BAR_PASSWORD_ENTER)
                .id(draft.id(Part::PasswordEnter))
                .on_press_maybe(acts(Edit::PasswordEnter(index))),
            self.options_button(index, draft),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    }

    /// The parameters the script of `draft` declares; none until a library script is chosen.
    fn declared(&self, draft: &ButtonDraft) -> &[ParamHint] {
        draft
            .hook
            .as_deref()
            .map_or(&[], |hook| self.script_params.of(hook))
    }

    /// The scripts whose names contain what is typed in the script box.
    fn script_options(&self, draft: &ButtonDraft) -> Vec<String> {
        self.script_names()
            .unwrap_or_default()
            .iter()
            .filter(|name| contains_ignore_case(name, &draft.hook_query))
            .cloned()
            .collect()
    }

    /// The declared names argument `arg` of `draft` can take: the ones its other arguments do
    /// not use, narrowed to what is typed.
    fn name_options(&self, draft: &ButtonDraft, arg: usize) -> Vec<String> {
        let typed = draft.args.get(arg).map_or("", |typed| typed.name.as_str());
        self.declared(draft)
            .iter()
            .filter(|hint| {
                !draft
                    .args
                    .iter()
                    .enumerate()
                    .any(|(other, used)| other != arg && used.name == hint.name)
            })
            .filter(|hint| contains_ignore_case(&hint.name, typed))
            .map(|hint| hint.name.clone())
            .collect()
    }

    /// The declared values argument `arg` of `draft` can take, narrowed to what is typed; empty
    /// when the parameter lists no choices.
    fn value_options(&self, draft: &ButtonDraft, arg: usize) -> Vec<ParamChoice> {
        let Some(typed) = draft.args.get(arg) else {
            return Vec::new();
        };
        self.declared(draft)
            .iter()
            .find(|hint| hint.name == typed.name)
            .map(|hint| {
                hint.choices
                    .iter()
                    .filter(|choice| {
                        contains_ignore_case(&choice.label, &typed.value)
                            || contains_ignore_case(&choice.value, &typed.value)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether the script of `draft` declares choices for argument `arg`, whatever is typed.
    fn declares_choices(&self, draft: &ButtonDraft, arg: usize) -> bool {
        draft.args.get(arg).is_some_and(|typed| {
            self.declared(draft)
                .iter()
                .any(|hint| hint.name == typed.name && !hint.choices.is_empty())
        })
    }

    /// The arguments of a script row: a name and a value per argument, then the Add control.
    fn args_view<'a>(&'a self, index: usize, draft: &'a ButtonDraft) -> Element<'a, Edit> {
        let declared = !self.declared(draft).is_empty();
        let mut args = column![].spacing(4);
        for (arg, typed) in draft.args.iter().enumerate() {
            let name: Element<'a, Edit> = if declared {
                filter_select(
                    self.name_options(draft, arg),
                    &typed.name,
                    move |name| Edit::ArgName(index, arg, name),
                    move |name| Edit::ArgPick(index, arg, name),
                )
                .id(draft.arg_id(arg, "name"))
                .placeholder(strings::BAR_PLACEHOLDER_ARG_NAME)
                .empty_text(strings::BAR_NO_ARG_MATCH)
                .width(LABEL_WIDTH)
                .into()
            } else {
                style::text_field(strings::BAR_PLACEHOLDER_ARG_NAME, &typed.name)
                    .id(draft.arg_id(arg, "name"))
                    .on_input(move |name| Edit::ArgName(index, arg, name))
                    .font(MONO_FONT)
                    .width(LABEL_WIDTH)
                    .into()
            };
            let value: Element<'a, Edit> = if self.declares_choices(draft, arg) {
                filter_select(
                    self.value_options(draft, arg),
                    &typed.value,
                    move |value| Edit::ArgValue(index, arg, value),
                    move |choice: ParamChoice| Edit::ArgValue(index, arg, choice.value),
                )
                .id(draft.arg_id(arg, "value"))
                .placeholder(strings::BAR_PLACEHOLDER_ARG_VALUE)
                .empty_text(strings::BAR_NO_ARG_MATCH)
                .width(Length::Fill)
                .into()
            } else {
                style::text_field(strings::BAR_PLACEHOLDER_ARG_VALUE, &typed.value)
                    .id(draft.arg_id(arg, "value"))
                    .on_input(move |value| Edit::ArgValue(index, arg, value))
                    .font(MONO_FONT)
                    .width(Length::Fill)
                    .into()
            };
            args = args.push(
                row![
                    name,
                    text(strings::BAR_ARG_EQUALS),
                    value,
                    ButtonKind::Danger
                        .button(strings::BAR_ARG_REMOVE)
                        .id(draft.arg_id(arg, "remove"))
                        .on_press(Edit::RemoveArg(index, arg)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
        args.push(
            ButtonKind::Secondary
                .button(strings::BAR_ARG_ADD)
                .id(draft.id(Part::AddArg))
                .on_press_maybe((draft.args.len() < HookArgs::MAX).then_some(Edit::AddArg(index))),
        )
        .into()
    }

    fn row_view<'a>(&'a self, index: usize, draft: &'a ButtonDraft) -> Element<'a, Edit> {
        let count = self.buttons.len();
        let action: Element<'a, Edit> = match draft.kind {
            Kind::Send => text_editor(draft.input.content())
                .id(draft.id(Part::Text))
                .placeholder(strings::BAR_PLACEHOLDER_TEXT)
                .font(MONO_FONT)
                .size(style::TEXT_BASE)
                .padding(SEND_BOX_PADDING)
                .height(Length::Shrink)
                .min_height(SEND_BOX_LINE)
                .max_height(SEND_BOX_LINE * SEND_BOX_MAX_LINES)
                .style(style::text_editor)
                .on_action(move |action| Edit::TextAction(index, EditAction(action)))
                .key_binding(binding)
                .into(),
            Kind::Script if self.script_names().is_some() => filter_select(
                self.script_options(draft),
                &draft.hook_query,
                move |query| Edit::HookQuery(index, query),
                move |name| Edit::Hook(index, name),
            )
            .placeholder(strings::BAR_CHOOSE_SCRIPT)
            .empty_text(strings::BAR_NO_SCRIPT_MATCH)
            .id(draft.id(Part::Text))
            .width(Length::Fill)
            .into(),
            Kind::Script => style::text_field(strings::BAR_CHOOSE_SCRIPT, &draft.hook_query)
                .id(draft.id(Part::Text))
                .on_input(move |query| Edit::HookQuery(index, query))
                .font(MONO_FONT)
                .width(Length::Fill)
                .into(),
        };
        let controls = row![
            style::text_field(strings::BAR_PLACEHOLDER_LABEL, &draft.label)
                .id(draft.id(Part::Label))
                .on_input(move |typed| Edit::Label(index, typed))
                .width(LABEL_WIDTH),
            key_select(Kind::ALL, Some(draft.kind), move |kind| Edit::Kind(
                index, kind
            ))
            .id(draft.id(Part::Kind))
            .width(KIND_WIDTH),
            action,
            ButtonKind::Secondary
                .button(strings::BAR_BUTTON_UP)
                .id(draft.id(Part::Up))
                .on_press_maybe((index > 0).then_some(Edit::MoveUp(index))),
            ButtonKind::Secondary
                .button(strings::BAR_BUTTON_DOWN)
                .id(draft.id(Part::Down))
                .on_press_maybe((index + 1 < count).then_some(Edit::MoveDown(index))),
            ButtonKind::Danger
                .button(strings::BAR_BUTTON_REMOVE)
                .id(draft.id(Part::Remove))
                .on_press(Edit::RemoveButton(index)),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut cell = column![controls].spacing(4);
        if draft.kind == Kind::Send {
            cell = cell.push(self.credential_row(index, draft));
        }
        if draft.kind == Kind::Script {
            let hint = match self.script_names() {
                None => Some(strings::BAR_SCRIPTS_UNAVAILABLE),
                Some([]) => Some(strings::BAR_NO_SCRIPTS),
                Some(_) => None,
            };
            if let Some(hint) = hint {
                cell = cell.push(text(hint).size(style::TEXT_SM).style(secondary_text));
            }
            cell = cell.push(self.args_view(index, draft));
            cell = cell.push(tip(
                key_check(draft.ask)
                    .label(strings::BAR_ASK)
                    .id(draft.id(Part::Ask))
                    .on_toggle(move |ask| Edit::Ask(index, ask)),
                tip_element(strings::BAR_ASK_TIP),
                tooltip::Position::Top,
            ));
        }
        for problem in self.draft_problems(draft) {
            let line = text(strings::bar_button_problem(&problem)).size(style::TEXT_SM);
            cell = cell.push(if problem.blocks() {
                line.style(text::danger)
            } else {
                line.style(text::warning)
            });
        }
        if let Some(preview) = draft.preview(&self.credentials) {
            cell = cell.push(
                text(strings::bar_preview(&preview))
                    .size(style::TEXT_SM)
                    .font(MONO_FONT)
                    .style(secondary_text),
            );
        }
        container(cell)
            .padding(8)
            .width(Length::Fill)
            .style(style::card)
            .into()
    }
}

#[cfg(test)]
mod tests;
