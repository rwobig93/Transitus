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
                .size(12)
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
            return row![
                text(strings::BAR_NO_CREDENTIALS)
                    .size(12)
                    .style(secondary_text),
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
                cell = cell.push(text(hint).size(12).style(secondary_text));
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
            let line = text(strings::bar_button_problem(&problem)).size(12);
            cell = cell.push(if problem.blocks() {
                line.style(text::danger)
            } else {
                line.style(text::warning)
            });
        }
        if let Some(preview) = draft.preview(&self.credentials) {
            cell = cell.push(
                text(strings::bar_preview(&preview))
                    .size(12)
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
mod tests {
    use iced::widget::text_editor::Motion;
    use transitus_core::button_bar::ParseError;

    use super::super::kind::ProfileKind;
    use super::*;

    const LIBRARY: [&str; 2] = ["backup.lua", "network/audit.py"];

    fn library(names: &[&str]) -> Arc<[String]> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// An editor over `bar` that sees `names` in the script library.
    fn editor_over(bar: &ButtonBar, names: &[&str]) -> ButtonBarEditor {
        let mut editor = ButtonBarEditor::open(bar);
        editor.set_scripts(Some(library(names)));
        editor
    }

    fn empty_editor() -> ButtonBarEditor {
        editor_over(&ButtonBar::blank("Empty".to_owned()), &LIBRARY)
    }

    /// The edits that make the text of send button `index` exactly `text`, as typing does:
    /// select everything, then paste (nothing to paste deletes the selection).
    fn typing(index: usize, text: &str) -> [Edit; 2] {
        let act = |action| Edit::TextAction(index, EditAction(action));
        let replace = if text.is_empty() {
            Action::Edit(TextEdit::Backspace)
        } else {
            Action::Edit(TextEdit::Paste(Arc::new(text.to_owned())))
        };
        [act(Action::SelectAll), act(replace)]
    }

    fn type_text(editor: &mut ButtonBarEditor, index: usize, text: &str) {
        for edit in typing(index, text) {
            editor.edit(edit);
        }
    }

    /// Adds a button that sends `text`.
    fn add_send(editor: &mut ButtonBarEditor, label: &str, text: &str) {
        editor.edit(Edit::AddButton);
        let index = editor.buttons.len() - 1;
        editor.edit(Edit::Label(index, label.to_owned()));
        type_text(editor, index, text);
    }

    fn add_script(editor: &mut ButtonBarEditor, label: &str, hook: &str) {
        editor.edit(Edit::AddButton);
        let index = editor.buttons.len() - 1;
        editor.edit(Edit::Label(index, label.to_owned()));
        editor.edit(Edit::Kind(index, Kind::Script));
        editor.edit(Edit::Hook(index, hook.to_owned()));
    }

    fn labels(editor: &ButtonBarEditor) -> Vec<&str> {
        editor
            .buttons
            .iter()
            .map(|draft| draft.label.as_str())
            .collect()
    }

    fn problems_of(editor: &ButtonBarEditor) -> Vec<String> {
        editor
            .build(&ButtonBar::blank("Base".to_owned()))
            .expect_err("does not build")
    }

    fn sample() -> ButtonBar {
        let mut bar = ButtonBar::blank("Ops".to_owned());
        bar.buttons = vec![
            Button {
                label: "Version".to_owned(),
                action: ButtonAction::SendString(
                    EscapedString::parse("show version\\r").expect("parse"),
                ),
                hook_args: Default::default(),
                hook_ask: false,
            },
            Button {
                label: "Backup".to_owned(),
                action: ButtonAction::RunScriptHook(ScriptHookId("backup.lua".to_owned())),
                hook_args: Default::default(),
                hook_ask: false,
            },
        ];
        bar
    }

    #[test]
    fn a_save_keeps_the_buttons_of_the_bar() {
        let bar = sample();
        let editor = editor_over(&bar, &LIBRARY);

        assert!(!editor.is_dirty());
        assert_eq!(editor.build(&bar).expect("build"), bar);
    }

    #[test]
    fn the_view_builds_for_a_bar_with_and_without_buttons_and_problems() {
        drop(editor_over(&sample(), &LIBRARY).view());
        drop(empty_editor().view());
        let mut editor = editor_over(&sample(), &[]);
        add_send(&mut editor, "", "oops\\q");
        drop(editor.view());
    }

    #[test]
    fn buttons_are_added_moved_and_removed() {
        let mut editor = empty_editor();
        for label in ["a", "b", "c"] {
            add_send(&mut editor, label, "x");
        }
        assert_eq!(labels(&editor), ["a", "b", "c"]);

        editor.edit(Edit::MoveUp(2));
        assert_eq!(labels(&editor), ["a", "c", "b"]);
        editor.edit(Edit::MoveDown(0));
        assert_eq!(labels(&editor), ["c", "a", "b"]);
        editor.edit(Edit::MoveUp(0));
        editor.edit(Edit::MoveDown(2));
        editor.edit(Edit::MoveDown(9));
        assert_eq!(labels(&editor), ["c", "a", "b"], "the ends do not move");

        editor.edit(Edit::RemoveButton(1));
        editor.edit(Edit::RemoveButton(5));
        assert_eq!(labels(&editor), ["c", "b"]);
        assert!(editor.is_dirty());
        let bar = editor
            .build(&ButtonBar::blank("Base".to_owned()))
            .expect("build");
        let built: Vec<&str> = bar.buttons.iter().map(|b| b.label.as_str()).collect();
        assert_eq!(built, ["c", "b"]);
    }

    #[test]
    fn an_invalid_escape_is_worded_under_the_button_and_blocks_the_save() {
        let mut editor = empty_editor();
        add_send(&mut editor, "Bad", "show\\q");

        assert_eq!(
            editor.problems(0),
            [ButtonProblem::Escape(Positioned {
                offset: 5,
                error: ParseError::UnknownEscape('q')
            })]
        );
        let shown = strings::bar_button_problem(&editor.problems(0)[0]);
        assert!(shown.contains("unknown escape `\\q`"), "{shown}");
        assert!(shown.contains("at position 5"), "{shown}");
        let blocked = problems_of(&editor);
        assert_eq!(blocked.len(), 1);
        assert!(
            blocked[0].starts_with("Button 1 (Bad): "),
            "names the button: {blocked:?}"
        );

        type_text(&mut editor, 0, "show\\r");
        assert!(editor.problems(0).is_empty());
        assert!(editor.build(&ButtonBar::blank("Base".to_owned())).is_ok());
    }

    #[test]
    fn every_kind_of_bad_token_is_reported_and_a_vault_id_is_checked_by_syntax_only() {
        let mut editor = empty_editor();
        let bad = [
            "\\",
            "{host",
            "}",
            "{key:nope}",
            "{delay:61s}",
            "{delay:0ms}",
            "{vault:not-an-id}",
            "{nope}",
            "{prompt:}",
        ];
        for text in bad {
            add_send(&mut editor, "B", text);
        }
        for (index, text) in bad.iter().enumerate() {
            assert!(
                matches!(&editor.problems(index)[..], [ButtonProblem::Escape(_)]),
                "{text}"
            );
        }

        let mut valid = empty_editor();
        add_send(
            &mut valid,
            "V",
            "{vault:67e55044-10b1-426f-9247-bb680e5fe0c8}{delay:60s}{key:F5}",
        );
        assert!(valid.problems(0).is_empty(), "no vault is consulted");
    }

    #[test]
    fn a_script_hook_has_to_name_a_library_script_like_an_import() {
        let mut editor = empty_editor();
        add_script(&mut editor, "Gone", "gone.lua");
        editor.edit(Edit::AddButton);
        editor.edit(Edit::Label(1, "Unset".to_owned()));
        editor.edit(Edit::Kind(1, Kind::Script));

        assert_eq!(
            editor.problems(0),
            [ButtonProblem::ScriptMissing("gone.lua".to_owned())]
        );
        assert_eq!(editor.problems(1), [ButtonProblem::NoScript]);
        let blocked = problems_of(&editor);
        assert_eq!(blocked.len(), 2);
        assert!(blocked[0].contains("gone.lua"), "{blocked:?}");

        editor.edit(Edit::Hook(0, "network/audit.py".to_owned()));
        editor.edit(Edit::Hook(1, "backup.lua".to_owned()));
        let bar = editor
            .build(&ButtonBar::blank("Base".to_owned()))
            .expect("both scripts exist");
        assert_eq!(
            bar.buttons[0].action,
            ButtonAction::RunScriptHook(ScriptHookId("network/audit.py".to_owned()))
        );
    }

    fn type_arg(editor: &mut ButtonBarEditor, button: usize, name: &str, value: &str) {
        editor.edit(Edit::AddArg(button));
        let arg = editor.buttons[button].args.len() - 1;
        editor.edit(Edit::ArgName(button, arg, name.to_owned()));
        editor.edit(Edit::ArgValue(button, arg, value.to_owned()));
    }

    fn saved_args(editor: &ButtonBarEditor, button: usize) -> Vec<String> {
        let bar = editor
            .build(&ButtonBar::blank("Base".to_owned()))
            .expect("builds");
        Vec::<String>::from(bar.buttons[button].hook_args.clone())
    }

    #[test]
    fn arguments_typed_for_a_script_button_end_up_in_the_saved_button() {
        let mut editor = empty_editor();
        add_script(&mut editor, "Backup", "backup.lua");
        type_arg(&mut editor, 0, "mode", "quick");
        type_arg(&mut editor, 0, "target", "a=b");

        assert_eq!(saved_args(&editor, 0), ["mode=quick", "target=a=b"]);
        assert!(editor.is_dirty());
        editor.edit(Edit::RemoveArg(0, 0));
        assert_eq!(saved_args(&editor, 0), ["target=a=b"]);
        drop(editor.view());

        let bar = editor
            .build(&ButtonBar::blank("Base".to_owned()))
            .expect("builds");
        let reopened = editor_over(&bar, &LIBRARY);
        assert!(!reopened.is_dirty());
        assert_eq!(saved_args(&reopened, 0), ["target=a=b"]);
    }

    #[test]
    fn the_tab_is_headed_by_a_section_title() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        assert_eq!(
            collect::<Part, _>(empty_editor().view()),
            [Part::SectionTitle(strings::BAR_BUTTONS_HEADING.to_owned())]
        );
    }

    #[test]
    fn an_invalid_argument_is_worded_under_the_button_and_blocks_the_save() {
        let mut editor = empty_editor();
        add_script(&mut editor, "Backup", "backup.lua");
        type_arg(&mut editor, 0, "mode", "quick");
        type_arg(&mut editor, 0, "db_password", "x");
        type_arg(&mut editor, 0, "mode", "slow");
        editor.edit(Edit::AddArg(0));

        let found = editor.problems(0);
        assert_eq!(
            found,
            [
                ButtonProblem::ScriptArg {
                    position: 2,
                    error: HookArgError::Credential("db_password".to_owned())
                },
                ButtonProblem::ScriptArg {
                    position: 4,
                    error: HookArgError::NameEmpty
                },
            ]
        );
        assert!(found.iter().all(ButtonProblem::blocks));
        let blocked = problems_of(&editor);
        assert!(
            blocked[0].starts_with("Button 1 (Backup): Argument 2: "),
            "{blocked:?}"
        );
        assert!(
            blocked[0].contains("looks like a credential"),
            "{blocked:?}"
        );

        editor.edit(Edit::RemoveArg(0, 3));
        editor.edit(Edit::RemoveArg(0, 1));
        assert_eq!(
            editor.problems(0),
            [ButtonProblem::ScriptArgs(HookArgError::Duplicate(
                "mode".to_owned()
            ))]
        );
        assert!(problems_of(&editor)[0].contains("given twice"));
        editor.edit(Edit::ArgName(0, 1, "other".to_owned()));
        assert_eq!(saved_args(&editor, 0), ["mode=quick", "other=slow"]);
        editor.edit(Edit::ArgValue(
            0,
            1,
            "x".repeat(HookArg::MAX_VALUE_BYTES + 1),
        ));
        assert!(matches!(
            editor.problems(0)[..],
            [ButtonProblem::ScriptArg {
                position: 2,
                error: HookArgError::ValueTooLong(_)
            }]
        ));
    }

    #[test]
    fn a_button_takes_at_most_eight_arguments_and_switching_to_send_drops_them() {
        let mut editor = empty_editor();
        add_script(&mut editor, "Backup", "backup.lua");
        for n in 0..HookArgs::MAX + 2 {
            type_arg(&mut editor, 0, &format!("a{n}"), "x");
        }
        assert_eq!(editor.buttons[0].args.len(), HookArgs::MAX);
        assert_eq!(saved_args(&editor, 0).len(), HookArgs::MAX);

        editor.edit(Edit::Kind(0, Kind::Send));
        type_text(&mut editor, 0, "echo\r");
        assert!(editor.buttons[0].args.is_empty());
        editor.edit(Edit::Kind(0, Kind::Script));
        assert!(saved_args(&editor, 0).is_empty());
        editor.edit(Edit::Kind(0, Kind::Send));
        assert!(saved_args(&editor, 0).is_empty());
    }

    #[test]
    fn the_ask_checkbox_is_saved_with_a_script_button_and_switching_to_send_clears_it() {
        let mut editor = empty_editor();
        add_script(&mut editor, "Backup", "backup.lua");
        let blank = ButtonBar::blank("Base".to_owned());
        assert!(!editor.build(&blank).expect("builds").buttons[0].hook_ask);

        editor.edit(Edit::Ask(0, true));
        let saved = editor.build(&blank).expect("builds");
        assert!(saved.buttons[0].hook_ask);
        drop(editor.view());

        let reopened = editor_over(&saved, &LIBRARY);
        assert!(reopened.buttons[0].ask, "the stored flag is shown");
        assert!(!reopened.is_dirty());

        editor.edit(Edit::Kind(0, Kind::Send));
        type_text(&mut editor, 0, "echo\r");
        assert!(!editor.buttons[0].ask);
        assert!(!editor.build(&blank).expect("builds").buttons[0].hook_ask);
        editor.edit(Edit::Kind(0, Kind::Script));
        assert!(
            !editor.build(&blank).expect("builds").buttons[0].hook_ask,
            "the flag does not come back"
        );
    }

    #[test]
    fn changing_only_the_ask_checkbox_makes_the_bar_dirty() {
        let bar = sample();
        let mut editor = editor_over(&bar, &LIBRARY);
        assert!(!editor.is_dirty());

        editor.edit(Edit::Ask(1, true));
        assert!(editor.is_dirty());
        editor.edit(Edit::Ask(1, false));
        assert!(!editor.is_dirty());
    }

    #[test]
    fn removing_an_argument_returns_focus_to_the_add_argument_control() {
        let mut editor = empty_editor();
        add_script(&mut editor, "Backup", "backup.lua");
        editor.edit(Edit::AddArg(0));
        assert_eq!(
            editor.take_focus(),
            Some(editor.buttons[0].arg_id(0, "name"))
        );

        editor.edit(Edit::RemoveArg(0, 0));

        assert_eq!(
            editor.take_focus(),
            Some(editor.buttons[0].id(Part::AddArg))
        );
    }

    #[test]
    fn a_stored_hook_that_left_the_library_blocks_the_save_until_it_is_changed() {
        let bar = sample();
        let mut editor = editor_over(&bar, &["other.lua"]);

        assert!(!editor.is_dirty());
        assert_eq!(problems_of(&editor).len(), 1);
        editor.edit(Edit::Kind(1, Kind::Send));
        type_text(&mut editor, 1, "echo\\r");
        assert!(editor.build(&bar).is_ok());
    }

    #[test]
    fn an_unreadable_library_leaves_hooks_unverified_and_the_save_goes_on() {
        let bar = sample();
        let mut editor = ButtonBarEditor::open(&bar);
        editor.set_scripts(None);

        assert_eq!(
            editor.problems(1),
            [ButtonProblem::ScriptUnverified("backup.lua".to_owned())]
        );
        assert!(!editor.problems(1)[0].blocks());
        let shown = strings::bar_button_problem(&editor.problems(1)[0]);
        assert!(
            shown.contains("backup.lua") && shown.contains("cannot be read"),
            "{shown}"
        );
        assert_eq!(editor.build(&bar).expect("saves with the warning"), bar);
        drop(editor.view());

        editor.edit(Edit::Hook(1, "other.lua".to_owned()));
        assert!(editor.build(&bar).is_ok(), "any hook saves while unchecked");
        editor.set_scripts(Some(library(&["backup.lua"])));
        assert_eq!(
            editor.problems(1),
            [ButtonProblem::ScriptMissing("other.lua".to_owned())],
            "a readable library without it still blocks"
        );
        assert!(editor.build(&bar).is_err());
    }

    #[test]
    fn a_listed_hook_has_no_problem_and_an_empty_readable_library_blocks_it() {
        let bar = sample();
        let mut editor = editor_over(&bar, &[]);
        assert_eq!(
            editor.problems(1),
            [ButtonProblem::ScriptMissing("backup.lua".to_owned())]
        );

        editor.set_scripts(Some(library(&["backup.lua"])));
        assert!(editor.problems(1).is_empty());
    }

    #[test]
    fn a_hook_to_a_hidden_script_is_known_and_saves_but_the_picker_never_lists_it() {
        const HIDDEN: &str = "builtin:net/ping.lua";
        let base = ButtonBar::blank("Bar".to_owned());
        let mut editor = editor_over(&base, &["backup.lua"]);
        add_script(&mut editor, "Ping", HIDDEN);
        add_script(&mut editor, "Gone", "builtin:net/gone.lua");
        assert_eq!(
            editor.problems(0),
            [ButtonProblem::ScriptMissing(HIDDEN.to_owned())],
            "unknown until the app says the built-ins are only hidden"
        );

        editor.set_hidden_scripts(Arc::from(vec![HIDDEN.to_owned()]));

        assert!(editor.problems(0).is_empty());
        assert_eq!(
            editor.problems(1),
            [ButtonProblem::ScriptMissing(
                "builtin:net/gone.lua".to_owned()
            )],
            "a name nobody knows is still missing"
        );
        editor.edit(Edit::RemoveButton(1));
        let saved = editor.build(&base).expect("the bar saves");
        assert_eq!(saved.buttons.len(), 1);
        assert_eq!(
            editor.script_options(&ButtonDraft::blank(99)),
            ["backup.lua"],
            "only visible scripts are offered"
        );
    }

    #[test]
    fn a_refreshed_library_clears_a_missing_hook_without_reopening() {
        let bar = sample();
        let mut editor = editor_over(&bar, &[]);
        assert_eq!(problems_of(&editor).len(), 1);

        editor.set_scripts(Some(library(&["backup.lua"])));

        assert!(editor.problems(1).is_empty());
        assert!(!editor.is_dirty(), "a refresh is not an edit");
        assert_eq!(editor.build(&bar).expect("build"), bar);
    }

    /// An editor whose `backup.lua` declares a free `folder` and a `mode` of two choices.
    fn editor_with_declared_params() -> ButtonBarEditor {
        let hint = |name: &str, choices: &[&str]| ParamHint {
            name: name.to_owned(),
            choices: choices
                .iter()
                .map(|value| ParamChoice {
                    value: (*value).to_owned(),
                    label: (*value).to_uppercase(),
                })
                .collect(),
        };
        let mut editor = empty_editor();
        editor.set_script_params(Arc::new(ScriptParams::from_hints([(
            "backup.lua".to_owned(),
            vec![hint("folder", &[]), hint("mode", &["fast", "safe"])],
        )])));
        add_script(&mut editor, "Backup", "backup.lua");
        editor
    }

    #[test]
    fn text_that_names_no_library_script_is_never_the_hook() {
        let mut editor = empty_editor();
        editor.edit(Edit::AddButton);
        editor.edit(Edit::Label(0, "Run".to_owned()));
        editor.edit(Edit::Kind(0, Kind::Script));

        editor.edit(Edit::HookQuery(0, "bac".to_owned()));
        assert_eq!(editor.buttons[0].hook, None);
        assert_eq!(editor.problems(0), [ButtonProblem::NoScript]);
        assert!(editor.build(&ButtonBar::blank("Base".to_owned())).is_err());

        editor.edit(Edit::HookQuery(0, "backup.lua".to_owned()));
        assert_eq!(editor.buttons[0].hook.as_deref(), Some("backup.lua"));
        assert!(editor.problems(0).is_empty());

        editor.edit(Edit::HookQuery(0, "backup.lua2".to_owned()));
        assert_eq!(editor.buttons[0].hook, None, "typing on drops the pick");
        assert_eq!(editor.buttons[0].hook_query, "backup.lua2");
    }

    #[test]
    fn picking_a_script_sets_the_box_and_the_hook_and_the_options_narrow_by_the_query() {
        let mut editor = empty_editor();
        add_script(&mut editor, "Run", "network/audit.py");

        assert_eq!(editor.buttons[0].hook_query, "network/audit.py");
        assert_eq!(
            editor.script_options(&editor.buttons[0]),
            ["network/audit.py"]
        );
        editor.edit(Edit::HookQuery(0, "BAC".to_owned()));
        assert_eq!(editor.script_options(&editor.buttons[0]), ["backup.lua"]);
        editor.edit(Edit::HookQuery(0, String::new()));
        assert_eq!(editor.script_options(&editor.buttons[0]), LIBRARY);
        drop(editor.view());
    }

    #[test]
    fn while_the_library_cannot_be_read_typed_text_is_the_hook() {
        let mut editor = ButtonBarEditor::open(&sample());
        editor.set_scripts(None);

        editor.edit(Edit::HookQuery(1, "other.lua".to_owned()));
        assert_eq!(editor.buttons[1].hook.as_deref(), Some("other.lua"));
        assert!(editor.build(&sample()).is_ok());
        editor.edit(Edit::HookQuery(1, String::new()));
        assert_eq!(editor.buttons[1].hook, None);
        drop(editor.view());
    }

    #[test]
    fn argument_names_offered_are_the_declared_ones_the_other_rows_do_not_use() {
        let mut editor = editor_with_declared_params();
        type_arg(&mut editor, 0, "folder", "x");
        editor.edit(Edit::AddArg(0));
        let draft = &editor.buttons[0];

        assert_eq!(editor.name_options(draft, 1), ["mode"]);
        assert_eq!(editor.name_options(draft, 0), ["folder"]);
        editor.edit(Edit::ArgName(0, 1, "z".to_owned()));
        assert!(editor.name_options(&editor.buttons[0], 1).is_empty());
        drop(editor.view());
    }

    #[test]
    fn an_undeclared_argument_name_and_value_are_saved_as_typed() {
        let mut editor = editor_with_declared_params();
        type_arg(&mut editor, 0, "custom", "anything");
        type_arg(&mut editor, 0, "mode", "weird");

        assert_eq!(saved_args(&editor, 0), ["custom=anything", "mode=weird"]);
        assert!(editor.declares_choices(&editor.buttons[0], 1));
        assert!(editor.value_options(&editor.buttons[0], 1).is_empty());
        drop(editor.view());
    }

    #[test]
    fn a_declared_choice_parameter_offers_its_choices_and_a_pick_stores_the_value() {
        let mut editor = editor_with_declared_params();
        type_arg(&mut editor, 0, "mode", "");
        let values = |editor: &ButtonBarEditor| -> Vec<String> {
            editor
                .value_options(&editor.buttons[0], 0)
                .into_iter()
                .map(|choice| choice.value)
                .collect()
        };

        assert_eq!(values(&editor), ["fast", "safe"]);
        editor.edit(Edit::ArgValue(0, 0, "sa".to_owned()));
        assert_eq!(values(&editor), ["safe"], "narrowed by value or label");
        editor.edit(Edit::ArgValue(0, 0, "safe".to_owned()));
        assert_eq!(saved_args(&editor, 0), ["mode=safe"]);
        type_arg(&mut editor, 0, "folder", "x");
        assert!(!editor.declares_choices(&editor.buttons[0], 1), "free text");
    }

    #[test]
    fn picking_an_argument_name_moves_focus_to_its_value() {
        let mut editor = editor_with_declared_params();
        editor.edit(Edit::AddArg(0));

        editor.edit(Edit::ArgPick(0, 0, "mode".to_owned()));

        assert_eq!(editor.buttons[0].args[0].name, "mode");
        assert_eq!(
            editor.take_focus(),
            Some(editor.buttons[0].arg_id(0, "value"))
        );
    }

    #[test]
    fn refreshed_credentials_turn_ids_into_names_and_keep_each_buttons_pick() {
        let prod = credential("prod");
        let locked = CredentialName::new(prod.id, None);
        let mut editor = picking(std::slice::from_ref(&locked));
        assert_eq!(
            editor.credentials[0].name,
            strings::credential_label(prod.id),
            "a locked vault shows ids"
        );

        editor.set_credentials(vec![prod.clone()].into());

        assert_eq!(editor.credentials[0].name, "prod");
        assert_eq!(editor.buttons[0].pick, Some(prod.id), "the pick stays");
        insert_token(&mut editor, 0, "vault", prod.id);
        assert_eq!(editor.buttons[0].text, format!("{{vault:{}}}", prod.id.0));
    }

    #[test]
    fn limits_hold_for_the_count_the_label_and_the_text() {
        let mut editor = empty_editor();
        for _ in 0..MAX_BUTTONS + 3 {
            add_send(&mut editor, "Same", "x");
        }
        assert_eq!(editor.buttons.len(), MAX_BUTTONS, "no 65th button");
        assert!(
            editor.build(&ButtonBar::blank("B".to_owned())).is_ok(),
            "labels may repeat"
        );

        let mut over = ButtonBar::blank("Over".to_owned());
        over.buttons = editor
            .buttons
            .iter()
            .chain(&editor.buttons[..1])
            .filter_map(ButtonDraft::button)
            .collect();
        let over = editor_over(&over, &LIBRARY);
        assert_eq!(
            problems_of(&over),
            [strings::bar_too_many_buttons(MAX_BUTTONS)]
        );

        let mut single = empty_editor();
        add_send(&mut single, &"l".repeat(MAX_LABEL_CHARS), "x");
        assert!(single.problems(0).is_empty());
        single.edit(Edit::Label(0, "l".repeat(MAX_LABEL_CHARS + 1)));
        assert_eq!(single.problems(0), [ButtonProblem::LabelTooLong]);
        single.edit(Edit::Label(0, " ".to_owned()));
        assert_eq!(single.problems(0), [ButtonProblem::LabelEmpty]);
        single.edit(Edit::Label(0, "a\tb".to_owned()));
        assert_eq!(single.problems(0), [ButtonProblem::LabelControl]);
        single.edit(Edit::Label(0, "ok".to_owned()));
        type_text(&mut single, 0, &"x".repeat(MAX_TEXT_BYTES));
        assert!(single.problems(0).is_empty());
        type_text(&mut single, 0, &"x".repeat(MAX_TEXT_BYTES + 1));
        assert_eq!(single.problems(0), [ButtonProblem::TextTooLong]);
    }

    #[test]
    fn dirty_follows_the_list_and_ignores_what_the_other_kind_holds() {
        let bar = sample();
        let mut editor = editor_over(&bar, &LIBRARY);

        editor.edit(Edit::Label(0, "Versions".to_owned()));
        assert!(editor.is_dirty());
        editor.edit(Edit::Label(0, "Version".to_owned()));
        assert!(!editor.is_dirty(), "typed back to what is stored");

        editor.edit(Edit::Kind(0, Kind::Script));
        assert!(editor.is_dirty());
        editor.edit(Edit::Kind(0, Kind::Send));
        assert!(!editor.is_dirty(), "the text was kept");

        editor.edit(Edit::MoveDown(0));
        assert!(editor.is_dirty());
        let built = editor.build(&bar).expect("build");
        editor.mark_saved(&built);
        assert!(!editor.is_dirty());
        editor.edit(Edit::RemoveButton(0));
        assert!(editor.is_dirty());
    }

    #[test]
    fn the_preview_shows_variables_and_keys_by_name_and_resolves_nothing() {
        let mut editor = empty_editor();
        add_send(
            &mut editor,
            "P",
            "ssh \\{x\\} {user}@{host}\\r{key:ctrl-c}{delay:500ms}{delay:2s}{prompt:Name|bob}\
             {vault:67e55044-10b1-426f-9247-bb680e5fe0c8}",
        );

        assert_eq!(
            editor.buttons[0].preview(&editor.credentials).as_deref(),
            Some(
                "ssh {x} <user>@<host>\\r<ctrl-c><wait 500 ms><wait 2 s><ask Name>\
                 <vault password>"
            )
        );
        type_text(&mut editor, 0, "oops\\q");
        assert_eq!(
            editor.buttons[0].preview(&editor.credentials),
            None,
            "an invalid text has none"
        );
        type_text(&mut editor, 0, "");
        assert_eq!(
            editor.buttons[0].preview(&editor.credentials),
            None,
            "nothing to show"
        );
        type_text(&mut editor, 0, "x");
        editor.edit(Edit::Kind(0, Kind::Script));
        assert_eq!(
            editor.buttons[0].preview(&editor.credentials),
            None,
            "a script sends nothing"
        );
        assert_eq!(
            strings::bar_preview("<host>\\r"),
            "Sends: <host>\\r",
            "the line is introduced"
        );
    }

    fn credential(label: &str) -> CredentialName {
        CredentialName::new(CredentialRef::random(), Some(label.to_owned()))
    }

    /// An editor over a blank bar that offers `credentials`, with one send button picked on the
    /// first of them.
    fn picking(credentials: &[CredentialName]) -> ButtonBarEditor {
        let mut editor = empty_editor();
        editor.set_credentials(credentials.to_vec().into());
        add_send(&mut editor, "", "");
        editor.edit(Edit::PickCredential(0, credentials[0].id));
        editor
    }

    /// Inserts the `kind` token (`vault` or `vault-user`) of credential `id` into send button
    /// `index`, as its insert buttons do.
    fn insert_token(editor: &mut ButtonBarEditor, index: usize, kind: &str, id: CredentialRef) {
        let uid = editor.buttons[index].uid;
        editor.edit(Edit::InsertText(uid, format!("{{{kind}:{}}}", id.0)));
    }

    /// A click or key in the box of send button `index`: a caret now exists at `column`.
    fn put_caret(editor: &mut ButtonBarEditor, index: usize, column: usize) {
        let act = |action| Edit::TextAction(index, EditAction(action));
        editor.edit(act(Action::Move(Motion::DocumentStart)));
        for _ in 0..column {
            editor.edit(act(Action::Move(Motion::Right)));
        }
    }

    #[test]
    fn inserting_the_password_or_the_username_adds_its_token_after_the_typed_text() {
        let prod = credential("prod");
        let mut editor = picking(std::slice::from_ref(&prod));
        type_text(&mut editor, 0, "login ");

        insert_token(&mut editor, 0, "vault", prod.id);
        assert_eq!(
            editor.buttons[0].text,
            format!("login {{vault:{}}}", prod.id.0)
        );
        assert_eq!(
            editor.take_focus(),
            Some(editor.buttons[0].id(Part::Text)),
            "the text box takes the focus back"
        );
        insert_token(&mut editor, 0, "vault-user", prod.id);

        assert_eq!(
            editor.buttons[0].text,
            format!("login {{vault:{0}}}{{vault-user:{0}}}", prod.id.0)
        );
        assert!(editor.buttons[0].parsed.is_ok(), "the tokens parse");
    }

    #[test]
    fn an_insert_goes_in_at_the_caret_and_replaces_a_selection() {
        let mut editor = empty_editor();
        add_send(&mut editor, "L", "abcd");
        let uid = editor.buttons[0].uid;
        put_caret(&mut editor, 0, 2);

        editor.edit(Edit::InsertText(uid, "-".to_owned()));
        assert_eq!(editor.buttons[0].text, "ab-cd");
        editor.edit(Edit::InsertText(uid, "+".to_owned()));
        assert_eq!(
            editor.buttons[0].text, "ab-+cd",
            "the caret moved past the first"
        );

        let act = |action| Edit::TextAction(0, EditAction(action));
        editor.edit(act(Action::Select(Motion::Right)));
        editor.edit(act(Action::Select(Motion::Right)));
        editor.edit(Edit::InsertText(uid, "X".to_owned()));
        assert_eq!(
            editor.buttons[0].text, "ab-+X",
            "the selected text is replaced"
        );
        assert!(editor.buttons[0].parsed.is_ok());
    }

    #[test]
    fn an_insert_into_a_box_nobody_has_put_a_caret_in_goes_to_the_end() {
        let mut editor = empty_editor();
        add_send(&mut editor, "L", "abcd");
        let uid = editor.buttons[0].uid;
        // A box whose caret is not at the end but that no click or key has put it in.
        editor.buttons[0].caret_known = false;
        editor.buttons[0]
            .input
            .edit(Action::Move(Motion::DocumentStart));

        editor.edit(Edit::InsertText(uid, "-".to_owned()));

        assert_eq!(editor.buttons[0].text, "abcd-");
    }

    #[test]
    fn a_stored_text_is_inserted_into_at_its_end_and_a_key_makes_the_caret_known() {
        let mut bar = ButtonBar::blank("Ops".to_owned());
        bar.buttons = sample().buttons[..1].to_vec();
        let mut editor = editor_over(&bar, &LIBRARY);
        let uid = editor.buttons[0].uid;
        assert!(!editor.buttons[0].caret_known);

        editor.edit(Edit::InsertText(uid, "x".to_owned()));
        assert_eq!(editor.buttons[0].text, "show version\\rx");

        put_caret(&mut editor, 0, 0);
        assert!(editor.buttons[0].caret_known);
        editor.edit(Edit::InsertText(uid, "y".to_owned()));
        assert_eq!(editor.buttons[0].text, "yshow version\\rx");
    }

    #[test]
    fn a_scroll_does_not_make_the_caret_known() {
        let mut editor = empty_editor();
        add_send(&mut editor, "L", "abc");
        editor.buttons[0].caret_known = false;

        editor.edit(Edit::TextAction(0, EditAction(Action::Scroll { lines: 1 })));

        assert!(!editor.buttons[0].caret_known);
    }

    #[test]
    fn an_insert_finds_its_row_by_uid_after_the_rows_moved_and_skips_script_rows() {
        let mut editor = empty_editor();
        add_send(&mut editor, "A", "a");
        add_send(&mut editor, "B", "b");
        add_script(&mut editor, "S", "backup.lua");
        let (a, script) = (editor.buttons[0].uid, editor.buttons[2].uid);
        editor.edit(Edit::MoveUp(1));

        editor.edit(Edit::InsertText(a, "!".to_owned()));
        editor.edit(Edit::InsertText(script, "!".to_owned()));
        editor.edit(Edit::InsertText(9999, "!".to_owned()));

        assert_eq!(labels(&editor), ["B", "A", "S"]);
        assert_eq!(editor.buttons[1].text, "a!");
        assert_eq!(editor.buttons[0].text, "b");
        assert_eq!(editor.buttons[2].text, "");
    }

    #[test]
    fn password_plus_enter_needs_a_picked_credential() {
        let mut editor = empty_editor();
        editor.set_credentials(vec![credential("prod")].into());
        add_send(&mut editor, "L", "x");

        editor.edit(Edit::PasswordEnter(0));

        assert_eq!(editor.buttons[0].text, "x");
        assert_eq!(editor.buttons[0].label, "L");
    }

    #[test]
    fn typing_in_the_box_keeps_the_text_the_checks_and_the_dirty_flag_in_step() {
        let mut editor = editor_over(&sample(), &LIBRARY);
        assert!(!editor.is_dirty());
        let act = |action| Edit::TextAction(0, EditAction(action));

        editor.edit(act(Action::Edit(TextEdit::Insert('x'))));
        assert_eq!(editor.buttons[0].text, "show version\\rx");
        assert!(editor.is_dirty());

        editor.edit(act(Action::Edit(TextEdit::Backspace)));
        assert!(!editor.is_dirty(), "back to what was saved");

        editor.edit(act(Action::Edit(TextEdit::Insert('\\'))));
        editor.edit(act(Action::Edit(TextEdit::Insert('q'))));
        assert!(matches!(
            editor.problems(0).as_slice(),
            [ButtonProblem::Escape(_)]
        ));
        assert_eq!(
            editor.buttons[0].input.as_str(),
            editor.buttons[0].text,
            "the box and the draft agree"
        );
    }

    #[test]
    fn a_pasted_line_break_becomes_the_escape_for_enter() {
        let mut editor = empty_editor();
        add_send(&mut editor, "L", "");

        for pasted in ["a\r\nb", "a\nb", "a\rb"] {
            type_text(&mut editor, 0, pasted);
            assert_eq!(editor.buttons[0].text, "a\\rb", "{pasted:?}");
            assert_eq!(editor.buttons[0].input.line_count(), 1);
        }
        type_text(&mut editor, 0, "x\n\ny");
        assert_eq!(editor.buttons[0].text, "x\\r\\ry");
        assert!(editor.buttons[0].parsed.is_ok());
        let built = editor
            .build(&ButtonBar::blank("Base".to_owned()))
            .expect("builds");
        let ButtonAction::SendString(sent) = &built.buttons[0].action else {
            panic!("a send button");
        };
        assert_eq!(sent.source(), "x\\r\\ry");
    }

    #[test]
    fn a_stored_text_with_a_raw_line_break_is_shown_on_one_line() {
        let mut draft = ButtonDraft::blank(1);

        draft.set_text("a\r\nb");

        assert_eq!(draft.text, "a\\rb");
        assert_eq!(draft.input.line_count(), 1);
    }

    #[test]
    fn enter_in_the_box_is_not_taken_so_the_dialog_saves() {
        let press = |key: iced::keyboard::Key, modifiers: iced::keyboard::Modifiers| KeyPress {
            key: key.clone(),
            modified_key: key,
            physical_key: iced::keyboard::key::Physical::Unidentified(
                iced::keyboard::key::NativeCode::Unidentified,
            ),
            modifiers,
            text: None,
            status: text_editor::Status::Focused { is_hovered: false },
        };
        let enter = || iced::keyboard::Key::Named(Named::Enter);

        assert!(binding(press(enter(), iced::keyboard::Modifiers::empty())).is_none());
        assert!(binding(press(enter(), iced::keyboard::Modifiers::SHIFT)).is_none());
        let left = iced::keyboard::Key::Named(Named::ArrowLeft);
        assert!(binding(press(left, iced::keyboard::Modifiers::empty())).is_some());

        let mut editor = empty_editor();
        add_send(&mut editor, "L", "x");
        editor.edit(Edit::TextAction(
            0,
            EditAction(Action::Edit(TextEdit::Enter)),
        ));
        assert_eq!(editor.buttons[0].text, "x", "an Enter edit adds nothing");
    }

    /// The laid-out height of the text box of a send button holding `lines` lines.
    fn box_height(lines: usize) -> f32 {
        use iced::Rectangle;
        use iced::advanced::widget::Operation;
        use iced::advanced::widget::operation::focusable::Focusable;

        struct Bounds(Option<Rectangle>);

        impl Operation for Bounds {
            fn focusable(&mut self, id: Option<&Id>, bounds: Rectangle, _: &mut dyn Focusable) {
                if id.is_some_and(|id| *id == Id::from("bar-button-1-text".to_owned())) {
                    self.0 = Some(bounds);
                }
            }

            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
        }

        let mut editor = empty_editor();
        add_send(&mut editor, "L", "");
        editor.buttons[0]
            .input
            .set(&format!("{}end", "line\n".repeat(lines - 1)));
        let mut bounds = Bounds(None);
        crate::panels::focus_probe::Probe::sized(editor.view(), iced::Size::new(1000.0, 3000.0))
            .operate(&mut bounds);
        bounds.0.expect("the text box").height
    }

    #[test]
    fn the_text_box_grows_with_its_lines_up_to_ten_and_then_scrolls() {
        let sized = EditorHeight::new(style::TEXT_BASE, SEND_BOX_PADDING);
        for (lines, shown) in [(1, 1.0), (4, 4.0), (10, 10.0), (30, SEND_BOX_MAX_LINES)] {
            let height = box_height(lines);

            assert!(
                (height - sized.for_lines(shown)).abs() < 0.5,
                "{lines} lines: {height} vs {}",
                sized.for_lines(shown)
            );
        }
    }

    #[test]
    fn password_plus_enter_writes_exactly_the_token_and_enter_and_the_saved_bar_keeps_it() {
        let prod = credential("prod-sw1");
        let mut editor = picking(std::slice::from_ref(&prod));

        editor.edit(Edit::PasswordEnter(0));

        let expected = format!("{{vault:{}}}\\r", prod.id.0);
        assert_eq!(editor.buttons[0].text, expected);
        assert_eq!(
            editor.buttons[0].label, "prod-sw1",
            "an empty label takes the name"
        );
        let bar = editor
            .build(&ButtonBar::blank("Base".to_owned()))
            .expect("builds");
        let ButtonAction::SendString(sent) = &bar.buttons[0].action else {
            panic!("a send button");
        };
        assert_eq!(sent.source(), expected);
        assert_eq!(sent.credentials(), vec![prod.id]);
        let reopened = editor_over(&bar, &LIBRARY);
        assert_eq!(reopened.buttons[0].text, expected);
    }

    #[test]
    fn password_plus_enter_keeps_a_label_that_is_already_there() {
        let mut editor = picking(&[credential("prod")]);
        editor.edit(Edit::Label(0, "Mine".to_owned()));

        editor.edit(Edit::PasswordEnter(0));

        assert_eq!(editor.buttons[0].label, "Mine");
    }

    #[test]
    fn the_credential_pick_is_a_helper_and_does_not_make_the_bar_dirty() {
        let credentials = [credential("prod"), credential("lab")];
        let bar = sample();
        let mut editor = editor_over(&bar, &LIBRARY);
        editor.set_credentials(credentials.to_vec().into());

        editor.edit(Edit::PickCredential(0, credentials[1].id));

        assert!(!editor.is_dirty());
        assert_eq!(editor.build(&bar).expect("build"), bar);
    }

    #[test]
    fn the_preview_names_a_listed_credential_and_keeps_the_plain_text_for_an_unlisted_one() {
        let prod = credential("prod");
        let stranger = CredentialRef::random();
        let mut editor = empty_editor();
        editor.set_credentials(vec![prod.clone()].into());
        add_send(
            &mut editor,
            "P",
            &format!(
                "{{vault:{0}}}{{vault-user:{0}}}{{vault:{1}}}{{vault-user:{1}}}",
                prod.id.0, stranger.0
            ),
        );

        assert_eq!(
            editor.buttons[0].preview(&editor.credentials).as_deref(),
            Some("<password of prod><username of prod><vault password><vault username>")
        );
    }

    #[test]
    fn a_choice_prints_no_name_in_debug_output() {
        let secretive =
            CredentialName::new(CredentialRef::random(), Some("secret label".to_owned()))
                .with_username(Some("secret user".to_owned()));
        let choice = CredentialChoice::of(&secretive);

        let printed = format!("{choice:?} {:?}", Edit::PickCredential(0, choice.id));

        assert!(!printed.contains("secret"), "{printed}");
        assert_eq!(choice.to_string(), "secret label (secret user)");
    }

    #[test]
    fn the_view_builds_with_credentials_to_pick_from() {
        let mut editor = picking(&[credential("prod"), credential("lab")]);
        add_script(&mut editor, "S", "backup.lua");
        drop(editor.view());
    }

    /// The texts a view of the whole tab shows.
    fn shown(editor: &ButtonBarEditor) -> Vec<String> {
        crate::credential_origin::probe::texts(editor.view())
    }

    #[test]
    fn a_send_row_has_an_options_button_with_and_without_credentials_and_no_syntax_hint() {
        let mut editor = empty_editor();
        add_send(&mut editor, "First", "one");
        add_script(&mut editor, "Second", "backup.lua");
        let without = shown(&editor);
        assert_eq!(
            without
                .iter()
                .filter(|t| *t == strings::BUTTON_OPTIONS)
                .count(),
            1,
            "only the send row has one"
        );
        assert!(without.contains(&strings::BAR_NO_CREDENTIALS.to_owned()));

        editor.set_credentials(vec![credential("prod")].into());
        let with = shown(&editor);
        assert_eq!(
            with.iter()
                .filter(|t| *t == strings::BUTTON_OPTIONS)
                .count(),
            1
        );
        assert!(with.contains(&strings::BAR_INSERT_PASSWORD.to_owned()));

        for texts in [&without, &with] {
            assert!(
                texts.iter().all(|text| !text.contains("{key:ctrl-c}")),
                "the syntax subtext is gone"
            );
        }
    }

    #[test]
    fn the_options_button_hands_the_app_the_row_it_was_pressed_on_exactly_once() {
        let mut editor = empty_editor();
        add_send(&mut editor, "First", "one");
        add_send(&mut editor, "", "two");
        add_script(&mut editor, "Third", "backup.lua");
        assert_eq!(editor.take_options_request(), None);

        editor.edit(Edit::OpenOptions(1));
        assert_eq!(editor.take_options_request(), Some(editor.buttons[1].uid));
        assert_eq!(editor.take_options_request(), None, "taken once");

        editor.edit(Edit::OpenOptions(2));
        assert_eq!(
            editor.take_options_request(),
            None,
            "a script row has no options"
        );
        editor.edit(Edit::OpenOptions(9));
        assert_eq!(editor.take_options_request(), None);
    }

    #[test]
    fn a_send_button_is_found_and_named_by_its_uid_until_it_is_removed() {
        let mut editor = empty_editor();
        add_send(&mut editor, " First ", "one");
        add_send(&mut editor, "", "two");
        add_script(&mut editor, "Third", "backup.lua");
        let uids: Vec<u64> = editor.buttons.iter().map(|draft| draft.uid).collect();

        assert_eq!(editor.send_button_name(uids[0]).as_deref(), Some("First"));
        assert_eq!(
            editor.send_button_name(uids[1]),
            Some(strings::send_options_unnamed(2)),
            "an unlabelled button is named by its place"
        );
        assert!(
            !editor.has_send_button(uids[2]),
            "a script button takes no text"
        );
        editor.edit(Edit::RemoveButton(0));
        assert!(!editor.has_send_button(uids[0]));
        assert_eq!(
            editor.send_button_name(uids[1]),
            Some(strings::send_options_unnamed(1))
        );
    }

    mod keyboard {
        use iced::keyboard::key::Named;

        use super::*;
        use crate::dialogs::keys::harness::Ui;

        fn id(uid: u64, part: &str) -> String {
            format!("{:?}", Id::from(format!("bar-button-{uid}-{part}")))
        }

        /// A send button then a script button, so both kinds of third control are in the tab
        /// order.
        fn two_rows() -> ButtonBarEditor {
            let mut editor = empty_editor();
            add_send(&mut editor, "First", "one");
            add_script(&mut editor, "Second", "backup.lua");
            editor
        }

        fn tab_order(editor: &ButtonBarEditor) -> Vec<String> {
            let mut ui = Ui::new(editor.view());
            let count = ui.focusables().len();
            (0..count)
                .map(|_| {
                    ui.tab();
                    ui.focused().expect("a control has focus")
                })
                .collect()
        }

        #[test]
        fn tab_walks_every_row_in_reading_order_and_skips_what_cannot_be_pressed() {
            let order = tab_order(&two_rows());

            let expected: Vec<String> = [
                id(1, "label"),
                id(1, "kind"),
                id(1, "text"),
                // The first row cannot move up and the last cannot move down.
                id(1, "down"),
                id(1, "remove"),
                // The credential row has no picker while the vault has no credentials.
                id(1, "options"),
                id(2, "label"),
                id(2, "kind"),
                id(2, "text"),
                id(2, "up"),
                id(2, "remove"),
                id(2, "add-arg"),
                id(2, "ask"),
                format!("{:?}", Id::new(ADD_ID)),
            ]
            .into();
            assert_eq!(order, expected);
        }

        #[test]
        fn the_arguments_of_a_script_row_are_reached_after_its_controls() {
            let mut editor = empty_editor();
            add_script(&mut editor, "Backup", "backup.lua");
            type_arg(&mut editor, 0, "mode", "quick");

            let order = tab_order(&editor);

            let id = |part: &str| format!("{:?}", Id::from(format!("bar-button-1-{part}")));
            let tail = [
                id("arg-0-name"),
                id("arg-0-value"),
                id("arg-0-remove"),
                id("add-arg"),
                id("ask"),
            ];
            assert_eq!(order[order.len() - 6..order.len() - 1], tail);
        }

        #[test]
        fn the_credential_controls_follow_the_row_in_the_tab_order_and_act_once_one_is_picked() {
            let prod = credential("prod");
            let mut editor = empty_editor();
            editor.set_credentials(vec![prod.clone()].into());
            add_send(&mut editor, "First", "one");
            let row = |part: &str| id(1, part);
            let leading = [row("label"), row("kind"), row("text"), row("remove")];

            let before = tab_order(&editor);
            let expected: Vec<String> = leading
                .iter()
                .cloned()
                .chain([
                    row("credential"),
                    // The insert buttons wait for a pick.
                    row("options"),
                    format!("{:?}", Id::new(ADD_ID)),
                ])
                .collect();
            assert_eq!(before, expected);

            editor.edit(Edit::PickCredential(0, prod.id));
            let after = tab_order(&editor);
            let expected: Vec<String> = leading
                .iter()
                .cloned()
                .chain([
                    row("credential"),
                    row("insert-password"),
                    row("insert-username"),
                    row("password-enter"),
                    row("options"),
                    format!("{:?}", Id::new(ADD_ID)),
                ])
                .collect();
            assert_eq!(after, expected);

            let mut ui = Ui::new(editor.view());
            ui.focus(Id::from("bar-button-1-password-enter".to_owned()));
            assert_eq!(format!("{:?}", ui.tap(Named::Enter)), "[PasswordEnter(0)]");
            ui.focus(Id::from("bar-button-1-insert-password".to_owned()));
            assert_eq!(
                format!("{:?}", ui.tap(Named::Space)),
                format!("[InsertText(1, \"{{vault:{}}}\")]", prod.id.0)
            );
            ui.focus(Id::from("bar-button-1-insert-username".to_owned()));
            assert_eq!(
                format!("{:?}", ui.tap(Named::Space)),
                format!("[InsertText(1, \"{{vault-user:{}}}\")]", prod.id.0)
            );
            ui.focus(Id::from("bar-button-1-options".to_owned()));
            assert_eq!(format!("{:?}", ui.tap(Named::Enter)), "[OpenOptions(0)]");
        }

        #[test]
        fn the_row_controls_act_from_the_keyboard() {
            let editor = two_rows();
            let mut ui = Ui::new(editor.view());

            ui.focus(Id::from("bar-button-1-down".to_owned()));
            assert_eq!(format!("{:?}", ui.tap(Named::Space)), "[MoveDown(0)]");
            ui.focus(Id::from("bar-button-2-up".to_owned()));
            assert_eq!(format!("{:?}", ui.tap(Named::Enter)), "[MoveUp(1)]");
            ui.focus(Id::from("bar-button-2-remove".to_owned()));
            assert_eq!(format!("{:?}", ui.tap(Named::Space)), "[RemoveButton(1)]");
            ui.focus(Id::new(ADD_ID));
            assert_eq!(format!("{:?}", ui.tap(Named::Enter)), "[AddButton]");
        }

        #[test]
        fn enter_in_the_text_box_runs_the_dialog_default_and_typing_edits_the_text() {
            use crate::dialogs::keys::ModalKeys;

            let editor = two_rows();
            let dialog = ModalKeys::new("button-bar")
                .default_action(Edit::RemoveButton(9))
                .wrap(editor.view());
            let mut ui = Ui::new(dialog);
            ui.focus(Id::from("bar-button-1-text".to_owned()));

            assert_eq!(
                format!("{:?}", ui.tap(Named::Enter)),
                "[RemoveButton(9)]",
                "the box leaves Enter to the dialog"
            );
            assert!(
                matches!(ui.type_text("x").as_slice(), [Edit::TextAction(0, _)]),
                "a key still edits the text"
            );
        }

        #[test]
        fn a_row_that_moves_keeps_the_focus_on_its_control() {
            let mut editor = two_rows();
            add_send(&mut editor, "Third", "three");

            editor.edit(Edit::MoveUp(2));
            let moved = editor.take_focus().expect("focus follows the row");
            let mut ui = Ui::new(editor.view());
            ui.focus(moved);
            assert_eq!(ui.focused(), Some(id(3, "up")), "still the same button");
            drop(ui);
            assert_eq!(labels(&editor), ["First", "Third", "Second"]);

            // Moving it to the top leaves no Up control, so the Down control takes the focus.
            editor.edit(Edit::MoveUp(1));
            let moved = editor.take_focus().expect("focus follows the row");
            let mut ui = Ui::new(editor.view());
            ui.focus(moved);
            assert_eq!(ui.focused(), Some(id(3, "down")));
            drop(ui);
            assert_eq!(editor.take_focus(), None, "taken once");
        }

        #[test]
        fn removing_and_adding_rows_place_the_focus_sensibly() {
            let mut editor = two_rows();
            editor.edit(Edit::RemoveButton(0));
            assert_eq!(
                editor.take_focus(),
                Some(Id::from("bar-button-2-remove".to_owned()))
            );

            editor.edit(Edit::RemoveButton(0));
            assert_eq!(editor.take_focus(), Some(Id::new(ADD_ID)));

            editor.edit(Edit::AddButton);
            let added = editor.buttons[0].uid;
            assert_eq!(
                editor.take_focus(),
                Some(Id::from(format!("bar-button-{added}-label")))
            );

            editor.edit(Edit::Label(0, "typed".to_owned()));
            assert_eq!(editor.take_focus(), None, "typing asks for nothing");
        }
    }

    mod through_the_dialog_shell {
        use transitus_core::button_bar::{BarAssignments, BarExport, HookError, ScriptHooks};
        use transitus_core::model::{
            ButtonBarId, FolderId, ProtocolConfig, Session, SessionId, SshSessionConfig,
            TerminalSettings,
        };
        use transitus_core::storage::{SingletonStore, TypedStore};

        use super::super::super::kind::{DeleteError, ProfileStore};
        use super::super::super::shell::{Env, Notice, Outcome, Shell, ShellMessage};
        use super::*;

        type Msg = ShellMessage<ButtonBarId, Edit>;

        struct Fixture {
            dir: tempfile::TempDir,
            env: Env<ButtonBar>,
            shell: Shell<ButtonBarEditor>,
        }

        fn fixture() -> Fixture {
            let dir = tempfile::tempdir().expect("tempdir");
            let env = Env::open(dir.path()).expect("env");
            let shell = Shell::open(&env);
            Fixture { dir, env, shell }
        }

        impl Fixture {
            fn send(&mut self, message: Msg) -> Outcome {
                self.shell.update(message, &mut self.env)
            }

            fn stored(&self) -> Vec<ButtonBar> {
                let store = ProfileStore::<ButtonBar>::open(self.dir.path()).expect("open");
                store
                    .list()
                    .expect("list")
                    .into_iter()
                    .map(|entry| store.load(entry.id).expect("stored"))
                    .collect()
            }

            fn assignments_store(&self) -> SingletonStore<BarAssignments> {
                SingletonStore::open(self.dir.path(), BarAssignments::FILE_NAME, 3)
                    .expect("assignments")
            }

            fn assignments(&self) -> BarAssignments {
                self.assignments_store()
                    .load()
                    .map(|loaded| loaded.into_value())
                    .unwrap_or_else(|_| BarAssignments::new())
            }

            /// Saves a bar with `name` through the shell and returns it.
            fn create(&mut self, name: &str) -> ButtonBar {
                self.send(ShellMessage::New);
                self.send(ShellMessage::Name(name.to_owned()));
                self.send(ShellMessage::Save);
                self.stored()
                    .into_iter()
                    .find(|bar| bar.name == name)
                    .expect("created")
            }

            fn session(&self, name: &str) -> SessionId {
                let session = Session {
                    accent: None,
                    id: SessionId::random(),
                    name: name.to_owned(),
                    folder: Some(FolderId::random()),
                    tags: Vec::new(),
                    protocol: ProtocolConfig::Ssh(SshSessionConfig::default()),
                    schema_version: Session::SCHEMA_VERSION,
                    description: String::new(),
                    notes: String::new(),
                    protocol_profile: None,
                    terminal: TerminalSettings::default(),
                    order: None,
                };
                TypedStore::<Session>::open(self.dir.path(), 3)
                    .expect("sessions")
                    .save(&session)
                    .expect("save session");
                session.id
            }

            fn assign(&self, edit: impl FnOnce(&mut BarAssignments)) {
                let mut assignments = self.assignments();
                edit(&mut assignments);
                self.assignments_store()
                    .save(&assignments)
                    .expect("save assignments");
            }
        }

        #[test]
        fn a_bar_is_created_renamed_and_persisted() {
            let mut f = fixture();

            let bar = f.create("Ops");
            assert!(bar.buttons.is_empty());
            f.send(ShellMessage::Select(bar.id));
            f.send(ShellMessage::Name("Operations".to_owned()));
            f.send(ShellMessage::Save);

            let stored = f.stored();
            assert_eq!(stored.len(), 1, "renamed, not added");
            assert_eq!(stored[0].id, bar.id);
            assert_eq!(stored[0].name, "Operations");
        }

        #[test]
        fn a_new_bar_has_a_name_that_saves_as_it_is() {
            let mut f = fixture();
            f.send(ShellMessage::New);
            assert_eq!(f.shell.name(), Some(strings::BAR_NEW_NAME));

            f.send(ShellMessage::Save);

            assert_eq!(f.stored().len(), 1);
            assert!(f.shell.problems().is_empty());
        }

        /// Edits that add a send button and a script button to the open bar.
        fn two_buttons() -> Vec<Msg> {
            let [select, paste] = typing(0, "show version\\r");
            [
                Edit::AddButton,
                Edit::Label(0, "Version".to_owned()),
                select,
                paste,
                Edit::AddButton,
                Edit::Label(1, "Backup".to_owned()),
                Edit::Kind(1, Kind::Script),
                Edit::Hook(1, "backup.lua".to_owned()),
            ]
            .into_iter()
            .map(ShellMessage::Edit)
            .collect()
        }

        impl Fixture {
            /// Saves a bar with `name` and `edits`, in a dialog that sees `scripts`.
            fn create_with(&mut self, name: &str, scripts: &[&str], edits: Vec<Msg>) {
                self.shell.set_scripts(Some(library(scripts)));
                self.send(ShellMessage::New);
                self.send(ShellMessage::Name(name.to_owned()));
                for edit in edits {
                    self.send(edit);
                }
                self.send(ShellMessage::Save);
            }
        }

        struct Registered(&'static [&'static str]);

        impl ScriptHooks for Registered {
            fn is_registered(&self, hook: &ScriptHookId) -> bool {
                self.0.contains(&hook.0.as_str())
            }

            fn run(
                &self,
                _hook: &ScriptHookId,
                _args: &HookArgs,
                _ask: bool,
                _tab: Option<transitus_core::button_bar::HookTab>,
            ) -> Result<(), HookError> {
                Ok(())
            }
        }

        #[test]
        fn the_buttons_edited_in_the_dialog_are_saved_and_read_back_the_same() {
            let mut f = fixture();

            f.create_with("Ops", &LIBRARY, two_buttons());

            assert!(f.shell.problems().is_empty());
            assert!(!f.shell.is_dirty(), "saved");
            let stored = f.stored();
            assert_eq!(stored.len(), 1);
            assert_eq!(
                stored[0].buttons,
                vec![
                    Button {
                        label: "Version".to_owned(),
                        action: ButtonAction::SendString(
                            EscapedString::parse("show version\\r").expect("parse"),
                        ),
                        hook_args: Default::default(),
                        hook_ask: false,
                    },
                    Button {
                        label: "Backup".to_owned(),
                        action: ButtonAction::RunScriptHook(ScriptHookId("backup.lua".to_owned())),
                        hook_args: Default::default(),
                        hook_ask: false,
                    },
                ]
            );
            f.send(ShellMessage::Select(stored[0].id));
            let reopened = f.shell.editor().expect("open");
            assert!(!reopened.is_dirty());
            assert_eq!(reopened.build(&stored[0]).expect("build"), stored[0]);
        }

        #[test]
        fn a_password_and_enter_button_is_saved_and_read_back_through_the_dialog() {
            let mut f = fixture();
            let prod = credential("prod");
            f.shell.set_credentials(vec![prod.clone()].into());

            f.create_with(
                "Ops",
                &LIBRARY,
                [
                    Edit::AddButton,
                    Edit::PickCredential(0, prod.id),
                    Edit::PasswordEnter(0),
                ]
                .into_iter()
                .map(ShellMessage::Edit)
                .collect(),
            );

            assert!(f.shell.problems().is_empty());
            let stored = f.stored();
            assert_eq!(stored[0].buttons.len(), 1);
            assert_eq!(stored[0].buttons[0].label, "prod");
            assert_eq!(
                stored[0].buttons[0].action,
                ButtonAction::SendString(
                    EscapedString::parse(&format!("{{vault:{}}}\\r", prod.id.0)).expect("parse"),
                )
            );
            f.send(ShellMessage::Select(stored[0].id));
            let reopened = f.shell.editor().expect("open");
            assert!(!reopened.is_dirty());
            assert_eq!(reopened.build(&stored[0]).expect("build"), stored[0]);
        }

        #[test]
        fn a_bar_that_cannot_be_built_is_not_written_and_says_why() {
            let mut f = fixture();

            f.create_with("Ops", &[], two_buttons());

            assert!(f.stored().is_empty(), "the unknown hook blocked the save");
            assert_eq!(f.shell.problems().len(), 1);
            assert!(f.shell.is_dirty());
            let [select, paste] = typing(1, "bad\\q");
            for edit in [Edit::Kind(1, Kind::Send), select, paste] {
                f.send(ShellMessage::Edit(edit));
            }
            f.send(ShellMessage::Save);
            assert!(f.stored().is_empty(), "an invalid escape blocks it too");

            for edit in typing(1, "ok\\r") {
                f.send(ShellMessage::Edit(edit));
            }
            f.send(ShellMessage::Save);
            assert_eq!(f.stored()[0].buttons.len(), 2);
        }

        #[test]
        fn a_saved_bar_exports_and_imports_unchanged() {
            let mut f = fixture();
            f.create_with("Ops", &LIBRARY, two_buttons());
            let stored = f.stored();

            let text = BarExport::from_bars(&stored).to_toml().expect("export");
            let imported = BarExport::import(&text, &Registered(&LIBRARY)).expect("import");

            assert_eq!(imported.len(), 1);
            assert_eq!(imported[0].name, "Ops");
            assert_eq!(imported[0].buttons, stored[0].buttons);
        }

        #[test]
        fn a_duplicate_is_an_unsaved_copy_with_a_fresh_id_and_the_same_buttons() {
            let mut f = fixture();
            let mut original = sample();
            original.name = "Ops".to_owned();
            ProfileStore::<ButtonBar>::open(f.dir.path())
                .expect("open")
                .save(&original)
                .expect("save");
            f.shell = Shell::open(&f.env);
            f.shell.set_scripts(Some(library(&LIBRARY)));
            f.send(ShellMessage::Select(original.id));

            f.send(ShellMessage::Duplicate);

            assert!(f.shell.is_new(), "not stored until saved");
            assert_eq!(f.shell.name(), Some("Ops copy"));
            assert_eq!(f.stored().len(), 1);
            f.send(ShellMessage::Save);
            let mut stored = f.stored();
            stored.sort_by_key(|bar| bar.name.clone());
            assert_eq!(stored.len(), 2);
            assert_eq!(stored[1].name, "Ops copy");
            assert_ne!(stored[1].id, original.id);
            assert_eq!(stored[1].buttons, original.buttons);
            assert_eq!(stored[0], original, "the original is untouched");
        }

        #[test]
        fn a_second_duplicate_gets_a_number_instead_of_a_taken_name() {
            let mut f = fixture();
            let bar = f.create("Ops");
            f.send(ShellMessage::Select(bar.id));
            f.send(ShellMessage::Duplicate);
            f.send(ShellMessage::Save);
            f.send(ShellMessage::Select(bar.id));

            f.send(ShellMessage::Duplicate);

            assert_eq!(f.shell.name(), Some("Ops copy 2"));
        }

        #[test]
        fn duplicating_with_unsaved_changes_asks_first_and_a_new_bar_cannot_be_duplicated() {
            let mut f = fixture();
            let bar = f.create("Ops");
            f.send(ShellMessage::Select(bar.id));
            f.send(ShellMessage::Name("Edited".to_owned()));

            f.send(ShellMessage::Duplicate);
            assert!(f.shell.is_confirming_discard());
            assert!(!f.shell.is_new());

            f.send(ShellMessage::Discard);
            assert!(f.shell.is_new());
            assert_eq!(
                f.shell.name(),
                Some("Ops copy"),
                "copied from what is stored"
            );

            f.send(ShellMessage::Duplicate);
            assert_eq!(
                f.shell.name(),
                Some("Ops copy"),
                "a draft is not duplicated"
            );
        }

        #[test]
        fn set_as_default_writes_the_assignments_and_keeps_the_overrides() {
            let mut f = fixture();
            let (ops, lab) = (f.create("Ops"), f.create("Lab"));
            let session = f.session("web");
            f.assign(|a| a.set_override(session, lab.id));
            f.send(ShellMessage::Select(ops.id));

            f.send(ShellMessage::ToggleDefault);

            assert_eq!(f.shell.default_id(), Some(ops.id));
            let saved = f.assignments();
            assert_eq!(saved.default_bar, Some(ops.id));
            assert_eq!(saved.bar_for(Some(session)), Some(lab.id), "override kept");

            f.send(ShellMessage::ToggleDefault);

            assert_eq!(f.assignments().default_bar, None);
            assert_eq!(f.assignments().bar_for(Some(session)), Some(lab.id));
        }

        #[test]
        fn a_default_set_elsewhere_is_shown_when_the_dialog_opens() {
            let mut f = fixture();
            let bar = f.create("Ops");
            f.assign(|a| a.default_bar = Some(bar.id));

            let shell = Shell::<ButtonBarEditor>::open(&f.env);

            assert_eq!(shell.default_id(), Some(bar.id));
        }

        #[test]
        fn deleting_a_bar_no_session_uses_clears_the_default_and_stale_overrides() {
            let mut f = fixture();
            let (ops, lab) = (f.create("Ops"), f.create("Lab"));
            let gone = SessionId::random();
            let kept = f.session("kept");
            f.assign(|a| {
                a.default_bar = Some(ops.id);
                a.set_override(gone, ops.id);
                a.set_override(kept, lab.id);
            });
            f.send(ShellMessage::Select(ops.id));

            f.send(ShellMessage::Delete);
            assert_eq!(
                f.shell.delete_question().map(|(users, _)| users.len()),
                Some(0),
                "an override of a session that no longer exists is not a user"
            );
            f.send(ShellMessage::ConfirmDelete);

            assert_eq!(f.stored().len(), 1);
            let saved = f.assignments();
            assert_eq!(saved.default_bar, None, "the default moves to none");
            assert_eq!(
                saved.bar_for(Some(gone)),
                None,
                "the stale override is gone"
            );
            assert_eq!(saved.bar_for(Some(kept)), Some(lab.id), "others are kept");
            assert_eq!(f.shell.notice(), Some(&Notice::Deleted));
        }

        #[test]
        fn a_bar_that_sessions_use_names_them_and_is_deleted_only_after_a_choice() {
            let mut f = fixture();
            let (ops, lab) = (f.create("Ops"), f.create("Lab"));
            let (web, db) = (f.session("web"), f.session("db"));
            f.assign(|a| {
                a.set_override(web, ops.id);
                a.set_override(db, ops.id);
            });
            f.send(ShellMessage::Select(ops.id));

            f.send(ShellMessage::Delete);
            let (users, choice) = f.shell.delete_question().expect("asked");
            let names: Vec<&str> = users.iter().map(|user| user.name.as_str()).collect();
            assert_eq!(names, ["db", "web"]);
            assert_eq!(choice, None);

            f.send(ShellMessage::ConfirmDelete);
            assert_eq!(f.stored().len(), 2, "blocked until the sessions get a bar");

            f.send(ShellMessage::Replacement(None));
            f.send(ShellMessage::ConfirmDelete);

            assert_eq!(f.stored(), vec![lab]);
            assert!(f.assignments().overrides.is_empty(), "back to the default");
        }

        #[test]
        fn the_sessions_of_a_deleted_bar_can_get_another_bar() {
            let mut f = fixture();
            let (ops, lab) = (f.create("Ops"), f.create("Lab"));
            let web = f.session("web");
            f.assign(|a| a.set_override(web, ops.id));
            f.send(ShellMessage::Select(ops.id));
            f.send(ShellMessage::Delete);

            f.send(ShellMessage::Replacement(Some(lab.id)));
            f.send(ShellMessage::ConfirmDelete);

            assert_eq!(f.assignments().bar_for(Some(web)), Some(lab.id));
            assert_eq!(f.stored().len(), 1);
        }

        #[test]
        fn a_replacement_that_is_gone_stops_the_delete_and_changes_nothing() {
            let f = fixture();
            let store = ProfileStore::<ButtonBar>::open(f.dir.path()).expect("open");
            let (ops, lab) = (
                ButtonBar::blank("Ops".to_owned()),
                ButtonBar::blank("Lab".to_owned()),
            );
            store.save(&ops).expect("save");
            let web = f.session("web");
            f.assign(|a| a.set_override(web, ops.id));

            let result = store.delete(ops.id, Some(Some(lab.id)));

            assert_eq!(result, Err(DeleteError::ReplacementInvalid));
            assert_eq!(f.assignments().bar_for(Some(web)), Some(ops.id));
            assert_eq!(store.list().expect("list").len(), 1);
        }
    }
}
