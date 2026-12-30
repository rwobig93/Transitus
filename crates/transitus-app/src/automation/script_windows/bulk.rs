//! The window that edits the settings of several scripts at once: ask mode, result window and
//! pausing or resuming triggers for the selected scripts, and the parameter defaults and secret
//! bindings they share by name.
//!
//! The table lists every script the Scripts panel lists. The user ticks the scripts to change,
//! picks what to change (every control starts at "Leave as is") and presses Apply, which writes
//! all selected scripts in one locked, atomic write ([`ScriptSettings::update_many`]) or none.
//!
//! A parameter name declared by several selected scripts is one row of the Parameters block. It
//! is editable only when every declaring script gives it the same type: a name that is a secret
//! in some scripts and not in others, or has different types, is shown with the reason and
//! changed for nobody. A value is checked against each declaring script's own declaration, and
//! one script refusing it blocks Apply. Scripts that do not declare the name are not touched;
//! one that still holds a saved choice for it is listed as stale and left as it is. Defaults for
//! a session or protocol profile are never touched.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use iced::widget::tooltip::Position;
use iced::widget::{column, container, row, text};
use iced::{Alignment, Element, Font, Length, Task};
use transitus_core::model::{
    AskSetting, DefaultValue, ScriptEntry, ScriptIdentity, ScriptResultWindow, ScriptSecretName,
    ScriptSettings, ScriptTriggers, TriggerSpec,
};
use transitus_script::api::{FormField, FormFieldType, FormValue};
use transitus_script::host::{AskMode, ResultWindow};

use super::secrets::SecretVault;
use super::text::ScriptText;
use super::{Update, discard_question};
use crate::automation::panel::{Location, ScriptDetails};
use crate::automation::prompt::field::{self, FocusSlot};
use crate::automation::prompt::{Edit, Entry, Standing};
use crate::dialogs::{ModalKeys, popup};
use crate::session_lock::VaultState;
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;
use crate::widgets::key_value_rows::KeyValueRows;
use crate::widgets::named_button::{tip, tip_element};
use crate::widgets::ui::{ButtonKind, ButtonRow, SectionHeader, WindowHeader};

/// The Apply button.
pub const APPLY_ID: &str = "script-bulk-apply";
/// The Close button.
pub const CLOSE_ID: &str = "script-bulk-close";
/// The ask mode selector.
pub const ASK_ID: &str = "script-bulk-ask";
/// The result window selector.
pub const RESULT_ID: &str = "script-bulk-result";
/// The triggers selector.
pub const TRIGGERS_ID: &str = "script-bulk-triggers";
/// The question before choices that were not applied are dropped.
pub const DISCARD_POPUP: &str = "script-bulk-discard";

/// The height of the table of scripts; it scrolls beyond it.
const TABLE_HEIGHT: f32 = 240.0;

/// What a change does to a choice a script may have: nothing, or sets it (`Set(None)` goes back
/// to the script's own setting).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change<T> {
    Leave,
    Set(Option<T>),
}

// Derived, it would require `T: Default`, which a setting does not implement.
#[allow(clippy::derivable_impls)]
impl<T> Default for Change<T> {
    fn default() -> Self {
        Self::Leave
    }
}

impl<T: Clone> Change<T> {
    fn apply(&self, slot: &mut Option<T>) {
        if let Self::Set(value) = self {
            slot.clone_from(value);
        }
    }
}

impl<T> Change<T> {
    fn is_leave(&self) -> bool {
        matches!(self, Self::Leave)
    }
}

impl Change<AskSetting> {
    const OPTIONS: [Self; 5] = [
        Self::Leave,
        Self::Set(None),
        Self::Set(Some(AskSetting::Missing)),
        Self::Set(Some(AskSetting::Always)),
        Self::Set(Some(AskSetting::Never)),
    ];
}

impl fmt::Display for Change<AskSetting> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Leave => strings::BULK_LEAVE,
            Self::Set(None) => strings::SCRIPT_PROPS_USE_SCRIPT,
            Self::Set(Some(AskSetting::Missing)) => strings::SCRIPT_PROPS_CHOOSE_ASK_MISSING,
            Self::Set(Some(AskSetting::Always)) => strings::SCRIPT_PROPS_CHOOSE_ASK_ALWAYS,
            Self::Set(Some(AskSetting::Never)) => strings::SCRIPT_PROPS_CHOOSE_ASK_NEVER,
        })
    }
}

impl Change<ScriptResultWindow> {
    const OPTIONS: [Self; 4] = [
        Self::Leave,
        Self::Set(None),
        Self::Set(Some(ScriptResultWindow::Auto)),
        Self::Set(Some(ScriptResultWindow::Never)),
    ];
}

impl fmt::Display for Change<ScriptResultWindow> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Leave => strings::BULK_LEAVE,
            Self::Set(None) => strings::SCRIPT_PROPS_USE_SCRIPT,
            Self::Set(Some(ScriptResultWindow::Auto)) => strings::SCRIPT_PROPS_CHOOSE_RESULT_AUTO,
            Self::Set(Some(ScriptResultWindow::Never)) => strings::SCRIPT_PROPS_CHOOSE_RESULT_NEVER,
        })
    }
}

/// What to do with the triggers of the selected scripts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TriggerAction {
    #[default]
    Leave,
    /// Switch every trigger off, also the ones that cannot be read.
    Pause,
    /// Switch every trigger on.
    Resume,
}

impl TriggerAction {
    const OPTIONS: [Self; 3] = [Self::Leave, Self::Pause, Self::Resume];

    fn apply(self, triggers: &mut ScriptTriggers) {
        let enabled = match self {
            Self::Leave => return,
            Self::Pause => false,
            Self::Resume => true,
        };
        *triggers = triggers.with_specs(
            triggers
                .specs()
                .iter()
                .map(|spec| TriggerSpec {
                    enabled,
                    ..spec.clone()
                })
                .collect(),
        );
        if self == Self::Pause {
            triggers.pause_unread();
        }
    }
}

impl fmt::Display for TriggerAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Leave => strings::BULK_LEAVE,
            Self::Pause => strings::BULK_TRIGGERS_PAUSE,
            Self::Resume => strings::BULK_TRIGGERS_RESUME,
        })
    }
}

/// The change to one parameter's choices in one script.
#[derive(Clone, Debug, PartialEq)]
pub struct ParamChange {
    pub name: String,
    pub default: Change<DefaultValue>,
    pub secret: Change<ScriptSecretName>,
}

/// Everything Apply writes, for the scripts it names.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChangeSet {
    pub ask: Change<AskSetting>,
    pub result_window: Change<ScriptResultWindow>,
    pub triggers: TriggerAction,
    /// The selected scripts, each with the parameter changes of the names it declares.
    pub scripts: BTreeMap<ScriptIdentity, Vec<ParamChange>>,
}

impl ChangeSet {
    /// Applies the change to `entry`, the choices of `identity`.
    pub fn apply(&self, identity: &ScriptIdentity, entry: &mut ScriptEntry) {
        self.ask.apply(&mut entry.ask);
        self.result_window.apply(&mut entry.result_window);
        self.triggers.apply(&mut entry.triggers);
        for change in self.scripts.get(identity).into_iter().flatten() {
            if change.default.is_leave() && change.secret.is_leave() {
                continue;
            }
            let param = entry.parameter_mut(&change.name);
            // A default set or cleared here replaces a vault field, as the Properties window does.
            if !change.default.is_leave() {
                param.vault = None;
            }
            change.default.apply(&mut param.default);
            change.secret.apply(&mut param.secret);
        }
    }
}

/// Where Apply writes.
pub trait BulkStore: Send + Sync {
    /// Writes `changes` for all its scripts in one atomic write, or none of them (blocking: call
    /// it off the UI thread). The text of an error says why nothing was written.
    fn apply(&self, changes: &ChangeSet) -> Result<(), String>;
}

impl BulkStore for ScriptSettings {
    fn apply(&self, changes: &ChangeSet) -> Result<(), String> {
        let identities: Vec<ScriptIdentity> = changes.scripts.keys().cloned().collect();
        self.update_many(&identities, |identity, entry| {
            changes.apply(identity, entry);
            Ok(())
        })
        .map_err(|err| err.to_string())
    }
}

/// A message of the window.
#[derive(Clone, Debug)]
pub enum Message {
    Filter(String),
    /// Tick or untick one script.
    Select(ScriptIdentity, bool),
    /// Tick or untick every listed script that can be edited.
    SelectAll(bool),
    Ask(Change<AskSetting>),
    ResultWindow(Change<ScriptResultWindow>),
    Triggers(TriggerAction),
    /// An edit of the default value control of a parameter.
    Default(String, Edit),
    ClearDefault(String),
    LeaveDefault(String),
    /// The script secret name typed for a secret parameter.
    SecretName(String, String),
    UnbindSecret(String),
    LeaveSecret(String),
    Apply,
    /// The store answered an Apply of this change.
    Applied(Result<ChangeSet, String>),
    /// Escape: answers the discard question, else closes like [`Self::Close`].
    Cancel,
    /// A close button: asks first when a choice is not applied.
    Close,
    /// The discard question's safe answer.
    KeepEditing,
    /// The discard question's Discard button.
    Discard,
}

/// One listed script.
struct Row {
    details: ScriptDetails,
    identity: Option<ScriptIdentity>,
}

impl Row {
    fn new(details: ScriptDetails) -> Self {
        Self {
            identity: details.caps.identity.clone(),
            details,
        }
    }

    /// The script can be changed: the settings file can name it and its manifest read.
    fn editable(&self) -> bool {
        let caps = &self.details.caps;
        self.identity.is_some() && !caps.pending && caps.error.is_none()
    }

    fn name(&self) -> String {
        strings::bulk_script_name(
            &self.details.display_name,
            self.details.location == Location::Builtin,
        )
    }

    fn entry(&self) -> &ScriptEntry {
        &self.details.caps.entry
    }

    fn declares(&self, name: &str) -> bool {
        self.details
            .caps
            .parameters
            .iter()
            .any(|param| param.name == name)
    }

    /// The row after `changes` were written.
    fn changed(&mut self, changes: &ChangeSet) {
        let Some(identity) = self.identity.clone() else {
            return;
        };
        let caps = &mut self.details.caps;
        changes.apply(&identity, &mut caps.entry);
        caps.ask = caps.entry.ask.map_or(caps.declared_ask, AskMode::from);
        caps.result_window = caps
            .entry
            .result_window
            .map_or(caps.declared_result_window, ResultWindow::from);
    }
}

/// What the scripts that declare a parameter currently hold for it.
#[derive(Clone, Debug, PartialEq)]
enum Current<T> {
    Same(Option<T>),
    Mixed,
}

impl<T: PartialEq + Clone> Current<T> {
    fn of(mut values: impl Iterator<Item = Option<T>>) -> Self {
        let first = values.next().flatten();
        if values.all(|value| value == first) {
            Self::Same(first)
        } else {
            Self::Mixed
        }
    }
}

/// One selected script's declaration of a shared parameter and what it holds for it.
struct Declarer {
    script: String,
    identity: ScriptIdentity,
    field: FormField,
    default: Option<DefaultValue>,
    secret: Option<ScriptSecretName>,
}

/// What the declarations of one name allow.
enum SharedKind {
    /// A parameter that is not a secret in any script, with the same type everywhere.
    Default,
    /// A secret in every script.
    Secret,
    /// Different types, or secret in some scripts only; the text says which.
    Mismatch(&'static str),
}

/// A parameter name declared by at least one selected script.
struct SharedParam {
    name: String,
    kind: SharedKind,
    declarers: Vec<Declarer>,
    default: Current<DefaultValue>,
    secret: Current<ScriptSecretName>,
}

impl SharedParam {
    fn new(name: String, declarers: Vec<Declarer>) -> Self {
        let types: BTreeSet<_> = declarers
            .iter()
            .map(|declarer| format!("{:?}", declarer.field.field_type))
            .collect();
        let secret = declarers
            .iter()
            .filter(|declarer| declarer.field.field_type == FormFieldType::Secret)
            .count();
        let kind = if types.len() == 1 && secret == declarers.len() {
            SharedKind::Secret
        } else if types.len() == 1 {
            SharedKind::Default
        } else if secret > 0 {
            SharedKind::Mismatch(strings::BULK_MISMATCH_SECRET)
        } else {
            SharedKind::Mismatch(strings::BULK_MISMATCH_TYPES)
        };
        Self {
            default: Current::of(declarers.iter().map(|declarer| declarer.default.clone())),
            secret: Current::of(declarers.iter().map(|declarer| declarer.secret.clone())),
            name,
            kind,
            declarers,
        }
    }

    /// The type as the user reads it: one word, or all of them when the scripts differ.
    fn type_label(&self) -> String {
        let mut labels: Vec<&str> = self
            .declarers
            .iter()
            .map(|declarer| strings::script_props_kind(declarer.field.field_type))
            .collect();
        labels.sort_unstable();
        labels.dedup();
        labels.join(", ")
    }

    /// The control of the default value, showing what every declaring script holds now when it
    /// is the same, else the first declaration's own default.
    fn leave_entry(&self) -> Entry {
        let field = &self.declarers[0].field;
        let held = match &self.default {
            Current::Same(Some(value)) => field.check_answer(&FormValue::from(value)).ok(),
            Current::Same(None) | Current::Mixed => None,
        };
        Entry::of(&FormField {
            default: held.or_else(|| field.default.clone()),
            ..field.clone()
        })
    }

    /// The change `edit` makes to each declaring script, or the first reason a script refuses
    /// it. Empty when nothing is to change.
    fn changes(&self, edit: &ParamEdit) -> Result<Vec<(&Declarer, ParamChange)>, String> {
        let change = |declarer, default, secret| {
            (
                declarer,
                ParamChange {
                    name: self.name.clone(),
                    default,
                    secret,
                },
            )
        };
        let mut changes = Vec::new();
        match self.kind {
            SharedKind::Mismatch(_) => {}
            SharedKind::Default => match (edit.default, &edit.entry) {
                (DefaultMode::Leave, _) => {}
                (DefaultMode::Clear, _) => {
                    for declarer in &self.declarers {
                        changes.push(change(declarer, Change::Set(None), Change::Leave));
                    }
                }
                (DefaultMode::Set, entry) => {
                    for declarer in &self.declarers {
                        let refused = |problem: &str| {
                            strings::bulk_default_refused(&declarer.script, &self.name, problem)
                        };
                        let standing = entry.as_ref().map(|entry| entry.standing(&declarer.field));
                        let value = match standing {
                            Some(Standing::Ready(Some(value))) => DefaultValue::from(&value),
                            Some(Standing::Invalid(problem)) => return Err(refused(&problem)),
                            Some(Standing::Ready(None) | Standing::Missing) | None => {
                                return Err(refused(strings::BULK_VALUE_NEEDED));
                            }
                        };
                        changes.push(change(declarer, Change::Set(Some(value)), Change::Leave));
                    }
                }
            },
            SharedKind::Secret => {
                let secret = match &edit.secret {
                    SecretMode::Leave => None,
                    SecretMode::Unbind => Some(None),
                    SecretMode::Set(typed) => {
                        Some(Some(ScriptSecretName::parse(typed.trim()).map_err(
                            |err| strings::bulk_secret_refused(&self.name, &err.to_string()),
                        )?))
                    }
                };
                if let Some(secret) = secret {
                    for declarer in &self.declarers {
                        changes.push(change(declarer, Change::Leave, Change::Set(secret.clone())));
                    }
                }
            }
        }
        Ok(changes)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum DefaultMode {
    #[default]
    Leave,
    Set,
    Clear,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum SecretMode {
    #[default]
    Leave,
    Set(String),
    Unbind,
}

/// What the user chose to do with one shared parameter.
#[derive(Default)]
struct ParamEdit {
    default: DefaultMode,
    /// The default value control; shows the current value while the mode is Leave.
    entry: Option<Entry>,
    secret: SecretMode,
}

impl ParamEdit {
    fn is_leave(&self) -> bool {
        self.default == DefaultMode::Leave && self.secret == SecretMode::Leave
    }
}

/// A script a parameter change did not reach, or reached only in part.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    applied: usize,
    /// Scripts (and the parameter) that do not declare a changed name.
    skipped: Vec<(String, String)>,
    /// Scripts that hold a choice for a changed name they no longer declare.
    stale: Vec<(String, String)>,
    /// What was chosen for the triggers, which decides what happened to the unread ones.
    triggers: TriggerAction,
    /// Scripts and how many of their triggers that cannot be read were switched off (Pause) or
    /// left as they are (Resume).
    unread: Vec<(String, usize)>,
}

/// The window.
pub struct BulkWindow {
    rows: Vec<Row>,
    selected: BTreeSet<ScriptIdentity>,
    filter: String,
    ask: Change<AskSetting>,
    result_window: Change<ScriptResultWindow>,
    triggers: TriggerAction,
    shared: Vec<SharedParam>,
    edits: BTreeMap<String, ParamEdit>,
    store: Option<Arc<dyn BulkStore>>,
    /// The script secret names the vault offers; empty while it is locked.
    secret_names: Vec<ScriptSecretName>,
    secrets_forbidden: bool,
    applying: bool,
    /// What the Apply on its way reports once it is written.
    pending: Option<Report>,
    report: Option<Report>,
    error: Option<String>,
    /// The window closes once the Apply on its way succeeded.
    close_after_apply: bool,
    /// The discard question is open.
    asking_discard: bool,
}

impl BulkWindow {
    /// The window over `scripts`, none selected.
    pub fn new(scripts: Vec<ScriptDetails>) -> Self {
        Self {
            rows: scripts.into_iter().map(Row::new).collect(),
            selected: BTreeSet::new(),
            filter: String::new(),
            ask: Change::Leave,
            result_window: Change::Leave,
            triggers: TriggerAction::Leave,
            shared: Vec::new(),
            edits: BTreeMap::new(),
            store: None,
            secret_names: Vec::new(),
            secrets_forbidden: false,
            applying: false,
            pending: None,
            report: None,
            error: None,
            close_after_apply: false,
            asking_discard: false,
        }
    }

    /// The same window writing to `store`; without one nothing can be applied.
    #[must_use]
    pub fn with_store(mut self, store: Option<Arc<dyn BulkStore>>) -> Self {
        self.store = store;
        self
    }

    /// The same window offering the script secrets of `vault` while it is unlocked.
    #[must_use]
    pub fn with_secrets(mut self, vault: Option<Arc<dyn SecretVault>>) -> Self {
        if let Some(vault) = vault {
            self.secrets_forbidden = vault.forbidden();
            if matches!(vault.state(), VaultState::Unlocked) {
                self.secret_names = vault
                    .secrets()
                    .map(|secrets| secrets.into_iter().map(|(name, _)| name).collect())
                    .unwrap_or_default();
            }
        }
        self
    }

    /// Takes the scripts and secret names of `newer`, keeping the selection and the choices made
    /// for what is still there.
    pub fn refresh(&mut self, newer: Self) {
        if self.applying {
            return;
        }
        self.rows = newer.rows;
        self.secret_names = newer.secret_names;
        self.secrets_forbidden = newer.secrets_forbidden;
        let editable: BTreeSet<ScriptIdentity> = self
            .rows
            .iter()
            .filter(|row| row.editable())
            .filter_map(|row| row.identity.clone())
            .collect();
        self.selected.retain(|identity| editable.contains(identity));
        self.rebuild_shared();
    }

    pub fn title(&self) -> String {
        strings::script_bulk_title()
    }

    fn selected_rows(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter().filter(|row| {
            row.identity
                .as_ref()
                .is_some_and(|identity| self.selected.contains(identity))
        })
    }

    /// The rows the filter lets through.
    fn listed(&self) -> impl Iterator<Item = &Row> {
        let filter = self.filter.trim().to_lowercase();
        self.rows
            .iter()
            .filter(move |row| row.name().to_lowercase().contains(&filter))
    }

    /// Lists the parameters of the selected scripts again, keeping the choices made for names
    /// still there.
    fn rebuild_shared(&mut self) {
        let mut by_name: BTreeMap<String, Vec<Declarer>> = BTreeMap::new();
        for row in self.selected_rows() {
            let Some(identity) = &row.identity else {
                continue;
            };
            for param in &row.details.caps.parameters {
                let saved = row.entry().parameter(&param.name);
                by_name
                    .entry(param.name.clone())
                    .or_default()
                    .push(Declarer {
                        script: row.name(),
                        identity: identity.clone(),
                        field: param.field.clone(),
                        default: saved.and_then(|saved| saved.default.clone()),
                        secret: saved.and_then(|saved| saved.secret.clone()),
                    });
            }
        }
        self.shared = by_name
            .into_iter()
            .map(|(name, declarers)| SharedParam::new(name, declarers))
            .collect();
        for param in &self.shared {
            let edit = self.edits.entry(param.name.clone()).or_default();
            if matches!(param.kind, SharedKind::Default) && edit.default == DefaultMode::Leave {
                edit.entry = Some(param.leave_entry());
            }
        }
    }

    /// Something is chosen to change for the selected scripts.
    fn has_changes(&self) -> bool {
        !self.ask.is_leave()
            || !self.result_window.is_leave()
            || self.triggers != TriggerAction::Leave
            || self.shared.iter().any(|param| {
                self.edits
                    .get(&param.name)
                    .is_some_and(|edit| !edit.is_leave())
            })
    }

    /// Whether the user chose something that is not applied, for scripts ticked now or before.
    pub fn is_dirty(&self) -> bool {
        self.has_changes() || self.edits.values().any(|edit| !edit.is_leave())
    }

    /// Closes the window, or asks first when a choice is not applied. While an Apply is on its
    /// way the store's answer decides.
    fn close(&mut self) -> Update<Message> {
        if self.applying {
            self.close_after_apply = true;
            return Update::none();
        }
        if !self.is_dirty() {
            return Update::close();
        }
        self.asking_discard = true;
        Update::task(popup::focus(DISCARD_POPUP))
    }

    fn can_apply(&self) -> bool {
        !self.applying && self.store.is_some() && !self.selected.is_empty() && self.has_changes()
    }

    /// The change to write and what it will report, or why it cannot be written.
    fn build(&self) -> Result<(ChangeSet, Report), String> {
        let selected: Vec<&Row> = self.selected_rows().collect();
        if selected.is_empty() || !self.has_changes() {
            return Err(strings::BULK_NOTHING_TO_APPLY.to_owned());
        }
        let mut set = ChangeSet {
            ask: self.ask,
            result_window: self.result_window,
            triggers: self.triggers,
            scripts: selected
                .iter()
                .filter_map(|row| row.identity.clone())
                .map(|identity| (identity, Vec::new()))
                .collect(),
        };
        let mut report = Report {
            applied: selected.len(),
            triggers: self.triggers,
            ..Report::default()
        };
        for row in &selected {
            let mut triggers = row.entry().triggers.clone();
            let unread = match self.triggers {
                TriggerAction::Leave => 0,
                TriggerAction::Pause => triggers.pause_unread(),
                TriggerAction::Resume => triggers.unread_count(),
            };
            if unread > 0 {
                report.unread.push((row.name(), unread));
            }
        }
        for param in &self.shared {
            let Some(edit) = self.edits.get(&param.name) else {
                continue;
            };
            let changes = param.changes(edit)?;
            if changes.is_empty() {
                continue;
            }
            for (declarer, change) in changes {
                set.scripts
                    .entry(declarer.identity.clone())
                    .or_default()
                    .push(change);
            }
            for row in selected.iter().filter(|row| !row.declares(&param.name)) {
                let pair = (row.name(), param.name.clone());
                if row
                    .entry()
                    .parameter(&param.name)
                    .is_some_and(|saved| !saved.is_empty())
                {
                    report.stale.push(pair);
                } else {
                    report.skipped.push(pair);
                }
            }
        }
        Ok((set, report))
    }

    fn apply(&mut self) -> Task<Message> {
        if self.applying {
            return Task::none();
        }
        let Some(store) = self.store.clone() else {
            return Task::none();
        };
        match self.build() {
            Err(problem) => {
                self.error = Some(problem);
                self.report = None;
                Task::none()
            }
            Ok((set, report)) => {
                self.applying = true;
                self.error = None;
                self.pending = Some(report);
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || store.apply(&set).map(|()| set))
                            .await
                            .unwrap_or_else(|err| Err(err.to_string()))
                    },
                    Message::Applied,
                )
            }
        }
    }

    /// The scripts were written: the rows show the new choices and every control is back to
    /// "Leave as is".
    fn applied(&mut self, set: &ChangeSet) {
        for row in &mut self.rows {
            if row
                .identity
                .as_ref()
                .is_some_and(|identity| set.scripts.contains_key(identity))
            {
                row.changed(set);
            }
        }
        self.ask = Change::Leave;
        self.result_window = Change::Leave;
        self.triggers = TriggerAction::Leave;
        self.edits.clear();
        self.rebuild_shared();
        self.report = self.pending.take();
    }

    fn edit_of(&mut self, name: &str) -> Option<&mut ParamEdit> {
        if self.applying || !self.shared.iter().any(|param| param.name == name) {
            return None;
        }
        self.edits.get_mut(name)
    }

    fn kind_of(&self, name: &str) -> Option<&SharedKind> {
        self.shared
            .iter()
            .find(|param| param.name == name)
            .map(|param| &param.kind)
    }

    pub fn update(&mut self, message: Message) -> Update<Message> {
        match message {
            Message::Filter(filter) => self.filter = filter,
            Message::Select(identity, on) => {
                if self
                    .rows
                    .iter()
                    .any(|row| row.editable() && row.identity.as_ref() == Some(&identity))
                {
                    if on {
                        self.selected.insert(identity);
                    } else {
                        self.selected.remove(&identity);
                    }
                    self.rebuild_shared();
                }
            }
            Message::SelectAll(on) => {
                let listed: Vec<ScriptIdentity> = self
                    .listed()
                    .filter(|row| row.editable())
                    .filter_map(|row| row.identity.clone())
                    .collect();
                for identity in listed {
                    if on {
                        self.selected.insert(identity);
                    } else {
                        self.selected.remove(&identity);
                    }
                }
                self.rebuild_shared();
            }
            Message::Ask(change) => self.ask = change,
            Message::ResultWindow(change) => self.result_window = change,
            Message::Triggers(action) => self.triggers = action,
            Message::Default(name, edit) => {
                if matches!(self.kind_of(&name), Some(SharedKind::Default))
                    && let Some(param) = self.edit_of(&name)
                {
                    if let Some(entry) = &mut param.entry {
                        entry.apply(edit);
                    }
                    param.default = DefaultMode::Set;
                }
            }
            Message::ClearDefault(name) => {
                if matches!(self.kind_of(&name), Some(SharedKind::Default))
                    && let Some(param) = self.edit_of(&name)
                {
                    param.default = DefaultMode::Clear;
                }
            }
            Message::LeaveDefault(name) => {
                if let Some(param) = self.edit_of(&name) {
                    param.default = DefaultMode::Leave;
                }
                self.rebuild_shared();
            }
            Message::SecretName(name, typed) => {
                if matches!(self.kind_of(&name), Some(SharedKind::Secret))
                    && let Some(param) = self.edit_of(&name)
                {
                    param.secret = if typed.trim().is_empty() {
                        SecretMode::Leave
                    } else {
                        SecretMode::Set(typed)
                    };
                }
            }
            Message::UnbindSecret(name) => {
                if matches!(self.kind_of(&name), Some(SharedKind::Secret))
                    && let Some(param) = self.edit_of(&name)
                {
                    param.secret = SecretMode::Unbind;
                }
            }
            Message::LeaveSecret(name) => {
                if let Some(param) = self.edit_of(&name) {
                    param.secret = SecretMode::Leave;
                }
            }
            Message::Apply => return Update::task(self.apply()),
            Message::Applied(result) => {
                self.applying = false;
                let closed = std::mem::take(&mut self.close_after_apply);
                return match result {
                    Ok(set) => {
                        self.applied(&set);
                        Update {
                            settings_saved: true,
                            closed,
                            ..Update::none()
                        }
                    }
                    Err(problem) => {
                        self.pending = None;
                        self.report = None;
                        self.error = Some(strings::bulk_failed(&problem));
                        Update::none()
                    }
                };
            }
            Message::Cancel if self.asking_discard => self.asking_discard = false,
            Message::KeepEditing => self.asking_discard = false,
            Message::Cancel | Message::Close => return self.close(),
            Message::Discard => return Update::close(),
        }
        Update::none()
    }

    pub fn view(&self) -> Element<'_, Message> {
        let mut body = column![
            self.table(),
            Self::section(strings::BULK_CHANGES, self.changes()),
            Self::section(strings::SCRIPT_PROPS_PARAMETERS, self.parameters()),
        ]
        .spacing(style::SPACE_MD);
        if let Some(error) = &self.error {
            body = body.push(ScriptText::warning(error.clone()));
        }
        if let Some(report) = &self.report {
            body = body.push(Self::report(report));
        }
        let page = column![
            container(WindowHeader::new(strings::BULK_HEADER))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            style::scroll_form(container(body).padding(style::SPACE_SM).width(Length::Fill))
                .height(Length::Fill),
            container(
                ButtonRow::new()
                    .push(
                        ButtonKind::Primary
                            .button(strings::BULK_APPLY)
                            .id(APPLY_ID)
                            .on_press_maybe(self.can_apply().then_some(Message::Apply)),
                    )
                    .push(
                        ButtonKind::Secondary
                            .button(strings::SCRIPT_WINDOW_CLOSE)
                            .id(CLOSE_ID)
                            .on_press(Message::Close),
                    ),
            )
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::bar),
        ]
        .height(Length::Fill);
        let (page, cancel) = if self.asking_discard {
            let question = discard_question(DISCARD_POPUP, Message::KeepEditing, Message::Discard);
            (popup::over(page.into(), question), Message::KeepEditing)
        } else {
            (page.into(), Message::Cancel)
        };
        ModalKeys::new("script-bulk")
            .with_tab_traversal()
            .cancel(cancel)
            .wrap(page)
    }

    /// The filter, select all and the scripts with their current choices.
    fn table(&self) -> Element<'_, Message> {
        let listed: Vec<&Row> = self.listed().collect();
        let editable: Vec<&Row> = listed
            .iter()
            .copied()
            .filter(|row| row.editable())
            .collect();
        let all = !editable.is_empty()
            && editable.iter().all(|row| {
                row.identity
                    .as_ref()
                    .is_some_and(|identity| self.selected.contains(identity))
            });
        let toolbar = row![
            style::text_field(strings::BULK_FILTER_HINT, &self.filter)
                .on_input(Message::Filter)
                .width(Length::Fixed(240.0)),
            key_check(all)
                .label(strings::BULK_SELECT_ALL)
                .text_size(style::TEXT_BASE)
                .on_toggle_maybe((!editable.is_empty()).then_some(Message::SelectAll)),
            text(strings::bulk_selected(self.selected.len(), self.rows.len()))
                .size(style::TEXT_BASE)
                .style(crate::theme::secondary_text),
        ]
        .spacing(style::SPACE_SM)
        .align_y(Alignment::Center);

        let mut rows = column![].spacing(style::SPACE_XS);
        for listed in &listed {
            rows = rows.push(self.table_row(listed));
        }
        if listed.is_empty() {
            rows = rows.push(ScriptText::note(strings::BULK_NO_SCRIPTS.to_owned()));
        }
        column![
            toolbar,
            Self::columns([
                strings::BULK_COL_SCRIPT,
                strings::BULK_COL_ASK,
                strings::BULK_COL_RESULT,
                strings::BULK_COL_TRIGGERS,
            ]),
            container(style::scroll_form(rows.width(Length::Fill)))
                .padding(style::SPACE_XS)
                .height(Length::Fixed(TABLE_HEIGHT))
                .style(style::card),
        ]
        .spacing(style::SPACE_SM)
        .into()
    }

    /// The captions above the table's columns.
    fn columns<'a>(titles: [&'static str; 4]) -> Element<'a, Message> {
        let [script, ask, result, triggers] = titles;
        row![
            Self::cell(
                text(script)
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text),
                3,
            ),
            Self::cell(
                text(ask)
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text),
                2,
            ),
            Self::cell(
                text(result)
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text),
                2,
            ),
            Self::cell(
                text(triggers)
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text),
                1,
            ),
        ]
        .spacing(style::SPACE_SM)
        .into()
    }

    fn cell<'a>(content: impl Into<Element<'a, Message>>, portion: u16) -> Element<'a, Message> {
        container(content)
            .width(Length::FillPortion(portion))
            .into()
    }

    fn table_row<'a>(&self, listed: &'a Row) -> Element<'a, Message> {
        let name = listed.name();
        let checked = listed
            .identity
            .as_ref()
            .is_some_and(|identity| self.selected.contains(identity));
        let toggle = listed
            .identity
            .clone()
            .filter(|_| listed.editable())
            .map(|identity| move |on| Message::Select(identity.clone(), on));
        let name_cell = Self::cell(
            key_check(checked)
                .label(name)
                .text_size(style::TEXT_BASE)
                .on_toggle_maybe(toggle),
            3,
        );
        if !listed.editable() {
            return row![
                name_cell,
                Self::cell(ScriptText::note(strings::BULK_UNAVAILABLE.to_owned()), 5),
            ]
            .spacing(style::SPACE_SM)
            .into();
        }
        let caps = &listed.details.caps;
        let specs = caps.entry.triggers.specs();
        let paused = specs.iter().filter(|spec| !spec.enabled).count();
        let triggers = if specs.is_empty() {
            strings::BULK_TRIGGERS_NONE.to_owned()
        } else {
            strings::bulk_triggers(specs.len(), paused)
        };
        let ask = Change::Set(match caps.ask {
            AskMode::Missing => Some(AskSetting::Missing),
            AskMode::Always => Some(AskSetting::Always),
            AskMode::Never => Some(AskSetting::Never),
        });
        let result = Change::Set(Some(match caps.result_window {
            ResultWindow::Auto => ScriptResultWindow::Auto,
            ResultWindow::Never => ScriptResultWindow::Never,
        }));
        row![
            name_cell,
            Self::cell(text(ask.to_string()).size(style::TEXT_BASE), 2),
            Self::cell(text(result.to_string()).size(style::TEXT_BASE), 2),
            Self::cell(text(triggers).size(style::TEXT_BASE), 1),
        ]
        .spacing(style::SPACE_SM)
        .into()
    }

    /// Ask mode, result window and triggers.
    fn changes(&self) -> Element<'_, Message> {
        let ask: &'static [Change<AskSetting>] = &Change::<AskSetting>::OPTIONS;
        let result: &'static [Change<ScriptResultWindow>] = &Change::<ScriptResultWindow>::OPTIONS;
        let triggers: &'static [TriggerAction] = &TriggerAction::OPTIONS;
        KeyValueRows::new()
            .push(
                strings::SCRIPT_PROPS_ASK_ROW,
                key_select(ask, Some(self.ask), Message::Ask).id(ASK_ID),
            )
            .push(
                strings::SCRIPT_PROPS_RESULT_ROW,
                key_select(result, Some(self.result_window), Message::ResultWindow).id(RESULT_ID),
            )
            .push(
                strings::BULK_TRIGGERS_ROW,
                key_select(triggers, Some(self.triggers), Message::Triggers).id(TRIGGERS_ID),
            )
            .into()
    }

    /// The parameters the selected scripts declare.
    fn parameters(&self) -> Element<'_, Message> {
        let mut body = column![ScriptText::note(strings::BULK_PARAMS_NOTE.to_owned())]
            .spacing(style::SPACE_SM);
        if self.shared.is_empty() {
            body = body.push(Self::line(strings::BULK_PARAMS_NONE.to_owned()));
        }
        for param in &self.shared {
            body = body.push(self.parameter(param));
        }
        body.into()
    }

    fn parameter<'a>(&'a self, param: &'a SharedParam) -> Element<'a, Message> {
        let scripts = param
            .declarers
            .iter()
            .map(|declarer| declarer.script.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let declared = tip(
            text(strings::bulk_declared_by(param.declarers.len()))
                .size(style::TEXT_BASE)
                .style(crate::theme::secondary_text),
            tip_element(&scripts),
            Position::Bottom,
        );
        let mut body = column![
            row![
                text(param.name.as_str())
                    .size(style::TEXT_BASE)
                    .font(Font::MONOSPACE),
                text(param.type_label())
                    .size(style::TEXT_BASE)
                    .style(crate::theme::secondary_text),
                declared,
            ]
            .spacing(style::SPACE_SM)
        ]
        .spacing(style::SPACE_XS);
        let edit = self.edits.get(&param.name);
        match param.kind {
            SharedKind::Mismatch(reason) => body = body.push(ScriptText::note(reason.to_owned())),
            SharedKind::Default => body = body.push(self.default_control(param, edit)),
            SharedKind::Secret => body = body.push(self.secret_control(param, edit)),
        }
        container(body)
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::card)
            .into()
    }

    fn default_control<'a>(
        &'a self,
        param: &'a SharedParam,
        edit: Option<&'a ParamEdit>,
    ) -> Element<'a, Message> {
        let mode = edit.map_or(DefaultMode::Leave, |edit| edit.default);
        let mut body = column![].spacing(style::SPACE_XS);
        if let Some(entry) = edit.and_then(|edit| edit.entry.as_ref()) {
            let field = &param.declarers[0].field;
            let name = param.name.clone();
            body = body.push(field::control(
                field,
                entry,
                field::labelled(field.label.as_deref(), &param.name),
                move |edit| Message::Default(name.clone(), edit),
                &mut FocusSlot::none(),
            ));
        }
        let status = match mode {
            DefaultMode::Leave if param.default == Current::Mixed => {
                format!("{} {}", strings::BULK_MIXED, strings::BULK_LEAVE)
            }
            DefaultMode::Leave => strings::BULK_LEAVE.to_owned(),
            DefaultMode::Set => strings::BULK_WILL_SET.to_owned(),
            DefaultMode::Clear => strings::BULK_WILL_CLEAR.to_owned(),
        };
        body.push(ScriptText::note(status))
            .push(
                row![
                    ButtonKind::Secondary
                        .compact(strings::BULK_CLEAR)
                        .on_press_maybe(
                            (!self.applying && mode != DefaultMode::Clear)
                                .then(|| Message::ClearDefault(param.name.clone())),
                        ),
                    ButtonKind::Secondary
                        .compact(strings::BULK_LEAVE)
                        .on_press_maybe(
                            (!self.applying && mode != DefaultMode::Leave)
                                .then(|| Message::LeaveDefault(param.name.clone())),
                        ),
                ]
                .spacing(style::SPACE_SM),
            )
            .into()
    }

    fn secret_control<'a>(
        &'a self,
        param: &'a SharedParam,
        edit: Option<&'a ParamEdit>,
    ) -> Element<'a, Message> {
        if self.secrets_forbidden {
            return ScriptText::warning(strings::SCRIPT_PROPS_SECRETS_FORBIDDEN.to_owned());
        }
        let mode = edit.map_or(&SecretMode::Leave, |edit| &edit.secret);
        let held = match &param.secret {
            Current::Same(Some(name)) => name.to_string(),
            Current::Same(None) | Current::Mixed => String::new(),
        };
        let typed = match mode {
            SecretMode::Set(typed) => typed.clone(),
            SecretMode::Leave | SecretMode::Unbind => held,
        };
        let mixed = param.secret == Current::Mixed && *mode == SecretMode::Leave;
        let placeholder = if mixed {
            strings::BULK_MIXED
        } else {
            strings::BULK_SECRET_NAME
        };
        let mut body = column![].spacing(style::SPACE_XS);
        if !self.secret_names.is_empty() {
            let name = param.name.clone();
            let picked = ScriptSecretName::parse(typed.trim()).ok();
            body = body.push(key_select(
                self.secret_names.as_slice(),
                picked,
                move |secret: ScriptSecretName| {
                    Message::SecretName(name.clone(), secret.to_string())
                },
            ));
        }
        let name = param.name.clone();
        body = body.push(style::text_field(placeholder, &typed).on_input_maybe(
            (!self.applying).then_some(move |text| Message::SecretName(name.clone(), text)),
        ));
        let status = match mode {
            SecretMode::Leave if mixed => {
                format!("{} {}", strings::BULK_MIXED, strings::BULK_LEAVE)
            }
            SecretMode::Leave => strings::BULK_LEAVE.to_owned(),
            SecretMode::Set(_) => strings::BULK_WILL_SET.to_owned(),
            SecretMode::Unbind => strings::BULK_WILL_UNBIND.to_owned(),
        };
        body.push(ScriptText::note(status))
            .push(
                row![
                    ButtonKind::Secondary
                        .compact(strings::BULK_UNBIND)
                        .on_press_maybe(
                            (!self.applying && *mode != SecretMode::Unbind)
                                .then(|| Message::UnbindSecret(param.name.clone())),
                        ),
                    ButtonKind::Secondary
                        .compact(strings::BULK_LEAVE)
                        .on_press_maybe(
                            (!self.applying && *mode != SecretMode::Leave)
                                .then(|| Message::LeaveSecret(param.name.clone())),
                        ),
                ]
                .spacing(style::SPACE_SM),
            )
            .into()
    }

    /// What the last Apply did: how many scripts, and the ones a parameter did not reach.
    fn report<'a>(report: &Report) -> Element<'a, Message> {
        let mut body =
            column![Self::line(strings::bulk_applied(report.applied))].spacing(style::SPACE_XS);
        for (script, name) in &report.skipped {
            body = body.push(ScriptText::note(strings::bulk_skipped(script, name)));
        }
        for (script, name) in &report.stale {
            body = body.push(ScriptText::warning(strings::bulk_stale(script, name)));
        }
        for (script, count) in &report.unread {
            let line = if report.triggers == TriggerAction::Pause {
                strings::bulk_unread_paused(script, *count)
            } else {
                strings::bulk_unread_left(script, *count)
            };
            body = body.push(ScriptText::warning(line));
        }
        body.into()
    }

    fn section<'a>(title: &'a str, body: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
        column![SectionHeader::new(title), body.into()]
            .spacing(style::SPACE_SM)
            .into()
    }

    fn line<'a>(content: String) -> Element<'a, Message> {
        text(content)
            .size(style::TEXT_BASE)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }
}

#[cfg(test)]
mod tests;
