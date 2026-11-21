//! The properties window of one script: where it lives, what it may do and what it asks for,
//! and the user's choices for it (Behaviors).
//!
//! The window shows a snapshot taken when it opened. Nothing secret is in it: a secret
//! parameter has no default, a bound one shows only the secret's name, and the SHA-256 of a
//! script without a manifest is a public fingerprint users copy into the grants file.
//!
//! The choices are edited in a [`SettingsDraft`] and written to the script settings file only
//! by Save; Close and Escape drop an unsaved draft.
//!
//! A secret parameter can be bound to a script secret by name. The names come from the vault
//! while it is unlocked ([`SecretVault`]); a locked vault offers its unlock dialog and is not
//! read. When the bound secret does not list this script, the window offers to add the script
//! to the secret's allowed list: only after the user confirms, only the identity the host
//! derived for this script file, and never touching the value.

use std::fmt;
use std::sync::Arc;

use iced::widget::{column, container, row, text, text_editor};
use iced::{Element, Font, Length, Task};
use transitus_core::model::{
    AskSetting, CredentialRef, ProtocolProfileId, ScopeTarget, ScriptEntry, ScriptResultWindow,
    ScriptSecretName, SessionId, TriggerKind, VaultField,
};
use transitus_script::api::FormFieldType;
use transitus_script::host::{AskMode, ResultWindow, StalePart};

use super::Update;
use super::draft::{DefaultInput, ParamDraft, ParamSource, SettingsDraft, SettingsStore};
use super::param_header::ParamHeader;
use super::schedule::{ScheduleContext, ScheduleEdit, ScheduleView};
#[cfg(test)]
use super::secrets::SecretEntry;
use super::secrets::{EntryListing, SecretListing, SecretStanding, SecretVault};
use crate::automation::GrantError;
use crate::automation::caps::{GrantStatus, ParamSummary};
use crate::automation::panel::{Location, ScriptDetails};
use crate::automation::prompt::Edit;
use crate::automation::prompt::field::{self, FocusSlot};
use crate::dialogs::ModalKeys;
use crate::dialogs::popup::{self, Popup};
use crate::dialogs::session_editor::{Choice, credential_choices};
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;
use crate::widgets::key_value_rows::KeyValueRows;
use crate::widgets::ui::{ButtonKind, ButtonRow, SectionHeader, WindowHeader};

/// The Close button.
pub const CLOSE_ID: &str = "script-properties-close";
/// The Copy SHA-256 button.
pub const COPY_ID: &str = "script-properties-copy";
/// The Save button.
pub const SAVE_ID: &str = "script-properties-save";
/// The Reset button.
pub const RESET_ID: &str = "script-properties-reset";
/// The ask mode selector.
pub const ASK_ID: &str = "script-properties-ask";
/// The result window selector.
pub const RESULT_ID: &str = "script-properties-result";
/// The Remove stale settings button.
pub const REMOVE_STALE_ID: &str = "script-properties-remove-stale";
/// The Unlock vault to choose button.
pub const UNLOCK_ID: &str = "script-properties-unlock";
/// The question before a script is added to a secret's allowed list.
pub const ALLOW_POPUP: &str = "script-properties-allow";

/// A message of a properties window.
#[derive(Clone, Debug)]
pub enum Message {
    /// An action of the SHA-256 text; it is read-only, so edits are dropped.
    Edit(text_editor::Action),
    /// Copy the SHA-256 of a script without a manifest.
    CopySha256,
    Ask(AskChoice),
    ResultWindow(WindowChoice),
    /// An edit of the Schedule section.
    Schedule(ScheduleEdit),
    /// Drop the saved choices the script no longer accepts from the draft.
    RemoveStale,
    /// An edit of the Default value control of a parameter.
    Default(String, Edit),
    /// Use Default of a parameter turned on (`true`: drop the user's default) or off.
    UseDefault(String, bool),
    /// Where a parameter takes its default from.
    Source(String, ParamSource),
    /// The vault entry a parameter reads its default from; `None` for none.
    VaultEntry(String, Option<CredentialRef>),
    /// The field of the vault entry a parameter reads its default from.
    VaultField(String, VaultField),
    /// Edit the defaults of this session or protocol profile, or the script's own for `None`.
    SelectScope(Option<ScopeTarget>),
    /// Drop every default of a session or protocol profile.
    RemoveScope(ScopeTarget),
    /// The script secret name typed for a secret parameter.
    SecretName(String, String),
    /// A script secret picked for a secret parameter.
    PickSecret(String, ScriptSecretName),
    /// Unlock vault to choose.
    Unlock,
    /// The unlock dialog was answered; the vault is read again whatever the answer.
    Unlocked,
    /// Allow this script to use the secret: asks first.
    Allow(ScriptSecretName),
    /// The question's Allow button.
    ConfirmAllow,
    /// The question's Cancel button, or Escape while it is open.
    CancelAllow,
    /// The vault answered a confirmed Allow.
    Allowed(ScriptSecretName, Result<bool, GrantError>),
    Save,
    /// The store answered a Save of this entry.
    Saved(Result<ScriptEntry, String>),
    Reset,
    /// Escape.
    Cancel,
    Close,
}

/// A choice of the "Ask for parameters" row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskChoice {
    Script,
    Set(AskSetting),
}

impl AskChoice {
    const ALL: [Self; 4] = [
        Self::Script,
        Self::Set(AskSetting::Missing),
        Self::Set(AskSetting::Always),
        Self::Set(AskSetting::Never),
    ];

    fn of(setting: Option<AskSetting>) -> Self {
        setting.map_or(Self::Script, Self::Set)
    }

    fn setting(self) -> Option<AskSetting> {
        match self {
            Self::Script => None,
            Self::Set(setting) => Some(setting),
        }
    }
}

impl fmt::Display for AskChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Script => strings::SCRIPT_PROPS_USE_SCRIPT,
            Self::Set(AskSetting::Missing) => strings::SCRIPT_PROPS_CHOOSE_ASK_MISSING,
            Self::Set(AskSetting::Always) => strings::SCRIPT_PROPS_CHOOSE_ASK_ALWAYS,
            Self::Set(AskSetting::Never) => strings::SCRIPT_PROPS_CHOOSE_ASK_NEVER,
        })
    }
}

/// A choice of the "Open result window" row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowChoice {
    Script,
    Set(ScriptResultWindow),
}

impl WindowChoice {
    const ALL: [Self; 3] = [
        Self::Script,
        Self::Set(ScriptResultWindow::Auto),
        Self::Set(ScriptResultWindow::Never),
    ];

    fn of(setting: Option<ScriptResultWindow>) -> Self {
        setting.map_or(Self::Script, Self::Set)
    }

    fn setting(self) -> Option<ScriptResultWindow> {
        match self {
            Self::Script => None,
            Self::Set(setting) => Some(setting),
        }
    }
}

impl fmt::Display for WindowChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Script => strings::SCRIPT_PROPS_USE_SCRIPT,
            Self::Set(ScriptResultWindow::Auto) => strings::SCRIPT_PROPS_CHOOSE_RESULT_AUTO,
            Self::Set(ScriptResultWindow::Never) => strings::SCRIPT_PROPS_CHOOSE_RESULT_NEVER,
        })
    }
}

/// One properties window: the details of one script as they were when it opened, and the
/// user's unsaved choices for it.
pub struct PropertiesWindow {
    script: String,
    details: ScriptDetails,
    /// The SHA-256 as selectable text; empty unless the script has no usable grant.
    sha256: text_editor::Content,
    /// The choices being edited; `None` for a script the settings file cannot name.
    draft: Option<SettingsDraft>,
    /// Where Save writes; without one nothing can be saved.
    store: Option<Arc<dyn SettingsStore>>,
    /// A Save is on its way to the store.
    saving: bool,
    /// Why the last Save failed.
    save_error: Option<String>,
    /// Where the script secret names come from; without one a name can only be typed.
    vault: Option<Arc<dyn SecretVault>>,
    /// The script secrets as last read; `None` until read.
    listing: Option<SecretListing>,
    /// The vault entries a parameter default can read a field from, as last read; `None`
    /// until read.
    entries: Option<EntryListing>,
    /// The unlock dialog was asked for and has not answered.
    unlocking: bool,
    /// The secret the Allow question is open for.
    allowing: Option<ScriptSecretName>,
    /// A confirmed Allow is on its way to the vault.
    granting: bool,
    /// Why the last Allow of this secret failed.
    grant_error: Option<(ScriptSecretName, String)>,
    /// What the Schedule section knows of the app: the policy, the pause and the last runs.
    schedule: ScheduleContext,
    /// The sessions and protocol profiles the Parameters block can set defaults for.
    scope_names: ScopeNames,
}

/// The saved sessions and protocol profiles, named, which a script's defaults can be scoped to.
#[derive(Clone, Debug, Default)]
pub struct ScopeNames {
    sessions: Vec<(SessionId, String)>,
    profiles: Vec<(ProtocolProfileId, String)>,
    /// The lists were read: an id they do not hold is gone. Without them nothing is known.
    known: bool,
}

impl ScopeNames {
    /// The sessions and profiles, listed by name ignoring case.
    pub fn new(
        mut sessions: Vec<(SessionId, String)>,
        mut profiles: Vec<(ProtocolProfileId, String)>,
    ) -> Self {
        sessions.sort_by_cached_key(|(_, name)| name.to_lowercase());
        profiles.sort_by_cached_key(|(_, name)| name.to_lowercase());
        Self {
            sessions,
            profiles,
            known: true,
        }
    }

    /// The words for `target`; `None` when no saved session or profile has the id.
    fn label(&self, target: ScopeTarget) -> Option<String> {
        match target {
            ScopeTarget::Session(id) => self
                .sessions
                .iter()
                .find(|(known, _)| *known == id)
                .map(|(_, name)| strings::script_props_scope_session(name)),
            ScopeTarget::Profile(id) => self
                .profiles
                .iter()
                .find(|(known, _)| *known == id)
                .map(|(_, name)| strings::script_props_scope_profile(name)),
        }
    }

    /// The choices of the scope list: the script's own defaults, then the sessions, then the
    /// protocol profiles.
    fn choices(&self) -> Vec<ScopeChoice> {
        let own = ScopeChoice {
            target: None,
            label: strings::SCRIPT_PROPS_SCOPE_EVERYWHERE.to_owned(),
        };
        let scoped = self
            .sessions
            .iter()
            .map(|(id, _)| ScopeTarget::Session(*id))
            .chain(
                self.profiles
                    .iter()
                    .map(|(id, _)| ScopeTarget::Profile(*id)),
            )
            .filter_map(|target| {
                Some(ScopeChoice {
                    target: Some(target),
                    label: self.label(target)?,
                })
            });
        std::iter::once(own).chain(scoped).collect()
    }
}

/// An entry of the list that picks whose defaults the Parameters block edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeChoice {
    target: Option<ScopeTarget>,
    label: String,
}

impl fmt::Display for ScopeChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// An entry of the list that picks where a parameter's default comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceChoice {
    source: ParamSource,
    label: &'static str,
}

impl SourceChoice {
    fn all() -> Vec<Self> {
        vec![
            Self {
                source: ParamSource::Literal,
                label: strings::SCRIPT_PROPS_SOURCE_LITERAL,
            },
            Self {
                source: ParamSource::Vault,
                label: strings::SCRIPT_PROPS_SOURCE_VAULT,
            },
        ]
    }
}

impl fmt::Display for SourceChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label)
    }
}

/// An entry of the list of vault entry fields a parameter default can read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldChoice {
    field: VaultField,
    label: String,
}

impl FieldChoice {
    /// How `field` is named in the field list.
    pub fn label_of(field: &VaultField) -> String {
        match field {
            VaultField::Username => strings::SCRIPT_PROPS_VAULT_FIELD_USERNAME.to_owned(),
            VaultField::Host => strings::SCRIPT_PROPS_VAULT_FIELD_HOST.to_owned(),
            VaultField::Label => strings::SCRIPT_PROPS_VAULT_FIELD_LABEL.to_owned(),
            VaultField::Tags => strings::SCRIPT_PROPS_VAULT_FIELD_TAGS.to_owned(),
            VaultField::Custom(name) => strings::script_props_vault_custom_field(name),
        }
    }

    fn of(field: VaultField) -> Self {
        let label = Self::label_of(&field);
        Self { field, label }
    }

    /// The fields every entry has, then the entry's `custom` ones, then `picked` when it is
    /// none of them (a custom field the entry no longer has, or an entry not listed).
    fn offered(custom: &[String], picked: Option<&VaultField>) -> Vec<Self> {
        let mut fields: Vec<Self> = [
            VaultField::Username,
            VaultField::Host,
            VaultField::Label,
            VaultField::Tags,
        ]
        .into_iter()
        .chain(custom.iter().cloned().map(VaultField::Custom))
        .map(Self::of)
        .collect();
        if let Some(picked) = picked
            && !fields.iter().any(|choice| &choice.field == picked)
        {
            fields.push(Self::of(picked.clone()));
        }
        fields
    }
}

impl fmt::Display for FieldChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

impl PropertiesWindow {
    /// The window of library script `script`, which has `details`.
    pub fn new(script: String, details: ScriptDetails) -> Self {
        let sha256 = match &details.caps.grant {
            GrantStatus::Ungranted { sha256, .. } => text_editor::Content::with_text(sha256),
            GrantStatus::Manifest | GrantStatus::Granted => text_editor::Content::new(),
        };
        let draft = details.caps.identity.clone().map(|identity| {
            let fields = details
                .caps
                .parameters
                .iter()
                .map(|parameter| parameter.field.clone())
                .collect();
            SettingsDraft::new(identity, details.caps.entry.clone(), fields)
        });
        Self {
            script,
            details,
            sha256,
            draft,
            store: None,
            saving: false,
            save_error: None,
            vault: None,
            listing: None,
            entries: None,
            unlocking: false,
            allowing: None,
            granting: false,
            grant_error: None,
            schedule: ScheduleContext::default(),
            scope_names: ScopeNames::default(),
        }
    }

    /// The same window offering `names` as the sessions and protocol profiles a default can be
    /// scoped to.
    #[must_use]
    pub fn with_scope_names(mut self, names: ScopeNames) -> Self {
        self.scope_names = names;
        self
    }

    /// The same window showing the app's trigger state in its Schedule section.
    #[must_use]
    pub fn with_schedule(mut self, schedule: ScheduleContext) -> Self {
        self.schedule = schedule;
        self
    }

    /// The same window offering the script secrets of `vault` to its secret parameters; they
    /// are read now when the script has one.
    #[must_use]
    pub fn with_secrets(mut self, vault: Option<Arc<dyn SecretVault>>) -> Self {
        self.vault = vault;
        self.read_secrets();
        self.read_entries();
        self
    }

    /// Reads the script secrets again, when a secret parameter can be bound to one.
    fn read_secrets(&mut self) {
        let caps = &self.details.caps;
        let binds = !caps.pending
            && caps.error.is_none()
            && caps
                .parameters
                .iter()
                .any(|parameter| parameter.field.field_type == FormFieldType::Secret);
        self.listing = match (&self.vault, &caps.identity) {
            (Some(vault), Some(identity)) if binds => {
                Some(SecretListing::read(vault.as_ref(), identity))
            }
            _ => None,
        };
    }

    /// Reads the vault entries again, when a parameter that is not a secret can read one of
    /// their fields.
    fn read_entries(&mut self) {
        let caps = &self.details.caps;
        let reads = !caps.pending
            && caps.error.is_none()
            && caps
                .parameters
                .iter()
                .any(|parameter| parameter.field.field_type != FormFieldType::Secret);
        self.entries = match &self.vault {
            Some(vault) if reads => Some(EntryListing::read(vault.as_ref())),
            _ => None,
        };
    }

    /// Whether the admin policy refuses script secrets to every script.
    fn secrets_forbidden(&self) -> bool {
        self.vault.as_ref().is_some_and(|vault| vault.forbidden())
    }

    /// Whether the window offers to add its script to the allowed list of `name`: the vault is
    /// open, the secret exists and does not list the script, and the policy allows secrets.
    fn offers_allow(&self, name: &ScriptSecretName) -> bool {
        !self.secrets_forbidden()
            && !self.granting
            && self.details.caps.identity.is_some()
            && self
                .listing
                .as_ref()
                .and_then(|listing| listing.standing(name))
                == Some(SecretStanding::NotListed)
    }

    /// The same window saving the user's choices to `store`.
    #[must_use]
    pub fn with_store(mut self, store: Option<Arc<dyn SettingsStore>>) -> Self {
        self.store = store;
        self
    }

    /// The library name of the script, which identifies the window.
    pub fn script(&self) -> &str {
        &self.script
    }

    /// Takes the snapshot of `newer`; a draft with unsaved changes for the same script stays.
    pub fn refresh(&mut self, newer: Self) {
        let kept = self.draft.take().filter(|draft| {
            draft.is_dirty()
                && newer
                    .draft
                    .as_ref()
                    .is_some_and(|fresh| fresh.identity() == draft.identity())
        });
        let (saving, unlocking, granting) = (self.saving, self.unlocking, self.granting);
        let (allowing, grant_error) = (self.allowing.take(), self.grant_error.take());
        *self = newer;
        if kept.is_some() {
            self.draft = kept;
        }
        self.saving = saving;
        self.unlocking = unlocking;
        self.granting = granting;
        self.allowing = allowing;
        self.grant_error = grant_error;
    }

    /// Whether the choices can be edited: the script's declarations are known and the settings
    /// file can name it.
    fn editable(&self) -> bool {
        let caps = &self.details.caps;
        !caps.pending && caps.error.is_none() && self.draft.is_some() && !self.saving
    }

    /// Whether the triggers can be edited: the choices can, no policy turns triggers off, and
    /// the script is one that triggers can run (a library or built-in script).
    fn schedule_editable(&self) -> bool {
        self.schedule_takes_triggers() && !self.schedule.forbidden
    }

    /// Whether the script is one that triggers can run, with its choices open to edits.
    fn schedule_takes_triggers(&self) -> bool {
        self.editable()
            && self
                .draft
                .as_ref()
                .is_some_and(|draft| !draft.identity().is_file())
    }

    /// Whether Save would write a change.
    fn can_save(&self) -> bool {
        self.editable()
            && self.store.is_some()
            && self
                .draft
                .as_ref()
                .is_some_and(|draft| draft.is_dirty() && draft.is_valid())
    }

    /// The draft was saved as `entry`: the snapshot shows it as what runs use now.
    fn saved(&mut self, entry: ScriptEntry) {
        let caps = &mut self.details.caps;
        caps.ask = entry.ask.map_or(caps.declared_ask, AskMode::from);
        caps.result_window = entry
            .result_window
            .map_or(caps.declared_result_window, ResultWindow::from);
        caps.stale.retain(|stale| {
            entry
                .parameter(&stale.name)
                .is_some_and(|chosen| match stale.part {
                    StalePart::Parameter => !chosen.is_empty(),
                    StalePart::Default => chosen.default.is_some(),
                    StalePart::Binding => chosen.secret.is_some(),
                    StalePart::Vault => chosen.vault.is_some(),
                })
        });
        caps.entry = entry.clone();
        if let Some(draft) = &mut self.draft {
            draft.saved(entry);
        }
    }

    /// Writes the draft to the store off the UI thread; the answer comes back as
    /// [`Message::Saved`].
    fn save(&mut self) -> Task<Message> {
        if !self.can_save() {
            return Task::none();
        }
        let (Some(draft), Some(store)) = (&self.draft, &self.store) else {
            return Task::none();
        };
        let Some(entry) = draft.to_entry() else {
            return Task::none();
        };
        let (identity, store) = (draft.identity().clone(), store.clone());
        self.saving = true;
        self.save_error = None;
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || store.save(&identity, &entry).map(|()| entry))
                    .await
                    .unwrap_or_else(|err| Err(err.to_string()))
            },
            Message::Saved,
        )
    }

    pub fn title(&self) -> String {
        strings::script_properties_title(&self.details.display_name)
    }

    fn sha256(&self) -> Option<&str> {
        match &self.details.caps.grant {
            GrantStatus::Ungranted { sha256, .. } => Some(sha256),
            GrantStatus::Manifest | GrantStatus::Granted => None,
        }
    }

    pub fn update(&mut self, message: Message) -> Update<Message> {
        match message {
            Message::Edit(action) => {
                if !action.is_edit() {
                    self.sha256.perform(action);
                }
                Update::none()
            }
            Message::CopySha256 => {
                Update::task(self.sha256().map_or_else(iced::Task::none, |sha256| {
                    iced::clipboard::write(sha256.to_owned())
                }))
            }
            Message::Ask(choice) => {
                if self.editable()
                    && !self.details.caps.parameters.is_empty()
                    && let Some(draft) = &mut self.draft
                {
                    draft.set_ask(choice.setting());
                }
                Update::none()
            }
            Message::ResultWindow(choice) => {
                if self.editable()
                    && let Some(draft) = &mut self.draft
                {
                    draft.set_result_window(choice.setting());
                }
                Update::none()
            }
            Message::Schedule(edit) => {
                if self.schedule_editable()
                    && let Some(draft) = &mut self.draft
                {
                    draft.edit_schedule(edit);
                }
                Update::none()
            }
            Message::RemoveStale => {
                if self.editable()
                    && let Some(draft) = &mut self.draft
                {
                    draft.remove_stale(&self.details.caps.stale);
                }
                Update::none()
            }
            Message::Save => Update::task(self.save()),
            Message::Saved(result) => {
                self.saving = false;
                match result {
                    Ok(entry) => {
                        self.saved(entry);
                        Update {
                            settings_saved: true,
                            ..Update::none()
                        }
                    }
                    Err(error) => {
                        self.save_error = Some(error);
                        Update::none()
                    }
                }
            }
            Message::Reset => {
                if !self.saving
                    && let Some(draft) = &mut self.draft
                {
                    draft.reset();
                    self.save_error = None;
                }
                Update::none()
            }
            Message::Default(name, edit) => {
                self.edit_draft(|draft| draft.edit_default(&name, edit));
                Update::none()
            }
            Message::UseDefault(name, on) => {
                self.edit_draft(|draft| {
                    if on {
                        draft.clear_default(&name);
                    } else {
                        draft.start_override(&name);
                    }
                });
                Update::none()
            }
            Message::Source(name, source) => {
                self.edit_draft(|draft| draft.set_source(&name, source));
                Update::none()
            }
            Message::VaultEntry(name, entry) => {
                self.edit_draft(|draft| draft.set_vault_entry(&name, entry));
                Update::none()
            }
            Message::VaultField(name, field) => {
                self.edit_draft(|draft| draft.set_vault_field(&name, field));
                Update::none()
            }
            Message::SelectScope(target) => {
                self.edit_draft(|draft| draft.select_scope(target));
                Update::none()
            }
            Message::RemoveScope(target) => {
                self.edit_draft(|draft| draft.remove_scope(target));
                Update::none()
            }
            Message::SecretName(name, typed) => {
                if !self.secrets_forbidden() {
                    self.edit_draft(|draft| draft.set_secret(&name, typed));
                }
                Update::none()
            }
            Message::PickSecret(name, secret) => {
                if !self.secrets_forbidden() {
                    self.edit_draft(|draft| draft.set_secret(&name, secret.to_string()));
                }
                Update::none()
            }
            Message::Unlock => Update::task(self.unlock()),
            Message::Unlocked => {
                self.unlocking = false;
                self.read_secrets();
                self.read_entries();
                Update::none()
            }
            Message::Allow(name) => {
                if !self.offers_allow(&name) {
                    return Update::none();
                }
                self.allowing = Some(name);
                Update::task(popup::focus(ALLOW_POPUP))
            }
            Message::ConfirmAllow => Update::task(self.allow()),
            Message::CancelAllow => {
                self.allowing = None;
                Update::none()
            }
            Message::Allowed(name, result) => {
                self.granting = false;
                self.grant_error = result.err().map(|err| {
                    let message =
                        strings::script_props_allow_failed(name.as_str(), &err.to_string());
                    (name, message)
                });
                self.read_secrets();
                Update::none()
            }
            // Escape answers the Allow question while it is open, not the window.
            Message::Cancel if self.allowing.is_some() => {
                self.allowing = None;
                Update::none()
            }
            Message::Cancel | Message::Close => Update::close(),
        }
    }

    /// Changes the draft with `change` while it can be edited.
    fn edit_draft(&mut self, change: impl FnOnce(&mut SettingsDraft)) {
        if self.editable()
            && let Some(draft) = &mut self.draft
        {
            change(draft);
        }
    }

    /// Asks for the vault's unlock dialog; the answer comes back as [`Message::Unlocked`].
    fn unlock(&mut self) -> Task<Message> {
        let Some(vault) = &self.vault else {
            return Task::none();
        };
        let locked = self.listing == Some(SecretListing::Locked)
            || matches!(self.entries, Some(EntryListing::Locked));
        if self.unlocking || !locked {
            return Task::none();
        }
        self.unlocking = true;
        Task::perform(vault.unlock(), |_| Message::Unlocked)
    }

    /// Adds this window's script to the allowed list of the secret the question is open for;
    /// the answer comes back as [`Message::Allowed`]. The identity is the one the host derived
    /// for the script file when the window opened.
    fn allow(&mut self) -> Task<Message> {
        let Some(name) = self.allowing.take() else {
            return Task::none();
        };
        if !self.offers_allow(&name) {
            return Task::none();
        }
        let (Some(vault), Some(script)) = (&self.vault, &self.details.caps.identity) else {
            return Task::none();
        };
        let granted = vault.allow(name.clone(), script.clone());
        self.granting = true;
        self.grant_error = None;
        Task::perform(granted, move |result| {
            Message::Allowed(name.clone(), result)
        })
    }

    pub fn view(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let mut body = column![self.overview()].spacing(style::SPACE_MD);
        body = body.push(self.permissions());
        body = body.push(self.behaviors());
        // The parameters are unknown until the manifest reads without error.
        if !caps.pending && caps.error.is_none() {
            body = body.push(self.parameters());
            if self.draft.is_some() {
                body = body.push(self.schedule_section());
            }
        }
        let dirty = self.draft.as_ref().is_some_and(SettingsDraft::is_dirty);
        let page = column![
            container(WindowHeader::new(self.details.display_name.as_str()))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            style::scroll(container(body).padding(style::SPACE_SM).width(Length::Fill))
                .height(Length::Fill),
            container(
                ButtonRow::new()
                    .push(
                        ButtonKind::Primary
                            .button(strings::SCRIPT_PROPS_SAVE)
                            .id(SAVE_ID)
                            .on_press_maybe(self.can_save().then_some(Message::Save)),
                    )
                    .push(
                        ButtonKind::Secondary
                            .button(strings::SCRIPT_PROPS_RESET)
                            .id(RESET_ID)
                            .on_press_maybe((dirty && !self.saving).then_some(Message::Reset)),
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
        let (page, cancel) = match self.allow_question() {
            Some(question) => (popup::over(page.into(), question), Message::CancelAllow),
            None => (page.into(), Message::Cancel),
        };
        ModalKeys::new("script-properties")
            .with_tab_traversal()
            .cancel(cancel)
            .wrap(page)
    }

    /// The question before this script is added to a secret's allowed list; Cancel is the
    /// safe answer and has the focus.
    fn allow_question(&self) -> Option<Popup<'_, Message>> {
        let name = self.allowing.as_ref()?;
        let script = self.details.caps.identity.as_ref()?;
        Some(Popup::confirm(
            ALLOW_POPUP,
            strings::script_props_allow_title(name.as_str()),
            strings::script_props_allow_question(script.as_str(), name.as_str()),
            strings::SCRIPT_PROPS_ALLOW,
            Message::ConfirmAllow,
            Message::CancelAllow,
        ))
    }

    fn overview(&self) -> Element<'_, Message> {
        let location = match self.details.location {
            Location::Library => strings::SCRIPT_PROPS_LIBRARY,
            Location::Builtin => strings::SCRIPTS_BUILTIN_HEADING,
        };
        let path = self.details.path.display().to_string();
        let caps = &self.details.caps;
        let rows = KeyValueRows::new()
            .push_text(
                strings::SCRIPT_PROPS_NAME,
                self.details.display_name.clone(),
            )
            .push_text(strings::SCRIPT_PROPS_LOCATION, location)
            .push_text(strings::SCRIPT_PROPS_PATH, path)
            .push_text(
                strings::SCRIPT_PROPS_LANGUAGE,
                self.details.engine.to_string(),
            );
        let mut body = column![rows].spacing(style::SPACE_SM);
        if !caps.pending && caps.error.is_none() {
            body = body.push(match &caps.description {
                Some(description) => Self::line(description.clone()),
                None => Self::note(strings::SCRIPT_PROPS_NO_DESCRIPTION.to_owned()),
            });
        }
        Self::section(strings::SCRIPT_PROPS_OVERVIEW, body)
    }

    fn permissions(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let mut body = column![].spacing(style::SPACE_XS);
        if caps.pending {
            body = body.push(Self::line(strings::SCRIPTS_CAPS_READING.to_owned()));
        } else if let Some(error) = &caps.error {
            body = body.push(Self::line(strings::scripts_manifest_error(error)));
        } else {
            if caps.permissions.is_empty() {
                body = body.push(Self::line(strings::SCRIPTS_NO_API.to_owned()));
            }
            for permission in &caps.permissions {
                let hint = permission
                    .hint
                    .map_or_else(String::new, |hint| format!("- {hint}"));
                body = body.push(
                    row![
                        text(permission.name.as_str()).size(style::TEXT_BASE),
                        text(hint)
                            .size(style::TEXT_BASE)
                            .style(crate::theme::secondary_text),
                    ]
                    .spacing(style::SPACE_SM),
                );
            }
            for &(allows, count) in &caps.extras {
                body = body.push(Self::line(strings::script_props_extra(allows, count)));
            }
            body = body.push(self.grant());
        }
        Self::section(strings::SCRIPT_PROPS_PERMISSIONS, body)
    }

    /// Where the permissions come from, and for a script without a manifest the SHA-256 a
    /// grant must pin.
    fn grant(&self) -> Element<'_, Message> {
        match &self.details.caps.grant {
            GrantStatus::Manifest => Self::line(strings::SCRIPT_PROPS_OWN_MANIFEST.to_owned()),
            GrantStatus::Granted => Self::line(strings::SCRIPTS_GRANTED.to_owned()),
            GrantStatus::Ungranted { problem, .. } => {
                let mut body = column![].spacing(style::SPACE_XS);
                if let Some(problem) = problem {
                    body = body.push(Self::line(problem.clone()));
                }
                body.push(Self::line(strings::SCRIPT_PROPS_NO_MANIFEST.to_owned()))
                    .push(
                        KeyValueRows::new().push(
                            strings::SCRIPT_PROPS_SHA256,
                            row![
                                container(
                                    text_editor(&self.sha256)
                                        .on_action(Message::Edit)
                                        .style(style::text_editor)
                                        .font(Font::MONOSPACE)
                                        .size(style::TEXT_BASE)
                                        .padding(style::SPACE_XS)
                                        .wrapping(text::Wrapping::WordOrGlyph),
                                )
                                .width(Length::Fill),
                                ButtonKind::Secondary
                                    .compact(strings::SCRIPT_PROPS_COPY)
                                    .id(COPY_ID)
                                    .on_press(Message::CopySha256),
                            ]
                            .spacing(style::SPACE_SM)
                            .align_y(iced::Alignment::Center),
                        ),
                    )
                    .into()
            }
        }
    }

    /// The user's choices for the script against what it declares. While the declarations are
    /// unknown (still reading, or an error) the controls are off and the store is not touched.
    fn behaviors(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let editable = self.editable();
        let mut body = column![].spacing(style::SPACE_SM);
        if caps.pending {
            body = body.push(Self::line(strings::SCRIPTS_CAPS_READING.to_owned()));
        } else if let Some(error) = &caps.error {
            body = body.push(Self::line(strings::scripts_manifest_error(error)));
        } else if self.draft.is_none() {
            body = body.push(Self::line(strings::SCRIPT_PROPS_NO_IDENTITY.to_owned()));
        }
        let known = !caps.pending && caps.error.is_none();
        let has_parameters = !caps.parameters.is_empty();
        let draft = self.draft.as_ref();
        let mut ask_notes = vec![
            strings::script_props_declared(strings::script_props_ask(caps.declared_ask)),
            strings::script_props_in_use(strings::script_props_ask(caps.ask)),
        ];
        if known && !has_parameters {
            ask_notes.push(strings::SCRIPT_PROPS_ASK_NOTHING.to_owned());
        }
        let window_notes = vec![
            strings::script_props_declared(strings::script_props_result_window(
                caps.declared_result_window,
            )),
            strings::script_props_in_use(strings::script_props_result_window(caps.result_window)),
        ];
        body = body.push(
            KeyValueRows::new()
                .push(
                    strings::SCRIPT_PROPS_ASK_ROW,
                    Self::choice(
                        &AskChoice::ALL,
                        AskChoice::of(draft.and_then(SettingsDraft::ask)),
                        editable && has_parameters,
                        Message::Ask,
                        ASK_ID,
                        ask_notes,
                    ),
                )
                .push(
                    strings::SCRIPT_PROPS_RESULT_ROW,
                    Self::choice(
                        &WindowChoice::ALL,
                        WindowChoice::of(draft.and_then(SettingsDraft::result_window)),
                        editable,
                        Message::ResultWindow,
                        RESULT_ID,
                        window_notes,
                    ),
                ),
        );
        if let Some(problem) = &caps.settings_problem {
            body = body.push(Self::warning(strings::script_props_settings_problem(
                problem,
            )));
        }
        if !caps.stale.is_empty() {
            for stale in &caps.stale {
                body = body.push(Self::warning(strings::script_props_stale(
                    &stale.name,
                    &stale.reason,
                )));
            }
            body = body.push(
                ButtonKind::Secondary
                    .compact(strings::SCRIPT_PROPS_REMOVE_STALE)
                    .id(REMOVE_STALE_ID)
                    .on_press_maybe(editable.then_some(Message::RemoveStale)),
            );
        }
        if let Some(error) = &self.save_error {
            body = body.push(Self::warning(strings::script_props_save_failed(error)));
        }
        Self::section(strings::SCRIPT_PROPS_BEHAVIORS, body)
    }

    /// A selector over `options` showing `selected`, with `notes` below it; it offers nothing
    /// to pick unless `enabled`.
    fn choice<'a, T>(
        options: &'static [T],
        selected: T,
        enabled: bool,
        on_select: impl Fn(T) -> Message + 'a,
        id: &'static str,
        notes: Vec<String>,
    ) -> Element<'a, Message>
    where
        T: ToString + PartialEq + Clone + 'a,
    {
        let options: &'static [T] = if enabled { options } else { &[] };
        let mut cell =
            column![key_select(options, Some(selected), on_select).id(id)].spacing(style::SPACE_XS);
        for note in notes {
            cell = cell.push(
                text(note)
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text)
                    .wrapping(text::Wrapping::WordOrGlyph),
            );
        }
        cell.into()
    }

    /// When the script runs by itself, with the last automatic runs and why a trigger may not
    /// work.
    fn schedule_section(&self) -> Element<'_, Message> {
        let Some(draft) = self.draft.as_ref() else {
            return column![].into();
        };
        Self::section(
            strings::SCRIPT_PROPS_SCHEDULE,
            ScheduleView {
                draft: draft.schedule(),
                editable: self.schedule_takes_triggers(),
                context: &self.schedule,
                warnings: self.schedule_warnings(),
            }
            .view(),
        )
    }

    /// Why a trigger switched on in the draft would not run, in words.
    fn schedule_warnings(&self) -> Vec<String> {
        let Some(draft) = self.draft.as_ref() else {
            return Vec::new();
        };
        let kinds = draft.schedule().enabled_kinds();
        if kinds.is_empty() {
            return Vec::new();
        }
        let caps = &self.details.caps;
        let mut warnings = Vec::new();
        if !self.schedule.forbidden && self.schedule.paused {
            warnings.push(strings::SCHEDULE_PAUSED.to_owned());
        }
        for parameter in &caps.parameters {
            if !parameter.required {
                continue;
            }
            if parameter.field.field_type == FormFieldType::Secret {
                if draft
                    .param(&parameter.name)
                    .is_none_or(|param| param.binding().is_none())
                {
                    warnings.push(strings::schedule_param_needs_secret(&parameter.name));
                }
            } else if parameter.default.is_none() {
                warnings.push(strings::schedule_param_needs_default(&parameter.name));
            }
        }
        if caps.needs_vault {
            let locks = kinds.contains(&TriggerKind::OnVaultLock);
            if locks {
                warnings.push(strings::SCHEDULE_LOCK_SKIPS.to_owned());
            }
            if kinds.iter().any(|kind| *kind != TriggerKind::OnVaultLock) {
                warnings.push(strings::SCHEDULE_WAITS_FOR_VAULT.to_owned());
            }
        }
        let secret_parameter = caps
            .parameters
            .iter()
            .any(|parameter| parameter.field.field_type == FormFieldType::Secret);
        if secret_parameter && self.secrets_forbidden() {
            warnings.push(strings::SCHEDULE_SECRETS_OFF.to_owned());
        }
        if self.details.location == Location::Builtin && !self.schedule.builtin_runs {
            warnings.push(strings::SCHEDULE_BUILTIN_OFF.to_owned());
        }
        warnings
    }

    fn parameters(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let mut body = column![].spacing(style::SPACE_SM);
        if caps.parameters.is_empty() {
            body = body.push(Self::line(strings::SCRIPT_PROPS_NO_PARAMETERS.to_owned()));
        } else if let Some(scopes) = self.scope_block() {
            body = body.push(scopes);
        }
        for parameter in &caps.parameters {
            body = body.push(self.parameter(parameter));
        }
        Self::section(strings::SCRIPT_PROPS_PARAMETERS, body)
    }

    /// The list that picks whose defaults the parameters below edit, and the summary of the
    /// sessions and protocol profiles that have some. A saved scope whose session or profile
    /// is gone is listed as missing, so it can be removed.
    fn scope_block(&self) -> Option<Element<'_, Message>> {
        let draft = self.draft.as_ref()?;
        let summary: Vec<(ScopeTarget, usize)> = draft.scoped_defaults().collect();
        let choices = self.scope_names.choices();
        if choices.len() == 1 && summary.is_empty() {
            return None;
        }
        let selected = choices
            .iter()
            .find(|choice| choice.target == draft.selected())
            .cloned();
        // A list with nothing to pick shows the choice and offers no change.
        let options = if self.editable() { choices } else { Vec::new() };
        let picker = key_select(options, selected, |choice: ScopeChoice| {
            Message::SelectScope(choice.target)
        })
        .width(Length::Fixed(320.0));
        let mut block = column![
            row![
                text(strings::SCRIPT_PROPS_SCOPE_ROW).size(style::TEXT_BASE),
                picker
            ]
            .spacing(style::SPACE_SM),
            Self::note(strings::SCRIPT_PROPS_SCOPE_NOTE.to_owned()),
        ]
        .spacing(style::SPACE_XS);
        if !summary.is_empty() {
            block = block.push(Self::note(strings::SCRIPT_PROPS_SCOPED_DEFAULTS.to_owned()));
        }
        for (target, count) in summary {
            block = block.push(self.scope_summary(target, count));
        }
        Some(
            container(block)
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .style(style::card)
                .into(),
        )
    }

    /// One row of the scoped defaults: whose, how many, and Remove.
    fn scope_summary(&self, target: ScopeTarget, count: usize) -> Element<'_, Message> {
        let whose = self.scope_names.label(target).unwrap_or_else(|| {
            match (target, self.scope_names.known) {
                (ScopeTarget::Session(_), true) => {
                    strings::SCRIPT_PROPS_SCOPE_MISSING_SESSION.to_owned()
                }
                (ScopeTarget::Profile(_), true) => {
                    strings::SCRIPT_PROPS_SCOPE_MISSING_PROFILE.to_owned()
                }
                (_, false) => target.to_string(),
            }
        });
        row![
            text(format!(
                "{whose}, {}",
                strings::script_props_scope_count(count)
            ))
            .size(style::TEXT_BASE)
            .width(Length::Fill),
            ButtonKind::Secondary
                .compact(strings::SCRIPT_PROPS_SCOPE_REMOVE)
                .on_press_maybe(self.editable().then_some(Message::RemoveScope(target))),
        ]
        .spacing(style::SPACE_SM)
        .into()
    }

    /// The ask mode runs would use with the draft's choice.
    fn drafted_ask(&self) -> AskMode {
        let caps = &self.details.caps;
        match &self.draft {
            Some(draft) => draft.ask().map_or(caps.declared_ask, AskMode::from),
            None => caps.ask,
        }
    }

    /// The Default value control of a parameter that is not a secret, and its error.
    fn default_control<'a>(
        &'a self,
        parameter: &'a ParamSummary,
        param: &'a ParamDraft,
        input: &'a DefaultInput,
        scoped: bool,
    ) -> Element<'a, Message> {
        let name = parameter.name.clone();
        let label = field::labelled(parameter.label.as_deref(), &parameter.name);
        let on_edit = move |edit| Message::Default(name.clone(), edit);
        let control = field::control(
            input.field(),
            input.entry(),
            label,
            on_edit,
            &mut FocusSlot::none(),
        );
        let mut body = column![
            Self::note(strings::SCRIPT_PROPS_DEFAULT_VALUE.to_owned()),
            control
        ]
        .spacing(style::SPACE_XS);
        if let Some(error) = param.error() {
            body = body.push(Self::warning(error));
        }
        let has_value = param
            .to_override()
            .is_ok_and(|chosen| chosen.default.is_some());
        if !has_value && let Some(note) = self.no_default_note(parameter, scoped) {
            body = body.push(note);
        }
        body.into()
    }

    /// What a run does with a required parameter that has no default of any kind.
    fn no_default_note<'a>(
        &self,
        parameter: &ParamSummary,
        scoped: bool,
    ) -> Option<Element<'a, Message>> {
        (!scoped && parameter.required && parameter.declared_default.is_none()).then(|| {
            Self::note(
                if self.drafted_ask() == AskMode::Never {
                    strings::SCRIPT_PROPS_NO_DEFAULT_REFUSED
                } else {
                    strings::SCRIPT_PROPS_NO_DEFAULT_ASKS
                }
                .to_owned(),
            )
        })
    }

    /// The Use Default check of a parameter: on while the user has no default of their own.
    fn use_default_check<'a>(
        &self,
        parameter: &ParamSummary,
        param: &ParamDraft,
    ) -> Element<'a, Message> {
        let name = parameter.name.clone();
        key_check(!param.is_overriding())
            .label(strings::SCRIPT_PROPS_USE_DEFAULT)
            .on_toggle_maybe(
                self.editable()
                    .then_some(move |on| Message::UseDefault(name.clone(), on)),
            )
            .into()
    }

    /// The default a run starts with while Use Default is on, read-only.
    fn inherited_control<'a>(
        &self,
        parameter: &ParamSummary,
        input: &DefaultInput,
        scoped: bool,
    ) -> Element<'a, Message> {
        let shown = input.inherited_text().filter(|shown| !shown.is_empty());
        let note = shown
            .is_none()
            .then(|| self.no_default_note(parameter, scoped))
            .flatten();
        let mut body = column![Self::line(
            shown.unwrap_or_else(|| strings::SCRIPT_PROPS_NO_DEFAULT.to_owned()),
        )]
        .spacing(style::SPACE_XS);
        if let Some(note) = note {
            body = body.push(note);
        }
        body.into()
    }

    /// The list that picks whether a parameter's default is typed here or read from a vault
    /// entry field.
    fn source_control<'a>(
        &'a self,
        parameter: &'a ParamSummary,
        param: &'a ParamDraft,
    ) -> Element<'a, Message> {
        let choices = SourceChoice::all();
        let selected = choices
            .iter()
            .find(|choice| choice.source == param.source())
            .cloned();
        let options = if self.editable() { choices } else { Vec::new() };
        let name = parameter.name.clone();
        key_select(options, selected, move |choice: SourceChoice| {
            Message::Source(name.clone(), choice.source)
        })
        .width(Length::Fixed(240.0))
        .into()
    }

    /// The vault entry and field a parameter reads its default from: pick lists of the entries
    /// and of their non-secret fields while the vault is open, Unlock while it is locked. Only
    /// names are shown, never a value, and no password field is offered.
    fn vault_control<'a>(
        &'a self,
        parameter: &'a ParamSummary,
        param: &'a ParamDraft,
    ) -> Element<'a, Message> {
        let editable = self.editable();
        let pick = param.vault();
        let mut body = column![].spacing(style::SPACE_XS);
        match &self.entries {
            Some(EntryListing::Locked) => {
                body = body.push(
                    ButtonKind::Secondary
                        .compact(strings::SCRIPT_PROPS_UNLOCK_TO_CHOOSE)
                        .on_press_maybe((!self.unlocking).then_some(Message::Unlock)),
                );
            }
            Some(EntryListing::NoVault) => {
                body = body.push(Self::note(strings::SCRIPT_PROPS_VAULT_NO_VAULT.to_owned()));
            }
            Some(EntryListing::Failed(error)) => {
                body = body.push(Self::warning(strings::script_props_vault_entries_failed(
                    error,
                )));
            }
            Some(EntryListing::Open(_)) | None => {}
        }
        let listing = self.entries.as_ref();
        let names = listing.map(EntryListing::names).unwrap_or_default();
        let entries = credential_choices(&names, pick.entry);
        let entry = entries
            .iter()
            .find(|choice| choice.value == pick.entry)
            .cloned();
        let entries = if editable { entries } else { Vec::new() };
        let name = parameter.name.clone();
        body = body
            .push(Self::note(strings::SCRIPT_PROPS_VAULT_ENTRY.to_owned()))
            .push(key_select(
                entries,
                entry,
                move |choice: Choice<Option<CredentialRef>>| {
                    Message::VaultEntry(name.clone(), choice.value)
                },
            ));
        let custom = pick
            .entry
            .zip(listing)
            .map_or(&[][..], |(entry, listing)| listing.fields_of(entry));
        let fields = FieldChoice::offered(custom, pick.field.as_ref());
        let field = pick
            .field
            .as_ref()
            .and_then(|picked| fields.iter().find(|choice| &choice.field == picked))
            .cloned();
        let fields = if editable { fields } else { Vec::new() };
        let name = parameter.name.clone();
        body = body
            .push(Self::note(strings::SCRIPT_PROPS_VAULT_FIELD.to_owned()))
            .push(key_select(fields, field, move |choice: FieldChoice| {
                Message::VaultField(name.clone(), choice.field)
            }));
        if let Some(error) = param.error() {
            body = body.push(Self::warning(error));
        }
        body.push(Self::note(strings::SCRIPT_PROPS_VAULT_HELP.to_owned()))
            .into()
    }

    /// The Vault secret control of a secret parameter: a pick list of the script secret names
    /// while the vault is open, Unlock while it is locked, and the name typed by hand. Only a
    /// name is ever shown.
    fn secret_control<'a>(
        &'a self,
        parameter: &'a ParamSummary,
        param: &'a ParamDraft,
    ) -> Element<'a, Message> {
        let mut body = column![Self::note(strings::SCRIPT_PROPS_VAULT_SECRET.to_owned())]
            .spacing(style::SPACE_XS);
        let typed = param.secret_text().unwrap_or_default();
        if self.secrets_forbidden() {
            body = body
                .push(Self::warning(
                    strings::SCRIPT_PROPS_SECRETS_FORBIDDEN.to_owned(),
                ))
                .push(style::text_field(strings::SCRIPT_PROPS_SECRET_NAME, typed));
            return body.into();
        }
        let editable = self.editable();
        let binding = param.binding();
        match &self.listing {
            Some(listing @ SecretListing::Open { .. }) => {
                let name = parameter.name.clone();
                let names: &[ScriptSecretName] = if editable { listing.names() } else { &[] };
                body = body.push(key_select(names, binding.clone(), move |secret| {
                    Message::PickSecret(name.clone(), secret)
                }));
            }
            Some(SecretListing::Locked) => {
                body = body.push(
                    ButtonKind::Secondary
                        .compact(strings::SCRIPT_PROPS_UNLOCK_TO_CHOOSE)
                        .id(UNLOCK_ID)
                        .on_press_maybe((!self.unlocking).then_some(Message::Unlock)),
                );
            }
            Some(SecretListing::NoVault) => {
                body = body.push(Self::note(strings::SCRIPT_PROPS_NO_VAULT.to_owned()));
            }
            Some(SecretListing::Failed(error)) => {
                body = body.push(Self::warning(strings::script_props_secrets_failed(error)));
            }
            None => {}
        }
        let name = parameter.name.clone();
        body = body.push(
            style::text_field(strings::SCRIPT_PROPS_SECRET_NAME, typed).on_input_maybe(
                editable.then_some(move |text| Message::SecretName(name.clone(), text)),
            ),
        );
        if let Some(error) = param.error() {
            body = body.push(Self::warning(strings::script_props_secret_name_invalid(
                &error,
            )));
        }
        if let Some(secret) = &binding {
            let standing = self
                .listing
                .as_ref()
                .and_then(|listing| listing.standing(secret));
            match standing {
                Some(SecretStanding::Missing) => {
                    body = body.push(Self::warning(strings::script_props_secret_missing(
                        secret.as_str(),
                    )));
                }
                Some(SecretStanding::NotListed) => {
                    body = body.push(Self::warning(strings::script_props_secret_not_allowed(
                        secret.as_str(),
                    )));
                    if self.offers_allow(secret) {
                        body = body.push(
                            ButtonKind::Secondary
                                .compact(strings::script_props_allow(secret.as_str()))
                                .on_press(Message::Allow(secret.clone())),
                        );
                    }
                }
                Some(SecretStanding::Allowed) | None => {}
            }
            if let Some((failed, error)) = &self.grant_error
                && failed == secret
            {
                body = body.push(Self::warning(error.clone()));
            }
        }
        body.push(Self::note(strings::SCRIPT_PROPS_SECRET_HELP.to_owned()))
            .into()
    }

    fn parameter<'a>(&'a self, parameter: &'a ParamSummary) -> Element<'a, Message> {
        let header = ParamHeader::new(
            &parameter.name,
            parameter.kind,
            parameter.required,
            parameter.label.as_deref(),
        );
        let mut body = column![header.view()].spacing(style::SPACE_XS);
        if let Some(description) = parameter.description.as_deref() {
            body = body.push(Self::line(description.to_owned()));
        }
        let scope = self.draft.as_ref().and_then(SettingsDraft::selected_scope);
        let param = match scope {
            Some(scope) => scope.param(&parameter.name),
            None => self
                .draft
                .as_ref()
                .and_then(|draft| draft.param(&parameter.name)),
        };
        match param {
            Some(param) if parameter.field.field_type == FormFieldType::Secret => {
                body = body.push(self.secret_control(parameter, param));
            }
            Some(param) => {
                if let Some(input) = param.default_input() {
                    body = body.push(self.use_default_check(parameter, param));
                    if param.is_overriding() {
                        if let Some(default) = &parameter.declared_default {
                            body = body
                                .push(Self::note(strings::script_props_declared_default(default)));
                        }
                        body = body.push(self.source_control(parameter, param));
                        body = body.push(match param.source() {
                            ParamSource::Vault => self.vault_control(parameter, param),
                            ParamSource::Literal => {
                                self.default_control(parameter, param, input, scope.is_some())
                            }
                        });
                    } else {
                        body = body.push(self.inherited_control(parameter, input, scope.is_some()));
                    }
                }
            }
            None if scope.is_some() => {
                body = body.push(Self::note(strings::SCRIPT_PROPS_SCOPE_SECRET.to_owned()));
            }
            None => {
                if let Some(default) = &parameter.declared_default {
                    body = body.push(Self::note(strings::script_props_declared_default(default)));
                }
            }
        }
        container(body)
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::card)
            .into()
    }

    /// `body` under the heading `title`.
    fn section<'a>(title: &'a str, body: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
        column![SectionHeader::new(title), body.into()]
            .spacing(style::SPACE_SM)
            .into()
    }

    /// One line of body text; it wraps.
    fn line<'a>(content: String) -> Element<'a, Message> {
        text(content)
            .size(style::TEXT_BASE)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }

    /// A line of secondary text that explains the control above it; it wraps.
    fn note<'a>(content: String) -> Element<'a, Message> {
        text(content)
            .size(style::TEXT_SM)
            .style(crate::theme::secondary_text)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }

    /// A line about something that needs the user's attention; it wraps.
    fn warning<'a>(content: String) -> Element<'a, Message> {
        text(content)
            .size(style::TEXT_BASE)
            .style(text::danger)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::task::{Context, Poll, Waker};

    use iced::futures::StreamExt;
    use iced::keyboard::key::Named;
    use transitus_core::model::{DefaultValue, ParamOverride, ScriptIdentity, VaultRef};
    use transitus_script::api::{EngineId, FormField, FormFieldType};

    use super::*;
    use crate::automation::caps::{CapsDetails, Permission};
    use crate::credential_origin::probe::texts;
    use crate::dialogs::keys::harness::Ui;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    const SHA256: &str = "9f2c0e5b1d7a4c3e8b6f0a2d4c6e8f0a1b3d5f7092a4c6e8f0b2d4f6a8c0e2f4";

    fn caps() -> CapsDetails {
        CapsDetails {
            permissions: Vec::new(),
            extras: Vec::new(),
            parameters: Vec::new(),
            description: None,
            ask: AskMode::Missing,
            result_window: ResultWindow::Never,
            declared_ask: AskMode::Missing,
            declared_result_window: ResultWindow::Never,
            identity: None,
            stale: Vec::new(),
            entry: ScriptEntry::default(),
            settings_problem: None,
            grant: GrantStatus::Manifest,
            error: None,
            pending: false,
            needs_vault: false,
        }
    }

    fn window_of(caps: CapsDetails) -> PropertiesWindow {
        PropertiesWindow::new(
            "backup.lua".to_owned(),
            ScriptDetails {
                display_name: "backup.lua".to_owned(),
                location: Location::Library,
                path: PathBuf::from("scripts").join("backup.lua"),
                engine: EngineId::Lua,
                caps,
            },
        )
    }

    fn parameter(name: &str, kind: &'static str) -> ParamSummary {
        ParamSummary {
            name: name.to_owned(),
            label: None,
            kind,
            required: false,
            default: None,
            declared_default: None,
            description: None,
            field: FormField {
                name: name.to_owned(),
                field_type: FormFieldType::String,
                label: None,
                description: None,
                default: None,
                required: None,
                choices: None,
                min: None,
                max: None,
                pattern: None,
                max_length: None,
                multiline: None,
            },
        }
    }

    fn shown(window: &PropertiesWindow) -> Vec<String> {
        texts(window.view())
    }

    fn has(texts: &[String], expected: &str) -> bool {
        texts.iter().any(|text| text == expected)
    }

    fn sections(window: &PropertiesWindow) -> Vec<String> {
        collect::<Part, _>(window.view())
            .into_iter()
            .filter_map(|part| match part {
                Part::SectionTitle(title) => Some(title),
                _ => None,
            })
            .collect()
    }

    fn clipboard_writes(task: iced::Task<Message>) -> Vec<String> {
        let Some(mut stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let mut context = Context::from_waker(Waker::noop());
        let mut found = Vec::new();
        loop {
            let next = std::pin::pin!(stream.next());
            match std::future::Future::poll(next, &mut context) {
                Poll::Ready(Some(iced_runtime::Action::Clipboard(
                    iced_runtime::clipboard::Action::Write { contents, .. },
                ))) => found.push(contents),
                Poll::Ready(Some(_)) => {}
                Poll::Ready(None) | Poll::Pending => return found,
            }
        }
    }

    #[test]
    fn the_properties_say_whether_the_script_opens_its_result_window() {
        for window in [ResultWindow::Auto, ResultWindow::Never] {
            let texts = shown(&window_of(CapsDetails {
                result_window: window,
                declared_result_window: ResultWindow::Never,
                ..caps()
            }));

            let in_use = strings::script_props_in_use(strings::script_props_result_window(window));
            assert!(has(&texts, &in_use), "{window:?}: {texts:?}");
            assert!(
                has(
                    &texts,
                    &strings::script_props_declared(strings::script_props_result_window(
                        ResultWindow::Never
                    ))
                ),
                "{texts:?}"
            );
        }
    }

    #[test]
    fn the_sections_come_in_order_and_a_script_that_asks_for_a_lot_says_so() {
        let window = window_of(CapsDetails {
            permissions: vec![
                Permission {
                    name: "tabs:any".to_owned(),
                    hint: Some("can act on any tab"),
                },
                Permission {
                    name: "sessions:read".to_owned(),
                    hint: None,
                },
            ],
            extras: vec![(strings::SCRIPTS_ALSO_EXEC, 2)],
            identity: Some(ScriptIdentity::parse("backup.lua").expect("identity")),
            ..caps()
        });

        assert_eq!(
            sections(&window),
            [
                "Overview",
                "Permissions",
                "Behaviors",
                "Parameters",
                "Schedule"
            ]
        );
        let texts = shown(&window);
        for expected in [
            "tabs:any",
            "- can act on any tab",
            "sessions:read",
            "Also runs programs: 2",
            strings::SCRIPT_PROPS_OWN_MANIFEST,
            strings::SCRIPT_PROPS_NO_PARAMETERS,
            "Lua",
        ] {
            assert!(has(&texts, expected), "{expected}: {texts:?}");
        }
        assert!(!has(&texts, strings::SCRIPTS_NO_API));
    }

    #[test]
    fn a_script_without_scopes_says_it_asks_for_no_api_access() {
        let texts = shown(&window_of(caps()));
        assert!(has(&texts, strings::SCRIPTS_NO_API), "{texts:?}");
    }

    #[test]
    fn a_built_in_script_is_shown_without_its_prefix_and_labelled() {
        let mut window = window_of(caps());
        window.details.display_name = "tools/ping.lua".to_owned();
        window.details.location = Location::Builtin;

        let texts = shown(&window);

        assert!(has(&texts, strings::SCRIPTS_BUILTIN_HEADING));
        assert!(has(&texts, "tools/ping.lua"));
        assert!(
            !texts.iter().any(|text| text.contains("builtin:")),
            "{texts:?}"
        );
        assert_eq!(
            window.title(),
            strings::script_properties_title("tools/ping.lua")
        );
    }

    #[test]
    fn the_overview_shows_the_declared_description_in_full() {
        let long = "Rotates and compresses the logs of every session ".repeat(8);
        let texts = shown(&window_of(CapsDetails {
            description: Some(long.clone()),
            ..caps()
        }));

        assert!(has(&texts, &long), "{texts:?}");
        assert!(!has(&texts, strings::SCRIPT_PROPS_NO_DESCRIPTION));
    }

    #[test]
    fn the_overview_says_when_a_read_script_declares_no_description() {
        let texts = shown(&window_of(caps()));

        assert!(
            has(&texts, strings::SCRIPT_PROPS_NO_DESCRIPTION),
            "{texts:?}"
        );
    }

    #[test]
    fn a_pending_or_unreadable_manifest_shows_no_description_line() {
        for caps in [
            CapsDetails {
                pending: true,
                ..caps()
            },
            CapsDetails {
                error: Some("bad".to_owned()),
                ..caps()
            },
        ] {
            let texts = shown(&window_of(caps));

            assert!(
                !has(&texts, strings::SCRIPT_PROPS_NO_DESCRIPTION),
                "{texts:?}"
            );
        }
    }

    #[test]
    fn a_pending_manifest_shows_only_the_reading_note() {
        let window = window_of(CapsDetails {
            pending: true,
            ..caps()
        });

        let texts = shown(&window);

        assert!(has(&texts, strings::SCRIPTS_CAPS_READING));
        assert!(!has(&texts, strings::SCRIPTS_NO_API), "{texts:?}");
        assert!(!has(&texts, strings::SCRIPT_PROPS_OWN_MANIFEST));
        assert_eq!(sections(&window), ["Overview", "Permissions", "Behaviors"]);
    }

    #[test]
    fn a_manifest_error_reaches_the_window_as_the_permissions_text() {
        let window = window_of(CapsDetails {
            error: Some("unknown key `apy`".to_owned()),
            ..caps()
        });

        let texts = shown(&window);

        assert!(
            has(
                &texts,
                &strings::scripts_manifest_error("unknown key `apy`")
            ),
            "{texts:?}"
        );
        assert!(!has(&texts, strings::SCRIPTS_NO_API));
        assert_eq!(sections(&window), ["Overview", "Permissions", "Behaviors"]);
    }

    #[test]
    fn parameters_are_listed_with_their_type_default_and_ask_mode() {
        let window = window_of(CapsDetails {
            ask: AskMode::Always,
            parameters: vec![
                ParamSummary {
                    required: true,
                    description: Some("Where to look".to_owned()),
                    ..parameter("folder", "text")
                },
                ParamSummary {
                    declared_default: Some("safe".to_owned()),
                    label: Some("Mode".to_owned()),
                    ..parameter("mode", "one choice")
                },
                ParamSummary {
                    required: true,
                    ..parameter("token", "secret")
                },
            ],
            ..caps()
        });

        let texts = shown(&window);

        let in_use = strings::script_props_in_use(strings::SCRIPT_PROPS_ASK_ALWAYS);
        for expected in [
            in_use.as_str(),
            "folder",
            "text, required",
            "Where to look",
            "mode",
            "one choice, optional",
            "Mode",
            "Declared default: safe",
            "secret, required",
        ] {
            assert!(has(&texts, expected), "{expected}: {texts:?}");
        }
        assert_eq!(
            texts
                .iter()
                .filter(|text| text.starts_with("Declared default:"))
                .count(),
            1,
            "only the parameter with a default shows one"
        );
        assert!(!has(&texts, strings::SCRIPT_PROPS_NO_PARAMETERS));
        assert!(!has(&texts, strings::SCRIPT_PROPS_ASK_NOTHING));
    }

    // ---- Behaviors and the draft ------------------------------------------------------------

    /// Records every entry saved, and fails each save while `fail` is set.
    #[derive(Default)]
    struct RecordingStore {
        saved: std::sync::Mutex<Vec<(ScriptIdentity, ScriptEntry)>>,
        fail: bool,
    }

    impl SettingsStore for RecordingStore {
        fn save(&self, identity: &ScriptIdentity, entry: &ScriptEntry) -> Result<(), String> {
            if self.fail {
                return Err("the settings file is invalid".to_owned());
            }
            self.saved
                .lock()
                .expect("lock")
                .push((identity.clone(), entry.clone()));
            Ok(())
        }
    }

    impl RecordingStore {
        fn writes(&self) -> usize {
            self.saved.lock().expect("lock").len()
        }
    }

    fn identity() -> ScriptIdentity {
        ScriptIdentity::parse("backup.lua").expect("identity")
    }

    /// A script with one parameter that the settings file names, saving to `store`.
    fn editable(store: &Arc<RecordingStore>) -> PropertiesWindow {
        let store: Arc<dyn SettingsStore> = store.clone();
        window_of(CapsDetails {
            identity: Some(identity()),
            parameters: vec![parameter("folder", "text")],
            ..caps()
        })
        .with_store(Some(store))
    }

    fn entry(window: &PropertiesWindow) -> ScriptEntry {
        window
            .draft
            .as_ref()
            .expect("a draft")
            .to_entry()
            .expect("a valid draft")
    }

    /// Runs `task` to its end on the test's runtime and returns what it published.
    async fn run(task: Task<Message>) -> Vec<Message> {
        let Some(stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        stream
            .filter_map(|action| async move {
                match action {
                    iced_runtime::Action::Output(message) => Some(message),
                    _ => None,
                }
            })
            .collect()
            .await
    }

    #[test]
    fn an_ask_override_marks_the_draft_dirty_and_use_script_setting_clears_it() {
        let store = Arc::new(RecordingStore::default());
        let mut window = editable(&store);
        assert!(!window.can_save(), "Save is off while nothing changed");

        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));
        assert!(window.can_save());
        assert_eq!(entry(&window).ask, Some(AskSetting::Always));

        let _ = window.update(Message::Ask(AskChoice::Script));
        assert!(!window.can_save());
        assert_eq!(entry(&window).ask, None);

        let _ = window.update(Message::ResultWindow(WindowChoice::Set(
            ScriptResultWindow::Auto,
        )));
        assert_eq!(entry(&window).result_window, Some(ScriptResultWindow::Auto));
    }

    #[test]
    fn reset_restores_the_loaded_entry() {
        let store = Arc::new(RecordingStore::default());
        let loaded = ScriptEntry {
            result_window: Some(ScriptResultWindow::Auto),
            ..ScriptEntry::default()
        };
        let store_dyn: Arc<dyn SettingsStore> = store.clone();
        let mut window = window_of(CapsDetails {
            identity: Some(identity()),
            entry: loaded.clone(),
            ..caps()
        })
        .with_store(Some(store_dyn));

        let _ = window.update(Message::ResultWindow(WindowChoice::Script));
        assert!(window.can_save());
        let _ = window.update(Message::Reset);

        assert_eq!(entry(&window), loaded);
        assert!(!window.can_save());
    }

    #[test]
    fn close_and_escape_with_a_dirty_draft_close_without_writing() {
        let store = Arc::new(RecordingStore::default());
        for message in [Message::Close, Message::Cancel] {
            let mut window = editable(&store);
            let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));

            let update = window.update(message);

            assert!(update.closed && !update.settings_saved);
        }
        assert_eq!(store.writes(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn save_writes_the_draft_once_and_shows_it_as_in_use() {
        let store = Arc::new(RecordingStore::default());
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));

        let save = window.update(Message::Save);
        assert!(!save.closed);
        assert!(!window.can_save(), "no second Save while one is on its way");
        assert!(run(window.update(Message::Save).task).await.is_empty());
        let answers = run(save.task).await;

        assert_eq!(store.writes(), 1);
        assert_eq!(
            store.saved.lock().expect("lock")[0],
            (
                identity(),
                ScriptEntry {
                    ask: Some(AskSetting::Always),
                    ..ScriptEntry::default()
                }
            )
        );
        let [Message::Saved(Ok(_))] = &answers[..] else {
            panic!("{answers:?}");
        };
        let saved = window.update(answers.into_iter().next().expect("answer"));
        assert!(saved.settings_saved && !saved.closed);
        assert!(!window.can_save(), "the saved draft is clean");
        assert_eq!(window.details.caps.ask, AskMode::Always);
        assert!(has(
            &shown(&window),
            &strings::script_props_in_use(strings::SCRIPT_PROPS_ASK_ALWAYS)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_save_shows_the_error_and_keeps_the_window_and_the_draft() {
        let store = Arc::new(RecordingStore {
            fail: true,
            ..RecordingStore::default()
        });
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));

        let answers = run(window.update(Message::Save).task).await;
        let mut closed = false;
        for answer in answers {
            closed |= window.update(answer).closed;
        }

        assert!(!closed);
        assert!(window.can_save(), "the draft is still there to save again");
        assert!(has(
            &shown(&window),
            &strings::script_props_save_failed("the settings file is invalid")
        ));
    }

    #[test]
    fn unknown_declarations_or_no_identity_turn_the_controls_off() {
        let store = Arc::new(RecordingStore::default());
        for caps in [
            CapsDetails {
                pending: true,
                identity: Some(identity()),
                ..caps()
            },
            CapsDetails {
                error: Some("bad manifest".to_owned()),
                identity: Some(identity()),
                ..caps()
            },
            CapsDetails {
                parameters: vec![parameter("folder", "text")],
                ..caps()
            },
        ] {
            let store_dyn: Arc<dyn SettingsStore> = store.clone();
            let mut window = window_of(caps).with_store(Some(store_dyn));
            let _ = window.update(Message::ResultWindow(WindowChoice::Set(
                ScriptResultWindow::Auto,
            )));
            let _ = window.update(Message::Save);

            assert!(!window.can_save());
            let mut ui = Ui::new(window.view());
            let focusable: Vec<_> = ui.focusables().into_iter().map(|(id, _)| id).collect();
            for id in [ASK_ID, RESULT_ID, SAVE_ID] {
                assert!(
                    !focusable.contains(&Some(Ui::<Message>::named(id))),
                    "{id} is off: {focusable:?}"
                );
            }
        }
        assert_eq!(store.writes(), 0, "the store is untouched");
        let texts = shown(&window_of(CapsDetails {
            parameters: vec![parameter("folder", "text")],
            ..caps()
        }));
        assert!(has(&texts, strings::SCRIPT_PROPS_NO_IDENTITY), "{texts:?}");
    }

    #[test]
    fn a_script_without_parameters_keeps_the_ask_row_off_with_a_note() {
        let store = Arc::new(RecordingStore::default());
        let store_dyn: Arc<dyn SettingsStore> = store.clone();
        let mut window = window_of(CapsDetails {
            identity: Some(identity()),
            ..caps()
        })
        .with_store(Some(store_dyn));

        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));

        assert!(!window.can_save(), "there is nothing to ask for");
        assert!(has(&shown(&window), strings::SCRIPT_PROPS_ASK_NOTHING));
        let mut ui = Ui::new(window.view());
        let focusable: Vec<_> = ui.focusables().into_iter().map(|(id, _)| id).collect();
        assert!(!focusable.contains(&Some(Ui::<Message>::named(ASK_ID))));
        assert!(focusable.contains(&Some(Ui::<Message>::named(RESULT_ID))));
    }

    #[test]
    fn stale_choices_and_a_bad_settings_file_are_warned_about_and_can_be_removed() {
        use transitus_core::model::DefaultValue;
        use transitus_script::host::StaleOverride;

        let store = Arc::new(RecordingStore::default());
        let mut loaded = ScriptEntry::default();
        loaded.parameter_mut("ghost").default = Some(DefaultValue::Integer(3));
        loaded.parameter_mut("folder").default = Some(DefaultValue::Text("/srv".into()));
        let store_dyn: Arc<dyn SettingsStore> = store.clone();
        let mut window = window_of(CapsDetails {
            identity: Some(identity()),
            parameters: vec![parameter("folder", "text")],
            entry: loaded,
            stale: vec![StaleOverride {
                name: "ghost".to_owned(),
                reason: "the script no longer declares this parameter".to_owned(),
                part: StalePart::Parameter,
                target: None,
            }],
            settings_problem: Some("it is not UTF-8 text".to_owned()),
            ..caps()
        })
        .with_store(Some(store_dyn));

        let texts = shown(&window);
        assert!(has(
            &texts,
            &strings::script_props_stale("ghost", "the script no longer declares this parameter")
        ));
        assert!(has(
            &texts,
            &strings::script_props_settings_problem("it is not UTF-8 text")
        ));
        let pressed = {
            let mut ui = Ui::new(window.view());
            ui.focus(REMOVE_STALE_ID);
            ui.tap(Named::Enter)
        };
        assert!(
            matches!(&pressed[..], [Message::RemoveStale]),
            "{pressed:?}"
        );
        let _ = window.update(Message::RemoveStale);

        let names: Vec<_> = entry(&window)
            .parameters
            .into_iter()
            .map(|param| param.name)
            .collect();
        assert_eq!(names, ["folder"]);
        assert!(window.can_save());
    }

    #[test]
    fn the_ask_and_result_window_lines_are_only_in_behaviors() {
        let window = window_of(CapsDetails {
            parameters: vec![parameter("folder", "text")],
            ..caps()
        });

        let texts = shown(&window);
        let parameters_at = texts
            .iter()
            .position(|text| text == strings::SCRIPT_PROPS_PARAMETERS)
            .expect("the Parameters section");
        let behaviors_at = texts
            .iter()
            .position(|text| text == strings::SCRIPT_PROPS_BEHAVIORS)
            .expect("the Behaviors section");
        let mentions = |text: &String| {
            [
                strings::SCRIPT_PROPS_ASK_MISSING,
                strings::script_props_result_window(ResultWindow::Never),
            ]
            .iter()
            .any(|line| text.contains(line))
        };

        assert!(behaviors_at < parameters_at);
        assert!(!texts[parameters_at..].iter().any(mentions), "{texts:?}");
        assert!(texts[behaviors_at..parameters_at].iter().any(mentions));
        assert!(!texts[..behaviors_at].iter().any(mentions));
    }

    #[test]
    fn tab_reaches_the_selectors_and_enter_on_save_saves() {
        let store = Arc::new(RecordingStore::default());
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));

        let mut ui = Ui::new(window.view());
        let mut reached = Vec::new();
        let focusable = ui.focusables().len();
        for _ in 0..focusable {
            ui.tab();
            reached.extend(ui.focused());
        }
        for id in [ASK_ID, RESULT_ID, SAVE_ID] {
            assert!(
                reached.contains(&Ui::<Message>::named(id)),
                "{id}: {reached:?}"
            );
        }
        ui.focus(SAVE_ID);
        let pressed = ui.tap(Named::Enter);
        assert!(matches!(&pressed[..], [Message::Save]), "{pressed:?}");
    }

    #[test]
    fn a_new_snapshot_keeps_an_unsaved_draft() {
        let store = Arc::new(RecordingStore::default());
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));

        window.refresh(editable(&store));

        assert_eq!(entry(&window).ask, Some(AskSetting::Never));
    }

    #[test]
    fn an_ungranted_script_shows_its_hash_and_copy_puts_exactly_the_hash_on_the_clipboard() {
        let mut window = window_of(CapsDetails {
            grant: GrantStatus::Ungranted {
                problem: Some(strings::SCRIPTS_GRANT_VOID.to_owned()),
                sha256: SHA256.to_owned(),
            },
            ..caps()
        });

        let texts = shown(&window);
        assert!(has(&texts, strings::SCRIPTS_GRANT_VOID));
        assert!(has(&texts, strings::SCRIPT_PROPS_NO_MANIFEST));
        assert_eq!(window.sha256.text().trim_end(), SHA256);

        let copy = window.update(Message::CopySha256);
        assert!(!copy.closed);
        assert_eq!(clipboard_writes(copy.task), [SHA256]);

        let edit = text_editor::Action::Edit(text_editor::Edit::Insert('x'));
        assert!(!window.update(Message::Edit(edit)).closed);
        assert_eq!(
            window.sha256.text().trim_end(),
            SHA256,
            "the hash is read-only"
        );
    }

    #[test]
    fn a_script_with_a_manifest_or_a_grant_has_no_hash_to_copy() {
        for grant in [GrantStatus::Manifest, GrantStatus::Granted] {
            let mut window = window_of(CapsDetails { grant, ..caps() });
            assert_eq!(window.sha256(), None);
            assert!(clipboard_writes(window.update(Message::CopySha256).task).is_empty());
            assert!(window.sha256.text().trim().is_empty());
        }
    }

    #[test]
    fn close_and_escape_close_the_window() {
        let mut window = window_of(caps());
        assert!(window.update(Message::Close).closed);
        assert!(window.update(Message::Cancel).closed);

        let mut ui = Ui::new(window.view());
        assert!(matches!(&ui.tap(Named::Escape)[..], [Message::Cancel]));
        ui.focus(CLOSE_ID);
        assert!(matches!(&ui.tap(Named::Enter)[..], [Message::Close]));
    }

    // ---- Parameter defaults and vault secrets ----------------------------------------------

    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use iced::futures::FutureExt;
    use iced::futures::future::BoxFuture;
    use transitus_script::api::{FormChoice, FormValue};

    use crate::session_lock::VaultState;

    fn declared(name: &str, field_type: FormFieldType) -> FormField {
        FormField {
            field_type,
            ..parameter(name, "text").field
        }
    }

    /// The summary the window lists for the declaration `field`.
    fn typed(field: FormField) -> ParamSummary {
        let shown = field.default.as_ref().map(FormValue::to_arg);
        ParamSummary {
            name: field.name.clone(),
            label: None,
            kind: strings::script_props_kind(field.field_type),
            required: field.required == Some(true),
            default: shown.clone(),
            declared_default: shown,
            description: None,
            field,
        }
    }

    fn secret(text: &str) -> ScriptSecretName {
        ScriptSecretName::parse(text).expect("name")
    }

    /// A window over a script that declares `fields`, with the saved `entry`, saving to `store`.
    fn declaring(
        store: &Arc<RecordingStore>,
        fields: Vec<FormField>,
        entry: ScriptEntry,
    ) -> PropertiesWindow {
        let store: Arc<dyn SettingsStore> = store.clone();
        window_of(CapsDetails {
            identity: Some(identity()),
            parameters: fields.into_iter().map(typed).collect(),
            entry,
            ..caps()
        })
        .with_store(Some(store))
    }

    /// A vault that records what the window asks of it. Its one secret value is never handed
    /// out: the trait has no way to.
    struct FakeVault {
        state: Mutex<VaultState>,
        allowed: Mutex<BTreeMap<ScriptSecretName, Vec<ScriptIdentity>>>,
        forbidden: AtomicBool,
        name_reads: AtomicUsize,
        unlocks: AtomicUsize,
        grants: Mutex<Vec<(ScriptSecretName, ScriptIdentity)>>,
        /// What the next grant answers instead of adding.
        refuse: Mutex<Option<GrantError>>,
    }

    impl FakeVault {
        /// A vault in `state` holding each secret with the scripts it allows.
        fn new(state: VaultState, secrets: &[(&str, &[&str])]) -> Arc<Self> {
            let allowed = secrets
                .iter()
                .map(|(name, scripts)| {
                    let scripts = scripts
                        .iter()
                        .map(|script| ScriptIdentity::parse(script).expect("identity"))
                        .collect();
                    (secret(name), scripts)
                })
                .collect();
            Arc::new(Self {
                state: Mutex::new(state),
                allowed: Mutex::new(allowed),
                forbidden: AtomicBool::new(false),
                name_reads: AtomicUsize::new(0),
                unlocks: AtomicUsize::new(0),
                grants: Mutex::new(Vec::new()),
                refuse: Mutex::new(None),
            })
        }

        fn grants(&self) -> Vec<(ScriptSecretName, ScriptIdentity)> {
            self.grants.lock().expect("lock").clone()
        }

        fn allowed_of(&self, name: &str) -> Vec<ScriptIdentity> {
            self.allowed.lock().expect("lock")[&secret(name)].clone()
        }
    }

    impl SecretVault for FakeVault {
        fn state(&self) -> VaultState {
            *self.state.lock().expect("lock")
        }

        fn secrets(&self) -> Result<Vec<SecretEntry>, String> {
            self.name_reads.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                self.state(),
                VaultState::Unlocked,
                "secrets of a locked vault"
            );
            Ok(self
                .allowed
                .lock()
                .expect("lock")
                .iter()
                .map(|(name, allowed)| (name.clone(), Ok(allowed.clone())))
                .collect())
        }

        fn forbidden(&self) -> bool {
            self.forbidden.load(Ordering::SeqCst)
        }

        fn unlock(&self) -> BoxFuture<'static, bool> {
            self.unlocks.fetch_add(1, Ordering::SeqCst);
            *self.state.lock().expect("lock") = VaultState::Unlocked;
            std::future::ready(true).boxed()
        }

        fn allow(
            &self,
            name: ScriptSecretName,
            script: ScriptIdentity,
        ) -> BoxFuture<'static, Result<bool, GrantError>> {
            if let Some(refused) = self.refuse.lock().expect("lock").take() {
                return std::future::ready(Err(refused)).boxed();
            }
            self.grants
                .lock()
                .expect("lock")
                .push((name.clone(), script.clone()));
            if let Some(list) = self.allowed.lock().expect("lock").get_mut(&name) {
                list.push(script);
            }
            std::future::ready(Ok(true)).boxed()
        }
    }

    /// A window whose secret parameter `token` is bound to `netbox`, reading `vault`.
    fn bound_window(store: &Arc<RecordingStore>, vault: &Arc<FakeVault>) -> PropertiesWindow {
        let mut entry = ScriptEntry::default();
        entry.parameter_mut("token").secret = Some(secret("netbox"));
        let vault: Arc<dyn SecretVault> = vault.clone();
        declaring(store, vec![declared("token", FormFieldType::Secret)], entry)
            .with_secrets(Some(vault))
    }

    /// Feeds every message `task` publishes back to `window`.
    async fn settle(window: &mut PropertiesWindow, task: Task<Message>) {
        for answer in run(task).await {
            let next = window.update(answer).task;
            assert!(run(next).await.is_empty());
        }
    }

    #[test]
    fn a_whole_number_default_outside_its_range_is_shown_and_blocks_save() {
        let store = Arc::new(RecordingStore::default());
        let count = FormField {
            min: Some(1.0),
            max: Some(9.0),
            ..declared("count", FormFieldType::Integer)
        };
        let mut window = declaring(&store, vec![count], ScriptEntry::default());
        let _ = window.update(Message::UseDefault("count".into(), false));
        assert!(has(&shown(&window), strings::SCRIPT_PROPS_DEFAULT_VALUE));

        let _ = window.update(Message::Default("count".into(), Edit::Text("12".into())));

        let error = window
            .draft
            .as_ref()
            .and_then(|draft| draft.param("count"))
            .and_then(ParamDraft::error)
            .expect("12 is out of range");
        assert!(has(&shown(&window), &error), "{error}");
        assert!(!window.can_save());
        let _ = window.update(Message::Save);
        assert!(!window.saving, "an invalid value is never written");
        assert_eq!(store.writes(), 0);

        let _ = window.update(Message::Default("count".into(), Edit::Text("7".into())));
        assert!(window.can_save());
        assert_eq!(
            entry(&window)
                .parameter("count")
                .and_then(|param| param.default.clone()),
            Some(DefaultValue::Integer(7))
        );
    }

    #[test]
    fn a_choice_default_offers_only_the_declared_choices() {
        let store = Arc::new(RecordingStore::default());
        let mode = FormField {
            choices: Some(
                ["fast", "safe"]
                    .map(|value| FormChoice {
                        value: value.to_owned(),
                        label: None,
                    })
                    .to_vec(),
            ),
            ..declared("mode", FormFieldType::Choice)
        };
        let mut window = declaring(&store, vec![mode], ScriptEntry::default());
        let _ = window.update(Message::UseDefault("mode".into(), false));

        let mut ui = Ui::new(window.view());
        let mut picks = Vec::new();
        for _ in 0..12 {
            ui.tab();
            for message in ui.tap(Named::Enter) {
                if let Message::Default(_, Edit::Pick(value)) = message {
                    picks.push(value);
                }
            }
        }
        drop(ui);
        picks.sort();
        picks.dedup();
        assert_eq!(picks, ["fast", "safe"]);

        let _ = window.update(Message::Default(
            "mode".into(),
            Edit::Pick("reckless".into()),
        ));
        assert!(!window.can_save(), "a value the script does not declare");
    }

    #[test]
    fn checking_use_default_drops_the_users_default_back_to_the_declared_one() {
        let store = Arc::new(RecordingStore::default());
        let count = FormField {
            default: Some(FormValue::Integer(3)),
            ..declared("count", FormFieldType::Integer)
        };
        let mut saved = ScriptEntry::default();
        saved.parameter_mut("count").default = Some(DefaultValue::Integer(5));
        let mut window = declaring(&store, vec![count], saved);
        assert!(has(&shown(&window), "Declared default: 3"));
        assert!(has(&shown(&window), strings::SCRIPT_PROPS_USE_DEFAULT));

        let _ = window.update(Message::UseDefault("count".into(), true));

        assert_eq!(entry(&window), ScriptEntry::default());
        assert!(window.can_save());
        let texts = shown(&window);
        assert!(
            has(&texts, "3"),
            "the declared default, read-only: {texts:?}"
        );
        assert!(!has(&texts, strings::SCRIPT_PROPS_DEFAULT_VALUE));
    }

    #[test]
    fn checking_use_default_drops_a_vault_binding_too() {
        let store = Arc::new(RecordingStore::default());
        let mut saved = ScriptEntry::default();
        saved.parameter_mut("folder").vault = Some(VaultRef {
            entry: CredentialRef::random(),
            field: VaultField::Host,
        });
        let mut window = declaring(
            &store,
            vec![declared("folder", FormFieldType::String)],
            saved,
        );
        assert!(has(&shown(&window), strings::SCRIPT_PROPS_VAULT_ENTRY));

        let _ = window.update(Message::UseDefault("folder".into(), true));

        assert_eq!(entry(&window), ScriptEntry::default());
        let texts = shown(&window);
        assert!(has(&texts, strings::SCRIPT_PROPS_NO_DEFAULT), "{texts:?}");
        assert!(!has(&texts, strings::SCRIPT_PROPS_VAULT_ENTRY));
    }

    #[test]
    fn unchecking_use_default_shows_the_editable_control_seeded_with_the_default() {
        let store = Arc::new(RecordingStore::default());
        let count = FormField {
            default: Some(FormValue::Integer(3)),
            ..declared("count", FormFieldType::Integer)
        };
        let mut window = declaring(&store, vec![count], ScriptEntry::default());
        let before = shown(&window);
        assert!(
            !has(&before, strings::SCRIPT_PROPS_DEFAULT_VALUE),
            "read-only while checked"
        );

        let _ = window.update(Message::UseDefault("count".into(), false));

        let after = shown(&window);
        assert!(
            has(&after, strings::SCRIPT_PROPS_DEFAULT_VALUE),
            "{after:?}"
        );
        assert_eq!(entry(&window), ScriptEntry::default(), "nothing typed yet");
        let _ = window.update(Message::Default("count".into(), Edit::Text("8".into())));
        assert_eq!(
            entry(&window)
                .parameter("count")
                .and_then(|param| param.default.clone()),
            Some(DefaultValue::Integer(8))
        );
    }

    #[test]
    fn a_parameter_without_a_default_still_has_the_check_and_says_so_while_it_is_on() {
        let store = Arc::new(RecordingStore::default());
        let window = declaring(
            &store,
            vec![declared("folder", FormFieldType::String)],
            ScriptEntry::default(),
        );

        let texts = shown(&window);

        assert!(has(&texts, strings::SCRIPT_PROPS_USE_DEFAULT));
        assert!(has(&texts, strings::SCRIPT_PROPS_NO_DEFAULT));
    }

    #[test]
    fn use_default_is_per_scope_and_reset_brings_back_the_saved_state() {
        let store = Arc::new(RecordingStore::default());
        let (names, session, _) = scoped_names();
        let mut window = editable(&store).with_scope_names(names);
        let _ = window.update(Message::SelectScope(Some(session)));

        let _ = window.update(Message::UseDefault("folder".into(), false));
        let _ = window.update(Message::Default("folder".into(), Edit::Text("/srv".into())));
        assert!(entry(&window).scope(session).is_some());

        let _ = window.update(Message::UseDefault("folder".into(), true));
        assert_eq!(entry(&window).scope(session), None);

        let _ = window.update(Message::UseDefault("folder".into(), false));
        let _ = window.update(Message::Reset);
        let texts = shown(&window);
        assert!(
            !has(&texts, strings::SCRIPT_PROPS_DEFAULT_VALUE),
            "{texts:?}"
        );
    }

    #[test]
    fn a_required_parameter_without_a_default_says_a_run_asks() {
        let store = Arc::new(RecordingStore::default());
        let folder = FormField {
            required: Some(true),
            ..declared("folder", FormFieldType::String)
        };
        let mut window = declaring(&store, vec![folder], ScriptEntry::default());
        assert!(has(&shown(&window), strings::SCRIPT_PROPS_NO_DEFAULT_ASKS));

        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));
        assert!(has(
            &shown(&window),
            strings::SCRIPT_PROPS_NO_DEFAULT_REFUSED
        ));

        let _ = window.update(Message::Default("folder".into(), Edit::Text("/srv".into())));
        let texts = shown(&window);
        assert!(!has(&texts, strings::SCRIPT_PROPS_NO_DEFAULT_REFUSED));
        assert!(!has(&texts, strings::SCRIPT_PROPS_NO_DEFAULT_ASKS));
    }

    #[test]
    fn a_secret_parameter_has_a_vault_secret_control_and_no_default() {
        let store = Arc::new(RecordingStore::default());
        let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["backup.lua"])]);
        let mut window = bound_window(&store, &vault);

        let texts = shown(&window);
        assert!(has(&texts, strings::SCRIPT_PROPS_VAULT_SECRET), "{texts:?}");
        assert!(has(&texts, strings::SCRIPT_PROPS_SECRET_HELP));
        assert!(!has(&texts, strings::SCRIPT_PROPS_DEFAULT_VALUE));
        assert!(!has(&texts, strings::SCRIPT_PROPS_USE_DEFAULT));
        let _ = window.update(Message::Default("token".into(), Edit::Text("typed".into())));
        assert_eq!(
            entry(&window)
                .parameter("token")
                .and_then(|param| param.default.clone()),
            None,
            "a secret takes no default"
        );
    }

    #[test]
    fn picking_or_typing_a_secret_name_binds_it_and_a_bad_name_blocks_save() {
        let store = Arc::new(RecordingStore::default());
        let vault = FakeVault::new(
            VaultState::Unlocked,
            &[("netbox", &["backup.lua"]), ("ldap", &["backup.lua"])],
        );
        let mut window = bound_window(&store, &vault);
        let bound = |window: &PropertiesWindow| {
            entry(window)
                .parameter("token")
                .and_then(|param| param.secret.clone())
        };

        let _ = window.update(Message::PickSecret("token".into(), secret("ldap")));
        assert_eq!(bound(&window), Some(secret("ldap")));

        let _ = window.update(Message::SecretName("token".into(), "Not A Name".into()));
        assert!(!window.can_save());
        assert!(
            shown(&window)
                .iter()
                .any(|text| text.starts_with("Not a script secret name")),
        );

        let _ = window.update(Message::SecretName("token".into(), "netbox".into()));
        assert_eq!(bound(&window), Some(secret("netbox")));
        assert!(!window.can_save(), "back to the saved binding");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_locked_vault_offers_unlock_and_is_not_asked_for_names() {
        let store = Arc::new(RecordingStore::default());
        let vault = FakeVault::new(VaultState::Locked, &[("netbox", &["other.lua"])]);
        let mut window = bound_window(&store, &vault);

        let texts = shown(&window);
        assert!(
            has(&texts, strings::SCRIPT_PROPS_UNLOCK_TO_CHOOSE),
            "{texts:?}"
        );
        assert!(!has(&texts, &strings::script_props_allow("netbox")));
        assert_eq!(vault.name_reads.load(Ordering::SeqCst), 0);
        let _ = window.update(Message::SecretName("token".into(), "ldap".into()));
        assert_eq!(
            entry(&window)
                .parameter("token")
                .and_then(|param| param.secret.clone()),
            Some(secret("ldap")),
            "the name can still be typed"
        );
        let pressed = {
            let mut ui = Ui::new(window.view());
            ui.focus(UNLOCK_ID);
            ui.tap(Named::Enter)
        };
        assert!(matches!(&pressed[..], [Message::Unlock]), "{pressed:?}");

        let unlock = window.update(Message::Unlock).task;
        settle(&mut window, unlock).await;

        assert_eq!(vault.unlocks.load(Ordering::SeqCst), 1);
        assert_eq!(vault.name_reads.load(Ordering::SeqCst), 1);
        assert!(!has(
            &shown(&window),
            strings::SCRIPT_PROPS_UNLOCK_TO_CHOOSE
        ));
        assert!(vault.grants().is_empty());
    }

    #[test]
    fn a_binding_the_secret_does_not_allow_warns_and_offers_allow() {
        let store = Arc::new(RecordingStore::default());
        let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["other.lua"])]);
        let window = bound_window(&store, &vault);

        let texts = shown(&window);
        assert!(has(
            &texts,
            &strings::script_props_secret_not_allowed("netbox")
        ));
        assert!(
            has(&texts, &strings::script_props_allow("netbox")),
            "{texts:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn allow_changes_nothing_until_confirmed_and_then_adds_only_this_script() {
        let store = Arc::new(RecordingStore::default());
        let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["other.lua"])]);
        let mut window = bound_window(&store, &vault);

        let stray = window.update(Message::ConfirmAllow).task;
        assert!(run(stray).await.is_empty(), "no question is open");

        let _ = window.update(Message::Allow(secret("netbox")));
        let question = strings::script_props_allow_question("backup.lua", "netbox");
        assert!(has(&shown(&window), &question));
        let _ = window.update(Message::CancelAllow);
        assert!(!has(&shown(&window), &question));

        let _ = window.update(Message::Allow(secret("netbox")));
        let escaped = {
            let mut ui = Ui::new(window.view());
            ui.tap(Named::Escape)
        };
        assert!(
            !escaped.is_empty()
                && escaped
                    .iter()
                    .all(|message| matches!(message, Message::CancelAllow)),
            "{escaped:?}"
        );
        let escape = window.update(Message::Cancel);
        assert!(
            !escape.closed,
            "Escape answers the question, not the window"
        );
        assert!(vault.grants().is_empty());
        assert_eq!(
            vault.allowed_of("netbox"),
            [ScriptIdentity::parse("other.lua").expect("id")]
        );

        let _ = window.update(Message::Allow(secret("netbox")));
        let confirmed = window.update(Message::ConfirmAllow).task;
        settle(&mut window, confirmed).await;

        assert_eq!(vault.grants(), [(secret("netbox"), identity())]);
        let texts = shown(&window);
        assert!(!has(
            &texts,
            &strings::script_props_secret_not_allowed("netbox")
        ));
        assert!(!has(&texts, &strings::script_props_allow("netbox")));
        assert_eq!(store.writes(), 0, "the settings file is not touched");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_allow_shows_why_inline() {
        let store = Arc::new(RecordingStore::default());
        let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["other.lua"])]);
        *vault.refuse.lock().expect("lock") = Some(GrantError::ListFull);
        let mut window = bound_window(&store, &vault);

        let _ = window.update(Message::Allow(secret("netbox")));
        let confirmed = window.update(Message::ConfirmAllow).task;
        settle(&mut window, confirmed).await;

        let expected =
            strings::script_props_allow_failed("netbox", &GrantError::ListFull.to_string());
        assert!(has(&shown(&window), &expected));
    }

    #[test]
    fn allow_is_not_offered_when_locked_forbidden_listed_or_missing() {
        let store = Arc::new(RecordingStore::default());
        let listed = FakeVault::new(VaultState::Unlocked, &[("netbox", &["backup.lua"])]);
        let missing = FakeVault::new(VaultState::Unlocked, &[("ldap", &["other.lua"])]);
        let locked = FakeVault::new(VaultState::Locked, &[("netbox", &["other.lua"])]);
        let forbidden = FakeVault::new(VaultState::Unlocked, &[("netbox", &["other.lua"])]);
        forbidden.forbidden.store(true, Ordering::SeqCst);

        for vault in [&listed, &missing, &locked, &forbidden] {
            let mut window = bound_window(&store, vault);
            assert!(!has(
                &shown(&window),
                &strings::script_props_allow("netbox")
            ));
            let _ = window.update(Message::Allow(secret("netbox")));
            assert!(window.allowing.is_none(), "no question to confirm");
            assert!(vault.grants().is_empty());
        }
        assert!(has(
            &shown(&bound_window(&store, &missing)),
            &strings::script_props_secret_missing("netbox")
        ));
    }

    #[test]
    fn the_policy_turns_the_secret_control_off_with_the_reason() {
        let store = Arc::new(RecordingStore::default());
        let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["backup.lua"])]);
        vault.forbidden.store(true, Ordering::SeqCst);
        let mut window = bound_window(&store, &vault);

        assert!(has(
            &shown(&window),
            strings::SCRIPT_PROPS_SECRETS_FORBIDDEN
        ));
        let _ = window.update(Message::SecretName("token".into(), "ldap".into()));
        let _ = window.update(Message::PickSecret("token".into(), secret("ldap")));
        assert!(!window.can_save(), "the binding cannot be changed");
        let unnamed = |window: &PropertiesWindow| {
            let mut ui = Ui::new(window.view());
            ui.focusables()
                .into_iter()
                .filter(|(id, _)| id.is_none())
                .count()
        };
        let allowed = FakeVault::new(VaultState::Unlocked, &[("netbox", &["backup.lua"])]);
        assert_eq!(
            unnamed(&bound_window(&store, &allowed)),
            unnamed(&window) + 1,
            "the pick list is gone"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_saved_default_reopens_from_the_settings_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = transitus_core::model::ScriptSettings::in_config_dir(dir.path());
        let modes = FormField {
            choices: Some(
                ["a", "b", "c"]
                    .map(|value| FormChoice {
                        value: value.to_owned(),
                        label: None,
                    })
                    .to_vec(),
            ),
            ..declared("modes", FormFieldType::Multichoice)
        };
        let open = |entry: ScriptEntry| {
            let store: Arc<dyn SettingsStore> = Arc::new(settings.clone());
            window_of(CapsDetails {
                identity: Some(identity()),
                parameters: vec![typed(modes.clone())],
                entry,
                ..caps()
            })
            .with_store(Some(store))
        };
        let mut window = open(ScriptEntry::default());
        let _ = window.update(Message::Default("modes".into(), Edit::Toggle(1, true)));
        let _ = window.update(Message::Default("modes".into(), Edit::Toggle(2, true)));

        let save = window.update(Message::Save).task;
        settle(&mut window, save).await;

        let loaded = settings.load().for_script(&identity());
        assert_eq!(
            loaded
                .parameter("modes")
                .and_then(|param| param.default.clone()),
            Some(DefaultValue::List(vec!["b".into(), "c".into()]))
        );
        let reopened = open(loaded);
        let input = reopened
            .draft
            .as_ref()
            .and_then(|draft| draft.param("modes"))
            .and_then(ParamDraft::default_input)
            .expect("a control");
        assert_eq!(
            input.standing(),
            crate::automation::prompt::Standing::Ready(Some(FormValue::List(vec![
                "b".into(),
                "c".into()
            ])))
        );
        assert!(!reopened.can_save(), "nothing changed since the save");
    }

    // ---- Schedule ----------------------------------------------------------------------------

    use crate::automation::script_windows::schedule::{
        FixedKind, LastRun, ScheduleContext, ScheduleEdit,
    };
    use crate::automation::triggers::state::Outcome;
    use transitus_core::model::{ScriptTriggers, TriggerKind, TriggerSpec};

    fn scheduled(caps: CapsDetails) -> PropertiesWindow {
        window_of(CapsDetails {
            identity: Some(identity()),
            ..caps
        })
    }

    fn tick(window: &mut PropertiesWindow, kind: FixedKind) {
        let _ = window.update(Message::Schedule(ScheduleEdit::Fixed(kind, true)));
    }

    fn mentions(window: &PropertiesWindow, expected: &str) -> bool {
        shown(window).iter().any(|text| text.contains(expected))
    }

    #[test]
    fn a_required_parameter_without_a_default_warns_once_a_trigger_is_on_and_a_default_clears_it() {
        let required = |default: Option<&str>| CapsDetails {
            parameters: vec![ParamSummary {
                required: true,
                default: default.map(str::to_owned),
                ..parameter("folder", "text")
            }],
            ..caps()
        };
        let warning = strings::schedule_param_needs_default("folder");

        let mut window = scheduled(required(None));
        assert!(!mentions(&window, &warning), "nothing is scheduled yet");
        tick(&mut window, FixedKind::EveryUnlock);
        assert!(mentions(&window, &warning), "{:?}", shown(&window));

        let mut defaulted = scheduled(required(Some("/srv")));
        tick(&mut defaulted, FixedKind::EveryUnlock);
        assert!(!mentions(&defaulted, &warning), "a default is enough");
    }

    #[test]
    fn on_vault_lock_warns_a_script_that_reads_the_vault_and_not_one_that_does_not() {
        let mut reads = scheduled(CapsDetails {
            needs_vault: true,
            ..caps()
        });
        tick(&mut reads, FixedKind::OnVaultLock);
        assert!(mentions(&reads, strings::SCHEDULE_LOCK_SKIPS));
        assert!(!mentions(&reads, strings::SCHEDULE_WAITS_FOR_VAULT));
        tick(&mut reads, FixedKind::EveryUnlock);
        assert!(mentions(&reads, strings::SCHEDULE_WAITS_FOR_VAULT));

        let mut plain = scheduled(caps());
        tick(&mut plain, FixedKind::OnVaultLock);
        tick(&mut plain, FixedKind::EveryUnlock);
        assert!(!mentions(&plain, strings::SCHEDULE_LOCK_SKIPS));
        assert!(!mentions(&plain, strings::SCHEDULE_WAITS_FOR_VAULT));
    }

    #[test]
    fn the_pause_and_the_builtin_switch_warn() {
        let context = |paused, builtin_runs| ScheduleContext {
            paused,
            builtin_runs,
            ..ScheduleContext::default()
        };
        let mut paused = scheduled(caps()).with_schedule(context(true, true));
        assert!(
            !mentions(&paused, strings::SCHEDULE_PAUSED),
            "nothing is on"
        );
        tick(&mut paused, FixedKind::AppStart);
        assert!(mentions(&paused, strings::SCHEDULE_PAUSED));

        let mut builtin = scheduled(caps()).with_schedule(context(false, false));
        builtin.details.location = Location::Builtin;
        tick(&mut builtin, FixedKind::AppStart);
        assert!(mentions(&builtin, strings::SCHEDULE_BUILTIN_OFF));
        let mut library = scheduled(caps()).with_schedule(context(false, false));
        tick(&mut library, FixedKind::AppStart);
        assert!(!mentions(&library, strings::SCHEDULE_BUILTIN_OFF));
    }

    #[test]
    fn a_policy_against_triggers_locks_the_rows_and_ignores_edits() {
        let locked = ScheduleContext {
            forbidden: true,
            paused: true,
            ..ScheduleContext::default()
        };
        let mut window = scheduled(caps()).with_schedule(locked);
        tick(&mut window, FixedKind::EveryUnlock);
        let _ = window.update(Message::Schedule(ScheduleEdit::AddDaily));

        let draft = window.draft.as_ref().expect("draft");
        assert!(!draft.schedule().is_fixed_on(FixedKind::EveryUnlock));
        assert!(draft.schedule().daily().is_empty());
        assert!(!window.can_save());
        assert!(mentions(&window, strings::SCHEDULE_LOCKED));

        let mut open = scheduled(caps());
        tick(&mut open, FixedKind::EveryUnlock);
        let draft = open.draft.as_ref().expect("draft");
        assert!(draft.schedule().is_fixed_on(FixedKind::EveryUnlock));
        assert!(!mentions(&open, strings::SCHEDULE_LOCKED));
    }

    #[test]
    fn the_last_automatic_run_shows_its_time_and_a_vault_skip_in_words() {
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let none = scheduled(caps());
        assert!(mentions(&none, strings::SCHEDULE_NO_RUN));

        let window = scheduled(caps()).with_schedule(ScheduleContext {
            last: vec![
                (
                    TriggerKind::OnVaultLock,
                    LastRun {
                        at,
                        outcome: Some(Outcome::skipped("vault_locked_at_run")),
                    },
                ),
                (
                    TriggerKind::EveryUnlock,
                    LastRun {
                        at,
                        outcome: Some(Outcome::Succeeded),
                    },
                ),
            ],
            ..ScheduleContext::default()
        });
        assert!(mentions(&window, "Skipped - vault was locked"));
        assert!(mentions(&window, "Vault lock - last ran"));
        assert!(mentions(&window, "Every unlock - last ran"));
        assert!(!mentions(&window, strings::SCHEDULE_NO_RUN));
    }

    #[test]
    fn a_bad_interval_or_time_shows_the_words_and_turns_save_off() {
        let store = Arc::new(RecordingStore::default());
        let mut window = editable(&store);
        let _ = window.update(Message::Schedule(ScheduleEdit::EveryOn(true)));
        assert!(window.can_save(), "60 minutes is a schedule");
        let _ = window.update(Message::Schedule(ScheduleEdit::EveryMinutes("3".into())));
        assert!(mentions(&window, "Run every needs 5 minutes or more"));
        assert!(!window.can_save());

        let _ = window.update(Message::Schedule(ScheduleEdit::EveryMinutes("30".into())));
        let _ = window.update(Message::Schedule(ScheduleEdit::AddDaily));
        let _ = window.update(Message::Schedule(ScheduleEdit::DailyTime(0, "8am".into())));
        assert!(mentions(&window, strings::SCHEDULE_ERR_TIME));
        assert!(!window.can_save());
        let _ = window.update(Message::Schedule(ScheduleEdit::DailyTime(
            0,
            "08:15".into(),
        )));
        assert!(window.can_save());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn save_writes_the_triggers_with_the_behaviors_and_a_behaviors_save_keeps_the_triggers() {
        let store = Arc::new(RecordingStore::default());
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));
        tick(&mut window, FixedKind::FirstUnlockOfDay);
        let _ = window.update(Message::Schedule(ScheduleEdit::AddDaily));

        let save = window.update(Message::Save).task;
        settle(&mut window, save).await;

        let (_, written) = store.saved.lock().expect("lock")[0].clone();
        assert_eq!(written.ask, Some(AskSetting::Always));
        let kinds: Vec<_> = written
            .triggers
            .specs()
            .iter()
            .map(|spec| spec.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                TriggerKind::FirstUnlockOfDay,
                TriggerKind::DailyAt { hour: 8, minute: 0 }
            ]
        );
        assert!(!window.can_save(), "the saved draft is clean");

        // Only the Behaviors change now: the triggers go back as they were.
        let store_dyn: Arc<dyn SettingsStore> = store.clone();
        let mut reopened = scheduled(CapsDetails {
            entry: ScriptEntry {
                triggers: ScriptTriggers::new(vec![
                    TriggerSpec::new(TriggerKind::DailyAt { hour: 8, minute: 0 }),
                    TriggerSpec::new(TriggerKind::FirstUnlockOfDay),
                ]),
                ..ScriptEntry::default()
            },
            parameters: vec![parameter("folder", "text")],
            ..caps()
        })
        .with_store(Some(store_dyn));
        assert!(
            !reopened.can_save(),
            "triggers in another order are no change"
        );
        let _ = reopened.update(Message::Ask(AskChoice::Set(AskSetting::Never)));
        let save = reopened.update(Message::Save).task;
        settle(&mut reopened, save).await;
        let (_, again) = store.saved.lock().expect("lock")[1].clone();
        assert_eq!(again.ask, Some(AskSetting::Never));
        assert_eq!(
            again.triggers.specs().len(),
            2,
            "the triggers the file held are written back"
        );
    }

    fn scoped_names() -> (ScopeNames, ScopeTarget, ScopeTarget) {
        let (session, profile) = (SessionId::random(), ProtocolProfileId::random());
        let names = ScopeNames::new(
            vec![
                (session, "web-01".to_owned()),
                (SessionId::random(), "Db-01".to_owned()),
            ],
            vec![(profile, "SSH - Lab".to_owned())],
        );
        (
            names,
            ScopeTarget::Session(session),
            ScopeTarget::Profile(profile),
        )
    }

    #[test]
    fn the_scope_picker_lists_everywhere_then_the_sessions_and_the_protocol_profiles() {
        let (names, _, _) = scoped_names();

        let labels: Vec<_> = names
            .choices()
            .into_iter()
            .map(|choice| choice.label)
            .collect();

        assert_eq!(
            labels,
            [
                strings::SCRIPT_PROPS_SCOPE_EVERYWHERE.to_owned(),
                strings::script_props_scope_session("Db-01"),
                strings::script_props_scope_session("web-01"),
                strings::script_props_scope_profile("SSH - Lab"),
            ]
        );
    }

    #[test]
    fn a_scope_chosen_in_the_picker_edits_its_own_defaults_and_saves_them() {
        let store = Arc::new(RecordingStore::default());
        let (names, session, _) = scoped_names();
        let mut window = editable(&store).with_scope_names(names);
        let texts = shown(&window);
        assert!(has(&texts, strings::SCRIPT_PROPS_SCOPE_ROW), "{texts:?}");

        let _ = window.update(Message::SelectScope(Some(session)));
        let _ = window.update(Message::Default("folder".into(), Edit::Text("/srv".into())));

        let saved = entry(&window);
        assert_eq!(saved.parameter("folder"), None, "not the script's own");
        assert_eq!(
            saved
                .scope(session)
                .and_then(|scope| scope.parameters.first())
                .and_then(|param| param.default.clone()),
            Some(DefaultValue::Text("/srv".into()))
        );
        assert!(window.can_save());
        let texts = shown(&window);
        assert!(
            has(
                &texts,
                &format!(
                    "{}, {}",
                    strings::script_props_scope_session("web-01"),
                    strings::script_props_scope_count(1)
                )
            ),
            "{texts:?}"
        );
    }

    #[test]
    fn a_scope_of_a_deleted_session_is_listed_as_missing_and_removed_on_request() {
        let store = Arc::new(RecordingStore::default());
        let (names, _, _) = scoped_names();
        let (gone, kept) = (
            ScopeTarget::Session(SessionId::random()),
            ScopeTarget::Profile(ProtocolProfileId::random()),
        );
        let mut saved = ScriptEntry::default();
        for target in [gone, kept] {
            saved.scope_mut(target).parameters.push(ParamOverride {
                name: "folder".into(),
                default: Some(DefaultValue::Text("/x".into())),
                secret: None,
                vault: None,
            });
        }
        let store_dyn: Arc<dyn SettingsStore> = store.clone();
        let mut window = window_of(CapsDetails {
            identity: Some(identity()),
            parameters: vec![parameter("folder", "text")],
            entry: saved,
            ..caps()
        })
        .with_store(Some(store_dyn))
        .with_scope_names(names);

        let texts = shown(&window);
        assert!(
            has(
                &texts,
                &format!(
                    "{}, {}",
                    strings::SCRIPT_PROPS_SCOPE_MISSING_SESSION,
                    strings::script_props_scope_count(1)
                )
            ),
            "{texts:?}"
        );
        assert!(!window.can_save(), "listing it changes nothing");

        let _ = window.update(Message::RemoveScope(gone));

        assert!(window.can_save());
        let after = entry(&window);
        assert!(after.scope(gone).is_none());
        assert!(after.scope(kept).is_some(), "the other scope stays");
    }
}
