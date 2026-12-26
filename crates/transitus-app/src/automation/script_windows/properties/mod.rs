//! The properties window of one script: where it lives, what it may do and what it asks for,
//! and the user's choices for it (Behaviors).
//!
//! The window shows a snapshot taken when it opened. Nothing secret is in it: a secret
//! parameter has no default, a bound one shows only the secret's name, and the SHA-256 of a
//! script without a manifest is a public fingerprint users copy into the grants file.
//!
//! The choices are edited in a [`SettingsDraft`] and written to the script settings file only
//! by Save; Close and Escape ask before they drop an unsaved draft.
//!
//! A secret parameter can be bound to a script secret by name. The names come from the vault
//! while it is unlocked ([`SecretVault`]); a locked vault offers its unlock dialog and is not
//! read. When the bound secret does not list this script, the window offers to add the script
//! to the secret's allowed list: only after the user confirms, only the identity the host
//! derived for this script file, and never touching the value.

mod secret_controls;
mod state;
mod update;
mod view;

use std::fmt;
use std::sync::Arc;

use iced::widget::text_editor;
use iced::{Element, Font, Length, Task};
use transitus_core::model::{
    AskSetting, CredentialRef, ProtocolProfileId, ScopeTarget, ScriptEntry, ScriptResultWindow,
    ScriptSecretName, SessionId, TriggerKind, VaultField,
};
use transitus_script::api::FormFieldType;
use transitus_script::host::{AskMode, ResultWindow, StalePart};

use super::draft::{DefaultInput, ParamDraft, ParamSource, SettingsDraft, SettingsStore};
use super::param_header::ParamHeader;
use super::schedule::{ScheduleContext, ScheduleEdit, ScheduleView};
#[cfg(test)]
use super::secrets::SecretEntry;
use super::secrets::{EntryListing, SecretListing, SecretStanding, SecretVault};
use super::text::ScriptText;
use super::{Update, discard_question};
use crate::automation::GrantError;
use crate::automation::caps::{ConsentState, GrantStatus, ParamSummary};
use crate::automation::panel::{Location, ScriptDetails};
use crate::automation::prompt::field::{self, FocusSlot};
use crate::automation::prompt::{Edit, Entry};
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
/// The question before the script's risky grants are allowed without running it.
pub const CONSENT_POPUP: &str = "script-properties-consent";
/// The question before an unsaved draft is dropped.
pub const DISCARD_POPUP: &str = "script-properties-discard";
/// The Review and allow button.
pub const REVIEW_CONSENT_ID: &str = "script-properties-review-consent";
/// The Revoke button.
pub const REVOKE_CONSENT_ID: &str = "script-properties-revoke-consent";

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
    /// Use default of a parameter turned on (`true`: drop the user's default) or off.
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
    /// Review and allow: asks whether to allow the script's risky grants without running it.
    ReviewConsent,
    /// The consent question's Allow button.
    ConfirmConsent,
    /// The consent question's Cancel button, or Escape while it is open.
    CancelConsent,
    /// The consent the question allowed was recorded, or why not.
    ConsentRecorded(Result<(), String>),
    /// Revoke: takes the consent back without asking.
    RevokeConsent,
    /// The consent was taken back, or why not.
    ConsentRevoked(Result<(), String>),
    /// The vault answered a confirmed Allow.
    Allowed(ScriptSecretName, Result<bool, GrantError>),
    Save,
    /// The store answered a Save of this entry.
    Saved(Result<ScriptEntry, String>),
    Reset,
    /// Escape: answers an open question, else closes like [`Self::Close`].
    Cancel,
    /// A close button: asks first when the draft is not saved.
    Close,
    /// The discard question's safe answer.
    KeepEditing,
    /// The discard question's Discard button.
    Discard,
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
    /// The window closes once the Save on its way succeeded.
    close_after_save: bool,
    /// The discard question is open.
    asking_discard: bool,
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
    /// The consent question is open.
    reviewing_consent: bool,
    /// A confirmed consent is being recorded.
    consenting: bool,
    /// Why the last consent could not be recorded.
    consent_error: Option<String>,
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

#[cfg(test)]
mod tests;
