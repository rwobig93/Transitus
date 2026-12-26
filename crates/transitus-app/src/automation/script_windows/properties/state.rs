//! Building a properties window and what it knows about its draft, secrets and saving.

use super::*;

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
            close_after_save: false,
            asking_discard: false,
            vault: None,
            listing: None,
            entries: None,
            unlocking: false,
            allowing: None,
            granting: false,
            grant_error: None,
            reviewing_consent: false,
            consenting: false,
            consent_error: None,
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
    pub(super) fn read_secrets(&mut self) {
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
    pub(super) fn read_entries(&mut self) {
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
    pub(super) fn secrets_forbidden(&self) -> bool {
        self.vault.as_ref().is_some_and(|vault| vault.forbidden())
    }

    /// Whether the window offers to add its script to the allowed list of `name`: the vault is
    /// open, the secret exists and does not list the script, and the policy allows secrets.
    pub(super) fn offers_allow(&self, name: &ScriptSecretName) -> bool {
        !self.secrets_forbidden()
            && !self.granting
            && self.details.caps.identity.is_some()
            && self
                .listing
                .as_ref()
                .and_then(|listing| listing.standing(name))
                == Some(SecretStanding::NotListed)
    }

    /// Whether the window offers Review and allow: the script's risky grants wait for a consent
    /// it can be given, and none is being recorded.
    pub(super) fn offers_consent(&self) -> bool {
        let caps = &self.details.caps;
        caps.consent == ConsentState::Needed && caps.consent_review.is_some() && !self.consenting
    }

    /// Whether the window offers Revoke: the script's consent is given and can be taken back,
    /// and none is being recorded.
    pub(super) fn offers_revoke(&self) -> bool {
        let caps = &self.details.caps;
        caps.consent == ConsentState::Allowed && caps.consent_revoke.is_some() && !self.consenting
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
        // An open consent question goes: it asked about the older snapshot.
        let consenting = self.consenting;
        let (close_after_save, asking_discard) = (self.close_after_save, self.asking_discard);
        *self = newer;
        self.consenting = consenting;
        self.close_after_save = close_after_save;
        // Without the draft there is nothing left to discard.
        self.asking_discard = asking_discard && kept.is_some();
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
    pub(super) fn editable(&self) -> bool {
        let caps = &self.details.caps;
        !caps.pending && caps.error.is_none() && self.draft.is_some() && !self.saving
    }

    /// Whether the triggers can be edited: the choices can, no policy turns triggers off, and
    /// the script is one that triggers can run (a library or built-in script).
    pub(super) fn schedule_editable(&self) -> bool {
        self.schedule_takes_triggers() && !self.schedule.forbidden
    }

    /// Whether the script is one that triggers can run, with its choices open to edits.
    pub(super) fn schedule_takes_triggers(&self) -> bool {
        self.editable()
            && self
                .draft
                .as_ref()
                .is_some_and(|draft| !draft.identity().is_file())
    }

    /// Whether the user's choices are not saved.
    pub fn is_dirty(&self) -> bool {
        self.draft.as_ref().is_some_and(SettingsDraft::is_dirty)
    }

    /// Whether Save would write a change.
    pub(super) fn can_save(&self) -> bool {
        self.editable()
            && self.store.is_some()
            && self
                .draft
                .as_ref()
                .is_some_and(|draft| draft.is_dirty() && draft.is_valid())
    }

    /// The draft was saved as `entry`: the snapshot shows it as what runs use now.
    pub(super) fn saved(&mut self, entry: ScriptEntry) {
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
    pub(super) fn save(&mut self) -> Task<Message> {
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

    pub(super) fn sha256(&self) -> Option<&str> {
        match &self.details.caps.grant {
            GrantStatus::Ungranted { sha256, .. } => Some(sha256),
            GrantStatus::Manifest | GrantStatus::Granted => None,
        }
    }
}
