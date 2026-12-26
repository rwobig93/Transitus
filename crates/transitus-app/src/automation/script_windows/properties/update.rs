//! Handling the messages of a properties window.

use super::*;

impl PropertiesWindow {
    pub fn update(&mut self, message: Message) -> Update<Message> {
        match message {
            Message::Edit(action) => {
                if !action.is_edit() {
                    self.sha256.perform(action);
                }
            }
            Message::CopySha256 => {
                return Update::task(self.sha256().map_or_else(iced::Task::none, |sha256| {
                    iced::clipboard::write(sha256.to_owned())
                }));
            }
            Message::Ask(choice) => self.set_ask(choice),
            Message::ResultWindow(choice) => self.set_result_window(choice),
            Message::Schedule(edit) => self.edit_schedule(edit),
            Message::RemoveStale => self.remove_stale(),
            Message::Save => return Update::task(self.save()),
            Message::Saved(result) => return self.finish_save(result),
            Message::Reset => self.reset_draft(),
            Message::Default(name, edit) => {
                self.edit_draft(|draft| draft.edit_default(&name, edit));
            }
            Message::UseDefault(name, on) => self.edit_draft(|draft| {
                if on {
                    draft.clear_default(&name);
                } else {
                    draft.start_override(&name);
                }
            }),
            Message::Source(name, source) => {
                self.edit_draft(|draft| draft.set_source(&name, source));
            }
            Message::VaultEntry(name, entry) => {
                self.edit_draft(|draft| draft.set_vault_entry(&name, entry));
            }
            Message::VaultField(name, field) => {
                self.edit_draft(|draft| draft.set_vault_field(&name, field));
            }
            Message::SelectScope(target) => self.edit_draft(|draft| draft.select_scope(target)),
            Message::RemoveScope(target) => self.edit_draft(|draft| draft.remove_scope(target)),
            Message::SecretName(name, typed) => self.bind_secret(&name, typed),
            Message::PickSecret(name, secret) => self.bind_secret(&name, secret.to_string()),
            Message::Unlock => return Update::task(self.unlock()),
            Message::Unlocked => self.unlocked(),
            Message::Allow(name) => return self.ask_allow(name),
            Message::ConfirmAllow => return Update::task(self.allow()),
            Message::CancelAllow => self.allowing = None,
            Message::Allowed(name, result) => self.allowed(name, result),
            Message::ReviewConsent => return self.review_consent(),
            Message::ConfirmConsent => return Update::task(self.confirm_consent()),
            Message::CancelConsent => self.reviewing_consent = false,
            Message::ConsentRecorded(result) => return self.consent_recorded(result),
            Message::RevokeConsent => return Update::task(self.revoke_consent()),
            Message::ConsentRevoked(result) => return self.consent_revoked(result),
            // Escape answers a question while it is open, not the window.
            Message::Cancel if self.allowing.is_some() => self.allowing = None,
            Message::Cancel if self.reviewing_consent => self.reviewing_consent = false,
            Message::Cancel if self.asking_discard => self.asking_discard = false,
            Message::KeepEditing => self.asking_discard = false,
            Message::Cancel | Message::Close => return self.close(),
            Message::Discard => return Update::close(),
        }
        Update::none()
    }

    /// Closes the window, or asks first when the draft is not saved. While a Save is on its way
    /// the store's answer decides ([`Self::finish_save`]).
    fn close(&mut self) -> Update<Message> {
        if self.saving {
            self.close_after_save = true;
            return Update::none();
        }
        if !self.is_dirty() {
            return Update::close();
        }
        // The window's own close button works over another question, which stays unanswered.
        self.allowing = None;
        self.reviewing_consent = false;
        self.asking_discard = true;
        Update::task(popup::focus(DISCARD_POPUP))
    }

    /// Changes the draft with `change` while it can be edited.
    pub(super) fn edit_draft(&mut self, change: impl FnOnce(&mut SettingsDraft)) {
        if self.editable()
            && let Some(draft) = &mut self.draft
        {
            change(draft);
        }
    }

    fn set_ask(&mut self, choice: AskChoice) {
        if self.editable()
            && !self.details.caps.parameters.is_empty()
            && let Some(draft) = &mut self.draft
        {
            draft.set_ask(choice.setting());
        }
    }

    fn set_result_window(&mut self, choice: WindowChoice) {
        if self.editable()
            && let Some(draft) = &mut self.draft
        {
            draft.set_result_window(choice.setting());
        }
    }

    fn edit_schedule(&mut self, edit: ScheduleEdit) {
        if self.schedule_editable()
            && let Some(draft) = &mut self.draft
        {
            draft.edit_schedule(edit);
        }
    }

    fn remove_stale(&mut self) {
        if self.editable()
            && let Some(draft) = &mut self.draft
        {
            draft.remove_stale(&self.details.caps.stale);
        }
    }

    fn reset_draft(&mut self) {
        if !self.saving
            && let Some(draft) = &mut self.draft
        {
            draft.reset();
            self.save_error = None;
        }
    }

    /// The store answered a Save: the saved entry is the new baseline, or the error is shown.
    fn finish_save(&mut self, result: Result<ScriptEntry, String>) -> Update<Message> {
        self.saving = false;
        let closed = std::mem::take(&mut self.close_after_save);
        match result {
            Ok(entry) => {
                self.saved(entry);
                Update {
                    settings_saved: true,
                    closed,
                    ..Update::none()
                }
            }
            Err(error) => {
                self.save_error = Some(error);
                Update::none()
            }
        }
    }

    /// Binds the secret parameter `name` to the script secret `secret`, unless an administrator
    /// forbids script secrets.
    fn bind_secret(&mut self, name: &str, secret: String) {
        if !self.secrets_forbidden() {
            self.edit_draft(|draft| draft.set_secret(name, secret));
        }
    }

    /// Asks for the vault's unlock dialog; the answer comes back as [`Message::Unlocked`].
    pub(super) fn unlock(&mut self) -> Task<Message> {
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

    fn unlocked(&mut self) {
        self.unlocking = false;
        self.read_secrets();
        self.read_entries();
    }

    fn ask_allow(&mut self, name: ScriptSecretName) -> Update<Message> {
        if !self.offers_allow(&name) {
            return Update::none();
        }
        self.allowing = Some(name);
        Update::task(popup::focus(ALLOW_POPUP))
    }

    /// Adds this window's script to the allowed list of the secret the question is open for;
    /// the answer comes back as [`Message::Allowed`]. The identity is the one the host derived
    /// for the script file when the window opened.
    pub(super) fn allow(&mut self) -> Task<Message> {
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

    fn allowed(&mut self, name: ScriptSecretName, result: Result<bool, GrantError>) {
        self.granting = false;
        self.grant_error = result.err().map(|err| {
            let message = strings::script_props_allow_failed(name.as_str(), &err.to_string());
            (name, message)
        });
        self.read_secrets();
    }

    fn review_consent(&mut self) -> Update<Message> {
        if !self.offers_consent() {
            return Update::none();
        }
        self.reviewing_consent = true;
        Update::task(popup::focus(CONSENT_POPUP))
    }

    /// Records the consent to the subject the question showed, off the UI thread; the answer
    /// comes back as [`Message::ConsentRecorded`].
    pub(super) fn confirm_consent(&mut self) -> Task<Message> {
        if !std::mem::take(&mut self.reviewing_consent) || !self.offers_consent() {
            return Task::none();
        }
        let Some(review) = self.details.caps.consent_review.clone() else {
            return Task::none();
        };
        self.consenting = true;
        self.consent_error = None;
        Task::perform(review.allow_off_thread(), Message::ConsentRecorded)
    }

    /// A recorded consent shows at once, and the Scripts panel reads the consents again.
    fn consent_recorded(&mut self, result: Result<(), String>) -> Update<Message> {
        self.consenting = false;
        match result {
            Ok(()) => {
                let caps = &mut self.details.caps;
                caps.consent = ConsentState::Allowed;
                caps.consent_revoke = caps.consent_review.take().map(|review| review.revoker());
                Update {
                    settings_saved: true,
                    ..Update::none()
                }
            }
            Err(err) => {
                self.consent_error = Some(strings::script_consent_review_failed(&err));
                Update::none()
            }
        }
    }

    /// Takes the consent back, off the UI thread; the answer comes back as
    /// [`Message::ConsentRevoked`].
    pub(super) fn revoke_consent(&mut self) -> Task<Message> {
        if !self.offers_revoke() {
            return Task::none();
        }
        let Some(revoke) = self.details.caps.consent_revoke.clone() else {
            return Task::none();
        };
        self.consenting = true;
        self.consent_error = None;
        Task::perform(revoke.revoke_off_thread(), Message::ConsentRevoked)
    }

    /// A revoked consent shows at once, with the review that allows it again, and the Scripts
    /// panel reads the consents again.
    fn consent_revoked(&mut self, result: Result<(), String>) -> Update<Message> {
        self.consenting = false;
        match result {
            Ok(()) => {
                let caps = &mut self.details.caps;
                caps.consent = ConsentState::Needed;
                caps.consent_review = caps
                    .consent_revoke
                    .take()
                    .and_then(|revoke| revoke.review());
                Update {
                    settings_saved: true,
                    ..Update::none()
                }
            }
            Err(err) => {
                self.consent_error = Some(strings::script_consent_revoke_failed(&err));
                Update::none()
            }
        }
    }
}
