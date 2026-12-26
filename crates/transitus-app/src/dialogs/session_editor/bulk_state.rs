//! The bulk properties window's state once its data is loaded: the bulk form, the pickers'
//! choices, the current tab and the save / cancel flow. Plain data, no iced; it mirrors
//! [`EditorState`](super::state::EditorState).
//!
//! # Flow
//!
//! - The tabs are General and Tags, and the protocol's tab only when every selected session uses that
//!   one protocol.
//! - Errors stay hidden until the first save attempt, then follow the form live.
//! - Save validates every session first; nothing is written when any would be invalid. Each
//!   session is then written on its own, so a failed write keeps the window open with the
//!   sessions that failed listed, and the ones saved keep the change.
//! - Cancel closes at once when nothing was changed, and otherwise asks once whether to
//!   discard.

use transitus_core::model::SessionId;

use std::ops::{Deref, DerefMut};

use super::bulk::{BulkForm, BulkProblem};
use super::chrome::EditorChrome;
use super::form::{Edit, FieldId, FormError, SessionForm};
use super::sections::SectionId;
use super::ssh_smartcard::KeyListing;
use super::state::{CancelOutcome, SaveOutcome, Tab};
use super::store::{EditorContext, EditorError, EditorStore};
use crate::strings;

pub struct BulkState {
    form: BulkForm,
    context: EditorContext,
    chrome: EditorChrome,
    /// One line per session the last save could not write.
    failed: Vec<String>,
    /// What blocked the last save, with the sessions concerned.
    problems: Vec<BulkProblem>,
}

impl Deref for BulkState {
    type Target = EditorChrome;

    fn deref(&self) -> &Self::Target {
        &self.chrome
    }
}

impl DerefMut for BulkState {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.chrome
    }
}

impl BulkState {
    pub fn new(form: BulkForm, context: EditorContext) -> Self {
        let mut chrome = EditorChrome::new();
        chrome.apply_section_settings(form.policy().sections());
        Self {
            form,
            context,
            chrome,
            failed: Vec::new(),
            problems: Vec::new(),
        }
    }

    pub fn form(&self) -> &BulkForm {
        &self.form
    }

    /// The scratch form the views draw the values of changed fields from.
    pub fn scratch(&self) -> &SessionForm {
        self.form.scratch()
    }

    pub fn context(&self) -> &EditorContext {
        &self.context
    }

    /// Replaces the smart card readers the RDP tab offers.
    pub fn set_readers(&mut self, readers: Vec<String>) {
        self.context.smartcard_readers = readers;
    }

    /// Replaces the monitors and smart card readers the RDP tab offers.
    pub fn set_host(&mut self, choices: &super::HostChoices) {
        self.context.set_host(choices);
    }

    /// Replaces the vault credentials the pickers offer.
    pub fn set_credentials(&mut self, credentials: Vec<crate::session_lock::CredentialName>) {
        self.context.set_credentials(credentials);
    }

    /// Replaces what the SSH tab knows about the smart card keys.
    pub fn set_card_keys(&mut self, keys: KeyListing) {
        self.context.smartcard_keys = keys;
    }

    /// The sessions the last save could not write, one line each.
    pub fn failed(&self) -> &[String] {
        &self.failed
    }

    /// What blocked the last save; empty once anything changed.
    pub fn problems(&self) -> &[BulkProblem] {
        &self.problems
    }

    /// The tabs to offer: General, and the protocol's when all sessions share it.
    pub fn tabs(&self) -> Vec<Tab> {
        match self.form.kinds() {
            [kind] => Tab::strip(*kind),
            _ => vec![Tab::General, Tab::Tags],
        }
    }

    /// Whether the selected sessions use more than one protocol, so there is no protocol tab.
    pub fn is_mixed(&self) -> bool {
        self.form.kinds().len() > 1
    }

    /// Shows `tab` if it is one of [`BulkState::tabs`].
    pub fn select_tab(&mut self, tab: Tab) {
        if self.tabs().contains(&tab) {
            self.chrome.tab = tab;
        }
    }

    /// Applies an edit. A refused edit (a locked field, or one the selection does not all
    /// have) changes nothing and is logged.
    pub fn edit(&mut self, edit: Edit) {
        self.changed();
        if let Err(rejected) = self.form.edit(edit) {
            tracing::warn!(field = ?rejected.0, "ignored a bulk edit of a field that cannot be edited");
        }
    }

    /// Puts `field` back to unchanged.
    pub fn reset(&mut self, field: FieldId) {
        self.changed();
        self.form.reset(field);
    }

    /// Starts changing a field that is edited as a whole.
    pub fn touch(&mut self, field: FieldId) {
        self.changed();
        if let Err(rejected) = self.form.touch(field) {
            tracing::warn!(field = ?rejected.0, "ignored a bulk change of a field that cannot be edited");
        }
    }

    /// What the user did makes the old save result and discard question stale.
    fn changed(&mut self) {
        self.chrome.confirm_discard = false;
        self.chrome.save_error = None;
        self.failed.clear();
        self.problems.clear();
    }

    /// The errors to show: none before the first save attempt.
    pub fn errors(&self) -> Vec<FormError> {
        if self.chrome.show_errors {
            self.form.validate(&self.context)
        } else {
            Vec::new()
        }
    }

    pub fn request_cancel(&mut self) -> CancelOutcome {
        let dirty = self.form.is_dirty();
        self.chrome.ask_to_discard(dirty)
    }

    /// Drops the deleted session `id` from the selection; the name it had.
    pub fn remove_session(&mut self, id: SessionId) -> Option<String> {
        let name = self.form.remove(id)?;
        self.problems.clear();
        let tabs = self.tabs();
        if !tabs.contains(&self.chrome.tab) {
            self.chrome.tab = Tab::General;
        }
        Some(name)
    }

    /// Validates and writes the changes through `store`.
    pub fn save(&mut self, store: &EditorStore) -> SaveOutcome {
        self.chrome.show_errors = true;
        self.changed();
        let problems = self.form.problems(&self.context);
        if !problems.is_empty() {
            return self.block(problems);
        }
        match store.save_bulk(&self.form) {
            Err(problems) => self.block(problems),
            Ok(result) if result.failed.is_empty() => SaveOutcome::Saved,
            Ok(result) => {
                self.failed = result
                    .failed
                    .iter()
                    .map(|(id, error)| {
                        strings::bulk_failed_line(self.form.name_of(*id).unwrap_or_default(), error)
                    })
                    .collect();
                self.chrome.save_error = Some(result.message());
                SaveOutcome::Failed
            }
        }
    }

    /// Records that a save could not be attempted.
    pub fn fail(&mut self, error: &EditorError) {
        self.chrome.save_error = Some(strings::editor_error(error));
    }

    /// The tab that draws `field` for this selection.
    pub fn tab_of(&self, field: FieldId) -> Tab {
        match self.form.kinds() {
            [kind] => Tab::of_field(field, *kind),
            _ if field == FieldId::Tags => Tab::Tags,
            _ => Tab::General,
        }
    }

    /// Keeps `problems` to show and reveals the fields they are about.
    fn block(&mut self, problems: Vec<BulkProblem>) -> SaveOutcome {
        let errors: Vec<FormError> = problems.iter().map(|problem| problem.error).collect();
        self.reveal_errors(&errors);
        self.problems = problems;
        SaveOutcome::Blocked
    }

    /// Shows the tab of the first of `errors` and opens every section that holds one.
    fn reveal_errors(&mut self, errors: &[FormError]) {
        if let Some(first) = errors.first() {
            self.chrome.tab = self.tab_of(first.field);
        }
        for error in errors {
            if let Some(section) = SectionId::of_field(error.field) {
                self.chrome.open_section(section);
            }
        }
    }
}
