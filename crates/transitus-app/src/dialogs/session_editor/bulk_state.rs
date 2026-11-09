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

use super::bulk::BulkForm;
use super::form::{Edit, FieldId, FormError, SessionForm};
use super::ssh_smartcard::KeyListing;
use super::state::{CancelOutcome, SaveOutcome, Tab};
use super::store::{EditorContext, EditorError, EditorStore};
use crate::strings;
use crate::widgets::field_filter::FieldFilter;

pub struct BulkState {
    form: BulkForm,
    context: EditorContext,
    tab: Tab,
    show_errors: bool,
    confirm_discard: bool,
    save_error: Option<String>,
    /// One line per session the last save could not write.
    failed: Vec<String>,
    /// What the jump host picker is narrowed to; view state, not part of the form.
    jump_filter: String,
    /// The text the field search narrows the tabs to; view state, not part of the form.
    search: FieldFilter,
}

impl BulkState {
    pub fn new(form: BulkForm, context: EditorContext) -> Self {
        Self {
            form,
            context,
            tab: Tab::General,
            show_errors: false,
            confirm_discard: false,
            save_error: None,
            failed: Vec::new(),
            jump_filter: String::new(),
            search: FieldFilter::default(),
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
        self.context.monitors.clone_from(&choices.monitors);
        self.context.smartcard_readers.clone_from(&choices.readers);
    }

    /// Replaces the vault credentials the pickers offer.
    pub fn set_credentials(&mut self, credentials: Vec<crate::session_lock::CredentialName>) {
        self.context.set_credentials(credentials);
    }

    /// Replaces what the SSH tab knows about the smart card keys.
    pub fn set_card_keys(&mut self, keys: KeyListing) {
        self.context.smartcard_keys = keys;
    }

    pub fn tab(&self) -> Tab {
        self.tab
    }

    pub fn jump_filter(&self) -> &str {
        &self.jump_filter
    }

    pub fn set_jump_filter(&mut self, filter: String) {
        self.jump_filter = filter;
    }

    pub fn search(&self) -> &FieldFilter {
        &self.search
    }

    /// Narrows the tabs to the fields that match `query`.
    pub fn set_search(&mut self, query: String) {
        self.search.set(query);
    }

    pub fn clear_search(&mut self) {
        self.search.clear();
    }

    pub fn is_confirming_discard(&self) -> bool {
        self.confirm_discard
    }

    pub fn save_error(&self) -> Option<&str> {
        self.save_error.as_deref()
    }

    /// The sessions the last save could not write, one line each.
    pub fn failed(&self) -> &[String] {
        &self.failed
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
            self.tab = tab;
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
        self.confirm_discard = false;
        self.save_error = None;
        self.failed.clear();
    }

    /// The errors to show: none before the first save attempt.
    pub fn errors(&self) -> Vec<FormError> {
        if self.show_errors {
            self.form.validate(&self.context)
        } else {
            Vec::new()
        }
    }

    pub fn request_cancel(&mut self) -> CancelOutcome {
        if self.form.is_dirty() && !self.confirm_discard {
            self.confirm_discard = true;
            CancelOutcome::Confirm
        } else {
            CancelOutcome::Close
        }
    }

    pub fn keep_editing(&mut self) {
        self.confirm_discard = false;
    }

    /// Drops the deleted session `id` from the selection; the name it had.
    pub fn remove_session(&mut self, id: SessionId) -> Option<String> {
        let name = self.form.remove(id)?;
        let tabs = self.tabs();
        if !tabs.contains(&self.tab) {
            self.tab = Tab::General;
        }
        Some(name)
    }

    /// Validates and writes the changes through `store`.
    pub fn save(&mut self, store: &EditorStore) -> SaveOutcome {
        self.show_errors = true;
        self.changed();
        if let Some(first) = self.form.validate(&self.context).first() {
            self.show_field_tab(first);
            return SaveOutcome::Blocked;
        }
        match store.save_bulk(&self.form) {
            Err(errors) => {
                if let Some(first) = errors.first() {
                    self.show_field_tab(first);
                }
                SaveOutcome::Blocked
            }
            Ok(result) if result.failed.is_empty() => SaveOutcome::Saved,
            Ok(result) => {
                self.failed = result
                    .failed
                    .iter()
                    .map(|(id, error)| {
                        strings::bulk_failed_line(self.form.name_of(*id).unwrap_or_default(), error)
                    })
                    .collect();
                self.save_error = Some(result.message());
                SaveOutcome::Failed
            }
        }
    }

    /// Records that a save could not be attempted.
    pub fn fail(&mut self, error: &EditorError) {
        self.save_error = Some(strings::editor_error(error));
    }

    fn show_field_tab(&mut self, error: &FormError) {
        self.tab = match self.form.kinds() {
            [kind] => Tab::of_field(error.field, *kind),
            _ if error.field == FieldId::Tags => Tab::Tags,
            _ => Tab::General,
        };
    }
}
