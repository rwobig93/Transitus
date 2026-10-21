//! The editor's state once its data is loaded: the form, the pickers' choices, the current tab
//! and the save / cancel flow. Plain data, apart from the notes box content (iced keeps its
//! cursor and undo state, which the form cannot hold).
//!
//! # Flow
//!
//! - Switching tabs only changes [`EditorState::tab`]; every value lives in the form, so nothing
//!   typed on a tab is lost by leaving it.
//! - Errors stay hidden until the first save attempt, then follow the form live.
//! - Save validates first; a form with errors is not written and the tab of the first error is
//!   shown. A failed write leaves the dialog open with the reason.
//! - Cancel closes at once when nothing changed, and otherwise asks once whether to discard.

use iced::widget::text_editor;

use super::form::{Edit, FormError, SessionForm};
use super::protocol_tabs::ProtocolKind;
use super::ssh_smartcard::KeyListing;
use super::store::{EditorContext, EditorError, EditorStore};
use crate::strings;

/// One tab of the dialog: the General tab, or the tab of the session's protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    General,
    Protocol(ProtocolKind),
}

/// What a save attempt did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    /// Written; the dialog closes.
    Saved,
    /// The form has errors; nothing was written.
    Blocked,
    /// The write (or a check made just before it) failed; the reason is on the state.
    Failed,
}

/// What a cancel request did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelOutcome {
    /// Nothing to lose; the dialog closes.
    Close,
    /// There are unsaved changes; the dialog asks first.
    Confirm,
}

pub struct EditorState {
    form: SessionForm,
    context: EditorContext,
    tab: Tab,
    show_errors: bool,
    confirm_discard: bool,
    save_error: Option<String>,
    /// What the jump host picker is narrowed to; view state, not part of the form.
    jump_filter: String,
    /// The notes box, in step with the form's notes.
    notes: text_editor::Content,
}

impl EditorState {
    pub fn new(mut form: SessionForm, context: EditorContext) -> Self {
        form.set_parents(context.parents.clone());
        Self {
            notes: text_editor::Content::with_text(&form.general().notes),
            form,
            context,
            tab: Tab::General,
            show_errors: false,
            confirm_discard: false,
            save_error: None,
            jump_filter: String::new(),
        }
    }

    pub fn form(&self) -> &SessionForm {
        &self.form
    }

    pub fn context(&self) -> &EditorContext {
        &self.context
    }

    pub fn notes(&self) -> &text_editor::Content {
        &self.notes
    }

    /// Performs an action of the notes box; an action that changes the text edits the form.
    pub fn notes_action(&mut self, action: text_editor::Action) {
        let edits = action.is_edit();
        self.notes.perform(action);
        if edits {
            self.edit(Edit::Notes(self.notes.text()));
        }
    }

    #[cfg(test)]
    pub fn set_monitors(&mut self, monitors: Vec<transitus_display::Monitor>) {
        self.context.monitors = monitors;
    }

    /// Replaces the smart card readers the RDP tab offers.
    pub fn set_readers(&mut self, readers: Vec<String>) {
        self.context.smartcard_readers = readers;
    }

    /// Replaces the vault credentials the pickers offer.
    pub fn set_credentials(&mut self, credentials: Vec<crate::session_lock::CredentialName>) {
        self.context.credentials = credentials;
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

    pub fn is_confirming_discard(&self) -> bool {
        self.confirm_discard
    }

    pub fn save_error(&self) -> Option<&str> {
        self.save_error.as_deref()
    }

    /// The tabs to offer: General, and the one of the session's protocol.
    pub fn tabs(&self) -> [Tab; 2] {
        [Tab::General, Tab::Protocol(self.form.kind())]
    }

    /// Shows `tab` if it is one of [`EditorState::tabs`].
    pub fn select_tab(&mut self, tab: Tab) {
        if self.tabs().contains(&tab) {
            self.tab = tab;
        }
    }

    /// Applies an edit. A refused edit (a locked field) changes nothing and is logged.
    pub fn edit(&mut self, edit: Edit) {
        self.confirm_discard = false;
        match self.form.edit(edit) {
            Ok(()) => {
                self.save_error = None;
                if matches!(self.tab, Tab::Protocol(_)) {
                    self.tab = Tab::Protocol(self.form.kind());
                }
            }
            Err(rejected) => {
                tracing::warn!(field = ?rejected.0, "ignored an edit of a field that cannot be edited");
            }
        }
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

    /// Validates and writes the form through `store`.
    pub fn save(&mut self, store: &EditorStore) -> SaveOutcome {
        self.show_errors = true;
        self.confirm_discard = false;
        self.save_error = None;
        if let Some(first) = self.form.validate(&self.context).first() {
            self.show_field_tab(first);
            return SaveOutcome::Blocked;
        }
        match store.save(&self.form) {
            Ok(_) => SaveOutcome::Saved,
            Err(error) => {
                self.fail(&error);
                SaveOutcome::Failed
            }
        }
    }

    /// Records that a save could not be attempted or completed.
    pub fn fail(&mut self, error: &EditorError) {
        if let EditorError::Invalid(found) = error {
            self.show_field_tab(found);
        }
        self.save_error = Some(strings::editor_error(error));
    }

    fn show_field_tab(&mut self, error: &FormError) {
        self.tab = if error.field.on_general_tab() {
            Tab::General
        } else {
            Tab::Protocol(self.form.kind())
        };
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        CredentialRef, FolderId, ProtocolConfig, ProxyRef, SessionId, SshAuthMethod,
        SshConfigProfile, SshConfigProfileId,
    };
    use transitus_core::storage::TypedStore;

    use super::super::form::{ErrorKind, FieldId, FieldPolicy};
    use super::super::general::JumpDraft;
    use super::super::protocol_tabs::{ProtocolEdit, SerialEdit, SshEdit};
    use super::super::store::test_support::*;
    use super::*;

    fn open_new(store: &EditorStore, folder: Option<FolderId>, policy: FieldPolicy) -> EditorState {
        let data = store.load_data(None, None).expect("load");
        EditorState::new(SessionForm::new_session(folder, policy), data.context)
    }

    fn open_edit(store: &EditorStore, id: SessionId, policy: FieldPolicy) -> EditorState {
        let data = store.load_data(Some(id), None).expect("load");
        let session = data.session.expect("stored session");
        EditorState::new(SessionForm::from_session(&session, policy), data.context)
    }

    /// Reads back through a second, independent store instance, as another process would.
    fn stored(dir: &tempfile::TempDir, id: SessionId) -> transitus_core::model::Session {
        TypedStore::<transitus_core::model::Session>::open(dir.path(), 1)
            .expect("open")
            .load(id)
            .expect("stored")
            .into_value()
    }

    #[test]
    fn creating_a_session_with_valid_fields_persists_it() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut state = open_new(&store, Some(lab.id), FieldPolicy::default());
        state.edit(Edit::Name("  core-sw-1 ".to_owned()));
        state.edit(Edit::Host("10.0.0.1".to_owned()));
        state.edit(Edit::Port("2222".to_owned()));
        let credential = CredentialRef::random();
        state.edit(Edit::Credential(Some(credential)));

        let outcome = state.save(&store);

        assert_eq!(outcome, SaveOutcome::Saved);
        let saved = stored(&dir, state.form().id());
        assert_eq!(saved.name, "core-sw-1");
        assert_eq!(saved.folder, Some(lab.id));
        assert_eq!(saved.protocol.credential(), Some(credential));
        let ProtocolConfig::Ssh(config) = &saved.protocol else {
            panic!("ssh config");
        };
        assert_eq!(
            (config.host.as_str(), config.port),
            ("10.0.0.1", Some(2222))
        );
        assert_eq!(config.algorithm_profile, None);
        assert_eq!(config.proxy, None);
    }

    #[test]
    fn typing_in_the_notes_box_edits_the_form_and_saves_with_the_description() {
        use iced::widget::text_editor::{Action, Edit as TextEdit, Motion};

        let lab = folder("Lab", None);
        let mut session = ssh_session("core", lab.id, "10.0.0.1");
        session.notes = "first".to_owned();
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&session));
        let mut state = open_edit(&store, session.id, FieldPolicy::default());
        assert_eq!(
            state.notes().text(),
            "first",
            "the box opens with the stored notes"
        );

        state.notes_action(Action::Move(Motion::DocumentEnd));
        assert!(
            !state.form().is_dirty(),
            "moving the cursor changes nothing"
        );
        state.notes_action(Action::Edit(TextEdit::Enter));
        for c in "second".chars() {
            state.notes_action(Action::Edit(TextEdit::Insert(c)));
        }
        state.edit(Edit::Description("Core switch".to_owned()));

        assert_eq!(state.form().general().notes, "first\nsecond");
        assert!(state.form().is_dirty());
        assert_eq!(state.save(&store), SaveOutcome::Saved);
        let saved = stored(&dir, session.id);
        assert_eq!(saved.notes, "first\nsecond");
        assert_eq!(saved.description, "Core switch");
    }

    #[test]
    fn missing_required_fields_block_the_save_and_show_errors() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut state = open_new(&store, Some(lab.id), FieldPolicy::default());
        assert!(
            state.errors().is_empty(),
            "no errors before the first attempt"
        );

        let outcome = state.save(&store);

        assert_eq!(outcome, SaveOutcome::Blocked);
        let fields: Vec<FieldId> = state.errors().iter().map(|e| e.field).collect();
        assert_eq!(fields, vec![FieldId::Name, FieldId::Host]);
        let count = TypedStore::<transitus_core::model::Session>::open(dir.path(), 1)
            .expect("open")
            .list()
            .expect("list")
            .len();
        assert_eq!(count, 0, "nothing was written");

        state.edit(Edit::Name("x".to_owned()));
        let fields: Vec<FieldId> = state.errors().iter().map(|e| e.field).collect();
        assert_eq!(
            fields,
            vec![FieldId::Host],
            "errors follow the form after the attempt"
        );
    }

    #[test]
    fn a_blocked_save_shows_the_tab_of_the_first_error() {
        let lab = folder("Lab", None);
        let (_dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut state = open_new(&store, Some(lab.id), FieldPolicy::default());
        state.edit(Edit::Name("s".to_owned()));
        state.edit(Edit::Kind(ProtocolKind::Serial));
        state.select_tab(Tab::Protocol(ProtocolKind::Serial));
        state.select_tab(Tab::General);

        assert_eq!(state.save(&store), SaveOutcome::Blocked);

        assert_eq!(state.tab(), Tab::Protocol(ProtocolKind::Serial));
    }

    #[test]
    fn switching_tabs_keeps_the_values_entered_on_each() {
        let lab = folder("Lab", None);
        let (_dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut state = open_new(&store, Some(lab.id), FieldPolicy::default());
        state.edit(Edit::Kind(ProtocolKind::Serial));
        state.edit(Edit::Name("console".to_owned()));
        state.select_tab(Tab::Protocol(ProtocolKind::Serial));
        state.edit(Edit::Protocol(ProtocolEdit::Serial(SerialEdit::Device(
            "COM4".to_owned(),
        ))));

        state.select_tab(Tab::General);
        state.select_tab(Tab::Protocol(ProtocolKind::Serial));
        state.select_tab(Tab::General);

        assert_eq!(state.form().general().name, "console");
        assert_eq!(state.form().protocols().serial.device, "COM4");
    }

    #[test]
    fn only_the_general_and_the_current_protocol_tab_can_be_shown() {
        let (_dir, store) = store_with(&[], &[]);
        let mut state = open_new(&store, None, FieldPolicy::default());

        state.select_tab(Tab::Protocol(ProtocolKind::Rdp));
        assert_eq!(state.tab(), Tab::General);

        state.select_tab(Tab::Protocol(ProtocolKind::Ssh));
        assert_eq!(state.tab(), Tab::Protocol(ProtocolKind::Ssh));

        state.edit(Edit::Kind(ProtocolKind::Telnet));
        assert_eq!(state.tab(), Tab::Protocol(ProtocolKind::Telnet));
    }

    #[test]
    fn use_default_for_a_profile_saves_no_override() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        let profile = SshConfigProfileId::random();
        if let ProtocolConfig::Ssh(config) = &mut sw.protocol {
            config.algorithm_profile = Some(profile);
        }
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());

        state.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Profile(None))));
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        let ProtocolConfig::Ssh(config) = stored(&dir, sw.id).protocol else {
            panic!("ssh config");
        };
        assert_eq!(config.algorithm_profile, None);
    }

    #[test]
    fn choosing_a_stored_profile_saves_its_id() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let profile = SshConfigProfile {
            id: SshConfigProfileId::random(),
            name: "Modern".to_owned(),
            kex: Vec::new(),
            host_key_algorithms: Vec::new(),
            ciphers: Vec::new(),
            macs: Vec::new(),
            compression: SshConfigProfile::compression_for(false),
            allow_legacy: false,
            schema_version: SshConfigProfile::SCHEMA_VERSION,
        };
        save_ssh_profile(&store, &profile);
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        assert_eq!(state.context().ssh_profiles.len(), 1);

        state.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Profile(Some(
            profile.id,
        )))));
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        let ProtocolConfig::Ssh(config) = stored(&dir, sw.id).protocol else {
            panic!("ssh config");
        };
        assert_eq!(config.algorithm_profile, Some(profile.id));
    }

    #[test]
    fn an_edit_changes_only_its_fields_in_the_stored_session() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        // A script retags the session while the dialog is open.
        let mut retagged = sw.clone();
        retagged.tags = vec!["scripted".to_owned()];
        save_session(&store, &retagged);

        state.edit(Edit::Name("renamed".to_owned()));
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        let saved = stored(&dir, sw.id);
        assert_eq!(saved.name, "renamed");
        assert_eq!(saved.tags, vec!["scripted".to_owned()], "read-modify-write");
    }

    #[test]
    fn a_locked_field_is_excluded_from_the_saved_edit() {
        let lab = folder("Lab", None);
        let bastion = ssh_session("bastion", lab.id, "b");
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        if let ProtocolConfig::Ssh(config) = &mut sw.protocol {
            config.proxy = Some(ProxyRef::Session(bastion.id).into());
        }
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[bastion.clone(), sw.clone()]);
        let policy = FieldPolicy::locking([FieldId::Jump]);
        let mut state = open_edit(&store, sw.id, policy);
        assert_eq!(
            state.form().field_state(FieldId::Jump),
            crate::settings_screen::RowState::AdminLocked
        );

        state.edit(Edit::Jump(JumpDraft::None));
        state.edit(Edit::Host("new.example".to_owned()));
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        let saved = stored(&dir, sw.id);
        assert_eq!(saved.protocol.proxy(), Some(&ProxyRef::Session(bastion.id)));
        let ProtocolConfig::Ssh(config) = &saved.protocol else {
            panic!("ssh config");
        };
        assert_eq!(config.host, "new.example");
    }

    #[test]
    fn a_jump_host_that_would_loop_is_refused_and_nothing_is_written() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "a");
        let mut b = ssh_session("b", lab.id, "b");
        if let ProtocolConfig::Ssh(config) = &mut b.protocol {
            config.proxy = Some(ProxyRef::Session(a.id).into());
        }
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut state = open_edit(&store, a.id, FieldPolicy::default());

        state.edit(Edit::Jump(JumpDraft::Session(b.id)));
        let outcome = state.save(&store);

        assert_eq!(outcome, SaveOutcome::Blocked);
        assert_eq!(
            state.errors().iter().map(|e| e.kind).collect::<Vec<_>>(),
            vec![ErrorKind::JumpLoop]
        );
        assert_eq!(stored(&dir, a.id), a);
    }

    #[test]
    fn a_jump_host_that_started_a_loop_after_the_dialog_opened_is_refused_at_save() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "a");
        let b = ssh_session("b", lab.id, "b");
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut state = open_edit(&store, a.id, FieldPolicy::default());
        state.edit(Edit::Jump(JumpDraft::Session(b.id)));
        // Another process makes b jump through a while the dialog is open.
        let mut b_loops = b.clone();
        if let ProtocolConfig::Ssh(config) = &mut b_loops.protocol {
            config.proxy = Some(ProxyRef::Session(a.id).into());
        }
        save_session(&store, &b_loops);

        let outcome = state.save(&store);

        assert_eq!(outcome, SaveOutcome::Failed);
        assert!(state.save_error().is_some());
        assert_eq!(state.tab(), Tab::General);
        assert_eq!(stored(&dir, a.id), a, "nothing was written");
    }

    #[test]
    fn a_jump_host_removed_after_the_dialog_opened_is_refused_at_save() {
        let lab = folder("Lab", None);
        let a = ssh_session("a", lab.id, "a");
        let b = ssh_session("b", lab.id, "b");
        let (_dir, store) = store_with(std::slice::from_ref(&lab), &[a.clone(), b.clone()]);
        let mut state = open_edit(&store, a.id, FieldPolicy::default());
        state.edit(Edit::Jump(JumpDraft::Session(b.id)));
        delete_session(&store, b.id);

        assert_eq!(state.save(&store), SaveOutcome::Failed);
    }

    #[test]
    fn cancel_closes_at_once_when_nothing_changed() {
        let (_dir, store) = store_with(&[], &[]);
        let mut state = open_new(&store, None, FieldPolicy::default());

        assert_eq!(state.request_cancel(), CancelOutcome::Close);
    }

    #[test]
    fn cancel_asks_once_after_a_change_and_editing_resets_the_question() {
        let (_dir, store) = store_with(&[], &[]);
        let mut state = open_new(&store, None, FieldPolicy::default());
        state.edit(Edit::Name("draft".to_owned()));

        assert_eq!(state.request_cancel(), CancelOutcome::Confirm);
        assert!(state.is_confirming_discard());
        assert_eq!(state.request_cancel(), CancelOutcome::Close);

        state.keep_editing();
        assert!(!state.is_confirming_discard());
        assert_eq!(state.request_cancel(), CancelOutcome::Confirm);
        state.edit(Edit::Host("h".to_owned()));
        assert!(!state.is_confirming_discard());
    }

    #[test]
    fn saving_an_edit_whose_protocol_changed_underneath_is_refused() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        let mut telnet = sw.clone();
        telnet.protocol = super::super::protocol_tabs::blank_config(ProtocolKind::Telnet);
        save_session(&store, &telnet);
        // The file holds the terminal type the blank config inherits.
        let telnet = stored(&dir, sw.id);
        state.edit(Edit::Name("renamed".to_owned()));

        assert_eq!(state.save(&store), SaveOutcome::Failed);
        assert_eq!(stored(&dir, sw.id), telnet);
    }

    #[test]
    fn a_stored_ssh_session_edits_back_to_the_same_values_when_untouched() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        if let ProtocolConfig::Ssh(config) = &mut sw.protocol {
            config.auth_method = Some(SshAuthMethod::KeyboardInteractive);
            config.credential = Some(CredentialRef::random().into());
        }
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        assert!(!state.form().is_dirty());

        assert_eq!(state.save(&store), SaveOutcome::Saved);

        assert_eq!(stored(&dir, sw.id), sw);
    }
}
