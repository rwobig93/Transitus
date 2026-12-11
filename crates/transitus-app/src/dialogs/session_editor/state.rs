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
//! - Picking another protocol for a saved session asks first, as it starts the protocol fields over.
//! - Turning on the cleartext opt-in asks first; a save refused because the session connects
//!   through itself by what it inherits offers to set it to connect directly.

use std::ops::{Deref, DerefMut};

use iced::widget::text_editor;
use transitus_core::model::{ProtocolProfileId, ScopeTarget};
use transitus_core::profiles::ConnectLoop;

use super::chrome::EditorChrome;
use super::form::{Edit, EditorMode, FieldId, FormError, SessionForm};
use super::general::JumpDraft;
use super::protocol_tabs::ProtocolKind;
use super::script_params::{ParamsEdit, ScriptParams};
use super::sections::SectionId;
use super::ssh_smartcard::KeyListing;
use super::store::{Destination, EditorContext, EditorError, EditorStore, SessionInfo};
use crate::settings_screen::RowState;
use crate::strings;

/// One tab of the dialog: the General tab, the tab of the session's protocol, or the Tags tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    General,
    Protocol(ProtocolKind),
    Tags,
}

impl Tab {
    /// The tabs of a session of `kind`: General, the protocol's own when it has one, and Tags.
    pub fn strip(kind: ProtocolKind) -> Vec<Self> {
        let mut tabs = vec![Self::General];
        tabs.extend(Self::protocol(kind));
        tabs.push(Self::Tags);
        tabs
    }

    /// The tab that holds `field` for a session of `kind`.
    pub fn of_field(field: FieldId, kind: ProtocolKind) -> Self {
        SectionId::of_field(field).map_or(Self::Tags, |section| section.tab(kind))
    }

    /// The tab of `kind`'s own settings; a protocol without one has none.
    pub fn protocol(kind: ProtocolKind) -> Option<Self> {
        kind.has_tab().then_some(Self::Protocol(kind))
    }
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
    chrome: EditorChrome,
    /// The question before the cleartext opt-in is turned on is showing.
    confirm_cleartext: bool,
    /// The protocol picked for a saved session, waiting for the answer to the question that
    /// says what the switch resets.
    pending_protocol: Option<ProtocolKind>,
    /// The name of the edited session when a save was refused because it connects through
    /// itself by what it inherits, which "connect directly" fixes.
    loop_fix: Option<String>,
    /// The notes box, in step with the form's notes.
    notes: text_editor::Content,
    /// The defaults scripts' parameters take for the session or profile; `None` until the
    /// context offers scripts and the target is known.
    scripts: Option<ScriptParams>,
    /// What the scripts' defaults are for; a profile's is set by [`Self::set_profile`].
    target: Option<ScopeTarget>,
    /// Whether to warn when another saved session connects to the same place as the draft.
    warn_duplicate: bool,
}

impl Deref for EditorState {
    type Target = EditorChrome;

    fn deref(&self) -> &Self::Target {
        &self.chrome
    }
}

impl DerefMut for EditorState {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.chrome
    }
}

impl EditorState {
    pub fn new(mut form: SessionForm, context: EditorContext) -> Self {
        form.set_parents(Self::parents_of(&context));
        let mut chrome = EditorChrome::new();
        chrome.apply_section_settings(form.policy().sections());
        let target = (form.mode() == EditorMode::Session).then(|| ScopeTarget::Session(form.id()));
        let mut state = Self {
            notes: text_editor::Content::with_text(&form.general().notes),
            form,
            context,
            chrome,
            confirm_cleartext: false,
            pending_protocol: None,
            loop_fix: None,
            scripts: None,
            target,
            warn_duplicate: false,
        };
        state.offer_scripts();
        state
    }

    /// Turns on the warning about a saved session that connects to the same place as the draft.
    pub fn warning_duplicates(mut self) -> Self {
        self.warn_duplicate = true;
        self
    }

    /// The saved session the draft duplicates (same protocol, host, port and user name), when
    /// the warning is on.
    pub fn duplicate(&self) -> Option<&SessionInfo> {
        if !self.warn_duplicate {
            return None;
        }
        let destination = Destination::of(&self.form.draft())?;
        self.context
            .sessions
            .iter()
            .find(|session| session.connects_to(&destination))
    }

    /// Makes the form the editor of protocol profile `id`, which the Script parameters section
    /// sets defaults for.
    pub fn set_profile(&mut self, id: ProtocolProfileId) {
        self.target = Some(ScopeTarget::Profile(id));
        self.offer_scripts();
    }

    /// Builds the Script parameters section once there is something to offer it and a target.
    fn offer_scripts(&mut self) {
        if self.scripts.is_some() {
            return;
        }
        if let (Some(target), Some(offer)) = (self.target, &self.context.scripts)
            && !offer.scripts.is_empty()
        {
            self.scripts = Some(ScriptParams::new(offer, target));
        }
    }

    /// The Script parameters section, when scripts with parameters are offered.
    pub fn scripts(&self) -> Option<&ScriptParams> {
        self.scripts.as_ref()
    }

    /// Applies an edit of the Script parameters section.
    pub fn edit_scripts(&mut self, edit: ParamsEdit) {
        self.chrome.confirm_discard = false;
        self.chrome.save_error = None;
        if let Some(scripts) = &mut self.scripts {
            scripts.apply(edit);
        }
    }

    /// Whether the Script parameters section holds changes that are not saved.
    pub fn scripts_dirty(&self) -> bool {
        self.scripts.as_ref().is_some_and(ScriptParams::is_dirty)
    }

    /// Writes the Script parameters section.
    pub fn save_scripts(&mut self) -> Result<(), String> {
        self.scripts.as_mut().map_or(Ok(()), ScriptParams::save)
    }

    /// Takes the Script parameters section of `other`, with what was typed in it.
    pub fn take_scripts_of(&mut self, other: &mut Self) {
        self.scripts = other.scripts.take();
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

    /// Replaces the monitors and smart card readers the RDP tab offers.
    pub fn set_host(&mut self, choices: &super::HostChoices) {
        self.context.set_host(choices);
    }

    /// Replaces everything the pickers offer, keeping the form as edited.
    pub fn set_context(&mut self, context: EditorContext) {
        self.form.set_parents(Self::parents_of(&context));
        self.context = context;
        self.offer_scripts();
    }

    /// Replaces the vault credentials the pickers offer, whose tags also decide what the
    /// draft's unset credential resolves to.
    pub fn set_credentials(&mut self, credentials: Vec<crate::session_lock::CredentialName>) {
        self.context.set_credentials(credentials);
        self.form.set_parents(Self::parents_of(&self.context));
    }

    /// The profiles of `context` with the tags of its credentials.
    fn parents_of(context: &EditorContext) -> super::inherit::ParentProfiles {
        context
            .parents
            .with_tag_credentials(crate::session_lock::CredentialName::tag_credentials(
                &context.credentials,
            ))
    }

    /// Replaces what the SSH tab knows about the smart card keys.
    pub fn set_card_keys(&mut self, keys: KeyListing) {
        self.context.smartcard_keys = keys;
    }

    /// The protocol waiting for the answer to the switch question.
    pub fn pending_protocol(&self) -> Option<ProtocolKind> {
        self.pending_protocol
    }

    /// Whether the switch to `kind` would clear the session's credential, which `kind` lacks.
    pub fn switch_drops_credential(&self, kind: ProtocolKind) -> bool {
        !kind.has_credential() && self.form.general().credential.is_some()
    }

    /// The answer to the switch question: `confirm` changes the protocol, otherwise the form
    /// stays as it was.
    pub fn answer_protocol_switch(&mut self, confirm: bool) {
        if let Some(kind) = self.pending_protocol.take()
            && confirm
        {
            self.apply_edit(Edit::Kind(kind));
        }
    }

    /// The tabs to offer: General, the one of the session's protocol, and Tags unless the form
    /// has no tags (a protocol profile).
    pub fn tabs(&self) -> Vec<Tab> {
        let mut tabs = Tab::strip(self.form.kind());
        if !self.form.shows(FieldId::Tags) {
            tabs.retain(|&tab| tab != Tab::Tags);
        }
        tabs
    }

    /// Shows `tab` if it is one of [`EditorState::tabs`].
    pub fn select_tab(&mut self, tab: Tab) {
        if self.tabs().contains(&tab) {
            self.chrome.tab = tab;
        }
    }

    /// Applies an edit. A refused edit (a locked field) changes nothing and is logged.
    pub fn edit(&mut self, edit: Edit) {
        self.chrome.confirm_discard = false;
        self.confirm_cleartext = false;
        self.pending_protocol = None;
        if let Edit::Kind(kind) = &edit
            && self.form.accepts_kind(*kind)
            && self.form.asks_before_switching(*kind)
        {
            self.pending_protocol = Some(*kind);
            return;
        }
        self.apply_edit(edit);
    }

    fn apply_edit(&mut self, edit: Edit) {
        match self.form.edit(edit) {
            Ok(()) => {
                self.chrome.save_error = None;
                self.loop_fix = None;
                if matches!(self.chrome.tab, Tab::Protocol(_)) {
                    self.chrome.tab = Tab::protocol(self.form.kind()).unwrap_or(Tab::General);
                }
            }
            Err(rejected) => {
                tracing::warn!(field = ?rejected.0, "ignored an edit of a field that cannot be edited");
            }
        }
    }

    /// Whether committing the host draft would switch the form to a local shell.
    pub fn switches_to_local(&self) -> bool {
        self.form.switches_to_local()
    }

    /// Commits the host draft: a new session whose host is `localhost` switches to a local shell.
    /// Returns whether it did.
    pub fn commit_host(&mut self) -> bool {
        if !self.form.commit_host() {
            return false;
        }
        self.chrome.confirm_discard = false;
        self.confirm_cleartext = false;
        self.chrome.save_error = None;
        self.loop_fix = None;
        true
    }

    /// Asks before the cleartext opt-in is turned on; nothing is asked while it cannot be edited.
    pub fn ask_cleartext(&mut self) {
        self.chrome.confirm_discard = false;
        self.pending_protocol = None;
        self.confirm_cleartext =
            self.form.field_state(FieldId::CleartextCredential) == RowState::Editable;
    }

    pub fn is_confirming_cleartext(&self) -> bool {
        self.confirm_cleartext
    }

    /// The answer to the cleartext question: `allow` turns the opt-in on, otherwise the row stays
    /// as it was.
    pub fn answer_cleartext(&mut self, allow: bool) {
        self.confirm_cleartext = false;
        if allow {
            self.edit(Edit::Cleartext(Some(true)));
        }
    }

    /// The session "connect directly" would fix, after a save refused for its loop.
    pub fn loop_fix(&self) -> Option<&str> {
        self.loop_fix.as_deref()
    }

    /// Sets the edited session to connect directly, which ends the loop it made through what it
    /// inherits; the next save writes it.
    pub fn connect_directly(&mut self) {
        if self.loop_fix.is_some() {
            self.edit(Edit::Jump(JumpDraft::None));
        }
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
        self.confirm_cleartext = false;
        self.pending_protocol = None;
        let dirty = self.form.is_dirty() || self.scripts_dirty();
        self.chrome.ask_to_discard(dirty)
    }

    /// Validates and writes the form through `store`.
    pub fn save(&mut self, store: &EditorStore) -> SaveOutcome {
        self.chrome.show_errors = true;
        self.chrome.confirm_discard = false;
        self.confirm_cleartext = false;
        self.pending_protocol = None;
        self.chrome.save_error = None;
        self.loop_fix = None;
        let errors = self.form.validate(&self.context);
        if !errors.is_empty() {
            self.reveal_errors(&errors);
            return SaveOutcome::Blocked;
        }
        if let Some(problem) = self.scripts.as_ref().and_then(ScriptParams::problem) {
            self.chrome.tab = Tab::General;
            self.chrome.open_section(SectionId::Scripts);
            self.chrome.save_error = Some(problem);
            return SaveOutcome::Blocked;
        }
        if let Err(error) = store.save(&self.form) {
            self.fail(&error);
            return SaveOutcome::Failed;
        }
        match self.save_scripts() {
            Ok(()) => SaveOutcome::Saved,
            Err(reason) => {
                self.chrome.tab = Tab::General;
                self.chrome.open_section(SectionId::Scripts);
                self.chrome.save_error = Some(reason);
                SaveOutcome::Failed
            }
        }
    }

    /// Records that a save could not be attempted or completed.
    pub fn fail(&mut self, error: &EditorError) {
        match error {
            EditorError::Invalid(found) => self.reveal_errors(std::slice::from_ref(found)),
            EditorError::Loop(found) => {
                self.chrome.tab = Tab::General;
                self.chrome.open_section(SectionId::Jump);
                self.loop_fix = self.fixable_loop(found);
            }
            _ => {}
        }
        self.chrome.save_error = Some(strings::editor_error(error));
    }

    /// The name of the edited session when `found` is that session connecting through itself by
    /// what it inherits and its connect through can be edited here.
    fn fixable_loop(&self, found: &ConnectLoop) -> Option<String> {
        let ConnectLoop::Cycle {
            path,
            self_loop: Some(looping),
        } = found
        else {
            return None;
        };
        let editable = self.form.field_state(FieldId::Jump) == RowState::Editable;
        if *looping != self.form.id() || !editable {
            return None;
        }
        path.first().map(|step| step.name.clone())
    }

    /// Shows the tab of the first of `errors` and opens every section that holds one.
    fn reveal_errors(&mut self, errors: &[FormError]) {
        if let Some(first) = errors.first() {
            self.chrome.tab = Tab::of_field(first.field, self.form.kind());
        }
        for error in errors {
            if let Some(section) = SectionId::of_field(error.field) {
                self.chrome.open_section(section);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        CredentialRef, FolderId, ProtocolConfig, ProtocolProfileId, ProxyRef, Session,
        SessionAccent, SessionId, SshAuthMethod, SshConfigProfile, SshConfigProfileId,
        WordDelimiters,
    };
    use transitus_core::storage::TypedStore;

    use super::super::form::{ErrorKind, FieldId, FieldPolicy, FormError};
    use super::super::general::{CredentialUnit, JumpDraft};
    use super::super::protocol_tabs::{ProtocolEdit, SerialEdit, SshEdit};
    use super::super::store::test_support::*;
    use super::*;
    use crate::widgets::list_editor::ListEdit;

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

    fn add_tag(state: &mut EditorState, tag: &str) {
        state.edit(Edit::Tags(ListEdit::Input(tag.to_owned())));
        state.edit(Edit::Tags(ListEdit::Add));
    }

    fn listed_tags(state: &EditorState) -> Vec<String> {
        state.form().general().tags.entries().to_vec()
    }

    #[test]
    fn a_script_retag_survives_a_save_that_leaves_the_tags_alone() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        sw.tags = vec!["old".to_owned()];
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        assert_eq!(listed_tags(&state), ["old"]);
        let mut retagged = sw.clone();
        retagged.tags = vec!["scripted".to_owned(), "a,b".to_owned()];
        save_session(&store, &retagged);

        state.edit(Edit::Description("edited".to_owned()));
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        assert_eq!(stored(&dir, sw.id).tags, retagged.tags);
    }

    #[test]
    fn a_stored_tag_order_is_kept_until_the_tags_are_edited() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        sw.tags = vec!["zeta".to_owned(), "alpha".to_owned()];
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        assert_eq!(listed_tags(&state), ["alpha", "zeta"], "shown sorted");

        state.edit(Edit::Description("edited".to_owned()));
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        assert_eq!(stored(&dir, sw.id).tags, sw.tags, "not rewritten");
    }

    #[test]
    fn adding_a_tag_saves_the_sorted_list_over_a_concurrent_retag() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        sw.tags.clear();
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        let mut retagged = sw.clone();
        retagged.tags = vec!["scripted".to_owned()];
        save_session(&store, &retagged);

        add_tag(&mut state, " lab ");
        add_tag(&mut state, "core");
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        assert_eq!(stored(&dir, sw.id).tags, ["core", "lab"]);
    }

    #[test]
    fn tags_differing_in_case_are_both_kept_and_an_exact_repeat_is_refused() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        sw.tags.clear();
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());

        add_tag(&mut state, "core");
        add_tag(&mut state, "Core");
        assert_eq!(listed_tags(&state), ["Core", "core"]);
        assert_eq!(state.form().general().tags.error(), None);

        add_tag(&mut state, "core");
        assert_eq!(listed_tags(&state), ["Core", "core"]);
        assert_eq!(
            state.form().general().tags.error(),
            Some(strings::EDITOR_TAGS_DUPLICATE)
        );

        assert_eq!(state.save(&store), SaveOutcome::Saved);
        assert_eq!(stored(&dir, sw.id).tags, ["Core", "core"]);
    }

    #[test]
    fn a_selected_tag_is_edited_in_place_and_removed() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        sw.tags = vec!["a".to_owned(), "b".to_owned(), "c".to_owned()];
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());

        state.edit(Edit::Tags(ListEdit::Select(0)));
        state.edit(Edit::Tags(ListEdit::Input("z".to_owned())));
        state.edit(Edit::Tags(ListEdit::Update));
        assert_eq!(listed_tags(&state), ["b", "c", "z"]);
        state.edit(Edit::Tags(ListEdit::Select(1)));
        state.edit(Edit::Tags(ListEdit::Remove));
        assert_eq!(listed_tags(&state), ["b", "z"]);
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        assert_eq!(stored(&dir, sw.id).tags, ["b", "z"]);
    }

    #[test]
    fn removing_every_tag_clears_the_tags() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        sw.tags = vec!["old".to_owned()];
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());

        state.edit(Edit::Tags(ListEdit::Select(0)));
        state.edit(Edit::Tags(ListEdit::Remove));
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        assert!(stored(&dir, sw.id).tags.is_empty());
    }

    #[test]
    fn an_invalid_tag_and_the_thirty_third_are_refused_with_a_message_and_not_listed() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        sw.tags = (0..31).map(|n| format!("t{n}")).collect();
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());

        add_tag(&mut state, &"x".repeat(257));
        assert_eq!(
            state.form().general().tags.error(),
            Some(strings::tag_error(transitus_core::model::TagError::TooLong))
        );
        add_tag(&mut state, "a,b");
        assert_eq!(
            state.form().general().tags.error(),
            Some(strings::tag_error(transitus_core::model::TagError::Comma))
        );
        assert_eq!(listed_tags(&state).len(), 31);

        add_tag(&mut state, "t31");
        assert_eq!(listed_tags(&state).len(), 32);
        add_tag(&mut state, "t32");
        assert_eq!(listed_tags(&state).len(), 32);
        assert_eq!(
            state.form().general().tags.error(),
            Some(strings::tag_error(transitus_core::model::TagError::TooMany))
        );

        assert_eq!(state.save(&store), SaveOutcome::Saved);
        assert_eq!(stored(&dir, sw.id).tags.len(), 32);
    }

    #[test]
    fn a_stored_list_over_the_limit_blocks_a_save_that_edits_the_tags_and_shows_the_tags_tab() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        sw.tags = (0..33).map(|n| format!("t{n}")).collect();
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());

        state.edit(Edit::Tags(ListEdit::Select(1)));
        state.edit(Edit::Tags(ListEdit::Input("u".to_owned())));
        state.edit(Edit::Tags(ListEdit::Update));

        assert_eq!(state.save(&store), SaveOutcome::Blocked);
        assert_eq!(
            state.errors(),
            vec![FormError::new(
                FieldId::Tags,
                ErrorKind::Tags(transitus_core::model::TagError::TooMany)
            )]
        );
        assert_eq!(state.tab(), Tab::Tags);
        assert_eq!(stored(&dir, sw.id).tags.len(), 33);
    }

    #[test]
    fn the_tags_tab_is_the_last_tab_of_every_protocol_and_of_a_profile() {
        for kind in ProtocolKind::ALL {
            assert_eq!(Tab::strip(kind).last(), Some(&Tab::Tags));
        }
        let profile = transitus_core::model::SshProtocolProfile::empty("Lab".to_owned());
        let form = SessionForm::for_profile(&profile, FieldPolicy::default());
        let state = EditorState::new(form, EditorContext::default());
        assert_eq!(state.tabs().last(), Some(&Tab::Tags));
    }

    #[test]
    fn choosing_a_color_saves_it_and_none_clears_it() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());

        state.edit(Edit::Accent(Some(SessionAccent::Orange)));
        assert!(state.form().is_dirty());
        assert_eq!(state.save(&store), SaveOutcome::Saved);
        assert_eq!(stored(&dir, sw.id).accent, Some(SessionAccent::Orange));

        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        assert_eq!(state.form().general().accent, Some(SessionAccent::Orange));
        state.edit(Edit::Accent(None));
        assert_eq!(state.save(&store), SaveOutcome::Saved);
        assert_eq!(stored(&dir, sw.id).accent, None);
    }

    #[test]
    fn a_typed_hex_saves_as_a_custom_color_in_either_form_and_a_palette_color_replaces_it() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let custom = |r, g, b| {
            Some(SessionAccent::Custom(transitus_core::model::Rgb {
                r,
                g,
                b,
            }))
        };

        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        state.edit(Edit::AccentCustom);
        state.edit(Edit::AccentCustomText("#fa0".to_owned()));
        assert_eq!(state.save(&store), SaveOutcome::Saved);
        assert_eq!(stored(&dir, sw.id).accent, custom(0xff, 0xaa, 0));

        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        assert!(state.form().general().accent_is_custom());
        assert_eq!(state.form().general().accent_hex(), "#ffaa00");
        state.edit(Edit::AccentCustomText("1a2B3c".to_owned()));
        assert_eq!(state.save(&store), SaveOutcome::Saved);
        assert_eq!(stored(&dir, sw.id).accent, custom(0x1a, 0x2b, 0x3c));

        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        state.edit(Edit::Accent(Some(SessionAccent::Teal)));
        assert!(!state.form().general().accent_is_custom());
        assert_eq!(state.save(&store), SaveOutcome::Saved);
        assert_eq!(stored(&dir, sw.id).accent, Some(SessionAccent::Teal));

        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        state.edit(Edit::AccentCustom);
        state.edit(Edit::Accent(None));
        assert_eq!(state.save(&store), SaveOutcome::Saved);
        assert_eq!(stored(&dir, sw.id).accent, None);
    }

    #[test]
    fn an_invalid_custom_hex_blocks_the_save_and_writes_nothing() {
        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        sw.accent = Some(SessionAccent::Orange);
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));

        for bad in ["", "#12", "#12345g", "red"] {
            let mut state = open_edit(&store, sw.id, FieldPolicy::default());
            state.edit(Edit::AccentCustom);
            state.edit(Edit::AccentCustomText(bad.to_owned()));
            assert_eq!(state.save(&store), SaveOutcome::Blocked, "{bad:?}");
            assert!(
                state
                    .errors()
                    .iter()
                    .any(|e| e.field == FieldId::Accent && e.kind == ErrorKind::AccentInvalid),
                "{bad:?}"
            );
            assert_eq!(
                stored(&dir, sw.id).accent,
                Some(SessionAccent::Orange),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_script_recolor_survives_a_save_that_leaves_the_color_row_alone() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut state = open_edit(&store, sw.id, FieldPolicy::default());
        let mut recolored = sw.clone();
        recolored.accent = Some(SessionAccent::Pink);
        save_session(&store, &recolored);

        state.edit(Edit::Description("edited".to_owned()));
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        assert_eq!(stored(&dir, sw.id).accent, Some(SessionAccent::Pink));
    }

    #[test]
    fn a_new_session_takes_the_chosen_color() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut state = open_new(&store, Some(lab.id), FieldPolicy::default());
        state.edit(Edit::Name("fresh".to_owned()));
        state.edit(Edit::Host("10.0.0.9".to_owned()));
        state.edit(Edit::Accent(Some(SessionAccent::Gray)));

        assert_eq!(state.save(&store), SaveOutcome::Saved);

        let ids = TypedStore::<transitus_core::model::Session>::open(dir.path(), 1)
            .expect("open")
            .list()
            .expect("list");
        assert_eq!(ids.len(), 1);
        assert_eq!(stored(&dir, ids[0]).accent, Some(SessionAccent::Gray));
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
    fn a_jump_host_that_would_loop_is_refused_naming_the_path_and_nothing_is_written() {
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

        assert_eq!(outcome, SaveOutcome::Failed);
        let reason = state.save_error().expect("a reason");
        assert!(reason.ends_with("a -> b -> a"), "{reason}");
        assert_eq!(
            state.loop_fix(),
            None,
            "the session's own choice is the loop"
        );
        assert_eq!(stored(&dir, a.id), a);
    }

    /// A store holding `s` and an SSH profile that connects through `s`, the SSH default when
    /// `default`.
    fn with_profile_through(
        s: &transitus_core::model::Session,
        default: bool,
    ) -> (
        tempfile::TempDir,
        EditorStore,
        transitus_core::model::ProtocolProfileId,
    ) {
        use transitus_core::model::{ConnectThroughOverrides, SshProtocolProfile};
        use transitus_core::profiles::{ProfileStore, Profiles};

        let (dir, store) = store_with(&[], std::slice::from_ref(s));
        let profile = SshProtocolProfile {
            connect_through: ConnectThroughOverrides {
                connect_through: Some(ProxyRef::Session(s.id).into()),
            },
            ..SshProtocolProfile::empty("Through S".to_owned())
        };
        ProfileStore::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&profile)
            .expect("save");
        if default {
            Profiles::<SshProtocolProfile>::open(dir.path())
                .expect("open")
                .set_default(Some(profile.id))
                .expect("default");
        }
        (dir, store, profile.id)
    }

    #[test]
    fn a_session_that_loops_through_its_profile_is_refused_and_connect_directly_fixes_it() {
        let mut s = ssh_session("S", FolderId::random(), "s.example");
        s.folder = None;
        if let ProtocolConfig::Ssh(config) = &mut s.protocol {
            config.proxy = Some(ProxyRef::http("proxy.example", 3128, None).into());
        }
        let (dir, store, _) = with_profile_through(&s, true);
        let mut state = open_edit(&store, s.id, FieldPolicy::default());
        state.edit(Edit::Name("S renamed".to_owned()));
        // Inheriting the default profile makes S connect through itself.
        state.edit(Edit::Inherit(FieldId::Jump));

        assert_eq!(state.save(&store), SaveOutcome::Failed);
        let reason = state.save_error().expect("a reason").to_owned();
        assert!(reason.ends_with("S renamed -> S renamed"), "{reason}");
        assert_eq!(state.loop_fix(), Some("S renamed"));
        assert_eq!(stored(&dir, s.id), s, "nothing was written");

        state.connect_directly();
        assert_eq!(state.loop_fix(), None);
        assert_eq!(state.form().general().jump, JumpDraft::None);
        assert_eq!(state.save(&store), SaveOutcome::Saved);
        assert_eq!(stored(&dir, s.id).name, "S renamed");
    }

    #[test]
    fn no_fix_is_offered_while_the_connect_through_is_locked() {
        let mut s = ssh_session("S", FolderId::random(), "s.example");
        s.folder = None;
        let (_dir, store, through) = with_profile_through(&s, false);
        let mut state = open_edit(&store, s.id, FieldPolicy::locking([FieldId::Jump]));
        state.edit(Edit::ProtocolProfile(Some(through)));

        assert_eq!(state.save(&store), SaveOutcome::Failed);
        assert!(state.save_error().is_some());
        assert_eq!(state.loop_fix(), None);
        state.connect_directly();
        assert_ne!(state.form().general().jump, JumpDraft::None);
    }

    fn vnc_state(store: &EditorStore) -> EditorState {
        let mut state = open_new(store, None, FieldPolicy::default());
        state.edit(Edit::Name("desk".to_owned()));
        state.edit(Edit::Host("10.0.0.9".to_owned()));
        state.edit(Edit::Kind(ProtocolKind::Vnc));
        state
    }

    fn cleartext(state: &EditorState) -> Option<bool> {
        match state.form().new_session_record().protocol {
            ProtocolConfig::Vnc(config) => config.allow_cleartext_credential,
            other => panic!("vnc, got {other:?}"),
        }
    }

    #[test]
    fn turning_the_cleartext_opt_in_on_asks_and_cancel_keeps_the_row_as_it_was() {
        let (_dir, store) = store_with(&[], &[]);
        let mut state = vnc_state(&store);

        state.ask_cleartext();
        assert!(state.is_confirming_cleartext());
        state.answer_cleartext(false);
        assert!(!state.is_confirming_cleartext());
        assert_eq!(cleartext(&state), None, "cancel stores nothing");

        state.edit(Edit::Cleartext(Some(false)));
        state.ask_cleartext();
        state.answer_cleartext(false);
        assert_eq!(cleartext(&state), Some(false), "cancel keeps off");

        state.ask_cleartext();
        state.answer_cleartext(true);
        assert_eq!(cleartext(&state), Some(true));
    }

    #[test]
    fn a_locked_cleartext_opt_in_asks_nothing() {
        let (_dir, store) = store_with(&[], &[]);
        let data = store.load_data(None, None).expect("load");
        let policy = FieldPolicy::locking([FieldId::CleartextCredential]);
        let mut state = EditorState::new(SessionForm::new_session(None, policy), data.context);
        state.edit(Edit::Kind(ProtocolKind::Vnc));

        state.ask_cleartext();

        assert!(!state.is_confirming_cleartext());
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

    /// A saved SSH session with every protocol field set and the shared fields filled.
    fn configured_ssh(folder: FolderId, credential: CredentialRef) -> Session {
        let mut s = ssh_session("core", folder, "10.0.0.1");
        s.notes = "rack 4".to_owned();
        s.accent = Some(SessionAccent::Gray);
        s.protocol_profile = Some(ProtocolProfileId::random());
        s.terminal.word_delimiters = WordDelimiters::new("|");
        s.terminal.scripts_read_blocked = true;
        if let ProtocolConfig::Ssh(config) = &mut s.protocol {
            config.port = Some(2222);
            config.credential = Some(credential.into());
            config.proxy = Some(ProxyRef::http("proxy.example", 3128, None).into());
        }
        s
    }

    #[test]
    fn switching_a_saved_session_to_rdp_asks_then_resets_the_protocol_fields_and_keeps_the_rest() {
        let lab = folder("Lab", None);
        let credential = CredentialRef::random();
        let ssh = configured_ssh(lab.id, credential);
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&ssh));
        let mut state = open_edit(&store, ssh.id, FieldPolicy::default());

        state.edit(Edit::Kind(ProtocolKind::Rdp));
        assert_eq!(state.pending_protocol(), Some(ProtocolKind::Rdp));
        assert_eq!(
            state.form().kind(),
            ProtocolKind::Ssh,
            "nothing changed yet"
        );
        state.answer_protocol_switch(true);
        assert_eq!(state.pending_protocol(), None);
        let mut as_new = SessionForm::new_session(None, FieldPolicy::default());
        as_new.edit(Edit::Kind(ProtocolKind::Rdp)).expect("rdp");
        assert_eq!(
            state.form().protocols(),
            as_new.protocols(),
            "the protocol drafts are those of a new RDP session"
        );
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        let saved = stored(&dir, ssh.id);
        let ProtocolConfig::Rdp(config) = &saved.protocol else {
            panic!("rdp config, got {:?}", saved.protocol);
        };
        assert_eq!(config.host, "10.0.0.1");
        assert_eq!(config.port, None, "the port inherits the RDP default");
        assert_eq!(saved.protocol.proxy(), None);
        assert_eq!(saved.protocol.credential(), Some(credential));
        assert_eq!(saved.protocol_profile, None);
        assert_eq!(saved.name, "core");
        assert_eq!(saved.folder, Some(lab.id));
        assert_eq!(saved.tags, ssh.tags);
        assert_eq!(saved.notes, "rack 4");
        assert_eq!(saved.accent, Some(SessionAccent::Gray));
        assert_eq!(saved.terminal.word_delimiters, WordDelimiters::default());
        assert!(
            saved.terminal.scripts_read_blocked,
            "a privacy choice stays"
        );
    }

    #[test]
    fn cancelling_the_switch_question_leaves_the_session_as_it_was() {
        let lab = folder("Lab", None);
        let ssh = configured_ssh(lab.id, CredentialRef::random());
        let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&ssh));
        let mut state = open_edit(&store, ssh.id, FieldPolicy::default());

        state.edit(Edit::Kind(ProtocolKind::Telnet));
        state.answer_protocol_switch(false);

        assert_eq!(state.pending_protocol(), None);
        assert_eq!(state.form().kind(), ProtocolKind::Ssh);
        assert!(!state.form().is_dirty());
        assert_eq!(state.form().draft(), ssh);

        state.edit(Edit::Kind(ProtocolKind::Ssh));
        assert_eq!(
            state.pending_protocol(),
            None,
            "the same protocol asks nothing"
        );
    }

    #[test]
    fn switching_to_a_local_shell_clears_the_credential_and_says_so() {
        let lab = folder("Lab", None);
        let ssh = configured_ssh(lab.id, CredentialRef::random());
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&ssh));
        let mut state = open_edit(&store, ssh.id, FieldPolicy::default());

        state.edit(Edit::Kind(ProtocolKind::LocalShell));
        let kind = state.pending_protocol().expect("asked");
        assert!(state.switch_drops_credential(kind));
        assert!(
            strings::editor_protocol_switch_prompt(kind, true).contains("credential is cleared")
        );
        assert!(
            !strings::editor_protocol_switch_prompt(ProtocolKind::Rdp, false)
                .contains("credential")
        );
        state.answer_protocol_switch(true);
        assert_eq!(state.form().general().credential, CredentialUnit::default());
        assert_eq!(state.save(&store), SaveOutcome::Saved);

        let saved = stored(&dir, ssh.id);
        assert!(matches!(saved.protocol, ProtocolConfig::LocalShell(_)));
        assert_eq!(saved.name, "core");
    }

    #[test]
    fn a_new_session_switches_protocol_without_asking() {
        let (_dir, store) = store_with(&[], &[]);
        let mut state = open_new(&store, None, FieldPolicy::default());

        state.edit(Edit::Kind(ProtocolKind::Telnet));

        assert_eq!(state.pending_protocol(), None);
        assert_eq!(state.form().kind(), ProtocolKind::Telnet);
    }

    #[test]
    fn a_protocol_changed_elsewhere_while_the_editor_is_open_is_still_refused() {
        let lab = folder("Lab", None);
        let ssh = ssh_session("core", lab.id, "10.0.0.1");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&ssh));
        let mut state = open_edit(&store, ssh.id, FieldPolicy::default());
        let mut elsewhere = ssh.clone();
        elsewhere.protocol = super::super::protocol_tabs::blank_config(ProtocolKind::Telnet);
        TypedStore::<Session>::open(dir.path(), 1)
            .expect("open")
            .save(&elsewhere)
            .expect("save");
        state.edit(Edit::Name("renamed".to_owned()));

        assert_eq!(state.save(&store), SaveOutcome::Failed);
    }
}

#[cfg(test)]
mod section_tests {
    use std::collections::HashSet;

    use super::*;
    use crate::dialogs::session_editor::form::FieldPolicy;
    use crate::dialogs::session_editor::sections::SectionId;
    use crate::dialogs::session_editor::sections::SectionSettings;

    fn state() -> EditorState {
        EditorState::new(
            SessionForm::new_session(None, FieldPolicy::default()),
            EditorContext::default(),
        )
    }

    #[test]
    fn toggling_opens_a_closed_section_and_closes_an_open_one() {
        let mut state = state();

        state.toggle_section(SectionId::Notes);
        assert!(state.open_sections().contains(&SectionId::Notes));
        state.toggle_section(SectionId::Notes);
        assert!(!state.open_sections().contains(&SectionId::Notes));
    }

    #[test]
    fn collapse_all_closes_every_section_and_expand_all_opens_every_one() {
        let mut state = state();

        state.collapse_all_sections();
        assert!(state.open_sections().is_empty());
        state.expand_all_sections();
        assert_eq!(state.open_sections().len(), SectionId::ALL.len());
    }

    #[test]
    fn searching_leaves_the_open_set_alone_so_clearing_restores_the_view() {
        let mut state = state();
        state.open_section(SectionId::Notes);
        let before = state.open_sections().clone();

        state.set_search("note".to_owned());
        assert!(state.search().is_active());
        assert_eq!(state.open_sections(), &before);
        state.clear_search();
        assert!(!state.search().is_active());
        assert_eq!(state.open_sections(), &before);
    }

    #[test]
    fn the_policy_settings_reach_the_editor_when_it_opens() {
        let policy = FieldPolicy::default().with_sections(SectionSettings {
            collapse: false,
            expand_on_search: false,
        });
        let state = EditorState::new(
            SessionForm::new_session(None, policy),
            EditorContext::default(),
        );

        assert_eq!(state.open_sections().len(), SectionId::ALL.len());
        assert!(!state.expand_on_search());
        assert!(self::state().expand_on_search());
    }

    #[test]
    fn the_initial_set_follows_collapse_by_default() {
        let mut collapsed = state();
        collapsed.apply_section_settings(SectionSettings {
            collapse: true,
            ..SectionSettings::default()
        });
        let mut open = state();
        open.apply_section_settings(SectionSettings {
            collapse: false,
            ..SectionSettings::default()
        });

        assert_eq!(
            collapsed.open_sections(),
            &HashSet::from([SectionId::General])
        );
        assert_eq!(open.open_sections().len(), SectionId::ALL.len());
    }

    #[test]
    fn section_changes_never_mark_the_form_dirty() {
        let mut state = state();

        state.toggle_section(SectionId::Notes);
        state.collapse_all_sections();
        state.expand_all_sections();

        assert!(!state.form().is_dirty());
        assert!(!state.scripts_dirty());
    }
}
