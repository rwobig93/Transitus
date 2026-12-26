//! The session forms in [`EditorMode::Profile`](super::form::EditorMode): what the protocol
//! profile editor needs to edit the units of a protocol profile with the rows of the session
//! editor.
//!
//! A profile form wraps a carrier session of the profile's protocol, filled from the profile's
//! units. The rows edit the carrier; [`SessionForm::write_profile`] copies the edited units back
//! into the profile. A unit the profile does not set is unset in the carrier and the row shows
//! what the built-in baseline gives it. The groups handled here are the terminal, keepalive and
//! tab text units, the connection units (port, credential, cleartext opt-in, connect through,
//! the SSH forwarding options, smart card key, port knock and algorithms) and the protocol tab units
//! ([`ProtocolUnits`]).
//!
//! [`ProfileForm`] is what the protocol profile editor holds: such a form with the pickers'
//! choices, the tab shown and the cleartext question, drawn with the session editor's tabs.

use iced::widget::{column, container};
use iced::{Element, Length, Task};
use transitus_core::model::{
    AlgorithmChoice, CleartextOverrides, ConnectThroughOverrides, EndpointOverrides,
    FtpProtocolProfile, LocalShellProtocolProfile, LoginOverrides, ProtocolProfile,
    RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile, Session, SftpProtocolProfile,
    SshExtrasOverrides, SshProtocolProfile, TabTitleOverrides, TelnetProtocolProfile,
    TypographyOverrides, VncProtocolProfile,
};

use super::fields::FieldView;
use super::form::{EditorMode, FieldPolicy, SessionForm, blank_record};
use super::general::{GeneralForm, endpoint};
use super::inherit::session_kind;
use super::protocol_tabs::ProtocolForms;
use super::protocol_units::ProtocolUnits;
use super::script_params::ScriptParams;
use super::search::{self, Hits};
use super::ssh_smartcard::{KeyLister, KeyListing};
use super::state::{EditorState, Tab};
use super::store::{EditorContext, EditorError};
use super::{
    EditorIds, Message, ReaderSource, cleartext_question_in, editor_counts, editor_tab, sectioned,
    show_first_match,
};
use crate::dialogs::ModalKeys;
use crate::dialogs::popup::Popup;
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::widgets::tab_strip::{tab_pane, tab_strip};

/// The focus ids of the profile form: one form per profile window, numbered apart from the
/// session editors' windows.
const PROFILE_FORM_IDS: u64 = u64::MAX;

/// Work a profile form asks for that runs off the UI thread; [`ProfileForm::run`] runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormTask {
    /// Read the keys on the smart cards for the SSH tab's key picker.
    CardKeys,
    /// List the local smart card readers for the RDP tab again.
    Readers,
    /// Move the keyboard focus to the field search.
    FocusSearch,
}

/// A profile mode form with the pickers' choices: the session editor's General and protocol tabs
/// over the units of one protocol profile.
pub struct ProfileForm {
    state: EditorState,
    ids: EditorIds,
}

impl ProfileForm {
    /// A form over the units `profile` sets; `policy` locks rows as for a session and `context`
    /// is what the pickers offer.
    pub fn new(profile: &impl ProfileUnits, policy: FieldPolicy, context: EditorContext) -> Self {
        let mut state = EditorState::new(SessionForm::for_profile(profile, policy), context);
        state.set_profile(profile.profile_id());
        Self {
            state,
            ids: EditorIds::numbered(PROFILE_FORM_IDS),
        }
    }

    /// Writes the Script parameters section, once the profile itself is saved.
    pub fn save_scripts(&mut self) -> Result<(), String> {
        self.state.save_scripts()
    }

    /// Takes the Script parameters section of `other`, with what was typed in it.
    pub fn take_scripts_of(&mut self, other: &mut Self) {
        self.state.take_scripts_of(&mut other.state);
    }

    /// Shows what `other` showed: its tab, open sections, jump host filter and search.
    pub fn keep_view_of(&mut self, other: &Self) {
        self.state.select_tab(other.state.tab());
        self.state
            .set_open_sections(other.state.open_sections().clone());
        self.state
            .set_jump_filter(other.state.jump_filter().to_owned());
        self.state
            .set_search(other.state.search().query().to_owned());
    }

    /// Applies a message of the form's rows; the work it asks for, if any, is returned for the
    /// caller to run ([`Self::run`]) and hand the answer back.
    pub fn update(&mut self, message: Message) -> Option<FormTask> {
        match message {
            Message::Tab(tab) => self.state.select_tab(tab),
            Message::ToggleSection(id) => self.state.toggle_section(id),
            Message::CollapseAll => self.state.collapse_all_sections(),
            Message::ExpandAll => self.state.expand_all_sections(),
            Message::Edit(edit) => self.state.edit(edit),
            Message::ScriptParams(edit) => self.state.edit_scripts(edit),
            Message::JumpFilter(filter) => self.state.set_jump_filter(filter),
            Message::FieldSearch(query) => {
                self.state.set_search(query);
                show_first_match(&mut self.state, &self.ids);
            }
            Message::FieldSearchCleared => self.state.clear_search(),
            Message::FocusFieldSearch => return Some(FormTask::FocusSearch),
            Message::AskCleartext => self.state.ask_cleartext(),
            Message::CleartextAnswered(allow) => self.state.answer_cleartext(allow),
            Message::ListCardKeys if !self.state.context().smartcard_keys.is_listing() => {
                self.state.set_card_keys(KeyListing::Listing);
                return Some(FormTask::CardKeys);
            }
            Message::CardKeysListed { result, .. } => {
                self.state.set_card_keys(KeyListing::of(result));
            }
            Message::RefreshReaders => return Some(FormTask::Readers),
            Message::ReadersListed { readers, .. } => self.state.set_readers(readers),
            Message::HostListed { choices, .. } => self.state.set_host(&choices),
            _ => {}
        }
        None
    }

    /// Runs `task` off the UI thread; its message goes back to [`Self::update`].
    pub fn run(task: FormTask) -> Task<Message> {
        match task {
            FormTask::CardKeys => Task::perform(KeyLister::default().list(None), |result| {
                Message::CardKeysListed {
                    generation: 0,
                    result,
                }
            }),
            FormTask::Readers => Task::perform(ReaderSource::default().list(), |readers| {
                Message::ReadersListed {
                    generation: 0,
                    readers,
                }
            }),
            FormTask::FocusSearch => {
                iced::widget::operation::focus(EditorIds::numbered(PROFILE_FORM_IDS).search)
            }
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.state.form().is_dirty() || self.state.scripts_dirty()
    }

    #[cfg(test)]
    pub fn field_state(&self, field: super::form::FieldId) -> crate::settings_screen::RowState {
        self.state.form().field_state(field)
    }

    /// Everything wrong with the rows, worded for the user.
    pub fn problems(&self) -> Vec<String> {
        let mut problems: Vec<String> = self
            .state
            .form()
            .validate(self.state.context())
            .into_iter()
            .map(|error| strings::editor_error(&EditorError::Invalid(error)))
            .collect();
        problems.extend(self.state.scripts().and_then(ScriptParams::problem));
        problems
    }

    /// Writes the edited units into `profile`.
    pub fn write(&self, profile: &mut impl ProfileUnits) {
        self.state.form().write_profile(profile);
    }

    pub fn set_credentials(&mut self, credentials: Vec<CredentialName>) {
        self.state.set_credentials(credentials);
    }

    /// Offers the pickers `context` and `credentials` instead, keeping what was edited.
    pub fn set_context(&mut self, context: EditorContext, credentials: Vec<CredentialName>) {
        self.state.set_context(context);
        self.state.set_credentials(credentials);
    }

    /// The question before the cleartext opt-in is turned on, as a popup of kind `scope`, while
    /// it is asked.
    pub fn question(&self, scope: &'static str) -> Option<Popup<'static, Message>> {
        self.state
            .is_confirming_cleartext()
            .then(|| cleartext_question_in(scope, strings::PROFILE_CLEARTEXT_PROMPT))
    }

    /// What Escape and Enter answer the open question with: "Cancel", which leaves the row.
    pub fn cancel_question(&self) -> Option<Message> {
        self.state
            .is_confirming_cleartext()
            .then_some(Message::CleartextAnswered(false))
    }

    /// What Escape answers while the field search holds a query: clearing it.
    pub fn clear_search_message(&self) -> Option<Message> {
        self.state
            .search()
            .is_active()
            .then_some(Message::FieldSearchCleared)
    }

    /// The field search above the General tab and the protocol's tab; a row's problem shows
    /// under it as it is typed.
    pub fn view(&self) -> Element<'_, Message> {
        let state = &self.state;
        let counts = editor_counts(state, &self.ids, false);
        let errors = state.form().validate(state.context());
        let marks: Vec<Tab> = errors
            .iter()
            .map(|error| Tab::of_field(error.field, state.form().kind()))
            .collect();
        let tabs = tab_strip(
            search::tab_items(state.tabs(), counts.as_ref(), &marks),
            state.tab(),
            Message::Tab,
        );
        let hits = Hits::of(state.search());
        let fields = sectioned(
            FieldView::new(state.form(), &errors).searching(hits.as_ref()),
            state,
        );
        let content = editor_tab(state, &fields, &self.ids, state.tab(), None);
        let view = column![
            search::bar(state.search(), self.ids.search.clone()),
            tab_pane(tabs, container(content).width(Length::Fill))
        ]
        .spacing(style::SPACE_SM);
        ModalKeys::new("profile-fields")
            .find(Message::FocusFieldSearch)
            .wrap(view.into())
    }
}

/// A protocol profile of any kind, with the units the session rows edit: the tab text units they
/// all share, the groups only some kinds have (`None` otherwise; only a local shell has no login)
/// and the protocol tab units ([`ProtocolUnits`]).
pub trait ProfileUnits: ProtocolProfile + ProtocolUnits {
    fn tab_title_unit(&self) -> &TabTitleOverrides;

    fn tab_title_unit_mut(&mut self) -> &mut TabTitleOverrides;

    fn login_unit(&self) -> Option<&LoginOverrides> {
        None
    }

    fn login_unit_mut(&mut self) -> Option<&mut LoginOverrides> {
        None
    }

    fn typography_unit(&self) -> Option<&TypographyOverrides> {
        None
    }

    fn typography_unit_mut(&mut self) -> Option<&mut TypographyOverrides> {
        None
    }

    fn endpoint_unit(&self) -> Option<&EndpointOverrides> {
        None
    }

    fn endpoint_unit_mut(&mut self) -> Option<&mut EndpointOverrides> {
        None
    }

    fn connect_through_unit(&self) -> Option<&ConnectThroughOverrides> {
        None
    }

    fn connect_through_unit_mut(&mut self) -> Option<&mut ConnectThroughOverrides> {
        None
    }

    fn cleartext_unit(&self) -> Option<&CleartextOverrides> {
        None
    }

    fn cleartext_unit_mut(&mut self) -> Option<&mut CleartextOverrides> {
        None
    }

    fn ssh_extras_unit(&self) -> Option<&SshExtrasOverrides> {
        None
    }

    fn ssh_extras_unit_mut(&mut self) -> Option<&mut SshExtrasOverrides> {
        None
    }
}

/// The accessors of one optional group: `$group` is the profile field and the accessor stem.
macro_rules! group_units {
    ($group:ident, $unit:ident, $unit_mut:ident, $ty:ty) => {
        fn $unit(&self) -> Option<&$ty> {
            Some(&self.$group)
        }

        fn $unit_mut(&mut self) -> Option<&mut $ty> {
            Some(&mut self.$group)
        }
    };
}

macro_rules! profile_units {
    ($($profile:ty { $($group:ident),* $(,)? }),* $(,)?) => {
        $(
            impl ProfileUnits for $profile {
                fn tab_title_unit(&self) -> &TabTitleOverrides {
                    &self.tab_title
                }

                fn tab_title_unit_mut(&mut self) -> &mut TabTitleOverrides {
                    &mut self.tab_title
                }

                fn login_unit(&self) -> Option<&LoginOverrides> {
                    Some(&self.login)
                }

                fn login_unit_mut(&mut self) -> Option<&mut LoginOverrides> {
                    Some(&mut self.login)
                }

                $(profile_units!(@group $group);)*
            }
        )*
    };
    (@group endpoint) => {
        group_units!(endpoint, endpoint_unit, endpoint_unit_mut, EndpointOverrides);
    };
    (@group connect_through) => {
        group_units!(
            connect_through,
            connect_through_unit,
            connect_through_unit_mut,
            ConnectThroughOverrides
        );
    };
    (@group typography) => {
        group_units!(
            typography,
            typography_unit,
            typography_unit_mut,
            TypographyOverrides
        );
    };
    (@group cleartext) => {
        group_units!(cleartext, cleartext_unit, cleartext_unit_mut, CleartextOverrides);
    };
    (@group ssh_extras) => {
        group_units!(ssh_extras, ssh_extras_unit, ssh_extras_unit_mut, SshExtrasOverrides);
    };
}

profile_units!(
    SshProtocolProfile {
        typography,
        endpoint,
        connect_through,
        ssh_extras
    },
    SftpProtocolProfile {
        endpoint,
        connect_through
    },
    ScpProtocolProfile {
        endpoint,
        connect_through
    },
    TelnetProtocolProfile {
        typography,
        endpoint,
        connect_through,
        cleartext
    },
    SerialProtocolProfile { typography },
    RdpProtocolProfile {
        endpoint,
        connect_through
    },
    VncProtocolProfile {
        endpoint,
        connect_through,
        cleartext
    },
    FtpProtocolProfile {
        endpoint,
        connect_through,
        cleartext
    },
);

impl ProfileUnits for LocalShellProtocolProfile {
    fn tab_title_unit(&self) -> &TabTitleOverrides {
        &self.tab_title
    }

    fn tab_title_unit_mut(&mut self) -> &mut TabTitleOverrides {
        &mut self.tab_title
    }

    group_units!(
        typography,
        typography_unit,
        typography_unit_mut,
        TypographyOverrides
    );
}

impl SessionForm {
    /// A profile mode form over the units `profile` sets. `policy` locks rows as for a session.
    pub fn for_profile(profile: &impl ProfileUnits, policy: FieldPolicy) -> Self {
        let mut carrier = blank_record(
            transitus_core::model::SessionId::random(),
            session_kind(profile.protocol()),
        );
        carrier.name = profile.profile_name().to_owned();
        carrier.tags = profile.tags().to_vec();
        if let Some(units) = profile.terminal() {
            let terminal = &mut carrier.terminal;
            terminal.color_profile = units.color_profile;
            terminal.highlight_profile = units.highlight_profile;
            terminal.key_mapping_profile = units.key_mapping_profile;
            terminal.logging = units.logging;
            terminal.copy_on_select = units.copy_on_select;
            terminal.confirm_multiline_paste = units.confirm_multiline_paste;
            terminal.alternate_scroll = units.alternate_scroll;
            terminal.cursor_blink = units.cursor_blink;
            terminal.text_blink = units.text_blink;
            terminal.scrollback_lines = units.scrollback_lines;
            terminal.word_delimiters.clone_from(&units.word_delimiters);
        }
        if let Some(units) = profile.typography_unit() {
            let terminal = &mut carrier.terminal;
            terminal.font_family.clone_from(&units.font_family);
            terminal.font_size = units.font_size;
            terminal.line_height = units.line_height;
            terminal.letter_spacing = units.letter_spacing;
            terminal.bold_is_bright = units.bold_is_bright;
            terminal.bold_uses_bold_weight = units.bold_uses_bold_weight;
        }
        if let Some(units) = profile.keepalive() {
            carrier.terminal.keepalive_profile = units.keepalive;
        }
        carrier
            .terminal
            .tab_title
            .clone_from(&profile.tab_title_unit().tab_title);
        carry_connection(profile, &mut carrier);
        profile.load_units(&mut carrier.protocol);
        Self::build(
            carrier.id,
            false,
            EditorMode::Profile,
            GeneralForm::from_session(&carrier),
            ProtocolForms::from_config(&carrier.protocol),
            policy,
            Some(carrier),
        )
    }

    /// Writes the edited units into `profile`, which is the profile as the store holds it now;
    /// a group the profile's protocol does not have is left alone, and so is the multi-line
    /// paste question the user did not touch (the paste review saves it while the editor is open).
    pub fn write_profile(&self, profile: &mut impl ProfileUnits) {
        let carrier = self.draft();
        profile.tags_mut().clone_from(&carrier.tags);
        let terminal = &carrier.terminal;
        if let Some(units) = profile.terminal_mut() {
            units.color_profile = terminal.color_profile;
            units.highlight_profile = terminal.highlight_profile;
            units.key_mapping_profile = terminal.key_mapping_profile;
            units.logging = terminal.logging;
            units.copy_on_select = terminal.copy_on_select;
            if !self.paste_question_untouched() {
                units.confirm_multiline_paste = terminal.confirm_multiline_paste;
            }
            units.alternate_scroll = terminal.alternate_scroll;
            units.cursor_blink = terminal.cursor_blink;
            units.text_blink = terminal.text_blink;
            units.scrollback_lines = terminal.scrollback_lines;
            units.word_delimiters.clone_from(&terminal.word_delimiters);
        }
        if let Some(units) = profile.typography_unit_mut() {
            units.font_family.clone_from(&terminal.font_family);
            units.font_size = terminal.font_size;
            units.line_height = terminal.line_height;
            units.letter_spacing = terminal.letter_spacing;
            units.bold_is_bright = terminal.bold_is_bright;
            units.bold_uses_bold_weight = terminal.bold_uses_bold_weight;
        }
        if let Some(units) = profile.keepalive_mut() {
            units.keepalive = terminal.keepalive_profile;
        }
        profile
            .tab_title_unit_mut()
            .tab_title
            .clone_from(&terminal.tab_title);
        write_connection(&carrier, profile);
        profile.store_units(&carrier.protocol);
    }
}

/// Fills the connection units of `carrier` from `profile`.
fn carry_connection(profile: &impl ProfileUnits, carrier: &mut Session) {
    let config = &mut carrier.protocol;
    let slots = endpoint(config);
    if let Some(credential) = slots.credential {
        *credential = profile.login_unit().and_then(|units| units.credential);
    }
    if let Some(port) = slots.port {
        *port = profile.endpoint_unit().and_then(|units| units.port);
    }
    if let Some(proxy) = slots.proxy {
        *proxy = profile
            .connect_through_unit()
            .and_then(|units| units.connect_through.clone());
    }
    if let Some(cleartext) = slots.cleartext {
        *cleartext = profile
            .cleartext_unit()
            .and_then(|units| units.allow_cleartext_credential);
    }
    if let (Some(units), Some((timeout_secs, attempts))) =
        (profile.connect(), config.connect_units_mut())
    {
        *timeout_secs = units.timeout_secs;
        *attempts = units.attempts;
    }
    let Some(ssh) = config.ssh_mut() else {
        return;
    };
    if let Some(units) = profile.ssh() {
        ssh.options.smartcard_key.clone_from(&units.smartcard_key);
        ssh.options.knock.clone_from(&units.knock);
        let (id, inline) = match &units.algorithms {
            Some(AlgorithmChoice::Profile(id)) => (Some(*id), None),
            Some(AlgorithmChoice::Inline(set)) => (None, Some(set.clone())),
            None => (None, None),
        };
        ssh.algorithm_profile = id;
        ssh.options.algorithm_override = inline;
    }
    if let Some(units) = profile.ssh_extras_unit() {
        ssh.options.forwards.clone_from(&units.forwards);
        ssh.options.agent_forwarding = units.agent_forwarding;
        ssh.options.x11.clone_from(&units.x11);
    }
}

/// Copies the connection units of `carrier` back into `profile`.
fn write_connection(carrier: &Session, profile: &mut impl ProfileUnits) {
    let config = &carrier.protocol;
    if let Some(units) = profile.login_unit_mut() {
        units.credential = *config.credential_unit();
    }
    if let Some(units) = profile.endpoint_unit_mut() {
        units.port = config.endpoint_overrides().and_then(|own| own.port);
    }
    if let Some(units) = profile.connect_through_unit_mut() {
        units.connect_through = config.proxy_unit().cloned().flatten();
    }
    if let Some(units) = profile.cleartext_unit_mut() {
        units.allow_cleartext_credential = config
            .cleartext_overrides()
            .and_then(|own| own.allow_cleartext_credential);
    }
    if let Some(units) = profile.connect_mut() {
        *units = config.connect_overrides().unwrap_or_default();
    }
    let Some(ssh) = config.ssh() else {
        return;
    };
    if let Some(units) = profile.ssh_mut() {
        units.smartcard_key.clone_from(&ssh.options.smartcard_key);
        units.knock.clone_from(&ssh.options.knock);
        units.algorithms = ssh.algorithms();
    }
    if let Some(units) = profile.ssh_extras_unit_mut() {
        units.forwards.clone_from(&ssh.options.forwards);
        units.agent_forwarding = ssh.options.agent_forwarding;
        units.x11.clone_from(&ssh.options.x11);
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        CredentialChoice, CredentialRef, PortForwardSpec, ProxyChoice, ProxyRef, SmartCardKey,
    };

    use super::super::form::{Edit, FieldId};
    use super::super::proxy_hop::JumpKind;
    use super::*;

    fn connection_profile() -> SshProtocolProfile {
        let mut profile = SshProtocolProfile::empty("Lab".to_owned());
        profile.endpoint.port = Some(2200);
        profile.login.credential = Some(CredentialChoice::Use(CredentialRef::random()));
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::http("proxy.lab", 3128, None)));
        profile.ssh_extras.forwards = Some(vec![PortForwardSpec::Dynamic {
            bind_addr: "127.0.0.1".into(),
            bind_port: 1080,
            allow_non_loopback_bind: false,
            socks_auth_required: false,
            credential: None,
        }]);
        profile.ssh_extras.agent_forwarding = Some(true);
        profile.ssh.smartcard_key = Some(SmartCardKey::Auto);
        profile
    }

    #[test]
    fn the_connection_units_of_a_profile_go_through_the_form_unchanged() {
        let profile = connection_profile();
        let mut copy = profile.clone();

        SessionForm::for_profile(&profile, FieldPolicy::default()).write_profile(&mut copy);

        assert_eq!(copy, profile);
    }

    #[test]
    fn the_tags_of_a_profile_go_through_the_form_and_an_added_one_is_written_back() {
        use crate::widgets::list_editor::ListEdit;

        let mut profile = connection_profile();
        profile.tags = vec!["Core".to_owned()];
        let mut form = SessionForm::for_profile(&profile, FieldPolicy::default());
        assert!(form.shows(FieldId::Tags));
        let mut copy = profile.clone();
        form.write_profile(&mut copy);
        assert_eq!(copy.tags, ["Core"]);

        form.edit(Edit::Tags(ListEdit::Input("core".to_owned())))
            .expect("type");
        form.edit(Edit::Tags(ListEdit::Add)).expect("add");
        form.write_profile(&mut profile);

        assert_eq!(profile.tags, ["Core", "core"]);
    }

    #[test]
    fn an_edited_or_reset_connection_unit_is_written_back_into_the_profile() {
        let mut profile = connection_profile();
        let mut form = SessionForm::for_profile(&profile, FieldPolicy::default());

        form.edit(Edit::Port("2222".to_owned())).expect("port");
        form.edit(Edit::Inherit(FieldId::Credential))
            .expect("reset");
        form.edit(Edit::JumpKind(JumpKind::Direct)).expect("direct");
        form.edit(Edit::Inherit(FieldId::Forwarding))
            .expect("reset");
        form.write_profile(&mut profile);

        assert_eq!(profile.endpoint.port, Some(2222));
        assert_eq!(profile.login.credential, None);
        assert_eq!(
            profile.connect_through.connect_through,
            Some(ProxyChoice::Direct)
        );
        assert_eq!(profile.ssh_extras.forwards, None);
        assert_eq!(profile.ssh_extras.agent_forwarding, Some(true), "untouched");
    }

    #[test]
    fn a_profile_form_resolves_its_unset_connection_units_over_the_built_in_baseline() {
        let form = SessionForm::for_profile(
            &FtpProtocolProfile::empty("Files".to_owned()),
            FieldPolicy::default(),
        );
        let resolution = form.resolution();

        assert_eq!(resolution.port().map(|port| port.value), Some(21));
        assert_eq!(resolution.credential().value, CredentialChoice::None);
        assert_eq!(resolution.cleartext().map(|unit| unit.value), Some(false));
        assert_eq!(
            resolution.connect_through().map(|unit| unit.value),
            Some(ProxyChoice::Direct)
        );
    }

    #[test]
    fn the_remote_action_bar_of_an_rdp_or_vnc_profile_goes_through_the_form() {
        use super::super::protocol_tabs::{ProtocolEdit, RdpEdit, VncEdit};

        let mut rdp = RdpProtocolProfile::empty("Desks".to_owned());
        rdp.remote_desktop.action_bar = Some(false);
        let mut vnc = VncProtocolProfile::empty("Screens".to_owned());
        let mut rdp_form = SessionForm::for_profile(&rdp, FieldPolicy::default());
        let mut vnc_form = SessionForm::for_profile(&vnc, FieldPolicy::default());

        vnc_form
            .edit(Edit::Protocol(ProtocolEdit::Vnc(VncEdit::ActionBar(true))))
            .expect("vnc");
        vnc_form.write_profile(&mut vnc);
        assert_eq!(vnc.remote_desktop.action_bar, Some(true));
        let mut copy = rdp.clone();
        rdp_form.write_profile(&mut copy);
        assert_eq!(copy, rdp, "an untouched unit is written back as it was");

        rdp_form
            .edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::ActionBar(true))))
            .expect("rdp");
        rdp_form.write_profile(&mut rdp);
        assert_eq!(rdp.remote_desktop.action_bar, Some(true));
        rdp_form
            .edit(Edit::inherit(FieldId::RdpActionBar))
            .expect("reset");
        rdp_form.write_profile(&mut rdp);
        assert_eq!(rdp.remote_desktop.action_bar, None);
    }

    #[test]
    fn the_action_bar_position_of_an_rdp_profile_goes_through_the_form() {
        use transitus_core::model::RdpBarPosition;

        use super::super::protocol_tabs::{ProtocolEdit, RdpEdit};

        let mut rdp = RdpProtocolProfile::empty("Desks".to_owned());
        let mut form = SessionForm::for_profile(&rdp, FieldPolicy::default());
        form.write_profile(&mut rdp);
        assert_eq!(rdp.rdp.action_bar_position, None, "inherits until chosen");

        form.edit(Edit::Protocol(ProtocolEdit::Rdp(
            RdpEdit::ActionBarPosition(RdpBarPosition::Bottom),
        )))
        .expect("rdp");
        form.write_profile(&mut rdp);
        assert_eq!(rdp.rdp.action_bar_position, Some(RdpBarPosition::Bottom));

        let reopened = SessionForm::for_profile(&rdp, FieldPolicy::default());
        let mut copy = rdp.clone();
        reopened.write_profile(&mut copy);
        assert_eq!(copy, rdp, "read back as it was saved");

        form.edit(Edit::inherit(FieldId::RdpActionBarPosition))
            .expect("reset");
        form.write_profile(&mut rdp);
        assert_eq!(rdp.rdp.action_bar_position, None);
    }
    #[test]
    fn the_connect_units_of_every_profile_that_dials_out_go_through_the_form_and_reset() {
        use std::fmt::Debug;

        use transitus_core::model::{
            ConnectAttemptsOverrides, FtpProtocolProfile, LocalShellProtocolProfile,
            ScpProtocolProfile, SerialProtocolProfile, SftpProtocolProfile, TelnetProtocolProfile,
            VncProtocolProfile,
        };

        use super::super::connect_attempts::ConnectEdit;
        use super::super::protocol_tabs::ProtocolEdit;

        fn check<P: ProfileUnits + Clone + PartialEq + Debug>(mut profile: P) {
            let protocol = profile.protocol();
            let mut form = SessionForm::for_profile(&profile, FieldPolicy::default());
            let edit = |form: &mut SessionForm, edit| {
                form.edit(Edit::Protocol(ProtocolEdit::Connect(edit)))
                    .expect("a protocol that dials out");
            };
            form.write_profile(&mut profile);
            assert_eq!(
                profile.connect().cloned(),
                Some(ConnectAttemptsOverrides::default()),
                "{protocol:?} inherits until set"
            );

            edit(&mut form, ConnectEdit::Timeout("5".to_owned()));
            edit(&mut form, ConnectEdit::Attempts("2".to_owned()));
            form.write_profile(&mut profile);
            let set = ConnectAttemptsOverrides {
                timeout_secs: Some(5),
                attempts: Some(2),
            };
            assert_eq!(profile.connect().cloned(), Some(set), "{protocol:?}");

            let reopened = SessionForm::for_profile(&profile, FieldPolicy::default());
            let mut copy = profile.clone();
            reopened.write_profile(&mut copy);
            assert_eq!(copy, profile, "{protocol:?} read back as it was saved");

            form.edit(Edit::inherit(FieldId::ConnectTimeout))
                .expect("reset");
            form.write_profile(&mut profile);
            let attempts_only = ConnectAttemptsOverrides {
                timeout_secs: None,
                attempts: Some(2),
            };
            assert_eq!(
                profile.connect().cloned(),
                Some(attempts_only),
                "{protocol:?}"
            );
        }

        check(SshProtocolProfile::empty("P".to_owned()));
        check(SftpProtocolProfile::empty("P".to_owned()));
        check(ScpProtocolProfile::empty("P".to_owned()));
        check(TelnetProtocolProfile::empty("P".to_owned()));
        check(RdpProtocolProfile::empty("P".to_owned()));
        check(VncProtocolProfile::empty("P".to_owned()));
        check(FtpProtocolProfile::empty("P".to_owned()));

        assert!(
            SerialProtocolProfile::empty("P".to_owned())
                .connect()
                .is_none()
        );
        assert!(
            LocalShellProtocolProfile::empty("P".to_owned())
                .connect()
                .is_none()
        );
    }

    #[test]
    fn the_gateway_of_an_rdp_profile_goes_through_the_form_and_resets() {
        use transitus_core::model::RdpGatewayChoice;

        use super::super::protocol_tabs::{GatewayMode, ProtocolEdit, RdpEdit};

        let mut rdp = RdpProtocolProfile::empty("Desks".to_owned());
        let mut form = SessionForm::for_profile(&rdp, FieldPolicy::default());
        let edit = |form: &mut SessionForm, edit| {
            form.edit(Edit::Protocol(ProtocolEdit::Rdp(edit)))
                .expect("rdp");
        };

        edit(&mut form, RdpEdit::GatewayMode(GatewayMode::Custom));
        edit(&mut form, RdpEdit::GatewayHost("gw.example.com".to_owned()));
        assert!(
            form.validate(&EditorContext::default()).is_empty(),
            "a profile is checked against a jump host when a session connects"
        );
        form.write_profile(&mut rdp);
        let gateway = rdp.rdp.gateway.clone().expect("a gateway");
        assert_eq!(gateway.via().expect("gateway").host, "gw.example.com");

        let reopened = SessionForm::for_profile(&rdp, FieldPolicy::default());
        let mut copy = rdp.clone();
        reopened.write_profile(&mut copy);
        assert_eq!(copy, rdp, "read back as it was saved");

        edit(&mut form, RdpEdit::GatewayMode(GatewayMode::None));
        form.write_profile(&mut rdp);
        assert_eq!(rdp.rdp.gateway, Some(RdpGatewayChoice::None));

        form.edit(Edit::inherit(FieldId::RdpGateway))
            .expect("reset");
        form.write_profile(&mut rdp);
        assert_eq!(rdp.rdp.gateway, None);
    }
}
