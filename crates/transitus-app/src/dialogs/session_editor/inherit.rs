//! What the editor knows about values a session does not set itself: the profiles they inherit
//! from ([`ParentProfiles`]) and, for the form being edited, each inheritable unit's resolved
//! value and where it comes from ([`Resolution`]).
//!
//! The form keeps only what the session stores (an unset unit is `None`); the rows draw the
//! resolved value of an unset unit with its source, an edit stores an explicit value and
//! "Reset to inherited" removes it again. In [`EditorMode::Profile`](super::form::EditorMode) the
//! only parents are the admin policy baseline and the built-in one.

use std::fmt;
use std::sync::{Arc, OnceLock};

use transitus_core::model::{
    AlgorithmChoice, ColorProfileId, CredentialChoice, CredentialRef, FtpSecurity,
    HighlightProfileId, KeepaliveProfileId, KeyMappingProfileId, PortForwardSpec, ProfileChoice,
    ProfileProtocol, ProxyChoice, Session, SessionLogging, SmartCardKey, Source, TabTitle,
    X11Settings,
};
use transitus_core::profiles::protocol::{
    Effective, FieldSource, Parent, PolicyBaseline, ProtocolProfileSet, ResolveNotice,
    TagCredentials,
};

use super::protocol_tabs::ProtocolKind;
use crate::strings;

/// The protocol profiles a session can inherit from, shared by every form of an editor.
#[derive(Clone)]
pub struct ParentProfiles(Arc<ProtocolProfileSet>);

impl ParentProfiles {
    pub fn new(set: ProtocolProfileSet) -> Self {
        Self(Arc::new(set))
    }

    /// Only the built-in baseline: what a protocol profile inherits from.
    pub fn built_in() -> Self {
        static BUILT_IN: OnceLock<ParentProfiles> = OnceLock::new();
        BUILT_IN
            .get_or_init(|| Self::new(ProtocolProfileSet::new(&PolicyBaseline::default())))
            .clone()
    }

    /// The same profiles resolved over the admin policy `baseline`, as a connect resolves them.
    #[must_use]
    pub fn with_policy(&self, baseline: &PolicyBaseline) -> Self {
        Self::new(self.0.as_ref().clone().with_policy(baseline))
    }

    /// The same profiles with the vault's tagged credentials, which a session's unset
    /// credential resolves to by its tags.
    #[must_use]
    pub fn with_tag_credentials(&self, credentials: TagCredentials) -> Self {
        Self::new(self.0.as_ref().clone().with_tag_credentials(credentials))
    }

    /// Only the admin policy baseline over the built-in one: what a protocol profile inherits.
    pub fn policy_only(baseline: &PolicyBaseline) -> Self {
        if *baseline == PolicyBaseline::default() {
            Self::built_in()
        } else {
            Self::built_in().with_policy(baseline)
        }
    }

    pub fn set(&self) -> &ProtocolProfileSet {
        &self.0
    }
}

impl Default for ParentProfiles {
    fn default() -> Self {
        Self::built_in()
    }
}

impl fmt::Debug for ParentProfiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ParentProfiles")
    }
}

/// A resolved value and the layer it comes from.
#[derive(Clone, Debug, PartialEq)]
pub struct Inherited<T> {
    pub value: T,
    pub source: FieldSource,
}

/// The effective settings of the form being edited, as owned data the rows read.
#[derive(Clone, Debug, PartialEq)]
pub struct Resolution {
    effective: Effective<'static>,
}

impl Resolution {
    /// Resolves `session` against `profiles`.
    pub fn of(profiles: &ParentProfiles, session: &Session) -> Self {
        let effective = profiles.set().resolve(session);
        Self {
            effective: Effective {
                host: None,
                device: None,
                ..effective
            },
        }
    }

    /// Every resolved group, for the rows that read the protocol tab units.
    pub fn effective(&self) -> &Effective<'static> {
        &self.effective
    }

    pub fn inherited<T: Clone>(&self, value: &T, source: Source) -> Inherited<T> {
        Inherited {
            value: value.clone(),
            source: self.effective.source(source),
        }
    }

    pub fn color(&self) -> Option<Inherited<ProfileChoice<ColorProfileId>>> {
        let terminal = self.effective.terminal.as_ref()?;
        Some(self.inherited(
            &terminal.settings.color_profile,
            terminal.sources.color_profile,
        ))
    }

    pub fn highlight(&self) -> Option<Inherited<ProfileChoice<HighlightProfileId>>> {
        let terminal = self.effective.terminal.as_ref()?;
        Some(self.inherited(
            &terminal.settings.highlight_profile,
            terminal.sources.highlight_profile,
        ))
    }

    pub fn key_mapping(&self) -> Option<Inherited<ProfileChoice<KeyMappingProfileId>>> {
        let terminal = self.effective.terminal.as_ref()?;
        Some(self.inherited(
            &terminal.settings.key_mapping_profile,
            terminal.sources.key_mapping_profile,
        ))
    }

    pub fn keepalive(&self) -> Option<Inherited<ProfileChoice<KeepaliveProfileId>>> {
        let keepalive = self.effective.keepalive.as_ref()?;
        Some(self.inherited(&keepalive.settings.keepalive, keepalive.sources.keepalive))
    }

    pub fn logging(&self) -> Option<Inherited<SessionLogging>> {
        let terminal = self.effective.terminal.as_ref()?;
        Some(self.inherited(&terminal.settings.logging, terminal.sources.logging))
    }

    pub fn copy_on_select(&self) -> Option<Inherited<bool>> {
        let terminal = self.effective.terminal.as_ref()?;
        Some(self.inherited(
            &terminal.settings.copy_on_select,
            terminal.sources.copy_on_select,
        ))
    }

    pub fn confirm_multiline_paste(&self) -> Option<Inherited<bool>> {
        let terminal = self.effective.terminal.as_ref()?;
        Some(self.inherited(
            &terminal.settings.confirm_multiline_paste,
            terminal.sources.confirm_multiline_paste,
        ))
    }

    pub fn alternate_scroll(&self) -> Option<Inherited<bool>> {
        let terminal = self.effective.terminal.as_ref()?;
        Some(self.inherited(
            &terminal.settings.alternate_scroll,
            terminal.sources.alternate_scroll,
        ))
    }

    pub fn tab_title(&self) -> Inherited<TabTitle> {
        let tab_title = &self.effective.tab_title;
        self.inherited(&tab_title.settings.tab_title, tab_title.sources.tab_title)
    }

    /// The port a network session dials; an FTP port nobody sets follows the resolved security.
    pub fn port(&self) -> Option<Inherited<u16>> {
        let endpoint = self.effective.endpoint.as_ref()?;
        let port = endpoint
            .settings
            .port
            .unwrap_or_else(|| self.ftp_security().unwrap_or_default().default_port());
        Some(self.inherited(&port, endpoint.sources.port))
    }

    pub fn credential(&self) -> Inherited<CredentialChoice> {
        let login = &self.effective.login;
        self.inherited(&login.settings.credential, login.sources.credential)
    }

    /// Whether an inherited credential may cross an unencrypted connection; Telnet, FTP and VNC.
    pub fn cleartext(&self) -> Option<Inherited<bool>> {
        let cleartext = self.effective.cleartext.as_ref()?;
        Some(self.inherited(
            &cleartext.settings.allow_cleartext_credential,
            cleartext.sources.allow_cleartext_credential,
        ))
    }

    /// The FTP security the session resolves to; `None` for other protocols.
    pub fn ftp_security(&self) -> Option<FtpSecurity> {
        Some(self.effective.ftp.as_ref()?.settings.security)
    }

    pub fn connect_through(&self) -> Option<Inherited<ProxyChoice>> {
        let resolved = self.effective.connect_through.as_ref()?;
        Some(self.inherited(
            &resolved.settings.connect_through,
            resolved.sources.connect_through,
        ))
    }

    /// The whole forward list of an SSH terminal session.
    pub fn forwards(&self) -> Option<Inherited<Vec<PortForwardSpec>>> {
        let extras = self.effective.ssh_extras.as_ref()?;
        Some(self.inherited(&extras.settings.forwards, extras.sources.forwards))
    }

    pub fn agent_forwarding(&self) -> Option<Inherited<bool>> {
        let extras = self.effective.ssh_extras.as_ref()?;
        Some(self.inherited(
            &extras.settings.agent_forwarding,
            extras.sources.agent_forwarding,
        ))
    }

    pub fn x11(&self) -> Option<Inherited<X11Settings>> {
        let extras = self.effective.ssh_extras.as_ref()?;
        Some(self.inherited(&extras.settings.x11, extras.sources.x11))
    }

    pub fn smartcard_key(&self) -> Option<Inherited<SmartCardKey>> {
        let ssh = self.effective.ssh.as_ref()?;
        Some(self.inherited(&ssh.settings.smartcard_key, ssh.sources.smartcard_key))
    }

    /// The algorithm profile or inline set, one unit; `None` leaves the engine default.
    pub fn algorithms(&self) -> Option<Inherited<Option<AlgorithmChoice>>> {
        let ssh = self.effective.ssh.as_ref()?;
        Some(self.inherited(&ssh.settings.algorithms, ssh.sources.algorithms))
    }

    /// Whether the profile the session names is gone or serves another protocol, so the
    /// protocol's default profile decides instead.
    #[cfg(test)]
    pub fn profile_missing(&self) -> bool {
        self.effective
            .notices
            .iter()
            .any(|notice| matches!(notice, ResolveNotice::ConfiguredProfileMissing { .. }))
    }

    /// The tag, the chosen credential and the ones passed over when several vault credentials
    /// carry a tag of the session and the first gives its credential.
    pub fn several_tag_credentials(&self) -> Option<(&str, CredentialRef, &[CredentialRef])> {
        self.effective
            .notices
            .iter()
            .find_map(|notice| match notice {
                ResolveNotice::SeveralTagCredentials {
                    tag,
                    chosen,
                    passed_over,
                } => Some((tag.as_str(), *chosen, passed_over.as_slice())),
                _ => None,
            })
    }

    /// The notes under the protocol profile row: the named profile is gone, a tag of the session
    /// applies a profile, or several profiles carry such a tag.
    pub fn profile_notes(&self) -> Vec<String> {
        let tagged = match &self.effective.parent {
            Parent::Tagged { name, tag, .. } => {
                Some(strings::editor_tag_applies_profile(tag, name))
            }
            _ => None,
        };
        self.effective
            .notices
            .iter()
            .filter_map(|notice| match notice {
                ResolveNotice::ConfiguredProfileMissing { .. } => {
                    Some(strings::EDITOR_PROTOCOL_PROFILE_MISSING.to_owned())
                }
                ResolveNotice::SeveralTagProfiles {
                    tag,
                    chosen,
                    passed_over,
                } => Some(strings::editor_several_tag_profiles(
                    tag,
                    chosen,
                    passed_over,
                )),
                // Shown under the credential row.
                ResolveNotice::SeveralTagCredentials { .. } => None,
            })
            .chain(tagged)
            .collect()
    }
}

/// The protocol profile kind a session of `kind` uses.
pub fn profile_protocol(kind: ProtocolKind) -> ProfileProtocol {
    match kind {
        ProtocolKind::Ssh => ProfileProtocol::Ssh,
        ProtocolKind::Sftp => ProfileProtocol::Sftp,
        ProtocolKind::Scp => ProfileProtocol::Scp,
        ProtocolKind::Telnet => ProfileProtocol::Telnet,
        ProtocolKind::Serial => ProfileProtocol::Serial,
        ProtocolKind::Rdp => ProfileProtocol::Rdp,
        ProtocolKind::Vnc => ProfileProtocol::Vnc,
        ProtocolKind::Ftp => ProfileProtocol::Ftp,
        ProtocolKind::LocalShell => ProfileProtocol::LocalShell,
    }
}

/// The session protocol a profile of `protocol` serves.
pub fn session_kind(protocol: ProfileProtocol) -> ProtocolKind {
    match protocol {
        ProfileProtocol::Ssh => ProtocolKind::Ssh,
        ProfileProtocol::Sftp => ProtocolKind::Sftp,
        ProfileProtocol::Scp => ProtocolKind::Scp,
        ProfileProtocol::Telnet => ProtocolKind::Telnet,
        ProfileProtocol::Serial => ProtocolKind::Serial,
        ProfileProtocol::Rdp => ProtocolKind::Rdp,
        ProfileProtocol::Vnc => ProtocolKind::Vnc,
        ProfileProtocol::Ftp => ProtocolKind::Ftp,
        ProfileProtocol::LocalShell => ProtocolKind::LocalShell,
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::{Id, Operation};
    use iced::{Element, Rectangle};
    use transitus_core::model::{
        ConnectAttemptsOverrides, ConnectAttemptsSettings, FolderId, FontFamily,
        KeyMappingProfileId, ProtocolProfileId, RdpProtocolProfile, SerialProtocolProfile,
        SessionId, SshProtocolProfile, TabTitleMode, TelnetProtocolProfile, TerminalOverrides,
        TerminalSettings, WordDelimiters,
    };
    use transitus_core::profiles::{ProfileStore, Profiles};

    use super::super::fields::FieldView;
    use super::super::form::{Edit, EditorMode, FieldId, FieldPolicy, Rejected, SessionForm};
    use super::super::profile_mode::{ProfileForm, ProfileUnits};
    use super::super::profiles::{DefaultEntry, options_with};
    use super::super::store::test_support::{folder, ssh_session, store_with};
    use super::super::store::{EditorContext, EditorStore, References};
    use super::super::tab_title::TabTitleEdit;
    use super::super::terminal::TerminalEdit;
    use super::super::{EditorIds, Message, general};
    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::panels::focus_probe::Probe;
    use crate::session::spec::UnitHome;
    use crate::strings;

    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn texts(view: Element<'_, Message>) -> Vec<String> {
        let mut texts = Texts(Vec::new());
        Probe::new(view).operate(&mut texts);
        texts.0
    }

    fn general_view<'a>(form: &SessionForm, context: &EditorContext) -> Element<'a, Message> {
        general::view(
            &FieldView::new(form, &[]),
            context,
            "",
            &EditorIds::default(),
            None,
        )
    }

    fn general_texts(form: &SessionForm, context: &EditorContext) -> Vec<String> {
        texts(general_view(form, context))
    }

    fn caption(value: &str, source: &str) -> String {
        format!("Inherited: {value} (from {source})")
    }

    /// Saves an SSH profile that sets the copy on select unit to `copy_on_select`.
    fn save_profile(dir: &std::path::Path, name: &str, copy_on_select: bool) -> ProtocolProfileId {
        let profile = SshProtocolProfile {
            terminal: TerminalOverrides {
                copy_on_select: Some(copy_on_select),
                ..TerminalOverrides::default()
            },
            ..SshProtocolProfile::empty(name.to_owned())
        };
        ProfileStore::<SshProtocolProfile>::open(dir)
            .expect("open")
            .save(&profile)
            .expect("save");
        profile.id
    }

    fn make_default(dir: &std::path::Path, id: ProtocolProfileId) {
        Profiles::<SshProtocolProfile>::open(dir)
            .expect("open")
            .set_default(Some(id))
            .expect("default");
    }

    fn context_in(dir: &std::path::Path) -> EditorContext {
        let store = EditorStore::open(dir).expect("open");
        store.load_data(None, None).expect("load").context
    }

    fn filled() -> SessionForm {
        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        form.edit(Edit::Name("core".to_owned())).expect("name");
        form.edit(Edit::Host("10.0.0.1".to_owned())).expect("host");
        form
    }

    fn file(session: &transitus_core::model::Session) -> String {
        toml::to_string_pretty(session).expect("toml")
    }

    #[test]
    fn an_untouched_session_stores_no_unit_and_an_edit_then_a_reset_stores_nothing_again() {
        let untouched = filled().new_session_record();
        assert_eq!(untouched.terminal, TerminalSettings::default());
        assert_eq!(untouched.protocol_profile, None);
        let expected = file(&untouched);
        let edits = [
            // The previous version's file format cannot tell "off" from unset, so a profile is
            // chosen to make the stored difference visible.
            Edit::Terminal(TerminalEdit::ColorProfile(Some(ProfileChoice::Use(
                ColorProfileId::random(),
            )))),
            Edit::Terminal(TerminalEdit::HighlightProfile(Some(ProfileChoice::Use(
                HighlightProfileId::random(),
            )))),
            Edit::Terminal(TerminalEdit::KeepaliveProfile(Some(ProfileChoice::Use(
                KeepaliveProfileId::random(),
            )))),
            Edit::Terminal(TerminalEdit::Logging(SessionLogging::On)),
            // An explicit value equal to the inherited one is still an override.
            Edit::Terminal(TerminalEdit::CopyOnSelect(Some(false))),
            Edit::Terminal(TerminalEdit::ConfirmMultilinePaste(Some(true))),
            Edit::Terminal(TerminalEdit::AlternateScroll(Some(true))),
            Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Name)),
        ];
        for edit in edits {
            let field = edit.field();
            let mut form = filled();
            let record = |form: &SessionForm| {
                let mut record = form.new_session_record();
                record.id = untouched.id;
                file(&record)
            };

            form.edit(edit.clone()).expect("edit");
            assert_ne!(record(&form), expected, "{edit:?} is stored");
            form.edit(Edit::Inherit(field)).expect("reset");

            assert_eq!(record(&form), expected, "{edit:?} then a reset");
        }
    }

    #[test]
    fn resetting_the_tab_text_also_drops_the_template_kept_for_it() {
        let untouched = filled().new_session_record();
        let mut form = filled();
        form.edit(Edit::TabTitle(TabTitleEdit::Template("{host}".to_owned())))
            .expect("template");
        form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Template)))
            .expect("mode");

        form.edit(Edit::Inherit(FieldId::TabTitle)).expect("reset");

        let mut record = form.new_session_record();
        record.id = untouched.id;
        assert_eq!(file(&record), file(&untouched));
    }

    #[test]
    fn a_session_with_every_unit_set_saves_the_same_bytes_untouched() {
        let mut stored = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        stored.terminal = TerminalSettings {
            color_profile: Some(ProfileChoice::Off),
            highlight_profile: Some(ProfileChoice::Use(HighlightProfileId::random())),
            keepalive_profile: Some(ProfileChoice::Use(KeepaliveProfileId::random())),
            key_mapping_profile: Some(ProfileChoice::Use(KeyMappingProfileId::random())),
            logging: SessionLogging::On,
            copy_on_select: Some(true),
            confirm_multiline_paste: Some(false),
            alternate_scroll: Some(false),
            cursor_blink: Some(false),
            text_blink: Some(false),
            scrollback_lines: Some(3000),
            word_delimiters: WordDelimiters::new(" ,;"),
            font_family: FontFamily::new("Fira Code"),
            font_size: Some(18.0),
            line_height: Some(1.2),
            letter_spacing: Some(0.5),
            bold_is_bright: Some(true),
            bold_uses_bold_weight: Some(false),
            tab_title: TabTitle {
                mode: TabTitleMode::Template,
                template: "{host}".to_owned(),
            },
            scripts_read_blocked: true,
        };
        let form = SessionForm::from_session(&stored, FieldPolicy::default());

        let mut saved = stored.clone();
        form.apply_to(&mut saved);

        assert_eq!(file(&saved), file(&stored));
    }

    #[test]
    fn captions_name_the_tier_a_value_comes_from() {
        let (dir, _store) = store_with(&[], &[]);
        let default_profile = save_profile(dir.path(), "Lab default", true);
        make_default(dir.path(), default_profile);
        let named = save_profile(dir.path(), "Quiet", false);
        let context = context_in(dir.path());
        let form = |profile: Option<ProtocolProfileId>| {
            let mut form = filled();
            form.edit(Edit::ProtocolProfile(profile)).expect("profile");
            form.set_parents(context.parents.clone());
            form
        };

        let by_default = general_texts(&form(None), &context);
        assert!(
            by_default.contains(&caption("On", "Default (Lab default)")),
            "{by_default:?}"
        );
        let by_name = general_texts(&form(Some(named)), &context);
        assert!(by_name.contains(&caption("Off", "Quiet")), "{by_name:?}");
        let built_in = caption(strings::EDITOR_NO_PROFILE, "Built-in");
        assert!(by_name.contains(&built_in), "{by_name:?}");
        let logging = caption("Off", "Built-in");
        assert!(by_default.contains(&logging), "logging: {by_default:?}");
        assert!(
            by_name.contains(&logging),
            "no layer below the profiles holds a Settings value"
        );
    }

    fn protocol_texts(form: &SessionForm, context: &EditorContext) -> Vec<String> {
        let view = super::super::protocol_tabs::view(&FieldView::new(form, &[]), form, context);
        texts(view)
    }

    #[test]
    fn the_connect_rows_caption_the_inherited_value_and_the_session_can_override_and_clear_it() {
        use super::super::connect_attempts::ConnectEdit;
        use super::super::protocol_tabs::ProtocolEdit;

        let (dir, _store) = store_with(&[], &[]);
        let quick = SshProtocolProfile {
            connect: ConnectAttemptsOverrides {
                timeout_secs: Some(12),
                attempts: Some(2),
            },
            ..SshProtocolProfile::empty("Quick".to_owned())
        };
        ProfileStore::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&quick)
            .expect("save");
        let context = context_in(dir.path());
        let mut form = filled();
        form.set_parents(context.parents.clone());

        let built_in = protocol_texts(&form, &context);
        let baseline = ConnectAttemptsSettings::SSH;
        let timeout = baseline.per_attempt().as_secs().to_string();
        let attempts = baseline.max_attempts().to_string();
        assert!(
            built_in.contains(&caption(&timeout, "Built-in")),
            "{built_in:?}"
        );
        assert!(
            built_in.contains(&caption(&attempts, "Built-in")),
            "{built_in:?}"
        );

        form.edit(Edit::ProtocolProfile(Some(quick.id)))
            .expect("profile");
        let inherited = protocol_texts(&form, &context);
        assert!(inherited.contains(&caption("12", "Quick")), "{inherited:?}");
        assert!(inherited.contains(&caption("2", "Quick")), "{inherited:?}");
        let units = |form: &SessionForm| {
            let own = form.new_session_record().protocol.connect_overrides();
            let own = own.expect("an SSH session dials out");
            (own.timeout_secs, own.attempts)
        };
        assert_eq!(units(&form), (None, None), "a session left empty inherits");

        form.edit(Edit::Protocol(ProtocolEdit::Connect(ConnectEdit::Timeout(
            "7".to_owned(),
        ))))
        .expect("timeout");
        assert_eq!(units(&form), (Some(7), None));
        let own = protocol_texts(&form, &context);
        assert!(
            own.contains(&caption("2", "Quick")),
            "the other row still inherits: {own:?}"
        );
        assert!(
            !own.contains(&caption("12", "Quick")),
            "the overridden row no longer says it inherits: {own:?}"
        );

        form.edit(Edit::inherit(FieldId::ConnectTimeout))
            .expect("reset");
        assert_eq!(units(&form), (None, None));
    }

    fn managed_logging(on: bool) -> FieldPolicy {
        FieldPolicy::default().with_baseline(PolicyBaseline {
            session_logging_default: Some(on),
            ..PolicyBaseline::default()
        })
    }

    #[test]
    fn a_logging_default_the_administrator_manages_is_captioned_as_the_policy() {
        let (dir, _store) = store_with(&[], &[]);
        let context = context_in(dir.path());
        let form = |policy: FieldPolicy| {
            let mut form = SessionForm::new_session(None, policy);
            form.edit(Edit::Name("core".to_owned())).expect("name");
            form.edit(Edit::Host("10.0.0.1".to_owned())).expect("host");
            form.set_parents(context.parents.clone());
            form
        };

        let managed = general_texts(&form(managed_logging(true)), &context);
        let own = general_texts(&form(FieldPolicy::default()), &context);

        assert!(
            managed.contains(&caption("On", strings::EDITOR_SOURCE_POLICY)),
            "{managed:?}"
        );
        assert!(own.contains(&caption("Off", "Built-in")), "{own:?}");
        let profile = SshProtocolProfile::empty("Lab".to_owned());
        let in_profile = SessionForm::for_profile(&profile, managed_logging(true));
        let logging = in_profile.resolution().logging().expect("a terminal");
        assert_eq!(
            (logging.value, logging.source),
            (SessionLogging::On, FieldSource::Policy),
            "a protocol profile inherits the managed default too"
        );
    }

    #[test]
    fn a_session_saved_from_an_editor_opened_before_the_paste_answer_keeps_the_answer() {
        let lab = folder("Lab", None);
        let mut stored = ssh_session("core", lab.id, "10.0.0.1");
        stored.terminal.confirm_multiline_paste = Some(true);
        let (dir, store) = store_with(&[lab], std::slice::from_ref(&stored));
        let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
        let answered = |ask: bool| {
            UnitHome::Session(stored.id)
                .set_paste_question(dir.path(), ask)
                .expect("saved")
        };
        let paste = || {
            store
                .load_data(Some(stored.id), None)
                .expect("load")
                .session
                .expect("session")
                .terminal
                .confirm_multiline_paste
        };

        assert!(answered(false));
        form.edit(Edit::Terminal(TerminalEdit::CopyOnSelect(Some(true))))
            .expect("another unit");
        store.save(&form).expect("save");
        assert_eq!(paste(), Some(false), "the answer survives the save");

        form.edit(Edit::Terminal(TerminalEdit::ConfirmMultilinePaste(None)))
            .expect("touched");
        store.save(&form).expect("save");
        assert_eq!(paste(), None, "a unit the user edited is written");
    }

    #[test]
    fn a_profile_saved_from_an_editor_opened_before_the_paste_answer_keeps_the_answer() {
        let mut opened = SshProtocolProfile::empty("Lab".to_owned());
        opened.terminal.confirm_multiline_paste = Some(true);
        let mut form = SessionForm::for_profile(&opened, FieldPolicy::default());
        let mut stored = opened.clone();
        stored.terminal.confirm_multiline_paste = Some(false);
        stored.terminal.copy_on_select = Some(true);

        form.write_profile(&mut stored);
        assert_eq!(stored.terminal.confirm_multiline_paste, Some(false));
        assert_eq!(
            stored.terminal.copy_on_select, None,
            "a unit the form holds is still written"
        );

        form.edit(Edit::Terminal(TerminalEdit::ConfirmMultilinePaste(None)))
            .expect("touched");
        form.write_profile(&mut stored);
        assert_eq!(stored.terminal.confirm_multiline_paste, None);
    }

    #[test]
    fn a_unit_set_on_the_session_shows_its_reset_button_and_no_caption() {
        let (dir, _store) = store_with(&[], &[]);
        let context = context_in(dir.path());
        let mut form = filled();
        let has_caption = |texts: &[String]| texts.iter().any(|t| t.starts_with("Inherited: "));

        let inheriting = general_texts(&form, &context);
        assert!(has_caption(&inheriting));
        assert!(!inheriting.contains(&strings::EDITOR_RESET_INHERITED.to_owned()));

        for edit in [
            TerminalEdit::ColorProfile(Some(ProfileChoice::Off)),
            TerminalEdit::HighlightProfile(Some(ProfileChoice::Off)),
            TerminalEdit::KeepaliveProfile(Some(ProfileChoice::Off)),
            TerminalEdit::KeyMappingProfile(Some(ProfileChoice::Off)),
            TerminalEdit::Logging(SessionLogging::Off),
            TerminalEdit::CopyOnSelect(Some(true)),
            TerminalEdit::ConfirmMultilinePaste(Some(true)),
            TerminalEdit::AlternateScroll(Some(true)),
            TerminalEdit::CursorBlink(Some(true)),
            TerminalEdit::TextBlink(Some(true)),
            TerminalEdit::Scrollback("1000".to_owned()),
            TerminalEdit::WordDelimiters(",;".to_owned()),
            TerminalEdit::FontFamily(FontFamily::new("Fira Code")),
            TerminalEdit::FontSize("18".to_owned()),
            TerminalEdit::LineHeight("1.2".to_owned()),
            TerminalEdit::LetterSpacing("0.5".to_owned()),
            TerminalEdit::BoldIsBright(Some(true)),
            TerminalEdit::BoldWeight(Some(false)),
        ] {
            form.edit(Edit::Terminal(edit)).expect("edit");
        }
        form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Name)))
            .expect("tab title");
        // The connection units of the General tab, set too.
        form.edit(Edit::Port("22".to_owned())).expect("port");
        form.edit(Edit::Credential(None)).expect("credential");
        form.edit(Edit::JumpKind(super::super::proxy_hop::JumpKind::Direct))
            .expect("connect through");

        let set = general_texts(&form, &context);
        assert!(!has_caption(&set), "{set:?}");
        let resets = set
            .iter()
            .filter(|t| *t == strings::EDITOR_RESET_INHERITED)
            .count();
        assert_eq!(resets, 22, "one per unit");
    }

    #[test]
    fn the_reset_button_is_a_tab_stop_that_sends_the_reset_edit() {
        let (dir, _store) = store_with(&[], &[]);
        let context = context_in(dir.path());
        let mut form = filled();
        let stops = |form: &SessionForm| Ui::new(general_view(form, &context)).focusables().len();
        let before = stops(&form);

        form.edit(Edit::Terminal(TerminalEdit::CopyOnSelect(Some(true))))
            .expect("edit");

        assert_eq!(stops(&form), before + 1, "the reset button");
        let reset = format!("{:?}", Edit::Inherit(FieldId::TerminalCopyOnSelect));
        let mut sent = Vec::new();
        for stop in 1..=before + 1 {
            let mut ui = Ui::new(general_view(&form, &context));
            for _ in 0..stop {
                ui.tab();
            }
            sent.push(format!("{:?}", ui.tap(iced::keyboard::key::Named::Space)));
        }
        assert!(
            sent.iter().any(|messages| messages.contains(&reset)),
            "{sent:?}"
        );
    }

    #[test]
    fn a_dangling_protocol_profile_shows_the_notice_resolves_through_the_default_and_is_kept() {
        let (dir, _store) = store_with(&[], &[]);
        let default_profile = save_profile(dir.path(), "Lab default", true);
        make_default(dir.path(), default_profile);
        let context = context_in(dir.path());
        let gone = ProtocolProfileId::random();
        let mut session = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        session.protocol_profile = Some(gone);
        let mut form = SessionForm::from_session(&session, FieldPolicy::default());
        form.set_parents(context.parents.clone());
        let notice = strings::EDITOR_PROTOCOL_PROFILE_MISSING.to_owned();

        let shown = general_texts(&form, &context);

        assert!(shown.contains(&notice));
        assert!(form.resolution().profile_missing());
        assert!(shown.contains(&caption("On", "Default (Lab default)")));
        let mut saved = session.clone();
        form.apply_to(&mut saved);
        assert_eq!(saved.protocol_profile, Some(gone), "kept until changed");

        form.edit(Edit::ProtocolProfile(None)).expect("default");
        assert!(!general_texts(&form, &context).contains(&notice));
        assert!(!form.resolution().profile_missing());
    }

    /// Saves `save_profile` with `tags`.
    fn save_tagged(dir: &std::path::Path, name: &str, copy_on_select: bool, tags: &[&str]) {
        let store = ProfileStore::<SshProtocolProfile>::open(dir).expect("open");
        let id = save_profile(dir, name, copy_on_select);
        let mut profile = store.load(id).expect("load");
        profile.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
        store.save(&profile).expect("save");
    }

    #[test]
    fn a_tag_profile_is_named_with_its_tag_and_several_matches_raise_a_notice() {
        use crate::widgets::list_editor::ListEdit;

        let (dir, _store) = store_with(&[], &[]);
        let default_profile = save_profile(dir.path(), "Lab default", true);
        make_default(dir.path(), default_profile);
        save_tagged(dir.path(), "Beta", false, &["lab"]);
        save_tagged(dir.path(), "Alpha", false, &["lab"]);
        let context = context_in(dir.path());
        let mut session = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        session.tags = vec!["lab".to_owned()];
        let mut form = SessionForm::from_session(&session, FieldPolicy::default());
        form.set_parents(context.parents.clone());

        let shown = general_texts(&form, &context);

        assert!(
            shown.contains(&caption("Off", "tag lab, profile Alpha")),
            "{shown:?}"
        );
        assert!(shown.contains(&strings::editor_tag_applies_profile("lab", "Alpha")));
        assert!(shown.contains(&strings::editor_several_tag_profiles(
            "lab",
            "Alpha",
            &["Beta".to_owned()]
        )));

        form.edit(Edit::Tags(ListEdit::Select(0))).expect("select");
        form.edit(Edit::Tags(ListEdit::Remove)).expect("remove");
        assert!(
            general_texts(&form, &context).contains(&caption("On", "Default (Lab default)")),
            "without the tag the default profile decides"
        );
    }

    #[test]
    fn a_profile_of_another_protocol_counts_as_not_found() {
        let (dir, _store) = store_with(&[], &[]);
        let context = context_in(dir.path());
        let mut session = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        session.protocol_profile = Some(ProfileProtocol::Telnet.builtin_id());
        let mut form = SessionForm::from_session(&session, FieldPolicy::default());
        form.set_parents(context.parents.clone());

        assert!(form.resolution().profile_missing());
        let notice = strings::EDITOR_PROTOCOL_PROFILE_MISSING.to_owned();
        assert!(general_texts(&form, &context).contains(&notice));
    }

    #[test]
    fn changing_the_protocol_clears_the_protocol_profile() {
        let mut form = filled();
        let builtin = ProfileProtocol::Ssh.builtin_id();
        form.edit(Edit::ProtocolProfile(Some(builtin)))
            .expect("profile");
        assert_eq!(form.new_session_record().protocol_profile, Some(builtin));

        form.edit(Edit::Kind(ProtocolKind::Telnet)).expect("kind");

        assert_eq!(form.general().protocol_profile, None);
        assert_eq!(form.new_session_record().protocol_profile, None);
    }

    #[test]
    fn the_picker_offers_the_default_first_then_the_profiles_of_the_protocol_only() {
        let (dir, _store) = store_with(&[], &[]);
        let default_profile = save_profile(dir.path(), "Lab default", true);
        make_default(dir.path(), default_profile);
        ProfileStore::<SerialProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&SerialProtocolProfile::empty("Console".to_owned()))
            .expect("save");
        let context = context_in(dir.path());

        let ssh = context.protocol_profiles_of(ProfileProtocol::Ssh);
        let options = options_with(
            DefaultEntry::PROTOCOL_PROFILE,
            &ssh,
            None,
            context.parents.set().default_id(ProfileProtocol::Ssh),
        );

        let labels: Vec<&str> = options.iter().map(|o| o.label.as_str()).collect();
        assert_eq!(
            labels,
            ["Default (Lab default)", "Built-in (SSH)", "Lab default"]
        );
        assert_eq!(options[0].value, None);
        let serial = context.protocol_profiles_of(ProfileProtocol::Serial);
        assert_eq!(serial.len(), 2, "the stored one and the built-in");
    }

    #[test]
    fn a_stored_no_profile_choice_is_not_the_inherited_one() {
        let mut stored = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        stored.terminal.color_profile = Some(ProfileChoice::Off);
        let form = SessionForm::from_session(&stored, FieldPolicy::default());
        let (dir, _store) = store_with(&[], &[]);
        let context = context_in(dir.path());

        let shown = general_texts(&form, &context);

        assert!(
            shown.contains(&strings::EDITOR_RESET_INHERITED.to_owned()),
            "an explicit choice has a reset"
        );
        let mut saved = stored.clone();
        form.apply_to(&mut saved);
        assert_eq!(saved.terminal.color_profile, Some(ProfileChoice::Off));
    }

    #[test]
    fn a_legacy_inherit_logging_reads_as_unset_and_a_locked_unit_stays_locked() {
        let (dir, _store) = store_with(&[], &[]);
        let context = context_in(dir.path());
        let mut stored = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        stored.terminal.logging = SessionLogging::Inherit;
        // The port inherits too, so the locked logging below is the only unit set.
        if let transitus_core::model::ProtocolConfig::Ssh(ssh) = &mut stored.protocol {
            ssh.port = None;
        }
        let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
        form.set_parents(context.parents.clone());
        let shown = general_texts(&form, &context);
        assert!(shown.contains(&caption("Off", "Built-in")), "{shown:?}");

        stored.terminal.logging = SessionLogging::On;
        let policy = FieldPolicy::locking([FieldId::SessionLogging]);
        let mut locked = SessionForm::from_session(&stored, policy);
        locked.set_parents(context.parents.clone());
        let shown = general_texts(&locked, &context);
        assert!(
            !shown.contains(&strings::EDITOR_RESET_INHERITED.to_owned()),
            "{shown:?}"
        );
        assert_eq!(
            locked.edit(Edit::Inherit(FieldId::SessionLogging)),
            Err(Rejected(FieldId::SessionLogging))
        );
        let mut saved = stored.clone();
        locked.apply_to(&mut saved);
        assert_eq!(saved.terminal.logging, SessionLogging::On);
    }

    #[test]
    fn a_profile_form_hides_exactly_the_host_name_and_folder_rows() {
        let profile = SshProtocolProfile::empty("Lab".to_owned());
        let form = SessionForm::for_profile(&profile, FieldPolicy::default());
        let fields = FieldView::new(&form, &[]);

        assert_eq!(form.mode(), EditorMode::Profile);
        let hidden = [
            FieldId::Name,
            FieldId::Description,
            FieldId::Accent,
            FieldId::Notes,
            FieldId::Folder,
            FieldId::Host,
            FieldId::SerialDevice,
            FieldId::TerminalScriptsRead,
        ];
        assert_eq!(EditorMode::PROFILE_HIDDEN, hidden);
        for field in hidden {
            assert!(!fields.applies(field), "{field:?}");
        }
        for field in [
            FieldId::Protocol,
            FieldId::Port,
            FieldId::Credential,
            FieldId::Jump,
            FieldId::TerminalColor,
            FieldId::TerminalCopyOnSelect,
            FieldId::TabTitle,
            FieldId::Forwarding,
            FieldId::SshAuthMethod,
            FieldId::Tags,
        ] {
            assert!(fields.applies(field), "{field:?}");
        }
        let session = filled();
        let session = FieldView::new(&session, &[]);
        assert!(session.applies(FieldId::Name) && session.applies(FieldId::Host));
    }

    struct NoRefs;

    impl References for NoRefs {
        fn has_folder(&self, _: FolderId) -> bool {
            false
        }

        fn has_session(&self, _: SessionId) -> bool {
            false
        }
    }

    #[test]
    fn a_profile_form_shows_the_connection_rows_and_no_name_host_or_picker() {
        let (dir, _store) = store_with(&[], &[]);
        let context = context_in(dir.path());
        let profile = SshProtocolProfile::empty("Lab".to_owned());
        let form = SessionForm::for_profile(&profile, FieldPolicy::default());

        let mut profile_form = ProfileForm::new(&profile, FieldPolicy::default(), context);
        let _ = profile_form.update(Message::ExpandAll);
        let shown = texts(profile_form.view());

        for label in [
            strings::EDITOR_LABEL_PORT,
            strings::EDITOR_LABEL_CREDENTIAL,
            strings::EDITOR_LABEL_JUMP,
            strings::EDITOR_LABEL_PROTOCOL,
            strings::EDITOR_LABEL_COLOR_PROFILE,
            strings::EDITOR_LABEL_COPY_ON_SELECT,
            strings::EDITOR_LABEL_TAB_TITLE,
        ] {
            assert!(shown.contains(&label.to_owned()), "{label}");
        }
        for label in [
            strings::EDITOR_LABEL_NAME,
            strings::EDITOR_LABEL_HOST,
            strings::EDITOR_LABEL_FOLDER,
            strings::EDITOR_LABEL_DESCRIPTION,
            strings::EDITOR_LABEL_ACCENT,
            strings::EDITOR_LABEL_NOTES,
            strings::EDITOR_LABEL_PROTOCOL_PROFILE,
        ] {
            assert!(!shown.contains(&label.to_owned()), "{label}");
        }
        let built_in = caption(strings::EDITOR_NO_PROFILE, "Built-in");
        assert!(shown.contains(&built_in), "the only parent: {shown:?}");
        assert!(
            form.validate(&NoRefs).is_empty(),
            "no name or host to ask for"
        );
    }

    #[test]
    fn a_profile_form_inherits_from_the_built_in_baseline_only() {
        let (dir, _store) = store_with(&[], &[]);
        let default_profile = save_profile(dir.path(), "Lab default", true);
        make_default(dir.path(), default_profile);
        let context = context_in(dir.path());
        let mut form = SessionForm::for_profile(
            &SshProtocolProfile::empty("Mine".to_owned()),
            FieldPolicy::default(),
        );
        form.set_parents(context.parents.clone());

        let copy = form.resolution().copy_on_select().expect("terminal unit");

        assert_eq!(copy.source, FieldSource::BuiltIn);
        assert!(copy.value);
    }

    #[test]
    fn a_profile_round_trips_through_the_form_and_only_edited_units_change() {
        let mut profile = SshProtocolProfile::empty("Mine".to_owned());
        profile.terminal.copy_on_select = Some(true);
        profile.keepalive.keepalive = Some(ProfileChoice::Off);
        let original = profile.clone();
        let mut form = SessionForm::for_profile(&profile, FieldPolicy::default());
        assert!(!form.is_dirty());

        form.write_profile(&mut profile);
        assert_eq!(profile, original, "untouched writes nothing");

        form.edit(Edit::Terminal(TerminalEdit::ColorProfile(Some(
            ProfileChoice::Off,
        ))))
        .expect("edit");
        form.edit(Edit::Inherit(FieldId::TerminalCopyOnSelect))
            .expect("reset");
        form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Name)))
            .expect("tab title");
        form.write_profile(&mut profile);

        assert_eq!(profile.terminal.color_profile, Some(ProfileChoice::Off));
        assert_eq!(profile.terminal.copy_on_select, None);
        assert_eq!(profile.keepalive.keepalive, Some(ProfileChoice::Off));
        assert_eq!(profile.tab_title.tab_title.mode, TabTitleMode::Name);
        assert_eq!(profile.endpoint, original.endpoint);
        assert_eq!(profile.login, original.login);
    }

    #[test]
    fn a_built_in_profile_goes_through_the_form_unchanged() {
        fn through<P: ProfileUnits + PartialEq + std::fmt::Debug + Clone>(profile: P) {
            let mut copy = profile.clone();
            SessionForm::for_profile(&profile, FieldPolicy::default()).write_profile(&mut copy);
            assert_eq!(copy, profile);
        }
        through(SshProtocolProfile::builtin_profile());
        through(TelnetProtocolProfile::builtin_profile());
        through(SerialProtocolProfile::builtin_profile());
        through(RdpProtocolProfile::builtin_profile());
    }
}
