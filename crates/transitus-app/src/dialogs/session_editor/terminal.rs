//! The Terminal group of the General tab: the color, highlight and keepalive profile of a
//! session and whether it is logged, for the protocols that have a terminal (SSH, Telnet and
//! serial).
//!
//! [`TerminalForm`] is the draft of `Session::terminal`. A profile choice of `None` is "use
//! default" and stores no override (a stored "no profile" is shown as the default too, nothing
//! here creates one); the logging choice is "use the app setting", off or on. An
//! RDP or VNC session neither shows nor changes these values, and a locked logging choice
//! (the administrator manages the session logging default) is never written.

use iced::Element;
use iced::widget::{column, text};
use transitus_core::model::{
    ColorProfileId, HighlightProfileId, KeepaliveProfileId, ProfileChoice, Session, SessionLogging,
    TerminalSettings,
};

use super::Message;
use super::fields::{Choice, FieldView, ROW_GAP};
use super::form::{Edit, FieldId, FieldPolicy};
use super::profiles::{ProfileInfo, profile_options};
use super::protocol_tabs::ProtocolKind;
use super::store::EditorContext;
use crate::strings;

/// One edit of the terminal choices; a profile choice of `None` is "use default".
#[derive(Clone, Debug, PartialEq)]
pub enum TerminalEdit {
    ColorProfile(Option<ProfileChoice<ColorProfileId>>),
    HighlightProfile(Option<ProfileChoice<HighlightProfileId>>),
    KeepaliveProfile(Option<ProfileChoice<KeepaliveProfileId>>),
    Logging(SessionLogging),
}

impl TerminalEdit {
    pub fn field(&self) -> FieldId {
        match self {
            Self::ColorProfile(_) => FieldId::TerminalColor,
            Self::HighlightProfile(_) => FieldId::TerminalHighlight,
            Self::KeepaliveProfile(_) => FieldId::TerminalKeepalive,
            Self::Logging(_) => FieldId::SessionLogging,
        }
    }
}

/// The draft of a session's terminal settings.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TerminalForm {
    settings: TerminalSettings,
}

impl TerminalForm {
    pub fn from_session(session: &Session) -> Self {
        Self {
            settings: session.terminal.clone(),
        }
    }

    /// Whether sessions of `kind` have a terminal and so these choices.
    pub const fn applies_to(kind: ProtocolKind) -> bool {
        matches!(
            kind,
            ProtocolKind::Ssh | ProtocolKind::Telnet | ProtocolKind::Serial
        )
    }

    pub fn settings(&self) -> &TerminalSettings {
        &self.settings
    }

    pub fn edit(&mut self, edit: TerminalEdit) {
        match edit {
            TerminalEdit::ColorProfile(id) => self.settings.color_profile = id,
            TerminalEdit::HighlightProfile(id) => self.settings.highlight_profile = id,
            TerminalEdit::KeepaliveProfile(id) => self.settings.keepalive_profile = id,
            TerminalEdit::Logging(logging) => self.settings.logging = logging,
        }
    }

    /// Writes the editable choices into `session`; nothing for a protocol without a terminal,
    /// and a locked choice keeps its stored value.
    pub fn apply(&self, session: &mut Session, kind: ProtocolKind, policy: &FieldPolicy) {
        if !Self::applies_to(kind) {
            return;
        }
        let stored = &mut session.terminal;
        if policy.allows(FieldId::TerminalColor) {
            stored.color_profile = self.settings.color_profile;
        }
        if policy.allows(FieldId::TerminalHighlight) {
            stored.highlight_profile = self.settings.highlight_profile;
        }
        if policy.allows(FieldId::TerminalKeepalive) {
            stored.keepalive_profile = self.settings.keepalive_profile;
        }
        if policy.allows(FieldId::SessionLogging) {
            stored.logging = self.settings.logging;
        }
    }
}

/// The three logging choices.
pub fn logging_options() -> Vec<Choice<SessionLogging>> {
    [
        SessionLogging::Inherit,
        SessionLogging::Off,
        SessionLogging::On,
    ]
    .map(|value| Choice {
        value,
        label: strings::session_logging_label(value).to_owned(),
    })
    .to_vec()
}

pub fn view<'a>(fields: &FieldView<'_>, context: &EditorContext) -> Element<'a, Message> {
    let settings = fields.form.general().terminal.settings();
    let defaults = context.defaults;
    let logging = settings.logging;
    column![
        text(strings::EDITOR_GROUP_TERMINAL),
        profile_row(
            fields,
            FieldId::TerminalColor,
            strings::EDITOR_LABEL_COLOR_PROFILE,
            &context.color_profiles,
            settings.color_profile,
            defaults.color,
            TerminalEdit::ColorProfile,
        ),
        profile_row(
            fields,
            FieldId::TerminalHighlight,
            strings::EDITOR_LABEL_HIGHLIGHT_PROFILE,
            &context.highlight_profiles,
            settings.highlight_profile,
            defaults.highlight,
            TerminalEdit::HighlightProfile,
        ),
        profile_row(
            fields,
            FieldId::TerminalKeepalive,
            strings::EDITOR_LABEL_KEEPALIVE_PROFILE,
            &context.keepalive_profiles,
            settings.keepalive_profile,
            defaults.keepalive,
            TerminalEdit::KeepaliveProfile,
        ),
        fields.row(
            FieldId::SessionLogging,
            strings::EDITOR_LABEL_SESSION_LOGGING,
            strings::session_logging_label(logging).to_owned(),
            move || fields.choice(
                FieldId::SessionLogging,
                logging_options(),
                Some(&logging),
                |value| { Message::Edit(Edit::Terminal(TerminalEdit::Logging(value))) }
            ),
        ),
    ]
    .spacing(ROW_GAP)
    .into()
}

fn profile_row<'a, Id: Copy + PartialEq + 'a>(
    fields: &FieldView<'_>,
    field: FieldId,
    label: &'static str,
    profiles: &[ProfileInfo<Id>],
    unit: Option<ProfileChoice<Id>>,
    default: Option<Id>,
    edit: fn(Option<ProfileChoice<Id>>) -> TerminalEdit,
) -> Element<'a, Message> {
    let selected = unit.and_then(ProfileChoice::id);
    let options = profile_options(profiles, selected, default);
    let shown = options
        .iter()
        .find(|choice| choice.value == selected)
        .map(|choice| choice.label.clone())
        .unwrap_or_default();
    fields.row(field, label, shown, move || {
        fields.choice(field, options, Some(&selected), move |id: Option<Id>| {
            Message::Edit(Edit::Terminal(edit(id.map(ProfileChoice::Use))))
        })
    })
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        FolderId, ProtocolConfig, SessionId, SshSessionConfig, TelnetSessionConfig,
    };
    use transitus_term::session_log::SessionLogPolicy;

    use super::*;
    use crate::dialogs::session_editor::form::SessionForm;
    use crate::dialogs::session_editor::protocol_tabs::blank_config;

    fn session(protocol: ProtocolConfig, terminal: TerminalSettings) -> Session {
        Session {
            id: SessionId::random(),
            name: "sw".to_owned(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol,
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal,
            order: Some(7),
        }
    }

    fn chosen() -> TerminalSettings {
        TerminalSettings {
            color_profile: Some(ProfileChoice::Use(ColorProfileId::random())),
            highlight_profile: Some(ProfileChoice::Use(HighlightProfileId::random())),
            keepalive_profile: Some(ProfileChoice::Use(KeepaliveProfileId::random())),
            logging: SessionLogging::On,
            ..TerminalSettings::default()
        }
    }

    fn terminal_protocols() -> Vec<ProtocolConfig> {
        vec![
            ProtocolConfig::Ssh(SshSessionConfig {
                host: "h".to_owned(),
                ..Default::default()
            }),
            ProtocolConfig::Telnet(TelnetSessionConfig {
                host: "h".to_owned(),
                port: Some(23),
                terminal_type: Some("xterm".to_owned()),
                credential: None,
                proxy: None,
                allow_cleartext_credential: None,
            }),
            blank_config(ProtocolKind::Serial),
        ]
    }

    fn apply(form: &SessionForm, session: &mut Session) {
        form.apply_to(session);
    }

    #[test]
    fn each_terminal_protocol_round_trips_its_choices() {
        for protocol in terminal_protocols() {
            let stored = session(protocol, chosen());
            let form = SessionForm::from_session(&stored, FieldPolicy::default());
            assert_eq!(form.general().terminal.settings(), &stored.terminal);

            let mut saved = session(stored.protocol.clone(), TerminalSettings::default());
            apply(&form, &mut saved);

            assert_eq!(saved.terminal, stored.terminal, "{:?}", stored.protocol);
        }
    }

    #[test]
    fn choosing_use_default_and_the_app_setting_stores_no_override() {
        for protocol in terminal_protocols() {
            let mut stored = session(protocol, chosen());
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            for edit in [
                TerminalEdit::ColorProfile(None),
                TerminalEdit::HighlightProfile(None),
                TerminalEdit::KeepaliveProfile(None),
                TerminalEdit::Logging(SessionLogging::Inherit),
            ] {
                form.edit(Edit::Terminal(edit)).expect("editable");
            }

            apply(&form, &mut stored);

            assert_eq!(stored.terminal, TerminalSettings::default());
        }
    }

    #[test]
    fn editing_an_unrelated_field_keeps_the_terminal_settings_order_and_ssh_options() {
        let mut ssh = SshSessionConfig {
            host: "h".to_owned(),
            ..Default::default()
        };
        ssh.options.agent_forwarding = Some(true);
        let mut stored = session(ProtocolConfig::Ssh(ssh), chosen());
        let before = stored.clone();
        let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
        form.edit(Edit::Name("renamed".to_owned())).expect("name");

        apply(&form, &mut stored);

        assert_eq!(stored.name, "renamed");
        assert_eq!(stored.terminal, before.terminal);
        assert_eq!(stored.order, Some(7));
        let (ProtocolConfig::Ssh(saved), ProtocolConfig::Ssh(original)) =
            (&stored.protocol, &before.protocol)
        else {
            panic!("ssh config");
        };
        assert_eq!(saved.options, original.options);
        assert!(saved.options.effective().agent_forwarding);
    }

    #[test]
    fn a_remote_desktop_session_neither_shows_nor_changes_the_terminal_settings() {
        for kind in [ProtocolKind::Rdp, ProtocolKind::Vnc] {
            assert!(!TerminalForm::applies_to(kind));
            let mut stored = session(blank_config(kind), TerminalSettings::default());
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            form.edit(Edit::Terminal(TerminalEdit::Logging(SessionLogging::On)))
                .expect("the form takes the edit");

            apply(&form, &mut stored);

            assert_eq!(stored.terminal, TerminalSettings::default(), "{kind:?}");
        }
    }

    #[test]
    fn a_locked_logging_choice_refuses_edits_and_keeps_the_stored_value() {
        let mut stored = session(
            terminal_protocols().remove(0),
            TerminalSettings {
                logging: SessionLogging::Off,
                ..chosen()
            },
        );
        let policy = FieldPolicy::locking([FieldId::SessionLogging]);
        let mut form = SessionForm::from_session(&stored, policy);

        let refused = form.edit(Edit::Terminal(TerminalEdit::Logging(SessionLogging::On)));
        form.edit(Edit::Terminal(TerminalEdit::ColorProfile(None)))
            .expect("profiles stay editable");
        apply(&form, &mut stored);

        assert_eq!(
            refused,
            Err(crate::dialogs::session_editor::form::Rejected(
                FieldId::SessionLogging
            ))
        );
        assert_eq!(stored.terminal.logging, SessionLogging::Off);
        assert_eq!(stored.terminal.color_profile, None);
    }

    #[test]
    fn only_a_forced_off_logging_policy_locks_the_logging_choice() {
        let locked = transitus_core::settings::LockedFields {
            session_logging_default: true,
            ..Default::default()
        };

        let default_on = FieldPolicy::from_settings(&locked, SessionLogPolicy::unrestricted());
        assert!(default_on.allows(FieldId::SessionLogging));
        assert!(default_on.allows(FieldId::TerminalColor));
        let forced_off = FieldPolicy::from_settings(&locked, SessionLogPolicy::forced_off());
        assert!(!forced_off.allows(FieldId::SessionLogging));
        assert!(forced_off.allows(FieldId::TerminalColor));
        let open =
            FieldPolicy::from_settings(&Default::default(), SessionLogPolicy::unrestricted());
        assert!(open.allows(FieldId::SessionLogging));
    }

    #[test]
    fn a_logging_default_locked_on_still_lets_a_session_choose_and_save_its_logging() {
        let locked = transitus_core::settings::LockedFields {
            session_logging_default: true,
            ..Default::default()
        };
        let mut stored = session(
            terminal_protocols().remove(0),
            TerminalSettings {
                logging: SessionLogging::Off,
                ..chosen()
            },
        );
        let policy = FieldPolicy::from_settings(&locked, SessionLogPolicy::unrestricted());
        let mut form = SessionForm::from_session(&stored, policy);

        form.edit(Edit::Terminal(TerminalEdit::Logging(SessionLogging::On)))
            .expect("the logging choice is editable");
        apply(&form, &mut stored);

        assert_eq!(stored.terminal.logging, SessionLogging::On);
    }

    #[test]
    fn a_forced_off_logging_policy_refuses_the_logging_edit() {
        let locked = transitus_core::settings::LockedFields {
            session_logging_default: true,
            ..Default::default()
        };
        let stored = session(
            terminal_protocols().remove(0),
            TerminalSettings {
                logging: SessionLogging::Off,
                ..chosen()
            },
        );
        let policy = FieldPolicy::from_settings(&locked, SessionLogPolicy::forced_off());
        let mut form = SessionForm::from_session(&stored, policy);

        let refused = form.edit(Edit::Terminal(TerminalEdit::Logging(SessionLogging::On)));

        assert_eq!(
            refused,
            Err(crate::dialogs::session_editor::form::Rejected(
                FieldId::SessionLogging
            ))
        );
    }

    #[test]
    fn a_deleted_profile_stays_selectable_as_missing_and_is_kept_on_save() {
        let gone = ColorProfileId::random();
        let mut stored = session(
            terminal_protocols().remove(0),
            TerminalSettings {
                color_profile: Some(ProfileChoice::Use(gone)),
                ..TerminalSettings::default()
            },
        );
        let form = SessionForm::from_session(&stored, FieldPolicy::default());

        let selected = form
            .general()
            .terminal
            .settings()
            .color_profile
            .and_then(ProfileChoice::id);
        let options = profile_options(&[], selected, None);
        apply(&form, &mut stored);

        let kept = options.last().expect("an option");
        assert_eq!(kept.value, Some(gone));
        assert_eq!(kept.label, strings::EDITOR_PROFILE_MISSING);
        assert_eq!(
            stored.terminal.color_profile,
            Some(ProfileChoice::Use(gone))
        );
    }

    #[test]
    fn the_logging_choices_are_the_app_setting_off_and_on() {
        let labels: Vec<String> = logging_options().into_iter().map(|c| c.label).collect();

        assert_eq!(
            labels,
            ["App default", "Off for this session", "On for this session"]
        );
    }

    #[test]
    fn a_new_form_starts_with_the_defaults_and_stays_clean() {
        let form = SessionForm::new_session(None, FieldPolicy::default());

        assert_eq!(
            form.general().terminal.settings(),
            &TerminalSettings::default()
        );
        assert!(!form.is_dirty());
    }
}
