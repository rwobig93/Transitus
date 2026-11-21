//! The custom algorithms group of the SSH tab: an algorithm set stored on the session that wins
//! over the algorithm profile.
//!
//! [`AlgorithmsForm`] is the draft of `SshSessionConfig::options.algorithm_override`. Each list is
//! a text area with one name per line in preference order, so a half-typed name survives until it
//! is fixed. Validation is the connect-time gate of the profile library
//! (`AlgorithmProfile::try_from`, which runs `AlgorithmProfile::from_core` on the lists), so the
//! editor refuses exactly what a connection would refuse and words each problem like the profile
//! editor does. Turning the group on for the first time copies the lists of the profile that
//! applies to the session; turning it off stores no override, so the profile applies again.
//! Saving writes only the override: the other SSH options of the stored config stay as they are.
//!
//! The profile id and the set are one inheritable unit (the set wins within one layer): while the
//! session sets neither, the row shows what it inherits; turning the set on starts from a set
//! the session inherits as a whole, and a reset of the unit (`Edit::Inherit`) drops both the set
//! and the profile.

use iced::Element;
use iced::widget::{column, row, space, text, text_editor};
use transitus_core::model::{
    AlgorithmChoice, InlineAlgorithms, InlineCompression, SshConfigProfile, SshSessionOptions,
};
use transitus_core::profiles::protocol::FieldSource;
use transitus_ssh::algorithms::{AlgorithmCatalog, AlgorithmKind, ProfileIssue};
use transitus_ssh::profile::AlgorithmProfile;

use super::Message;
use super::fields::{
    Choice, FieldView, LABEL_WIDTH, ROW_GAP, UnitState, choice_list, framed, note,
};
use super::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError};
use super::protocol_tabs::{ProtocolEdit, SshEdit};
use crate::strings;
use crate::style;

/// The lists the group edits, in display order; compression is a three-way choice.
const LISTS: [AlgorithmKind; 4] = [
    AlgorithmKind::Kex,
    AlgorithmKind::HostKey,
    AlgorithmKind::Cipher,
    AlgorithmKind::Mac,
];

/// The height of one list's text area.
const LIST_HEIGHT: f32 = 90.0;

/// One list as typed: a text area whose lines are the algorithm names.
pub struct NameList(text_editor::Content);

impl NameList {
    fn of(names: &[String]) -> Self {
        Self(text_editor::Content::with_text(&names.join("\n")))
    }

    /// The names typed, one per line; blank lines and surrounding spaces do not count.
    fn names(&self) -> Vec<String> {
        self.0
            .text()
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

impl Default for NameList {
    fn default() -> Self {
        Self(text_editor::Content::new())
    }
}

impl Clone for NameList {
    fn clone(&self) -> Self {
        Self(text_editor::Content::with_text(&self.0.text()))
    }
}

impl PartialEq for NameList {
    fn eq(&self, other: &Self) -> bool {
        self.names() == other.names()
    }
}

impl std::fmt::Debug for NameList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.names()).finish()
    }
}

/// One edit of the group.
#[derive(Clone, Debug, PartialEq)]
pub enum AlgorithmsEdit {
    /// Turns the custom set on or off. `start` is the set a first turn-on begins from.
    Custom {
        on: bool,
        start: InlineAlgorithms,
    },
    /// An action in the text area of one list.
    List(AlgorithmKind, text_editor::Action),
    Compression(InlineCompression),
    AllowLegacy(bool),
}

/// The draft of a session's custom algorithms.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AlgorithmsForm {
    custom: bool,
    /// The lists hold a set (stored or copied), so turning the group on again keeps them.
    started: bool,
    kex: NameList,
    host_key: NameList,
    cipher: NameList,
    mac: NameList,
    compression: InlineCompression,
    allow_legacy: bool,
}

impl AlgorithmsForm {
    pub fn from_options(options: &SshSessionOptions) -> Self {
        options
            .algorithm_override
            .as_ref()
            .map(Self::of)
            .unwrap_or_default()
    }

    fn of(inline: &InlineAlgorithms) -> Self {
        Self {
            custom: true,
            started: true,
            kex: NameList::of(&inline.kex),
            host_key: NameList::of(&inline.host_key_algorithms),
            cipher: NameList::of(&inline.ciphers),
            mac: NameList::of(&inline.macs),
            compression: inline.compression,
            allow_legacy: inline.allow_legacy,
        }
    }

    /// The set a profile stands for: its lists, with the compression state its list maps to.
    pub fn preset(profile: &SshConfigProfile) -> InlineAlgorithms {
        InlineAlgorithms {
            kex: profile.kex.clone(),
            host_key_algorithms: profile.host_key_algorithms.clone(),
            ciphers: profile.ciphers.clone(),
            macs: profile.macs.clone(),
            compression: InlineCompression::of_names(&profile.compression),
            allow_legacy: profile.allow_legacy,
        }
    }

    pub fn is_custom(&self) -> bool {
        self.custom
    }

    /// Stores no set any more; the lists stay for turning it on again.
    pub fn reset(&mut self) {
        self.custom = false;
    }

    /// Whether a first turn-on would still copy a starting set into the lists.
    pub fn needs_start(&self) -> bool {
        !self.started
    }

    fn lists(&self) -> [(AlgorithmKind, &NameList); 4] {
        [
            (AlgorithmKind::Kex, &self.kex),
            (AlgorithmKind::HostKey, &self.host_key),
            (AlgorithmKind::Cipher, &self.cipher),
            (AlgorithmKind::Mac, &self.mac),
        ]
    }

    fn list_mut(&mut self, kind: AlgorithmKind) -> Option<&mut NameList> {
        match kind {
            AlgorithmKind::Kex => Some(&mut self.kex),
            AlgorithmKind::HostKey => Some(&mut self.host_key),
            AlgorithmKind::Cipher => Some(&mut self.cipher),
            AlgorithmKind::Mac => Some(&mut self.mac),
            AlgorithmKind::Compression => None,
        }
    }

    pub fn edit(&mut self, edit: AlgorithmsEdit) {
        match edit {
            AlgorithmsEdit::Custom { on, start } => {
                if on && !self.started {
                    *self = Self::of(&start);
                }
                self.custom = on;
            }
            AlgorithmsEdit::List(kind, action) => {
                if let Some(list) = self.list_mut(kind) {
                    list.0.perform(action);
                }
            }
            AlgorithmsEdit::Compression(state) => self.compression = state,
            AlgorithmsEdit::AllowLegacy(on) => self.allow_legacy = on,
        }
    }

    /// The set as typed.
    fn inline(&self) -> InlineAlgorithms {
        InlineAlgorithms {
            kex: self.kex.names(),
            host_key_algorithms: self.host_key.names(),
            ciphers: self.cipher.names(),
            macs: self.mac.names(),
            compression: self.compression,
            allow_legacy: self.allow_legacy,
        }
    }

    /// Every problem the lists have, as the connection would find them; none while the group
    /// is off.
    pub fn issues(&self) -> Vec<ProfileIssue> {
        if !self.custom {
            return Vec::new();
        }
        AlgorithmProfile::try_from(&self.inline())
            .err()
            .map(|error| error.issues)
            .unwrap_or_default()
    }

    /// How many listed algorithms are legacy ones.
    fn legacy_listed(&self) -> usize {
        self.lists()
            .into_iter()
            .flat_map(|(kind, list)| list.names().into_iter().map(move |name| (kind, name)))
            .filter(|(kind, name)| AlgorithmCatalog::legacy_reason(*kind, name).is_some())
            .count()
    }

    pub fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if !policy.allows(FieldId::SshAlgorithms) {
            return;
        }
        let issues = self.issues();
        errors.extend(
            LISTS
                .into_iter()
                .filter(|kind| issues.iter().any(|issue| issue.kind == *kind))
                .map(|kind| FormError::new(FieldId::SshAlgorithms, ErrorKind::Algorithms(kind))),
        );
    }

    /// Writes the override: none while the group is off, the set when it is valid; an invalid
    /// set leaves what is stored. The other options stay as they are.
    pub fn apply(&self, options: &mut SshSessionOptions, policy: &FieldPolicy) {
        if !policy.allows(FieldId::SshAlgorithms) {
            return;
        }
        if !self.custom {
            options.algorithm_override = None;
        } else if self.issues().is_empty() {
            options.algorithm_override = Some(self.inline());
        }
    }
}

fn message(edit: AlgorithmsEdit) -> Message {
    Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Algorithms(edit))))
}

/// The group's rows. `start` is the set a first turn-on copies; it is only read then, and a set
/// the session inherits as a whole (from its protocol profile) is copied instead. While the
/// session sets neither a profile nor a set, the row shows what it inherits and from where.
pub fn view<'a>(
    fields: &FieldView<'_>,
    form: &'a AlgorithmsForm,
    start: InlineAlgorithms,
) -> Element<'a, Message> {
    let custom = form.is_custom() && !fields.unchanged(FieldId::SshAlgorithms);
    let notes: &[&'static str] = if custom {
        &[strings::EDITOR_SSH_CUSTOM_NOTE]
    } else {
        &[]
    };
    let inherited = fields
        .form
        .resolution()
        .algorithms()
        .filter(|inherited| inherited.source != FieldSource::Session);
    let start = match inherited.as_ref().map(|inherited| &inherited.value) {
        Some(Some(AlgorithmChoice::Inline(set))) => set.clone(),
        _ => start,
    };
    let toggle = move |on| {
        message(AlgorithmsEdit::Custom {
            on,
            start: start.clone(),
        })
    };
    // Unticking the box drops the set, so a set of the session's own needs no reset button; the
    // row only says what an unset unit inherits.
    let unit = inherited.filter(|_| !custom).map(|inherited| {
        UnitState::Inherited(strings::editor_inherited_caption(
            strings::editor_algorithms_value(inherited.value.as_ref()),
            &inherited.source,
        ))
    });
    let row = match unit {
        None => fields.toggle_row(
            FieldId::SshAlgorithms,
            strings::EDITOR_SSH_CUSTOM_CHECK,
            notes,
            strings::on_off_label(custom).to_owned(),
            custom,
            Some(toggle),
        ),
        Some(unit) => fields.noted_unit_toggle_row(
            FieldId::SshAlgorithms,
            strings::EDITOR_SSH_CUSTOM_CHECK,
            notes,
            &unit,
            strings::on_off_label(custom).to_owned(),
            custom,
            toggle,
        ),
    };
    let mut content = column![row].spacing(ROW_GAP);
    if !custom {
        return content.into();
    }
    let issues = form.issues();
    for (kind, list) in form.lists() {
        content = content.push(list_view(fields, kind, list, &issues));
    }
    let (compression, allow_legacy) = (form.compression, form.allow_legacy);
    content = content
        .push(compression_view(fields, compression))
        .push(fields.check_block(
            strings::SSH_ALLOW_LEGACY,
            &[strings::SSH_ALLOW_LEGACY_NOTE],
            allow_legacy,
            |on| message(AlgorithmsEdit::AllowLegacy(on)),
        ));
    if allow_legacy && fields.row_shown() {
        content = content
            .push(text(strings::ssh_legacy_banner(form.legacy_listed())).style(text::warning));
    }
    content.into()
}

/// The compression choice with the note of the chosen state.
fn compression_view<'a>(
    fields: &FieldView<'_>,
    current: InlineCompression,
) -> Element<'a, Message> {
    let note_text = strings::ssh_compression_note(current);
    if !fields.admits(
        strings::SSH_COMPRESSION,
        &[note_text],
        strings::ssh_compression_label(current),
    ) {
        return space().into();
    }
    let options = [
        InlineCompression::None,
        InlineCompression::Zlib,
        InlineCompression::Both,
    ]
    .map(|value| Choice {
        value,
        label: strings::ssh_compression_label(value).to_owned(),
    })
    .to_vec();
    framed(
        column![
            row![
                text(strings::SSH_COMPRESSION).width(LABEL_WIDTH),
                choice_list(options, Some(&current), |state| message(
                    AlgorithmsEdit::Compression(state)
                )),
            ]
            .spacing(style::SPACE_MD),
            note(note_text),
        ]
        .spacing(2),
    )
}
fn list_view<'a>(
    fields: &FieldView<'_>,
    kind: AlgorithmKind,
    list: &'a NameList,
    issues: &[ProfileIssue],
) -> Element<'a, Message> {
    if !fields.admits(strings::ssh_list_title(kind), &[], &list.0.text()) {
        return space().into();
    }
    let mut cell = column![
        text(strings::ssh_list_title(kind)),
        text_editor(&list.0)
            .on_action(move |action| message(AlgorithmsEdit::List(kind, action)))
            .style(style::text_editor)
            .height(LIST_HEIGHT),
    ]
    .spacing(4);
    for issue in issues.iter().filter(|issue| issue.kind == kind) {
        cell = cell.push(
            text(strings::ssh_problem(kind, &issue.name, &issue.problem))
                .size(style::TEXT_SM)
                .style(text::danger),
        );
    }
    framed(cell)
}

#[cfg(test)]
mod tests {
    use iced::widget::text_editor::{Action, Edit as TextEdit};
    use transitus_core::model::{
        FolderId, ProtocolConfig, Session, SessionId, SshSessionConfig, TerminalSettings,
    };
    use transitus_ssh::algorithms::IssueKind;

    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::dialogs::profile_editors::kind::ProfileKind;
    use crate::dialogs::session_editor::form::SessionForm;

    const GROUP1: &str = "diffie-hellman-group1-sha1";

    fn inline() -> InlineAlgorithms {
        InlineAlgorithms {
            kex: vec!["curve25519-sha256".into(), "ecdh-sha2-nistp256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            ciphers: vec!["aes256-gcm@openssh.com".into()],
            macs: vec!["hmac-sha2-256-etm@openssh.com".into()],
            compression: InlineCompression::Both,
            allow_legacy: false,
        }
    }

    fn options(inline: InlineAlgorithms) -> SshSessionOptions {
        SshSessionOptions {
            algorithm_override: Some(inline),
            ..Default::default()
        }
    }

    /// Replaces the text of one list the way typing would.
    fn type_into(form: &mut AlgorithmsForm, kind: AlgorithmKind, text: &str) {
        let list = form.list_mut(kind).expect("a list");
        list.0 = text_editor::Content::with_text("");
        form.edit(AlgorithmsEdit::List(
            kind,
            Action::Edit(TextEdit::Paste(std::sync::Arc::new(text.to_owned()))),
        ));
    }

    fn saved(form: &AlgorithmsForm) -> SshSessionOptions {
        let mut saved = SshSessionOptions::default();
        form.apply(&mut saved, &FieldPolicy::default());
        saved
    }

    fn problems(form: &AlgorithmsForm) -> Vec<(AlgorithmKind, String, IssueKind)> {
        form.issues()
            .into_iter()
            .map(|issue| (issue.kind, issue.name, issue.problem))
            .collect()
    }

    #[test]
    fn an_override_round_trips_through_the_draft() {
        let stored = options(inline());
        let form = AlgorithmsForm::from_options(&stored);

        assert!(form.is_custom() && !form.needs_start());
        assert_eq!(saved(&form), stored);
        assert!(form.issues().is_empty());
    }

    #[test]
    fn no_override_opens_off_and_writes_nothing() {
        let form = AlgorithmsForm::from_options(&SshSessionOptions::default());

        assert!(!form.is_custom() && form.needs_start());
        assert!(saved(&form).is_default());
        assert!(form.issues().is_empty(), "an off group is not validated");
    }

    #[test]
    fn turning_it_off_clears_the_stored_override_and_back_on_keeps_the_lists() {
        let stored = options(inline());
        let mut form = AlgorithmsForm::from_options(&stored);
        form.edit(AlgorithmsEdit::Custom {
            on: false,
            start: InlineAlgorithms::default(),
        });
        let mut target = stored.clone();
        form.apply(&mut target, &FieldPolicy::default());
        assert_eq!(target.algorithm_override, None);

        form.edit(AlgorithmsEdit::Custom {
            on: true,
            start: InlineAlgorithms::default(),
        });
        assert_eq!(saved(&form), stored, "the lists were kept, not replaced");
    }

    #[test]
    fn the_first_turn_on_starts_from_the_given_set_and_a_second_keeps_edits() {
        let mut form = AlgorithmsForm::default();
        form.edit(AlgorithmsEdit::Custom {
            on: true,
            start: inline(),
        });
        assert_eq!(saved(&form), options(inline()));

        type_into(&mut form, AlgorithmKind::Cipher, "aes128-gcm@openssh.com");
        form.edit(AlgorithmsEdit::Custom {
            on: false,
            start: inline(),
        });
        form.edit(AlgorithmsEdit::Custom {
            on: true,
            start: inline(),
        });
        assert_eq!(
            saved(&form).algorithm_override.expect("on").ciphers,
            ["aes128-gcm@openssh.com"]
        );
    }

    #[test]
    fn a_profile_becomes_a_starting_set() {
        let mut profile = <SshConfigProfile as ProfileKind>::blank("Lab".to_owned());
        profile.compression = SshConfigProfile::compression_for(true);
        profile.allow_legacy = true;

        let set = AlgorithmsForm::preset(&profile);

        assert_eq!(set.kex, profile.kex);
        assert_eq!(set.ciphers, profile.ciphers);
        assert!(set.allow_legacy);
        assert_eq!(set.compression, InlineCompression::Both);
    }

    #[test]
    fn a_profiles_compression_list_picks_the_preset_state() {
        let preset = |names: &[&str]| {
            let mut profile = <SshConfigProfile as ProfileKind>::blank("Lab".to_owned());
            profile.compression = names.iter().map(|name| (*name).to_owned()).collect();
            AlgorithmsForm::preset(&profile).compression
        };
        assert_eq!(
            preset(&["zlib@openssh.com", "zlib", "none"]),
            InlineCompression::Both
        );
        assert_eq!(preset(&["none", "zlib"]), InlineCompression::Zlib);
        assert_eq!(preset(&["none"]), InlineCompression::None);
    }

    #[test]
    fn the_compression_choice_is_written_and_survives_the_group_switch() {
        let mut form = AlgorithmsForm::from_options(&options(inline()));
        for state in [
            InlineCompression::Zlib,
            InlineCompression::None,
            InlineCompression::Both,
        ] {
            form.edit(AlgorithmsEdit::Compression(state));
            assert_eq!(
                saved(&form).algorithm_override.expect("on").compression,
                state
            );
        }

        form.edit(AlgorithmsEdit::Compression(InlineCompression::Zlib));
        form.edit(AlgorithmsEdit::Custom {
            on: false,
            start: inline(),
        });
        form.edit(AlgorithmsEdit::Custom {
            on: true,
            start: inline(),
        });
        assert_eq!(
            saved(&form).algorithm_override.expect("on").compression,
            InlineCompression::Zlib
        );
    }

    #[test]
    fn lines_are_trimmed_and_blank_lines_ignored() {
        let mut form = AlgorithmsForm::from_options(&options(inline()));

        type_into(
            &mut form,
            AlgorithmKind::Kex,
            "  curve25519-sha256 \n\n\tecdh-sha2-nistp256\n  ",
        );

        assert_eq!(
            saved(&form).algorithm_override.expect("on").kex,
            ["curve25519-sha256", "ecdh-sha2-nistp256"]
        );
        assert_eq!(form, AlgorithmsForm::from_options(&options(inline())));
    }

    #[test]
    fn each_list_reports_its_own_problems() {
        let mut form = AlgorithmsForm::from_options(&options(inline()));
        type_into(&mut form, AlgorithmKind::Kex, "nonsense");
        type_into(&mut form, AlgorithmKind::HostKey, "");
        type_into(
            &mut form,
            AlgorithmKind::Cipher,
            "aes256-gcm@openssh.com\naes256-gcm@openssh.com",
        );
        type_into(&mut form, AlgorithmKind::Mac, "hmac-md5");

        let found = problems(&form);
        assert_eq!(found.len(), 4, "{found:?}");
        assert_eq!(
            found[..3],
            [
                (AlgorithmKind::Kex, "nonsense".into(), IssueKind::Unknown),
                (AlgorithmKind::HostKey, String::new(), IssueKind::Empty),
                (
                    AlgorithmKind::Cipher,
                    "aes256-gcm@openssh.com".into(),
                    IssueKind::Duplicate
                ),
            ]
        );
        assert_eq!(
            (found[3].0, found[3].1.as_str()),
            (AlgorithmKind::Mac, "hmac-md5")
        );
        assert!(matches!(found[3].2, IssueKind::Unsupported { .. }));
        let mut errors = Vec::new();
        form.validate(&FieldPolicy::default(), &mut errors);
        assert_eq!(
            errors,
            LISTS.map(|kind| FormError::new(FieldId::SshAlgorithms, ErrorKind::Algorithms(kind)))
        );
    }

    #[test]
    fn a_key_exchange_marker_is_refused_as_the_profile_editor_does() {
        let mut form = AlgorithmsForm::from_options(&options(inline()));
        type_into(
            &mut form,
            AlgorithmKind::Kex,
            "kex-strict-c-v00@openssh.com",
        );

        let kinds: Vec<IssueKind> = form.issues().into_iter().map(|i| i.problem).collect();

        assert_eq!(kinds, [IssueKind::AutoManaged]);
    }

    #[test]
    fn a_legacy_name_needs_the_opt_in_and_the_warning_counts_it() {
        let mut form = AlgorithmsForm::from_options(&options(inline()));
        type_into(&mut form, AlgorithmKind::Kex, GROUP1);
        let mut errors = Vec::new();
        form.validate(&FieldPolicy::default(), &mut errors);

        assert!(matches!(
            problems(&form)[0].2,
            IssueKind::LegacyNotAllowed { .. }
        ));
        assert_eq!(
            errors,
            [FormError::new(
                FieldId::SshAlgorithms,
                ErrorKind::Algorithms(AlgorithmKind::Kex)
            )]
        );
        let mut target = SshSessionOptions::default();
        form.apply(&mut target, &FieldPolicy::default());
        assert_eq!(
            target.algorithm_override, None,
            "a refused set is not saved"
        );

        form.edit(AlgorithmsEdit::AllowLegacy(true));
        assert!(form.issues().is_empty());
        assert_eq!(form.legacy_listed(), 1);
        let override_ = saved(&form).algorithm_override.expect("saved");
        assert!(override_.allow_legacy && override_.kex == [GROUP1]);
    }

    #[test]
    fn an_invalid_set_leaves_the_stored_override_as_it_is() {
        let stored = options(inline());
        let mut form = AlgorithmsForm::from_options(&stored);
        type_into(&mut form, AlgorithmKind::Cipher, "nope");
        let mut target = stored.clone();

        form.apply(&mut target, &FieldPolicy::default());

        assert_eq!(target, stored);
    }

    #[test]
    fn a_locked_group_is_not_validated_or_written() {
        let stored = options(inline());
        let mut form = AlgorithmsForm::from_options(&stored);
        type_into(&mut form, AlgorithmKind::Cipher, "nope");
        let policy = FieldPolicy::locking([FieldId::SshAlgorithms]);
        let mut errors = Vec::new();
        let mut target = stored.clone();

        form.validate(&policy, &mut errors);
        form.apply(&mut target, &policy);

        assert!(errors.is_empty());
        assert_eq!(target, stored);
    }

    #[test]
    fn saving_changes_only_the_override() {
        let mut stored = SshSessionOptions {
            agent_forwarding: Some(true),
            delegate_credentials: Some(true),
            ..Default::default()
        };
        let mut form = AlgorithmsForm::default();
        form.edit(AlgorithmsEdit::Custom {
            on: true,
            start: inline(),
        });

        form.apply(&mut stored, &FieldPolicy::default());

        assert_eq!(stored.algorithm_override, Some(inline()));
        assert!(stored.effective().agent_forwarding && stored.effective().delegate_credentials);
    }

    #[test]
    fn the_session_form_carries_the_override_through_a_save() {
        let mut ssh = SshSessionConfig::default();
        ssh.options.algorithm_override = Some(inline());
        let mut session = Session {
            accent: None,
            id: SessionId::random(),
            name: "sw".to_owned(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(ssh),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        };
        let before = session.clone();
        let mut form = SessionForm::from_session(&session, FieldPolicy::default());

        form.apply_to(&mut session);
        assert_eq!(session, before, "untouched, a save changes nothing");

        form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Algorithms(
            AlgorithmsEdit::Custom {
                on: false,
                start: InlineAlgorithms::default(),
            },
        ))))
        .expect("editable");
        form.apply_to(&mut session);

        let ProtocolConfig::Ssh(saved) = &session.protocol else {
            panic!("ssh config");
        };
        assert_eq!(saved.options.algorithm_override, None);
    }

    fn stops(form: &AlgorithmsForm) -> usize {
        let session_form = SessionForm::new_session(None, FieldPolicy::default());
        let fields = FieldView::new(&session_form, &[]);
        Ui::new(view(&fields, form, InlineAlgorithms::default()))
            .focusables()
            .len()
    }

    #[test]
    fn tab_reaches_the_switch_then_each_list_and_check() {
        let mut form = AlgorithmsForm::from_options(&options(inline()));
        // The switch, four lists, compression and the legacy opt-in.
        assert_eq!(stops(&form), 7);

        {
            let session_form = SessionForm::new_session(None, FieldPolicy::default());
            let fields = FieldView::new(&session_form, &[]);
            let mut ui = Ui::new(view(&fields, &form, InlineAlgorithms::default()));
            let mut seen = Vec::new();
            for _ in 0..7 {
                ui.tab();
                seen.push(ui.focused_position().expect("something has focus"));
            }
            assert_eq!(seen, (0..7).collect::<Vec<_>>());
        }

        form.edit(AlgorithmsEdit::Custom {
            on: false,
            start: InlineAlgorithms::default(),
        });
        assert_eq!(stops(&form), 1, "only the switch while it is off");
    }
}
