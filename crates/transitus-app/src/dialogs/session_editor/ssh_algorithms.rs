//! The custom algorithms group of the SSH tab: an algorithm set stored on the session that wins
//! over the algorithm profile.
//!
//! [`AlgorithmsForm`] is the draft of `SshSessionConfig::options.algorithm_override`. Each list is
//! an [`AlgorithmChecklist`]: the catalog of its kind as checkboxes, the ticked names in
//! preference order, and any stored name the catalog does not offer flagged until it is removed.
//! Validation is the connect-time gate of the profile library (`AlgorithmProfile::try_from`,
//! which runs `AlgorithmProfile::from_core` on the lists), so the editor refuses exactly what a
//! connection would refuse and words each problem like the profile editor does. Turning the
//! group on for the first time copies the lists of the profile that applies to the session;
//! turning it off stores no override, so the profile applies again. Saving writes only the
//! override: the other SSH options of the stored config stay as they are.
//!
//! The profile id and the set are one inheritable unit (the set wins within one layer): while the
//! session sets neither, the row shows what it inherits; turning the set on starts from a set
//! the session inherits as a whole, and a reset of the unit (`Edit::Inherit`) drops both the set
//! and the profile.

use iced::Element;
use iced::widget::{column, row, space, text};
use transitus_core::model::{
    AlgorithmChoice, InlineAlgorithms, InlineCompression, SshConfigProfile, SshSessionOptions,
};
use transitus_core::profiles::protocol::FieldSource;
use transitus_ssh::algorithms::{AlgorithmKind, ProfileIssue};
use transitus_ssh::profile::AlgorithmProfile;

use super::Message;
use super::fields::{
    Choice, FieldView, LABEL_WIDTH, ROW_GAP, UnitState, choice_list, framed, note,
};
use super::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError};
use super::protocol_tabs::{ProtocolEdit, SshEdit};
use crate::settings_screen::RowState;
use crate::strings;
use crate::style;
use crate::widgets::algorithm_checklist::{AlgorithmChecklist, ChecklistEdit, ChecklistLook};

/// The lists the group edits, in display order; compression is a three-way choice.
const LISTS: [AlgorithmKind; 4] = [
    AlgorithmKind::Kex,
    AlgorithmKind::HostKey,
    AlgorithmKind::Cipher,
    AlgorithmKind::Mac,
];

/// One edit of the group.
#[derive(Clone, Debug, PartialEq)]
pub enum AlgorithmsEdit {
    /// Turns the custom set on or off. `start` is the set a first turn-on begins from.
    Custom {
        on: bool,
        start: InlineAlgorithms,
    },
    /// A change to the checklist of one list.
    List(AlgorithmKind, ChecklistEdit),
    Compression(InlineCompression),
    AllowLegacy(bool),
}

/// The draft of a session's custom algorithms.
#[derive(Clone, Debug, PartialEq)]
pub struct AlgorithmsForm {
    custom: bool,
    /// The lists hold a set (stored or copied), so turning the group on again keeps them.
    started: bool,
    kex: AlgorithmChecklist,
    host_key: AlgorithmChecklist,
    cipher: AlgorithmChecklist,
    mac: AlgorithmChecklist,
    compression: InlineCompression,
    allow_legacy: bool,
}

impl Default for AlgorithmsForm {
    fn default() -> Self {
        Self {
            custom: false,
            started: false,
            kex: AlgorithmChecklist::new(AlgorithmKind::Kex, &[]),
            host_key: AlgorithmChecklist::new(AlgorithmKind::HostKey, &[]),
            cipher: AlgorithmChecklist::new(AlgorithmKind::Cipher, &[]),
            mac: AlgorithmChecklist::new(AlgorithmKind::Mac, &[]),
            compression: InlineCompression::default(),
            allow_legacy: false,
        }
    }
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
            kex: AlgorithmChecklist::new(AlgorithmKind::Kex, &inline.kex),
            host_key: AlgorithmChecklist::new(AlgorithmKind::HostKey, &inline.host_key_algorithms),
            cipher: AlgorithmChecklist::new(AlgorithmKind::Cipher, &inline.ciphers),
            mac: AlgorithmChecklist::new(AlgorithmKind::Mac, &inline.macs),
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

    fn lists(&self) -> [&AlgorithmChecklist; 4] {
        [&self.kex, &self.host_key, &self.cipher, &self.mac]
    }

    fn list_mut(&mut self, kind: AlgorithmKind) -> Option<&mut AlgorithmChecklist> {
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
            AlgorithmsEdit::List(kind, edit) => {
                let allow_legacy = self.allow_legacy;
                if let Some(list) = self.list_mut(kind) {
                    list.edit(edit, allow_legacy);
                }
            }
            AlgorithmsEdit::Compression(state) => self.compression = state,
            AlgorithmsEdit::AllowLegacy(on) => {
                if on != self.allow_legacy {
                    self.allow_legacy = on;
                    for kind in LISTS {
                        if let Some(list) = self.list_mut(kind) {
                            list.set_legacy_allowed(on);
                        }
                    }
                }
            }
        }
    }

    /// The set as edited.
    fn inline(&self) -> InlineAlgorithms {
        InlineAlgorithms {
            kex: self.kex.names().to_vec(),
            host_key_algorithms: self.host_key.names().to_vec(),
            ciphers: self.cipher.names().to_vec(),
            macs: self.mac.names().to_vec(),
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
            .map(AlgorithmChecklist::legacy_count)
            .sum()
    }

    /// How many controls of the lists the keyboard reaches; see
    /// [`AlgorithmChecklist::keyboard_stops`].
    #[cfg(test)]
    pub fn list_stops(&self) -> usize {
        self.lists()
            .into_iter()
            .map(|list| list.keyboard_stops(self.allow_legacy))
            .sum()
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
    let look = ChecklistLook {
        allow_legacy: form.allow_legacy,
        locked: fields.form.field_state(FieldId::SshAlgorithms) != RowState::Editable,
        owner: "session",
        issues: &issues,
    };
    for list in form.lists() {
        content = content.push(list_view(fields, list, look));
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

/// One list under its title; a search finds it by any algorithm name it shows.
fn list_view<'a>(
    fields: &FieldView<'_>,
    list: &AlgorithmChecklist,
    look: ChecklistLook<'_>,
) -> Element<'a, Message> {
    let kind = list.kind();
    if !fields.admits(strings::ssh_list_title(kind), &[], &list.search_text()) {
        return space().into();
    }
    framed(
        column![
            text(strings::ssh_list_title(kind)),
            list.view(look, move |edit| message(AlgorithmsEdit::List(kind, edit))),
        ]
        .spacing(4),
    )
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        FolderId, ProtocolConfig, Session, SessionId, SshSessionConfig, TerminalSettings,
    };
    use transitus_ssh::algorithms::IssueKind;

    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::dialogs::profile_editors::kind::ProfileKind;
    use crate::dialogs::session_editor::form::SessionForm;
    use crate::widgets::algorithm_checklist::{Place, Step};

    const GROUP1: &str = "diffie-hellman-group1-sha1";
    const CURVE: &str = "curve25519-sha256";
    const NISTP256: &str = "ecdh-sha2-nistp256";

    fn inline() -> InlineAlgorithms {
        InlineAlgorithms {
            kex: vec![CURVE.into(), NISTP256.into()],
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

    fn list(kind: AlgorithmKind, edit: ChecklistEdit) -> AlgorithmsEdit {
        AlgorithmsEdit::List(kind, edit)
    }

    /// Ticks or unticks `name` in the `kind` list, as a click on its box does.
    fn tick(form: &mut AlgorithmsForm, kind: AlgorithmKind, name: &str, on: bool) {
        form.edit(list(kind, ChecklistEdit::Toggle(name.to_owned(), on)));
    }

    fn saved(form: &AlgorithmsForm) -> SshSessionOptions {
        let mut saved = SshSessionOptions::default();
        form.apply(&mut saved, &FieldPolicy::default());
        saved
    }

    fn saved_set(form: &AlgorithmsForm) -> InlineAlgorithms {
        saved(form)
            .algorithm_override
            .expect("a valid set is saved")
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

        tick(
            &mut form,
            AlgorithmKind::Cipher,
            "aes128-gcm@openssh.com",
            true,
        );
        tick(
            &mut form,
            AlgorithmKind::Cipher,
            "aes256-gcm@openssh.com",
            false,
        );
        form.edit(AlgorithmsEdit::Custom {
            on: false,
            start: inline(),
        });
        form.edit(AlgorithmsEdit::Custom {
            on: true,
            start: inline(),
        });
        assert_eq!(saved_set(&form).ciphers, ["aes128-gcm@openssh.com"]);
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
            assert_eq!(saved_set(&form).compression, state);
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
        assert_eq!(saved_set(&form).compression, InlineCompression::Zlib);
    }

    #[test]
    fn ticking_appends_and_the_saved_lists_keep_the_order_shown() {
        let mut form = AlgorithmsForm::from_options(&options(inline()));

        form.edit(list(
            AlgorithmKind::Kex,
            ChecklistEdit::Move(NISTP256.into(), Step::Up),
        ));
        tick(&mut form, AlgorithmKind::Kex, "mlkem768x25519-sha256", true);
        assert_eq!(
            saved_set(&form).kex,
            [NISTP256, CURVE, "mlkem768x25519-sha256"]
        );

        tick(&mut form, AlgorithmKind::Kex, CURVE, false);
        assert_eq!(saved_set(&form).kex, [NISTP256, "mlkem768x25519-sha256"]);
        assert_eq!(
            saved_set(&form).ciphers,
            inline().ciphers,
            "the other lists are untouched"
        );
    }

    #[test]
    fn a_drag_reorders_the_saved_list() {
        use crate::widgets::algorithm_checklist::ROW_HEIGHT;

        let mut form = AlgorithmsForm::from_options(&options(inline()));
        form.edit(list(
            AlgorithmKind::Kex,
            ChecklistEdit::Drag(CURVE.into(), ROW_HEIGHT),
        ));
        form.edit(list(AlgorithmKind::Kex, ChecklistEdit::DragEnd));

        assert_eq!(saved_set(&form).kex, [NISTP256, CURVE]);
    }

    #[test]
    fn each_list_reports_its_own_problems_and_removing_them_clears_them() {
        let stored = InlineAlgorithms {
            kex: vec!["nonsense".into()],
            host_key_algorithms: Vec::new(),
            ciphers: vec![
                "aes256-gcm@openssh.com".into(),
                "aes256-gcm@openssh.com".into(),
            ],
            macs: vec!["hmac-md5".into()],
            ..inline()
        };
        let mut form = AlgorithmsForm::from_options(&options(stored));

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

        // Each flagged name is a row of its own until it is removed.
        let flagged: Vec<String> = form
            .lists()
            .into_iter()
            .flat_map(|list| list.rows(false))
            .filter(|row| row.place == Place::Flagged)
            .map(|row| row.name)
            .collect();
        assert_eq!(flagged, ["nonsense", "aes256-gcm@openssh.com", "hmac-md5"]);
        for (kind, name) in [
            (AlgorithmKind::Kex, "nonsense"),
            (AlgorithmKind::Cipher, "aes256-gcm@openssh.com"),
            (AlgorithmKind::Mac, "hmac-md5"),
        ] {
            form.edit(list(kind, ChecklistEdit::RemoveUnknown(name.into())));
        }
        tick(&mut form, AlgorithmKind::Kex, CURVE, true);
        tick(&mut form, AlgorithmKind::HostKey, "ssh-ed25519", true);
        tick(&mut form, AlgorithmKind::Mac, "hmac-sha2-256", true);

        assert!(form.issues().is_empty(), "{:?}", problems(&form));
        let set = saved_set(&form);
        assert_eq!(
            set.ciphers,
            ["aes256-gcm@openssh.com"],
            "the ticked one stays"
        );
        assert_eq!(set.macs, ["hmac-sha2-256"]);
    }

    #[test]
    fn a_key_exchange_marker_is_refused_as_the_profile_editor_does() {
        let stored = InlineAlgorithms {
            kex: vec![CURVE.into(), "kex-strict-c-v00@openssh.com".into()],
            ..inline()
        };
        let mut form = AlgorithmsForm::from_options(&options(stored));

        let kinds: Vec<IssueKind> = form.issues().into_iter().map(|i| i.problem).collect();
        assert_eq!(kinds, [IssueKind::AutoManaged]);

        form.edit(list(
            AlgorithmKind::Kex,
            ChecklistEdit::RemoveUnknown("kex-strict-c-v00@openssh.com".into()),
        ));
        assert_eq!(saved_set(&form).kex, [CURVE]);
    }

    #[test]
    fn a_legacy_name_needs_the_opt_in_and_the_warning_counts_it() {
        let stored = InlineAlgorithms {
            kex: vec![GROUP1.into()],
            ..inline()
        };
        let mut form = AlgorithmsForm::from_options(&options(stored));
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
        let override_ = saved_set(&form);
        assert!(override_.allow_legacy && override_.kex == [GROUP1]);
    }

    #[test]
    fn a_legacy_box_cannot_be_ticked_until_legacy_algorithms_are_allowed() {
        let mut form = AlgorithmsForm::from_options(&options(inline()));

        tick(&mut form, AlgorithmKind::Kex, GROUP1, true);
        assert_eq!(saved_set(&form).kex, [CURVE, NISTP256], "refused");

        form.edit(AlgorithmsEdit::AllowLegacy(true));
        tick(&mut form, AlgorithmKind::Kex, GROUP1, true);
        assert_eq!(saved_set(&form).kex, [CURVE, NISTP256, GROUP1]);
    }

    #[test]
    fn turning_legacy_off_unticks_legacy_names_until_it_is_turned_back_on() {
        let stored = InlineAlgorithms {
            kex: vec![GROUP1.into(), CURVE.into()],
            ciphers: vec!["aes128-cbc".into(), "aes256-gcm@openssh.com".into()],
            allow_legacy: true,
            ..inline()
        };
        let mut form = AlgorithmsForm::from_options(&options(stored.clone()));

        form.edit(AlgorithmsEdit::AllowLegacy(false));
        let off = saved_set(&form);
        assert_eq!(off.kex, [CURVE]);
        assert_eq!(off.ciphers, ["aes256-gcm@openssh.com"]);
        assert!(!off.allow_legacy);
        assert_eq!(form.legacy_listed(), 0);

        form.edit(AlgorithmsEdit::AllowLegacy(true));
        assert_eq!(saved_set(&form), stored, "put back where they were");
    }

    #[test]
    fn an_invalid_set_leaves_the_stored_override_as_it_is() {
        let stored = options(inline());
        let mut form = AlgorithmsForm::from_options(&stored);
        tick(
            &mut form,
            AlgorithmKind::Cipher,
            "aes256-gcm@openssh.com",
            false,
        );
        let mut target = stored.clone();

        form.apply(&mut target, &FieldPolicy::default());

        assert_eq!(target, stored);
    }

    #[test]
    fn a_locked_group_is_not_validated_or_written() {
        let stored = options(inline());
        let mut form = AlgorithmsForm::from_options(&stored);
        tick(
            &mut form,
            AlgorithmKind::Cipher,
            "aes256-gcm@openssh.com",
            false,
        );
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

    fn stops_with(form: &AlgorithmsForm, policy: FieldPolicy) -> usize {
        let session_form = SessionForm::new_session(None, policy);
        let fields = FieldView::new(&session_form, &[]);
        Ui::new(view(&fields, form, InlineAlgorithms::default()))
            .focusables()
            .len()
    }

    fn stops(form: &AlgorithmsForm) -> usize {
        stops_with(form, FieldPolicy::default())
    }

    #[test]
    fn tab_reaches_the_switch_then_each_list_and_check() {
        let mut form = AlgorithmsForm::from_options(&options(inline()));
        // The switch, the lists, compression and the legacy opt-in.
        let expected = 1 + form.list_stops() + 2;
        assert_eq!(stops(&form), expected);

        {
            let session_form = SessionForm::new_session(None, FieldPolicy::default());
            let fields = FieldView::new(&session_form, &[]);
            let mut ui = Ui::new(view(&fields, &form, InlineAlgorithms::default()));
            let mut seen = Vec::new();
            for _ in 0..expected {
                ui.tab();
                seen.push(ui.focused_position().expect("something has focus"));
            }
            assert_eq!(seen, (0..expected).collect::<Vec<_>>());
        }

        form.edit(AlgorithmsEdit::Custom {
            on: false,
            start: InlineAlgorithms::default(),
        });
        assert_eq!(stops(&form), 1, "only the switch while it is off");
    }

    #[test]
    fn a_locked_group_shows_its_lists_with_nothing_to_change() {
        let form = AlgorithmsForm::from_options(&options(inline()));

        // The switch and every list control drop out; the compression choice and the legacy
        // check stay reachable, and the locked form refuses their edits.
        assert_eq!(
            stops_with(&form, FieldPolicy::locking([FieldId::SshAlgorithms])),
            stops(&form) - 1 - form.list_stops()
        );
    }

    #[test]
    fn a_search_finds_a_list_by_a_name_it_offers_unticked() {
        use super::super::search::Hits;
        use crate::widgets::field_filter::FieldFilter;

        let form = AlgorithmsForm::from_options(&options(inline()));
        let session_form = SessionForm::new_session(None, FieldPolicy::default());
        let mut filter = FieldFilter::default();
        filter.set("chacha20");
        let search = Hits::of(&filter).expect("an active query");
        let fields = FieldView::new(&session_form, &[]).searching(Some(&search));

        drop(view(&fields, &form, InlineAlgorithms::default()));

        assert_eq!(search.count(), 1, "the cipher list, which offers chacha20");
    }
}
