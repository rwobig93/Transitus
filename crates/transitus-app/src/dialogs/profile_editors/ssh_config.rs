//! The SSH algorithm profile editor: ordered lists of key exchange, host key, cipher and MAC
//! algorithms, the ordered compression list, and the legacy opt-in of `SshConfigProfile`.
//!
//! The names on offer come from the [`AlgorithmCatalog`], so nothing outside what the client
//! can negotiate is ever listed, and the catalog is also the one source of which algorithms are
//! legacy. Key exchange extension markers (ext-info, strict key exchange) are not choices: the
//! client adds them itself, so they are never offered and an existing one is flagged for removal.
//!
//! # Legacy algorithms are an explicit opt-in
//!
//! A legacy algorithm can be added to a list at any time and is flagged where it sits, but the
//! profile cannot be built (so cannot be saved) unless "allow legacy" is on ([`blocked_legacy`],
//! the first check of [`ProfileEditor::build`]). While it is on, a standing banner says so,
//! whether or not a legacy algorithm is currently listed, as `security.md` section 3 asks. After
//! that check, [`AlgorithmProfile::from_core`] is the save-time gate: it must accept the profile
//! before it reaches the store, and each problem it finds is shown next to the entry it is about.
//!
//! Reordering uses Up and Down buttons, as in the highlight editor.

use iced::widget::{Column, column, container, row, text};
use iced::{Alignment, Element, Length};
use transitus_core::model::SshConfigProfile;
use transitus_core::profiles::ProfileValidator;
use transitus_ssh::algorithms::{
    AlgorithmCatalog, AlgorithmInfo, AlgorithmKind, IssueKind, ProfileIssue,
};
use transitus_ssh::profile::AlgorithmProfile;

use super::shell::ProfileEditor;
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;
use crate::widgets::ui::ButtonKind;

/// The lists the editor offers, in display order.
pub const LISTS: [AlgorithmKind; 5] = [
    AlgorithmKind::Kex,
    AlgorithmKind::HostKey,
    AlgorithmKind::Cipher,
    AlgorithmKind::Mac,
    AlgorithmKind::Compression,
];

/// The save-time gate as the core store's validator: a profile reaches the store only when
/// [`AlgorithmProfile::from_core`] accepts it.
pub struct AlgorithmValidator;

impl ProfileValidator<SshConfigProfile> for AlgorithmValidator {
    fn validate(&self, profile: &SshConfigProfile) -> Result<(), Vec<String>> {
        AlgorithmProfile::from_core(profile)
            .map(drop)
            .map_err(|error| {
                error
                    .issues
                    .iter()
                    .map(|issue| strings::ssh_problem(issue.kind, &issue.name, &issue.problem))
                    .collect()
            })
    }
}

/// One change made in the editor. Indexes are positions in the list of `kind`; an edit that
/// does not fit (out of range, not a listed kind, a name that is not on offer) is ignored.
#[derive(Clone, Debug)]
pub enum Edit {
    /// Appends a catalog algorithm to the end of its list.
    Add(AlgorithmKind, &'static str),
    Remove(AlgorithmKind, usize),
    MoveUp(AlgorithmKind, usize),
    MoveDown(AlgorithmKind, usize),
    AllowLegacy(bool),
}

/// How serious a note under an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// Allowed, but the user should know (a legacy algorithm in a profile that allows them).
    Warning,
    /// Stops the profile from being saved.
    Error,
}

/// A note shown under one algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryNote {
    pub severity: Severity,
    pub text: String,
}

/// A legacy algorithm listed in a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyEntry {
    pub kind: AlgorithmKind,
    pub name: String,
    pub reason: &'static str,
}

/// Every legacy algorithm `profile` lists, according to the catalog.
pub fn legacy_entries(profile: &SshConfigProfile) -> Vec<LegacyEntry> {
    let mut found = Vec::new();
    for kind in LISTS {
        for name in list_of(profile, kind) {
            if let Some(reason) = AlgorithmCatalog::legacy_reason(kind, name) {
                found.push(LegacyEntry {
                    kind,
                    name: name.clone(),
                    reason,
                });
            }
        }
    }
    found
}

/// The legacy algorithms that keep `profile` from being saved: all of them while "allow legacy"
/// is off, none while it is on. This is the editor's own gate; it does not depend on the
/// validation that follows it.
pub fn blocked_legacy(profile: &SshConfigProfile) -> Vec<LegacyEntry> {
    if profile.allow_legacy {
        Vec::new()
    } else {
        legacy_entries(profile)
    }
}

fn list_of(profile: &SshConfigProfile, kind: AlgorithmKind) -> &[String] {
    match kind {
        AlgorithmKind::Kex => &profile.kex,
        AlgorithmKind::HostKey => &profile.host_key_algorithms,
        AlgorithmKind::Cipher => &profile.ciphers,
        AlgorithmKind::Mac => &profile.macs,
        AlgorithmKind::Compression => &profile.compression,
    }
}

/// The fields being edited.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Draft {
    kex: Vec<String>,
    host_key: Vec<String>,
    cipher: Vec<String>,
    mac: Vec<String>,
    compression: Vec<String>,
    allow_legacy: bool,
}

impl Draft {
    fn of(profile: &SshConfigProfile) -> Self {
        Self {
            kex: profile.kex.clone(),
            host_key: profile.host_key_algorithms.clone(),
            cipher: profile.ciphers.clone(),
            mac: profile.macs.clone(),
            compression: profile.compression.clone(),
            allow_legacy: profile.allow_legacy,
        }
    }

    fn list(&self, kind: AlgorithmKind) -> &[String] {
        match kind {
            AlgorithmKind::Kex => &self.kex,
            AlgorithmKind::HostKey => &self.host_key,
            AlgorithmKind::Cipher => &self.cipher,
            AlgorithmKind::Mac => &self.mac,
            AlgorithmKind::Compression => &self.compression,
        }
    }

    fn list_mut(&mut self, kind: AlgorithmKind) -> &mut Vec<String> {
        match kind {
            AlgorithmKind::Kex => &mut self.kex,
            AlgorithmKind::HostKey => &mut self.host_key,
            AlgorithmKind::Cipher => &mut self.cipher,
            AlgorithmKind::Mac => &mut self.mac,
            AlgorithmKind::Compression => &mut self.compression,
        }
    }

    /// `base` with these fields (the id, name and schema version stay as they are).
    fn apply_to(&self, base: &SshConfigProfile) -> SshConfigProfile {
        let mut profile = base.clone();
        profile.kex = self.kex.clone();
        profile.host_key_algorithms = self.host_key.clone();
        profile.ciphers = self.cipher.clone();
        profile.macs = self.mac.clone();
        profile.compression = self.compression.clone();
        profile.allow_legacy = self.allow_legacy;
        profile
    }
}

pub struct SshConfigEditor {
    /// The profile as opened or last saved: what the draft is applied to when it is checked.
    origin: SshConfigProfile,
    saved: Draft,
    draft: Draft,
}

impl SshConfigEditor {
    fn profile(&self) -> SshConfigProfile {
        self.draft.apply_to(&self.origin)
    }

    /// The algorithms of `kind` that can still be added: the catalog without what is listed.
    pub fn available(&self, kind: AlgorithmKind) -> Vec<AlgorithmInfo> {
        if !LISTS.contains(&kind) {
            return Vec::new();
        }
        let listed = self.draft.list(kind);
        AlgorithmCatalog::of_kind(kind)
            .into_iter()
            .filter(|info| !listed.iter().any(|name| name == info.name))
            .collect()
    }

    /// What [`AlgorithmProfile::from_core`] finds wrong with the draft, every problem at once.
    pub fn issues(&self) -> Vec<ProfileIssue> {
        AlgorithmProfile::from_core(&self.profile())
            .err()
            .map(|error| error.issues)
            .unwrap_or_default()
    }

    /// Whether the standing legacy banner shows: whenever the draft allows legacy algorithms.
    pub fn shows_legacy_banner(&self) -> bool {
        self.draft.allow_legacy
    }

    /// The notes under the entry `name` of the `kind` list: its legacy status, and what
    /// validation found about it (`issues` from [`Self::issues`]).
    pub fn entry_notes(
        &self,
        kind: AlgorithmKind,
        name: &str,
        issues: &[ProfileIssue],
    ) -> Vec<EntryNote> {
        let mut notes = Vec::new();
        if let Some(reason) = AlgorithmCatalog::legacy_reason(kind, name) {
            let allowed = self.draft.allow_legacy;
            notes.push(EntryNote {
                severity: if allowed {
                    Severity::Warning
                } else {
                    Severity::Error
                },
                text: strings::ssh_legacy_entry(reason, allowed),
            });
        }
        for issue in issues.iter().filter(|issue| {
            issue.kind == kind
                && issue.name == name
                // Legacy status is worded above; an empty list belongs to the list, not an entry.
                && !matches!(
                    issue.problem,
                    IssueKind::LegacyNotAllowed { .. } | IssueKind::Empty
                )
        }) {
            notes.push(EntryNote {
                severity: Severity::Error,
                text: strings::ssh_issue_note(&issue.problem),
            });
        }
        notes
    }

    /// Whether validation found the `kind` list empty.
    pub fn list_is_empty_problem(&self, kind: AlgorithmKind, issues: &[ProfileIssue]) -> bool {
        issues
            .iter()
            .any(|issue| issue.kind == kind && issue.problem == IssueKind::Empty)
    }

    #[cfg(test)]
    pub fn names(&self, kind: AlgorithmKind) -> Vec<&str> {
        self.draft.list(kind).iter().map(String::as_str).collect()
    }
}

impl ProfileEditor for SshConfigEditor {
    type Profile = SshConfigProfile;
    type Edit = Edit;

    fn new_profile_name() -> &'static str {
        strings::SSH_NEW_NAME
    }

    fn open(profile: &SshConfigProfile) -> Self {
        let draft = Draft::of(profile);
        Self {
            origin: profile.clone(),
            saved: draft.clone(),
            draft,
        }
    }

    fn edit(&mut self, edit: Edit) {
        match edit {
            Edit::Add(kind, name) => {
                // Only what the catalog offers for that list, and only once.
                if self.available(kind).iter().any(|info| info.name == name) {
                    self.draft.list_mut(kind).push(name.to_owned());
                }
            }
            Edit::Remove(kind, index) => {
                let list = self.draft.list_mut(kind);
                if index < list.len() {
                    list.remove(index);
                }
            }
            Edit::MoveUp(kind, index) => {
                let list = self.draft.list_mut(kind);
                if index > 0 && index < list.len() {
                    list.swap(index, index - 1);
                }
            }
            Edit::MoveDown(kind, index) => {
                let list = self.draft.list_mut(kind);
                if index + 1 < list.len() {
                    list.swap(index, index + 1);
                }
            }
            Edit::AllowLegacy(on) => self.draft.allow_legacy = on,
        }
    }

    fn build(&self, base: &SshConfigProfile) -> Result<SshConfigProfile, Vec<String>> {
        let profile = self.draft.apply_to(base);
        let blocked = blocked_legacy(&profile);
        if !blocked.is_empty() {
            return Err(blocked
                .iter()
                .map(|entry| strings::ssh_legacy_blocked(entry.kind, &entry.name, entry.reason))
                .collect());
        }
        AlgorithmValidator.validate(&profile)?;
        Ok(profile)
    }

    fn validator() -> &'static dyn ProfileValidator<Self::Profile> {
        &AlgorithmValidator
    }

    fn is_dirty(&self) -> bool {
        self.draft != self.saved
    }

    fn mark_saved(&mut self, saved: &SshConfigProfile) {
        self.origin = saved.clone();
        self.saved = Draft::of(saved);
        self.draft = self.saved.clone();
    }

    fn view(&self) -> Element<'_, Edit> {
        let issues = self.issues();
        let mut content = column![
            text(strings::SSH_ORDER_NOTE)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
            text(strings::SSH_STRICT_KEX_NOTE)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
        ]
        .spacing(6);
        if self.shows_legacy_banner() {
            content = content.push(
                container(
                    text(strings::ssh_legacy_banner(
                        legacy_entries(&self.profile()).len(),
                    ))
                    .style(text::warning),
                )
                .padding(8)
                .width(Length::Fill)
                .style(style::card),
            );
        }
        for kind in LISTS {
            content = content.push(self.list_view(kind, &issues));
        }
        content
            .push(
                text(strings::SSH_COMPRESSION_LIST_NOTE)
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text),
            )
            .push(
                column![
                    key_check(self.draft.allow_legacy)
                        .label(strings::SSH_ALLOW_LEGACY)
                        .on_toggle(Edit::AllowLegacy),
                    text(strings::SSH_ALLOW_LEGACY_NOTE)
                        .size(style::TEXT_SM)
                        .style(crate::theme::secondary_text),
                ]
                .spacing(2),
            )
            .spacing(12)
            .into()
    }
}

/// An entry of the add list: an algorithm the catalog offers and the list does not have yet.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AddChoice(AlgorithmInfo);

impl std::fmt::Display for AddChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&strings::ssh_add_option(self.0.name, self.0.is_legacy()))
    }
}

impl SshConfigEditor {
    fn list_view<'a>(&'a self, kind: AlgorithmKind, issues: &[ProfileIssue]) -> Element<'a, Edit> {
        let names = self.draft.list(kind);
        let count = names.len();
        let mut entries = Column::new().spacing(4);
        for (index, name) in names.iter().enumerate() {
            let line = row![
                text(name.as_str()).width(Length::Fill),
                ButtonKind::Secondary
                    .button(strings::SSH_MOVE_UP)
                    .on_press_maybe((index > 0).then_some(Edit::MoveUp(kind, index))),
                ButtonKind::Secondary
                    .button(strings::SSH_MOVE_DOWN)
                    .on_press_maybe((index + 1 < count).then_some(Edit::MoveDown(kind, index))),
                ButtonKind::Danger
                    .button(strings::SSH_REMOVE)
                    .on_press(Edit::Remove(kind, index)),
            ]
            .spacing(8)
            .align_y(Alignment::Center);
            let mut cell = column![line].spacing(2);
            for note in self.entry_notes(kind, name, issues) {
                cell = cell.push(
                    text(note.text)
                        .size(style::TEXT_SM)
                        .style(match note.severity {
                            Severity::Warning => text::warning,
                            Severity::Error => text::danger,
                        }),
                );
            }
            entries = entries.push(
                container(cell)
                    .padding([4, 8])
                    .width(Length::Fill)
                    .style(style::card),
            );
        }
        let mut section = column![text(strings::ssh_list_title(kind)), entries].spacing(6);
        if self.list_is_empty_problem(kind, issues) {
            section = section.push(
                text(strings::SSH_LIST_EMPTY)
                    .size(style::TEXT_SM)
                    .style(text::danger),
            );
        }
        let options: Vec<AddChoice> = self.available(kind).into_iter().map(AddChoice).collect();
        section
            .push(
                key_select(options, None::<AddChoice>, move |choice| {
                    Edit::Add(kind, choice.0.name)
                })
                .placeholder(strings::SSH_ADD_PLACEHOLDER)
                .width(Length::Fill),
            )
            .into()
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::SshConfigProfileId;
    use transitus_ssh::algorithms::{KexAlgo, SshAlgorithm};

    use super::super::kind::ProfileKind;
    use super::super::shell::{Problem as ShellProblem, Shell, ShellMessage};
    use super::*;

    const GROUP1: &str = "diffie-hellman-group1-sha1";

    fn blank() -> SshConfigProfile {
        SshConfigProfile::blank("Test".to_owned())
    }

    fn editor() -> SshConfigEditor {
        SshConfigEditor::open(&blank())
    }

    fn add(editor: &mut SshConfigEditor, kind: AlgorithmKind, name: &'static str) {
        editor.edit(Edit::Add(kind, name));
    }

    #[test]
    fn the_validator_words_what_the_save_gate_refuses() {
        let mut profile = blank();
        profile.kex.push("not-an-algorithm".to_owned());

        let problems = AlgorithmValidator.validate(&profile).expect_err("refused");

        assert!(
            problems
                .iter()
                .any(|text| text.contains("not-an-algorithm"))
        );
        assert_eq!(AlgorithmValidator.validate(&blank()), Ok(()));
    }

    #[test]
    fn the_dialog_and_the_api_refuse_the_same_profiles() {
        use transitus_ssh::profile::AlgorithmValidator as ApiValidator;

        let mut bad = blank();
        bad.kex.push("not-an-algorithm".to_owned());
        let mut no_cipher = blank();
        no_cipher.ciphers.clear();

        for profile in [&bad, &no_cipher] {
            assert!(SshConfigEditor::validator().validate(profile).is_err());
            assert!(ApiValidator.validate(profile).is_err());
        }
        assert_eq!(SshConfigEditor::validator().validate(&blank()), Ok(()));
        assert_eq!(ApiValidator.validate(&blank()), Ok(()));
    }

    #[test]
    fn saving_a_stored_profile_with_an_unknown_algorithm_is_refused_and_not_written() {
        use transitus_core::profiles::{ProfileStore, Profiles};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut env = Profiles::<SshConfigProfile>::open(dir.path()).expect("env");
        let mut bad = blank();
        bad.kex.push("not-an-algorithm".to_owned());
        env.store.save(&bad).expect("stored as is");
        let mut shell = Shell::<SshConfigEditor>::open(&env);
        shell.update(ShellMessage::Select(bad.id), &mut env);
        shell.update(ShellMessage::Name("Renamed".to_owned()), &mut env);

        shell.update(ShellMessage::Save, &mut env);

        let expected = AlgorithmValidator.validate(&bad).expect_err("refused");
        let shown: Vec<ShellProblem> = expected.into_iter().map(ShellProblem::Editor).collect();
        assert_eq!(shell.problems(), shown);
        let stored = ProfileStore::<SshConfigProfile>::open(dir.path()).expect("open");
        assert_eq!(stored.load(bad.id).expect("stored").name, bad.name);
    }

    #[test]
    fn a_store_saves_through_the_validator_only_what_it_accepts() {
        use transitus_core::profiles::{ProfileStore, SaveError};

        let dir = tempfile::tempdir().expect("tempdir");
        let store = ProfileStore::<SshConfigProfile>::open(dir.path()).expect("open");
        let mut bad = blank();
        bad.ciphers.clear();

        assert!(matches!(
            store.save_validated(&bad, &AlgorithmValidator),
            Err(SaveError::Invalid(_))
        ));
        assert!(store.list().expect("list").is_empty(), "nothing is written");
        store
            .save_validated(&blank(), &AlgorithmValidator)
            .expect("valid");
        assert_eq!(store.list().expect("list").len(), 1);
    }

    #[test]
    fn a_new_profile_starts_clean_valid_and_without_legacy_algorithms() {
        let base = blank();
        let editor = SshConfigEditor::open(&base);

        assert!(!editor.is_dirty());
        assert!(editor.issues().is_empty());
        assert!(!editor.shows_legacy_banner());
        assert!(legacy_entries(&base).is_empty());
        assert_eq!(editor.build(&base).expect("valid"), base);
    }

    #[test]
    fn add_appends_only_catalog_names_that_are_not_listed_yet() {
        let mut editor = editor();
        let before = editor.names(AlgorithmKind::Cipher).len();
        let offered = editor.available(AlgorithmKind::Cipher);
        assert!(!offered.is_empty(), "the modern profile omits some ciphers");
        let first = offered[0].name;

        add(&mut editor, AlgorithmKind::Cipher, first);

        assert_eq!(editor.names(AlgorithmKind::Cipher).len(), before + 1);
        assert_eq!(editor.names(AlgorithmKind::Cipher).last(), Some(&first));
        assert!(
            !editor
                .available(AlgorithmKind::Cipher)
                .iter()
                .any(|info| info.name == first),
            "a listed algorithm is not offered again"
        );
        assert!(editor.is_dirty());

        // Listed twice, unknown, another list's name, and a kind without a list are ignored.
        add(&mut editor, AlgorithmKind::Cipher, first);
        add(&mut editor, AlgorithmKind::Cipher, "rot13");
        add(&mut editor, AlgorithmKind::Cipher, "hmac-sha1");
        add(&mut editor, AlgorithmKind::Compression, "rot13");
        assert_eq!(editor.names(AlgorithmKind::Cipher).len(), before + 1);
    }

    #[test]
    fn every_listed_kind_offers_only_the_catalog_and_never_key_exchange_extensions() {
        let mut empty = blank();
        empty.kex.clear();
        empty.host_key_algorithms.clear();
        empty.ciphers.clear();
        empty.macs.clear();
        empty.compression.clear();
        let editor = SshConfigEditor::open(&empty);

        for kind in LISTS {
            let offered: Vec<&str> = editor.available(kind).iter().map(|i| i.name).collect();
            let catalog: Vec<&str> = AlgorithmCatalog::of_kind(kind)
                .iter()
                .map(|i| i.name)
                .collect();
            assert_eq!(offered, catalog, "{kind}");
        }
        for name in transitus_ssh::algorithms::KEX_EXTENSIONS {
            assert!(
                !editor
                    .available(AlgorithmKind::Kex)
                    .iter()
                    .any(|info| info.name == name.as_ref()),
                "{} must not be offered",
                name.as_ref()
            );
        }
    }

    #[test]
    fn remove_and_reordering_keep_the_order_the_profile_is_built_with() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        let original: Vec<String> = base.macs.clone();
        assert!(original.len() >= 3);

        editor.edit(Edit::MoveDown(AlgorithmKind::Mac, 0));
        let mut expected = original.clone();
        expected.swap(0, 1);
        assert_eq!(editor.build(&base).expect("valid").macs, expected);

        editor.edit(Edit::MoveUp(AlgorithmKind::Mac, 1));
        assert_eq!(editor.build(&base).expect("valid").macs, original);
        assert!(!editor.is_dirty(), "back to what was opened");

        // Off the ends and out of range do nothing.
        let last = original.len() - 1;
        editor.edit(Edit::MoveUp(AlgorithmKind::Mac, 0));
        editor.edit(Edit::MoveDown(AlgorithmKind::Mac, last));
        editor.edit(Edit::MoveDown(AlgorithmKind::Mac, 99));
        editor.edit(Edit::Remove(AlgorithmKind::Mac, 99));
        assert_eq!(editor.build(&base).expect("valid").macs, original);

        editor.edit(Edit::Remove(AlgorithmKind::Mac, 0));
        let built = editor.build(&base).expect("valid");
        assert_eq!(built.macs, original[1..]);
        assert_eq!(built.kex, base.kex, "other lists are untouched");
        assert!(
            editor
                .available(AlgorithmKind::Mac)
                .iter()
                .any(|info| info.name == original[0]),
            "a removed algorithm can be added back"
        );
    }

    #[test]
    fn a_legacy_algorithm_is_flagged_and_refused_until_legacy_is_allowed() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        add(&mut editor, AlgorithmKind::Kex, GROUP1);

        // Flagged where it sits.
        let issues = editor.issues();
        let notes = editor.entry_notes(AlgorithmKind::Kex, GROUP1, &issues);
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].severity, Severity::Error);
        assert!(notes[0].text.contains("Legacy"));
        assert!(
            editor
                .entry_notes(AlgorithmKind::Kex, "curve25519-sha256", &issues)
                .is_empty(),
            "a modern algorithm has no note"
        );

        // The editor's own gate refuses it, before the core validation would.
        let reason = AlgorithmCatalog::legacy_reason(AlgorithmKind::Kex, GROUP1).expect("legacy");
        let refused = editor.build(&base).expect_err("legacy is not allowed");
        assert_eq!(
            refused,
            [strings::ssh_legacy_blocked(
                AlgorithmKind::Kex,
                GROUP1,
                reason
            )]
        );
        assert_eq!(
            blocked_legacy(&editor.profile()),
            [LegacyEntry {
                kind: AlgorithmKind::Kex,
                name: GROUP1.to_owned(),
                reason
            }]
        );

        // Allowing legacy lets it build, and the note turns into a warning.
        editor.edit(Edit::AllowLegacy(true));
        let built = editor.build(&base).expect("allowed");
        assert!(built.allow_legacy && built.kex.iter().any(|name| name == GROUP1));
        assert!(blocked_legacy(&built).is_empty());
        let notes = editor.entry_notes(AlgorithmKind::Kex, GROUP1, &editor.issues());
        assert_eq!(notes[0].severity, Severity::Warning);

        // Turning it off again blocks again.
        editor.edit(Edit::AllowLegacy(false));
        assert!(editor.build(&base).is_err());
    }

    #[test]
    fn a_legacy_algorithm_in_any_list_is_refused_and_removing_it_clears_the_refusal() {
        let cases: [(AlgorithmKind, &'static str); 4] = [
            (AlgorithmKind::Kex, GROUP1),
            (AlgorithmKind::HostKey, "ssh-rsa"),
            (AlgorithmKind::Cipher, "aes128-cbc"),
            (AlgorithmKind::Mac, "hmac-sha1"),
        ];
        for (kind, name) in cases {
            let base = blank();
            let mut editor = SshConfigEditor::open(&base);
            add(&mut editor, kind, name);
            assert_eq!(editor.build(&base).expect_err("refused").len(), 1, "{name}");

            let last = editor.names(kind).len() - 1;
            editor.edit(Edit::Remove(kind, last));
            assert!(editor.build(&base).is_ok(), "{name} removed");
        }
    }

    #[test]
    fn the_legacy_banner_shows_exactly_while_legacy_is_allowed() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        assert!(!editor.shows_legacy_banner());

        editor.edit(Edit::AllowLegacy(true));
        assert!(
            editor.shows_legacy_banner(),
            "shown even with no legacy entry listed"
        );

        editor.edit(Edit::AllowLegacy(false));
        assert!(!editor.shows_legacy_banner());

        // A stored profile that allows legacy shows it as soon as it is opened.
        let mut stored = blank();
        stored.allow_legacy = true;
        assert!(SshConfigEditor::open(&stored).shows_legacy_banner());
    }

    #[test]
    fn validation_problems_are_shown_on_the_entry_they_are_about() {
        let mut stored = blank();
        stored.kex = vec![
            "curve25519-sha256".to_owned(),
            "not-an-algorithm".to_owned(),
            "kex-strict-c-v00@openssh.com".to_owned(),
            "curve25519-sha256".to_owned(),
        ];
        stored.ciphers.clear();
        stored.macs = vec!["hmac-md5".to_owned()];
        let editor = SshConfigEditor::open(&stored);
        let issues = editor.issues();

        let notes = |kind, name: &str| editor.entry_notes(kind, name, &issues);
        let unknown = notes(AlgorithmKind::Kex, "not-an-algorithm");
        assert_eq!(unknown.len(), 1);
        assert_eq!(unknown[0].severity, Severity::Error);
        assert_eq!(
            unknown[0].text,
            strings::ssh_issue_note(&IssueKind::Unknown)
        );
        assert_eq!(
            notes(AlgorithmKind::Kex, "kex-strict-c-v00@openssh.com")[0].text,
            strings::ssh_issue_note(&IssueKind::AutoManaged)
        );
        assert_eq!(
            notes(AlgorithmKind::Kex, "curve25519-sha256")[0].text,
            strings::ssh_issue_note(&IssueKind::Duplicate)
        );
        assert!(matches!(
            issues
                .iter()
                .find(|i| i.name == "hmac-md5")
                .map(|i| &i.problem),
            Some(IssueKind::Unsupported { .. })
        ));
        assert_eq!(notes(AlgorithmKind::Mac, "hmac-md5").len(), 1);
        // A problem of another list is not shown on a same-named entry elsewhere.
        assert!(notes(AlgorithmKind::HostKey, "not-an-algorithm").is_empty());
        // An empty list is the list's problem.
        assert!(editor.list_is_empty_problem(AlgorithmKind::Cipher, &issues));
        assert!(!editor.list_is_empty_problem(AlgorithmKind::Kex, &issues));

        let refused = editor.build(&stored).expect_err("invalid");
        assert!(refused.len() >= 5, "every problem at once: {refused:?}");
    }

    #[test]
    fn an_empty_list_cannot_be_saved() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        for _ in 0..base.host_key_algorithms.len() {
            editor.edit(Edit::Remove(AlgorithmKind::HostKey, 0));
        }

        let refused = editor.build(&base).expect_err("no host key algorithm");

        assert_eq!(
            refused,
            [strings::ssh_problem(
                AlgorithmKind::HostKey,
                "",
                &IssueKind::Empty
            )]
        );
    }

    #[test]
    fn the_compression_list_is_ordered_validated_against_the_catalog_and_saved_as_listed() {
        let base = blank();
        assert_eq!(base.compression, ["none"]);
        let mut editor = SshConfigEditor::open(&base);

        // Only catalog names are offered; the listed one is not offered again.
        let offered: Vec<&str> = editor
            .available(AlgorithmKind::Compression)
            .iter()
            .map(|info| info.name)
            .collect();
        assert_eq!(offered, ["zlib@openssh.com", "zlib"]);
        add(&mut editor, AlgorithmKind::Compression, "zlib@openssh.com");
        add(&mut editor, AlgorithmKind::Compression, "zlib");
        add(&mut editor, AlgorithmKind::Compression, "lz4");
        editor.edit(Edit::MoveUp(AlgorithmKind::Compression, 2));
        editor.edit(Edit::MoveUp(AlgorithmKind::Compression, 1));
        assert!(editor.is_dirty());

        let built = editor.build(&base).expect("valid");
        assert_eq!(built.compression, ["zlib", "none", "zlib@openssh.com"]);
        assert!(built.compression_enabled());
        assert!(AlgorithmProfile::from_core(&built).is_ok());

        editor.edit(Edit::Remove(AlgorithmKind::Compression, 2));
        editor.edit(Edit::Remove(AlgorithmKind::Compression, 0));
        assert!(!editor.is_dirty(), "back to what was opened");
    }

    #[test]
    fn an_empty_or_unknown_compression_list_cannot_be_saved() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        editor.edit(Edit::Remove(AlgorithmKind::Compression, 0));
        assert_eq!(
            editor.build(&base).expect_err("no compression entry"),
            [strings::ssh_problem(
                AlgorithmKind::Compression,
                "",
                &IssueKind::Empty
            )]
        );

        let mut stored = blank();
        stored.compression = vec!["lz4".to_owned()];
        let editor = SshConfigEditor::open(&stored);
        let issues = editor.issues();
        assert_eq!(
            editor.entry_notes(AlgorithmKind::Compression, "lz4", &issues)[0].text,
            strings::ssh_issue_note(&IssueKind::Unknown)
        );
        assert!(editor.build(&stored).is_err());
    }

    #[test]
    fn a_profile_with_a_canonical_compression_list_opens_unchanged() {
        for compression in [
            SshConfigProfile::compression_for(true),
            SshConfigProfile::compression_for(false),
        ] {
            let stored = SshConfigProfile {
                compression: compression.clone(),
                ..blank()
            };
            let editor = SshConfigEditor::open(&stored);

            assert!(!editor.is_dirty() && editor.issues().is_empty());
            assert_eq!(editor.names(AlgorithmKind::Compression), compression);
            assert_eq!(editor.build(&stored).expect("valid"), stored);
        }
    }

    #[test]
    fn a_built_profile_keeps_the_id_and_name_of_its_base() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        editor.edit(Edit::Remove(AlgorithmKind::Kex, 0));

        let built = editor.build(&base).expect("valid");

        assert_eq!(built.id, base.id);
        assert_eq!(built.name, base.name);
        assert_eq!(built.schema_version, SshConfigProfile::SCHEMA_VERSION);
        assert_ne!(built.kex, base.kex);
    }

    #[test]
    fn marking_saved_makes_the_draft_clean_and_the_new_origin() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        editor.edit(Edit::AllowLegacy(true));
        add(&mut editor, AlgorithmKind::Kex, GROUP1);
        let saved = editor.build(&base).expect("allowed");

        editor.mark_saved(&saved);

        assert!(!editor.is_dirty());
        assert!(editor.issues().is_empty());
        editor.edit(Edit::AllowLegacy(false));
        assert!(editor.is_dirty());
        assert!(editor.build(&saved).is_err());
    }

    #[test]
    fn the_view_builds_for_a_plain_a_legacy_and_an_invalid_profile() {
        let mut editor = editor();
        drop(editor.view());

        add(&mut editor, AlgorithmKind::Kex, GROUP1);
        drop(editor.view());
        editor.edit(Edit::AllowLegacy(true));
        drop(editor.view());

        let mut invalid = blank();
        invalid.kex = vec!["nope".to_owned()];
        invalid.macs.clear();
        drop(SshConfigEditor::open(&invalid).view());
    }

    #[test]
    fn the_catalog_marks_the_group1_fixture_legacy() {
        // The fixture the tests above rely on: if the catalog stops calling it legacy, the
        // legacy tests would silently test nothing.
        assert!(KexAlgo::DhG1Sha1.is_legacy());
        assert_eq!(KexAlgo::DhG1Sha1.name(), GROUP1);
    }

    mod through_the_dialog_shell {
        use super::super::super::kind::ProfileStore;
        use super::super::super::shell::{Env, Outcome, Problem, Shell, ShellMessage};
        use super::*;
        use transitus_core::storage::TypedStore;

        type Msg = ShellMessage<SshConfigProfileId, Edit>;

        struct Fixture {
            dir: tempfile::TempDir,
            env: Env<SshConfigProfile>,
            shell: Shell<SshConfigEditor>,
        }

        fn fixture() -> Fixture {
            let dir = tempfile::tempdir().expect("tempdir");
            let env = Env::open(dir.path()).expect("env");
            let shell = Shell::open(&env);
            Fixture { dir, env, shell }
        }

        impl Fixture {
            fn send(&mut self, message: Msg) -> Outcome {
                self.shell.update(message, &mut self.env)
            }

            fn stored(&self) -> Vec<SshConfigProfile> {
                let store = ProfileStore::<SshConfigProfile>::open(self.dir.path()).expect("open");
                store
                    .list()
                    .expect("list")
                    .into_iter()
                    .map(|entry| store.load(entry.id).expect("stored"))
                    .collect()
            }
        }

        #[test]
        fn a_profile_with_a_legacy_algorithm_is_only_written_once_legacy_is_allowed() {
            let mut f = fixture();
            f.send(ShellMessage::New);
            f.send(ShellMessage::Name("Old gear".to_owned()));
            f.send(ShellMessage::Edit(Edit::Add(AlgorithmKind::Kex, GROUP1)));

            f.send(ShellMessage::Save);

            assert!(f.stored().is_empty(), "nothing written while it is refused");
            assert!(
                f.shell
                    .problems()
                    .iter()
                    .any(|p| matches!(p, Problem::Editor(text) if text.contains(GROUP1))),
                "{:?}",
                f.shell.problems()
            );
            assert!(f.shell.is_new());

            f.send(ShellMessage::Edit(Edit::AllowLegacy(true)));
            f.send(ShellMessage::Save);

            assert!(f.shell.problems().is_empty());
            let stored = f.stored();
            assert_eq!(stored.len(), 1);
            assert_eq!(stored[0].name, "Old gear");
            assert!(stored[0].allow_legacy);
            assert!(stored[0].kex.iter().any(|name| name == GROUP1));
            assert!(
                AlgorithmProfile::from_core(&stored[0]).is_ok(),
                "what is stored passes the save-time gate"
            );
        }

        #[test]
        fn a_saved_profile_persists_reopens_and_is_offered_to_the_session_editor() {
            let mut f = fixture();
            f.send(ShellMessage::New);
            f.send(ShellMessage::Name("Lab".to_owned()));
            f.send(ShellMessage::Edit(Edit::Remove(AlgorithmKind::Cipher, 0)));
            f.send(ShellMessage::Edit(Edit::Add(
                AlgorithmKind::Compression,
                "zlib",
            )));
            f.send(ShellMessage::Save);
            assert!(f.shell.problems().is_empty());
            let id = f.stored()[0].id;

            // A fresh dialog over the same directory (a restart) reads it back.
            let env = Env::<SshConfigProfile>::open(f.dir.path()).expect("env");
            let mut shell = Shell::<SshConfigEditor>::open(&env);
            let mut env = env;
            shell.update(ShellMessage::Select(id), &mut env);
            let editor = shell.editor().expect("open");
            assert!(!editor.is_dirty());
            assert!(editor.profile().compression_enabled());
            assert_eq!(editor.draft.cipher.len(), blank().ciphers.len() - 1);

            // The session editor's SSH selector lists the profiles of this same store
            // (`EditorStore::load_data` reads `TypedStore<SshConfigProfile>` under the data dir).
            let selector: TypedStore<SshConfigProfile> =
                TypedStore::open(f.dir.path(), 5).expect("selector store");
            assert!(selector.list().expect("list").contains(&id));
            assert_eq!(selector.load(id).expect("load").into_value().name, "Lab");
        }

        #[test]
        fn delete_works_for_the_ssh_type_which_has_no_default_of_its_own() {
            let mut f = fixture();
            f.send(ShellMessage::New);
            f.send(ShellMessage::Save);
            f.send(ShellMessage::ToggleDefault);
            assert_eq!(f.shell.default_id(), None);

            f.send(ShellMessage::Delete);
            f.send(ShellMessage::ConfirmDelete);

            assert!(f.stored().is_empty());
        }
    }
}
