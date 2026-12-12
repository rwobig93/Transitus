//! The SSH algorithm profile editor: the key exchange, host key, cipher and MAC lists as
//! checklists, the ordered compression list, and the legacy opt-in of `SshConfigProfile`.
//!
//! The names on offer come from the [`AlgorithmCatalog`], so nothing outside what the client
//! can negotiate is ever listed, and the catalog is also the one source of which algorithms are
//! legacy. Key exchange extension markers (ext-info, strict key exchange) are not choices: the
//! client adds them itself, so they are never offered and an existing one is flagged for removal.
//!
//! Each of the four lists is an [`AlgorithmChecklist`]: every catalog algorithm as a box, the
//! ticked ones first in preference order (reordered by dragging or with Up and Down), and any
//! stored name the catalog does not offer flagged with a Remove button. The compression list
//! keeps its own control: an add list with Up, Down and Remove.
//!
//! # Legacy algorithms are an explicit opt-in
//!
//! A legacy box can only be ticked while "allow legacy" is on; turning it off unticks the legacy
//! names and turning it back on before saving restores them. A stored profile can still list one
//! without the opt-in: it is flagged where it sits and the profile cannot be built (so cannot be
//! saved) unless "allow legacy" is on ([`blocked_legacy`], the first check of
//! [`ProfileEditor::build`]). While it is on, a standing banner says so, whether or not a legacy
//! algorithm is currently listed, as `security.md` section 3 asks. After that check,
//! [`AlgorithmProfile::from_core`] is the save-time gate: it must accept the profile before it
//! reaches the store, and each problem it finds is shown next to the entry it is about.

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
use crate::widgets::algorithm_checklist::{AlgorithmChecklist, ChecklistEdit, ChecklistLook};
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

/// One change made in the editor. Compression indexes are positions in the compression list;
/// an edit that does not fit (out of range, a kind without a checklist, a name that is not on
/// offer) is ignored.
#[derive(Clone, Debug)]
pub enum Edit {
    /// A change to the checklist of the key exchange, host key, cipher or MAC list.
    List(AlgorithmKind, ChecklistEdit),
    /// Appends a catalog compression method to the end of the compression list.
    AddCompression(&'static str),
    RemoveCompression(usize),
    MoveCompressionUp(usize),
    MoveCompressionDown(usize),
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
    kex: AlgorithmChecklist,
    host_key: AlgorithmChecklist,
    cipher: AlgorithmChecklist,
    mac: AlgorithmChecklist,
    compression: Vec<String>,
    allow_legacy: bool,
}

impl Draft {
    fn of(profile: &SshConfigProfile) -> Self {
        Self {
            kex: AlgorithmChecklist::new(AlgorithmKind::Kex, &profile.kex),
            host_key: AlgorithmChecklist::new(AlgorithmKind::HostKey, &profile.host_key_algorithms),
            cipher: AlgorithmChecklist::new(AlgorithmKind::Cipher, &profile.ciphers),
            mac: AlgorithmChecklist::new(AlgorithmKind::Mac, &profile.macs),
            compression: profile.compression.clone(),
            allow_legacy: profile.allow_legacy,
        }
    }

    fn checklist(&self, kind: AlgorithmKind) -> Option<&AlgorithmChecklist> {
        match kind {
            AlgorithmKind::Kex => Some(&self.kex),
            AlgorithmKind::HostKey => Some(&self.host_key),
            AlgorithmKind::Cipher => Some(&self.cipher),
            AlgorithmKind::Mac => Some(&self.mac),
            AlgorithmKind::Compression => None,
        }
    }

    fn checklist_mut(&mut self, kind: AlgorithmKind) -> Option<&mut AlgorithmChecklist> {
        match kind {
            AlgorithmKind::Kex => Some(&mut self.kex),
            AlgorithmKind::HostKey => Some(&mut self.host_key),
            AlgorithmKind::Cipher => Some(&mut self.cipher),
            AlgorithmKind::Mac => Some(&mut self.mac),
            AlgorithmKind::Compression => None,
        }
    }

    #[cfg(test)]
    fn list(&self, kind: AlgorithmKind) -> &[String] {
        self.checklist(kind)
            .map_or(self.compression.as_slice(), AlgorithmChecklist::names)
    }

    /// `base` with these fields (the id, name and schema version stay as they are).
    fn apply_to(&self, base: &SshConfigProfile) -> SshConfigProfile {
        let mut profile = base.clone();
        profile.kex = self.kex.names().to_vec();
        profile.host_key_algorithms = self.host_key.names().to_vec();
        profile.ciphers = self.cipher.names().to_vec();
        profile.macs = self.mac.names().to_vec();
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

    /// The compression methods that can still be added: the catalog without what is listed.
    pub fn available_compression(&self) -> Vec<AlgorithmInfo> {
        AlgorithmCatalog::of_kind(AlgorithmKind::Compression)
            .into_iter()
            .filter(|info| !self.draft.compression.iter().any(|name| name == info.name))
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

    #[cfg(test)]
    fn checklist(&self, kind: AlgorithmKind) -> &AlgorithmChecklist {
        self.draft.checklist(kind).expect("a checklist kind")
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
            Edit::List(kind, edit) => {
                let allow_legacy = self.draft.allow_legacy;
                if let Some(list) = self.draft.checklist_mut(kind) {
                    list.edit(edit, allow_legacy);
                }
            }
            Edit::AddCompression(name) => {
                // Only what the catalog offers, and only once.
                if self
                    .available_compression()
                    .iter()
                    .any(|info| info.name == name)
                {
                    self.draft.compression.push(name.to_owned());
                }
            }
            Edit::RemoveCompression(index) => {
                let list = &mut self.draft.compression;
                if index < list.len() {
                    list.remove(index);
                }
            }
            Edit::MoveCompressionUp(index) => {
                let list = &mut self.draft.compression;
                if index > 0 && index < list.len() {
                    list.swap(index, index - 1);
                }
            }
            Edit::MoveCompressionDown(index) => {
                let list = &mut self.draft.compression;
                if index + 1 < list.len() {
                    list.swap(index, index + 1);
                }
            }
            Edit::AllowLegacy(on) => {
                if on != self.draft.allow_legacy {
                    self.draft.allow_legacy = on;
                    for kind in LISTS {
                        if let Some(list) = self.draft.checklist_mut(kind) {
                            list.set_legacy_allowed(on);
                        }
                    }
                }
            }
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
            text(strings::SSH_REORDER_NOTE)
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
        let look = ChecklistLook {
            allow_legacy: self.draft.allow_legacy,
            locked: false,
            owner: "profile",
            issues: &issues,
        };
        for kind in LISTS {
            content = content.push(match self.draft.checklist(kind) {
                Some(list) => column![
                    text(strings::ssh_list_title(kind)),
                    list.view(look, move |edit| Edit::List(kind, edit)),
                ]
                .spacing(6)
                .into(),
                None => self.compression_view(&issues),
            });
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

/// An entry of the add list: a compression method the catalog offers and the list does not
/// have yet.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AddChoice(AlgorithmInfo);

impl std::fmt::Display for AddChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&strings::ssh_add_option(self.0.name, self.0.is_legacy()))
    }
}

impl SshConfigEditor {
    fn compression_view<'a>(&'a self, issues: &[ProfileIssue]) -> Element<'a, Edit> {
        let kind = AlgorithmKind::Compression;
        let names = &self.draft.compression;
        let count = names.len();
        let mut entries = Column::new().spacing(4);
        for (index, name) in names.iter().enumerate() {
            let line = row![
                text(name.as_str()).width(Length::Fill),
                ButtonKind::Secondary
                    .button(strings::SSH_MOVE_UP)
                    .on_press_maybe((index > 0).then_some(Edit::MoveCompressionUp(index))),
                ButtonKind::Secondary
                    .button(strings::SSH_MOVE_DOWN)
                    .on_press_maybe(
                        (index + 1 < count).then_some(Edit::MoveCompressionDown(index))
                    ),
                ButtonKind::Danger
                    .button(strings::SSH_REMOVE)
                    .on_press(Edit::RemoveCompression(index)),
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
        let options: Vec<AddChoice> = self
            .available_compression()
            .into_iter()
            .map(AddChoice)
            .collect();
        section
            .push(
                key_select(options, None::<AddChoice>, |choice| {
                    Edit::AddCompression(choice.0.name)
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
    use crate::widgets::algorithm_checklist::{Place, Step};

    const GROUP1: &str = "diffie-hellman-group1-sha1";

    fn blank() -> SshConfigProfile {
        SshConfigProfile::blank("Test".to_owned())
    }

    fn editor() -> SshConfigEditor {
        SshConfigEditor::open(&blank())
    }

    fn toggle(kind: AlgorithmKind, name: &str, on: bool) -> Edit {
        Edit::List(kind, ChecklistEdit::Toggle(name.to_owned(), on))
    }

    fn tick(editor: &mut SshConfigEditor, kind: AlgorithmKind, name: &str) {
        editor.edit(toggle(kind, name, true));
    }

    fn untick(editor: &mut SshConfigEditor, kind: AlgorithmKind, name: &str) {
        editor.edit(toggle(kind, name, false));
    }

    fn move_by(kind: AlgorithmKind, name: &str, step: Step) -> Edit {
        Edit::List(kind, ChecklistEdit::Move(name.to_owned(), step))
    }

    /// The names of the `kind` checklist's rows in `place`.
    fn rows(editor: &SshConfigEditor, kind: AlgorithmKind, place: Place) -> Vec<String> {
        editor
            .checklist(kind)
            .rows(editor.draft.allow_legacy)
            .into_iter()
            .filter(|row| row.place == place)
            .map(|row| row.name)
            .collect()
    }

    /// A stored profile that lists `name` in `kind` without allowing legacy algorithms, as an
    /// older build or an import could have written it.
    fn stored_with(kind: AlgorithmKind, name: &str) -> SshConfigProfile {
        let mut profile = blank();
        match kind {
            AlgorithmKind::Kex => profile.kex.push(name.to_owned()),
            AlgorithmKind::HostKey => profile.host_key_algorithms.push(name.to_owned()),
            AlgorithmKind::Cipher => profile.ciphers.push(name.to_owned()),
            AlgorithmKind::Mac => profile.macs.push(name.to_owned()),
            AlgorithmKind::Compression => profile.compression.push(name.to_owned()),
        }
        profile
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
    fn ticking_appends_only_catalog_names_that_are_not_ticked_yet() {
        // The modern profile ticks every modern cipher, so free one up first.
        let mut editor = editor();
        let first = blank().ciphers[0].clone();
        untick(&mut editor, AlgorithmKind::Cipher, &first);
        let before = editor.names(AlgorithmKind::Cipher).len();
        assert!(rows(&editor, AlgorithmKind::Cipher, Place::Unticked).contains(&first));

        tick(&mut editor, AlgorithmKind::Cipher, &first);

        assert_eq!(editor.names(AlgorithmKind::Cipher).len(), before + 1);
        assert_eq!(
            editor.names(AlgorithmKind::Cipher).last(),
            Some(&first.as_str())
        );
        assert!(
            !rows(&editor, AlgorithmKind::Cipher, Place::Unticked).contains(&first),
            "a ticked algorithm is not in the unticked rows"
        );
        assert!(editor.is_dirty());

        // Ticked twice, unknown, another list's name, and a kind without a checklist are ignored.
        tick(&mut editor, AlgorithmKind::Cipher, &first);
        tick(&mut editor, AlgorithmKind::Cipher, "rot13");
        tick(&mut editor, AlgorithmKind::Cipher, "hmac-sha1");
        tick(&mut editor, AlgorithmKind::Compression, "zlib");
        assert_eq!(editor.names(AlgorithmKind::Cipher).len(), before + 1);
        assert_eq!(editor.names(AlgorithmKind::Compression), ["none"]);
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
            let catalog: Vec<&str> = AlgorithmCatalog::of_kind(kind)
                .iter()
                .map(|i| i.name)
                .collect();
            let offered: Vec<String> = if kind == AlgorithmKind::Compression {
                editor
                    .available_compression()
                    .iter()
                    .map(|i| i.name.to_owned())
                    .collect()
            } else {
                editor
                    .checklist(kind)
                    .rows(true)
                    .into_iter()
                    .map(|row| row.name)
                    .collect()
            };
            assert_eq!(offered, catalog, "{kind}");
        }
        let kex = rows(&editor, AlgorithmKind::Kex, Place::Unticked);
        for name in transitus_ssh::algorithms::KEX_EXTENSIONS {
            assert!(
                !kex.iter().any(|offered| offered == name.as_ref()),
                "{} must not be offered",
                name.as_ref()
            );
        }
    }

    #[test]
    fn unticking_and_reordering_keep_the_order_the_profile_is_built_with() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        let original: Vec<String> = base.macs.clone();
        assert!(original.len() >= 3);
        let mac = AlgorithmKind::Mac;

        editor.edit(move_by(mac, &original[0], Step::Down));
        let mut expected = original.clone();
        expected.swap(0, 1);
        assert_eq!(editor.build(&base).expect("valid").macs, expected);

        editor.edit(move_by(mac, &original[0], Step::Up));
        assert_eq!(editor.build(&base).expect("valid").macs, original);
        assert!(!editor.is_dirty(), "back to what was opened");

        // Off the ends, and names that are not ticked, do nothing.
        editor.edit(move_by(mac, &original[0], Step::Up));
        editor.edit(move_by(mac, original.last().expect("listed"), Step::Down));
        editor.edit(move_by(mac, "rot13", Step::Down));
        untick(&mut editor, mac, "rot13");
        assert_eq!(editor.build(&base).expect("valid").macs, original);

        untick(&mut editor, mac, &original[0]);
        let built = editor.build(&base).expect("valid");
        assert_eq!(built.macs, original[1..]);
        assert_eq!(built.kex, base.kex, "other lists are untouched");
        assert!(
            rows(&editor, mac, Place::Unticked).contains(&original[0]),
            "an unticked algorithm can be ticked again"
        );
        tick(&mut editor, mac, &original[0]);
        assert_eq!(
            editor.build(&base).expect("valid").macs.last(),
            Some(&original[0]),
            "ticked again, it goes last"
        );
    }

    #[test]
    fn a_legacy_box_can_only_be_ticked_while_legacy_is_allowed() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);

        tick(&mut editor, AlgorithmKind::Kex, GROUP1);
        assert!(!editor.is_dirty(), "refused while legacy is not allowed");

        editor.edit(Edit::AllowLegacy(true));
        tick(&mut editor, AlgorithmKind::Kex, GROUP1);
        let built = editor.build(&base).expect("allowed");
        assert!(built.allow_legacy && built.kex.last().map(String::as_str) == Some(GROUP1));
    }

    #[test]
    fn turning_legacy_off_unticks_legacy_algorithms_and_back_on_restores_them() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        editor.edit(Edit::AllowLegacy(true));
        tick(&mut editor, AlgorithmKind::Kex, GROUP1);
        tick(&mut editor, AlgorithmKind::Cipher, "aes128-cbc");
        let with_legacy = editor.build(&base).expect("allowed");

        editor.edit(Edit::AllowLegacy(false));
        let without = editor.build(&base).expect("nothing legacy is left");
        assert!(legacy_entries(&without).is_empty());
        assert_eq!(without.kex, base.kex);
        assert_eq!(without.ciphers, base.ciphers);

        editor.edit(Edit::AllowLegacy(true));
        assert_eq!(editor.build(&base).expect("allowed"), with_legacy);
    }

    #[test]
    fn a_stored_legacy_algorithm_is_flagged_and_refused_until_legacy_is_allowed() {
        let stored = stored_with(AlgorithmKind::Kex, GROUP1);
        let mut editor = SshConfigEditor::open(&stored);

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
        assert!(
            rows(&editor, AlgorithmKind::Kex, Place::Ticked).contains(&GROUP1.to_owned()),
            "shown ticked, so it can be unticked"
        );

        // The editor's own gate refuses it, before the core validation would.
        let reason = AlgorithmCatalog::legacy_reason(AlgorithmKind::Kex, GROUP1).expect("legacy");
        let refused = editor.build(&stored).expect_err("legacy is not allowed");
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
        let built = editor.build(&stored).expect("allowed");
        assert!(built.allow_legacy && built.kex.iter().any(|name| name == GROUP1));
        assert!(blocked_legacy(&built).is_empty());
        let notes = editor.entry_notes(AlgorithmKind::Kex, GROUP1, &editor.issues());
        assert_eq!(notes[0].severity, Severity::Warning);
    }

    #[test]
    fn a_stored_legacy_algorithm_in_any_list_is_refused_and_unticking_it_clears_the_refusal() {
        let cases: [(AlgorithmKind, &'static str); 4] = [
            (AlgorithmKind::Kex, GROUP1),
            (AlgorithmKind::HostKey, "ssh-rsa"),
            (AlgorithmKind::Cipher, "aes128-cbc"),
            (AlgorithmKind::Mac, "hmac-sha1"),
        ];
        for (kind, name) in cases {
            let stored = stored_with(kind, name);
            let mut editor = SshConfigEditor::open(&stored);
            assert_eq!(
                editor.build(&stored).expect_err("refused").len(),
                1,
                "{name}"
            );

            untick(&mut editor, kind, name);
            assert!(editor.build(&stored).is_ok(), "{name} unticked");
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
        // Each offending name has a flagged row of its own, a repeat included.
        assert_eq!(
            rows(&editor, AlgorithmKind::Kex, Place::Flagged),
            [
                "not-an-algorithm",
                "kex-strict-c-v00@openssh.com",
                "curve25519-sha256"
            ]
        );
        assert_eq!(
            rows(&editor, AlgorithmKind::Mac, Place::Flagged),
            ["hmac-md5"]
        );

        let refused = editor.build(&stored).expect_err("invalid");
        assert!(refused.len() >= 5, "every problem at once: {refused:?}");
    }

    #[test]
    fn a_flagged_name_stays_until_removed_and_then_the_profile_builds() {
        let mut stored = blank();
        stored.kex.push("not-an-algorithm".to_owned());
        let mut editor = SshConfigEditor::open(&stored);
        assert!(editor.build(&stored).is_err());

        editor.edit(Edit::List(
            AlgorithmKind::Kex,
            ChecklistEdit::RemoveUnknown("not-an-algorithm".to_owned()),
        ));

        assert_eq!(editor.build(&stored).expect("valid").kex, blank().kex);
        assert!(rows(&editor, AlgorithmKind::Kex, Place::Flagged).is_empty());
    }

    #[test]
    fn an_empty_list_cannot_be_saved() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        for name in &base.host_key_algorithms {
            untick(&mut editor, AlgorithmKind::HostKey, name);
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
            .available_compression()
            .iter()
            .map(|info| info.name)
            .collect();
        assert_eq!(offered, ["zlib@openssh.com", "zlib"]);
        editor.edit(Edit::AddCompression("zlib@openssh.com"));
        editor.edit(Edit::AddCompression("zlib"));
        editor.edit(Edit::AddCompression("lz4"));
        editor.edit(Edit::MoveCompressionUp(2));
        editor.edit(Edit::MoveCompressionUp(1));
        assert!(editor.is_dirty());

        let built = editor.build(&base).expect("valid");
        assert_eq!(built.compression, ["zlib", "none", "zlib@openssh.com"]);
        assert!(built.compression_enabled());
        assert!(AlgorithmProfile::from_core(&built).is_ok());

        editor.edit(Edit::RemoveCompression(2));
        editor.edit(Edit::RemoveCompression(0));
        assert!(!editor.is_dirty(), "back to what was opened");
    }

    #[test]
    fn an_empty_or_unknown_compression_list_cannot_be_saved() {
        let base = blank();
        let mut editor = SshConfigEditor::open(&base);
        editor.edit(Edit::RemoveCompression(0));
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
        untick(&mut editor, AlgorithmKind::Kex, &base.kex[0]);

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
        tick(&mut editor, AlgorithmKind::Kex, GROUP1);
        let saved = editor.build(&base).expect("allowed");

        editor.mark_saved(&saved);

        assert!(!editor.is_dirty());
        assert!(editor.issues().is_empty());
        editor.edit(Edit::AllowLegacy(false));
        assert!(editor.is_dirty());
        assert!(
            !editor
                .build(&saved)
                .expect("the legacy name is unticked")
                .kex
                .iter()
                .any(|name| name == GROUP1)
        );
        editor.edit(Edit::AllowLegacy(true));
        assert!(!editor.is_dirty(), "restored to what was saved");
    }

    #[test]
    fn the_view_builds_for_a_plain_a_legacy_and_an_invalid_profile() {
        let mut editor = editor();
        drop(editor.view());

        editor.edit(Edit::AllowLegacy(true));
        tick(&mut editor, AlgorithmKind::Kex, GROUP1);
        drop(editor.view());
        editor.edit(Edit::AllowLegacy(false));
        drop(editor.view());

        let mut invalid = blank();
        invalid.kex = vec!["nope".to_owned()];
        invalid.macs.clear();
        drop(SshConfigEditor::open(&invalid).view());
        drop(SshConfigEditor::open(&stored_with(AlgorithmKind::Kex, GROUP1)).view());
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
            let old = SshConfigProfile {
                name: "Old gear".to_owned(),
                ..stored_with(AlgorithmKind::Kex, GROUP1)
            };
            f.env.store.save(&old).expect("stored as is");
            f.shell = Shell::open(&f.env);
            f.send(ShellMessage::Select(old.id));
            f.send(ShellMessage::Name("Renamed".to_owned()));

            f.send(ShellMessage::Save);

            assert_eq!(
                f.stored()[0].name,
                "Old gear",
                "nothing written while refused"
            );
            assert!(
                f.shell
                    .problems()
                    .iter()
                    .any(|p| matches!(p, Problem::Editor(text) if text.contains(GROUP1))),
                "{:?}",
                f.shell.problems()
            );

            f.send(ShellMessage::Edit(Edit::AllowLegacy(true)));
            f.send(ShellMessage::Save);

            assert!(f.shell.problems().is_empty());
            let stored = f.stored();
            assert_eq!(stored.len(), 1);
            assert_eq!(stored[0].name, "Renamed");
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
            let first_cipher = blank().ciphers[0].clone();
            f.send(ShellMessage::Edit(toggle(
                AlgorithmKind::Cipher,
                &first_cipher,
                false,
            )));
            f.send(ShellMessage::Edit(Edit::AddCompression("zlib")));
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
            assert_eq!(
                editor.names(AlgorithmKind::Cipher).len(),
                blank().ciphers.len() - 1
            );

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
