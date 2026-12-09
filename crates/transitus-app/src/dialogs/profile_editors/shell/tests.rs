use transitus_core::model::{
    ButtonBar, ButtonBarId, FolderId, HighlightProfile, HighlightProfileId, HighlightRule,
    KeepaliveProfile, ProtocolConfig, Session, SessionId, SshAuthMethod, SshConfigProfile,
    SshSessionConfig, TerminalSettings, TextStyle,
};
use transitus_core::profiles::{AcceptAll, ProfileStore};
use transitus_core::storage::TypedStore;

use super::*;
use crate::dialogs::keys::harness::Ui;

/// How many controls Tab reaches in `view`.
fn tab_stops<M>(view: Element<'_, M>) -> usize {
    Ui::new(view).focusables().len()
}

/// A store-side rule the editor's own `build` does not know.
struct RejectsNinetyEight;

impl ProfileValidator<KeepaliveProfile> for RejectsNinetyEight {
    fn validate(&self, profile: &KeepaliveProfile) -> Result<(), Vec<String>> {
        if profile.protocol_keepalive_count_max == Some(98) {
            return Err(vec!["98 is refused by the store".to_owned()]);
        }
        Ok(())
    }
}

/// A minimal editor over keepalive profiles: one number, the probe count.
struct Counting {
    count: Option<u32>,
    saved: Option<u32>,
}

impl ProfileEditor for Counting {
    type Profile = KeepaliveProfile;
    type Edit = Option<u32>;

    fn new_profile_name() -> &'static str {
        "New"
    }

    fn open(profile: &KeepaliveProfile) -> Self {
        Self {
            count: profile.protocol_keepalive_count_max,
            saved: profile.protocol_keepalive_count_max,
        }
    }

    fn edit(&mut self, edit: Option<u32>) {
        self.count = edit;
    }

    fn build(&self, base: &KeepaliveProfile) -> Result<KeepaliveProfile, Vec<String>> {
        if self.count == Some(99) {
            return Err(vec!["99 is not allowed".to_owned()]);
        }
        let mut profile = base.clone();
        profile.protocol_keepalive_count_max = self.count;
        Ok(profile)
    }

    fn validator() -> &'static dyn ProfileValidator<KeepaliveProfile> {
        &RejectsNinetyEight
    }

    fn is_dirty(&self) -> bool {
        self.count != self.saved
    }

    fn mark_saved(&mut self, saved: &KeepaliveProfile) {
        self.saved = saved.protocol_keepalive_count_max;
    }

    fn view(&self) -> Element<'_, Option<u32>> {
        space::horizontal().into()
    }
}

type Msg = ShellMessage<transitus_core::model::KeepaliveProfileId, Option<u32>>;

struct Fixture {
    dir: tempfile::TempDir,
    env: Env<KeepaliveProfile>,
    shell: Shell<Counting>,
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

    /// Creates and saves a profile named `name`; the shell is left with it open.
    fn create(&mut self, name: &str) -> transitus_core::model::KeepaliveProfileId {
        self.send(ShellMessage::New);
        self.send(ShellMessage::Name(name.to_owned()));
        self.send(ShellMessage::Save);
        assert!(
            self.shell.problems().is_empty(),
            "{:?}",
            self.shell.problems()
        );
        self.shell
            .entries()
            .iter()
            .find(|entry| entry.name == name)
            .expect("listed")
            .id
    }
}

#[test]
fn the_open_profile_has_a_marker_in_the_list_and_a_new_one_has_none() {
    use crate::widgets::selection_cue::{Shape, probe::flags};

    let mut f = fixture();
    f.create("A");
    f.create("B");
    let expected: Vec<bool> = f.shell.entries().iter().map(|e| e.name == "B").collect();
    // The built-in Network Gear profile is listed too, unselected.
    assert_eq!(expected.len(), 3);

    assert_eq!(flags(f.shell.list_view(), Shape::Marker), expected);

    f.send(ShellMessage::New);
    assert_eq!(flags(f.shell.list_view(), Shape::Marker), [false; 3]);
}

#[test]
fn a_new_profile_is_saved_listed_and_reloaded() {
    let mut f = fixture();

    let id = f.create("Office");

    assert!(!f.shell.is_new());
    assert!(!f.shell.is_dirty());
    assert_eq!(f.shell.notice(), Some(&Notice::Saved));
    let stored: ProfileStore<KeepaliveProfile> = ProfileStore::open(f.dir.path()).expect("open");
    assert_eq!(stored.load(id).expect("stored").name, "Office");
}

#[test]
fn a_save_builds_on_what_the_store_holds_now_not_on_what_was_opened() {
    let mut f = fixture();
    let id = f.create("Office");
    let stored: ProfileStore<KeepaliveProfile> = ProfileStore::open(f.dir.path()).expect("open");
    let mut changed = stored.load(id).expect("stored");
    changed.tcp_keepalive = Some(std::time::Duration::from_secs(45));
    stored.save(&changed).expect("another writer");

    f.send(ShellMessage::Edit(Some(5)));
    f.send(ShellMessage::Save);

    let saved = stored.load(id).expect("stored");
    assert_eq!(saved.protocol_keepalive_count_max, Some(5), "the edit");
    assert_eq!(
        saved.tcp_keepalive,
        Some(std::time::Duration::from_secs(45)),
        "the other writer's change is not undone"
    );
}

#[test]
fn renaming_saves_the_new_name_under_the_same_id() {
    let mut f = fixture();
    let id = f.create("Office");

    f.send(ShellMessage::Name("Lab".to_owned()));
    assert!(f.shell.is_dirty(), "a changed name is an unsaved change");
    f.send(ShellMessage::Save);

    let own: Vec<_> = f.shell.entries().iter().filter(|e| !e.builtin).collect();
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].name, "Lab");
    assert_eq!(own[0].id, id);
}

#[test]
fn bad_names_are_refused_and_nothing_is_written() {
    let mut f = fixture();
    f.create("Office");
    f.send(ShellMessage::New);

    f.send(ShellMessage::Name("   ".to_owned()));
    f.send(ShellMessage::Save);
    assert_eq!(f.shell.problems(), [Problem::NameEmpty]);

    f.send(ShellMessage::Name("x".repeat(MAX_NAME_CHARS + 1)));
    f.send(ShellMessage::Save);
    assert_eq!(f.shell.problems(), [Problem::NameTooLong]);

    f.send(ShellMessage::Name("OFFICE".to_owned()));
    f.send(ShellMessage::Save);
    assert_eq!(f.shell.problems(), [Problem::NameTaken]);

    assert_eq!(f.shell.entries().iter().filter(|e| !e.builtin).count(), 1);
    assert!(f.shell.is_new());
}

#[test]
fn an_editor_problem_blocks_the_save_and_is_shown() {
    let mut f = fixture();
    f.send(ShellMessage::New);
    f.send(ShellMessage::Edit(Some(99)));

    f.send(ShellMessage::Save);

    assert_eq!(
        f.shell.problems(),
        [Problem::Editor("99 is not allowed".to_owned())]
    );
    assert!(f.shell.entries().iter().all(|e| e.builtin));
}

#[test]
fn the_kinds_validator_blocks_the_save_and_nothing_is_written() {
    let mut f = fixture();
    f.send(ShellMessage::New);
    f.send(ShellMessage::Edit(Some(98)));

    f.send(ShellMessage::Save);

    assert_eq!(
        f.shell.problems(),
        [Problem::Editor("98 is refused by the store".to_owned())]
    );
    assert!(f.shell.is_new());
    assert!(f.shell.entries().iter().all(|e| e.builtin));

    f.send(ShellMessage::Edit(Some(3)));
    f.send(ShellMessage::Save);
    assert!(f.shell.problems().is_empty());
    assert_eq!(f.shell.entries().iter().filter(|e| !e.builtin).count(), 1);
}

#[test]
fn a_store_write_failure_shows_the_store_error_notice() {
    let mut f = fixture();
    let id = f.create("Office");
    // A directory where the profile file is makes the write fail.
    let file = TypedStore::<KeepaliveProfile>::open(f.dir.path(), 1)
        .expect("store")
        .dir()
        .join(format!(
            "{}.toml",
            <KeepaliveProfile as StoredEntity>::id_uuid(id)
        ));
    std::fs::remove_file(&file).expect("remove");
    std::fs::create_dir(&file).expect("block");
    f.send(ShellMessage::Edit(Some(3)));

    f.send(ShellMessage::Save);

    assert!(
        matches!(f.shell.notice(), Some(Notice::Error(text))
                if text.starts_with("The profile store reported an error")),
        "{:?}",
        f.shell.notice()
    );
    assert!(f.shell.is_dirty(), "the draft is kept");
}

#[test]
fn leaving_a_changed_profile_asks_first_and_keep_editing_stays() {
    let mut f = fixture();
    let a = f.create("A");
    f.create("B");
    f.send(ShellMessage::Edit(Some(5)));

    let stops = tab_stops(f.shell.view());
    assert!(f.shell.question().is_none());

    assert_eq!(f.send(ShellMessage::Select(a)), Outcome::Stay);
    assert!(f.shell.is_confirming_discard());
    assert_eq!(f.shell.name(), Some("B"), "still on the changed profile");
    assert_eq!(
        tab_stops(f.shell.view()),
        stops,
        "the footer is not swapped for the question"
    );
    assert_eq!(
        tab_stops(f.shell.question().expect("asks").view()),
        2,
        "keep editing and discard"
    );

    f.send(ShellMessage::KeepEditing);
    assert!(!f.shell.is_confirming_discard());
    assert!(f.shell.question().is_none());
    assert_eq!(f.shell.name(), Some("B"));

    f.send(ShellMessage::Select(a));
    f.send(ShellMessage::Discard);
    assert_eq!(f.shell.name(), Some("A"));
    assert!(!f.shell.is_dirty());
}

#[test]
fn closing_with_unsaved_changes_asks_and_a_clean_close_leaves() {
    let mut f = fixture();
    f.create("A");
    assert_eq!(f.shell.navigate(Nav::Close, &f.env), Outcome::Leave);

    f.send(ShellMessage::Edit(Some(3)));
    assert_eq!(f.shell.navigate(Nav::Close, &f.env), Outcome::Stay);
    assert!(f.shell.is_confirming_discard());
    assert_eq!(f.send(ShellMessage::Discard), Outcome::Leave);
}

#[test]
fn saving_makes_the_profile_clean_again() {
    let mut f = fixture();
    f.create("A");
    f.send(ShellMessage::Edit(Some(4)));
    assert!(f.shell.is_dirty());

    f.send(ShellMessage::Save);

    assert!(!f.shell.is_dirty());
    f.send(ShellMessage::Edit(None));
    assert!(f.shell.is_dirty(), "and an edit dirties it again");
}

/// A minimal editor over button bars, a type with a default of its own.
struct Bars;

impl ProfileEditor for Bars {
    type Profile = ButtonBar;
    type Edit = ();

    fn new_profile_name() -> &'static str {
        "New"
    }
    fn open(_: &ButtonBar) -> Self {
        Self
    }
    fn edit(&mut self, (): ()) {}
    fn build(&self, base: &ButtonBar) -> Result<ButtonBar, Vec<String>> {
        Ok(base.clone())
    }
    fn validator() -> &'static dyn ProfileValidator<ButtonBar> {
        &AcceptAll
    }
    fn is_dirty(&self) -> bool {
        false
    }
    fn mark_saved(&mut self, _: &ButtonBar) {}
    fn view(&self) -> Element<'_, ()> {
        space::horizontal().into()
    }
}

type BarMsg = ShellMessage<ButtonBarId, ()>;

struct BarFixture {
    dir: tempfile::TempDir,
    env: Env<ButtonBar>,
    shell: Shell<Bars>,
}

impl BarFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let env = Env::open(dir.path()).expect("env");
        let shell = Shell::open(&env);
        Self { dir, env, shell }
    }

    fn send(&mut self, message: BarMsg) {
        self.shell.update(message, &mut self.env);
    }

    fn create(&mut self, name: &str) -> ButtonBarId {
        self.send(ShellMessage::New);
        self.send(ShellMessage::Name(name.to_owned()));
        self.send(ShellMessage::Save);
        self.shell
            .entries()
            .iter()
            .find(|entry| entry.name == name)
            .expect("listed")
            .id
    }
}

/// The texts `view` shows.
fn texts<M>(view: Element<'_, M>) -> Vec<String> {
    struct Texts(Vec<String>);

    impl iced::advanced::widget::Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: iced::Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    let mut texts = Texts(Vec::new());
    crate::panels::focus_probe::Probe::new(view).operate(&mut texts);
    texts.0
}

#[test]
fn set_as_default_is_saved_toggles_and_marks_the_entry() {
    let mut f = BarFixture::new();
    let id = f.create("A");
    let footer =
        |shell: &Shell<Bars>| texts(shell.footer_view(shell.current.as_ref().expect("open")));
    assert!(footer(&f.shell).contains(&strings::PROFILES_SET_DEFAULT.to_owned()));

    f.send(ShellMessage::ToggleDefault);
    assert_eq!(f.shell.default_id(), Some(id));
    assert_eq!(f.shell.notice(), Some(&Notice::DefaultSet));
    assert!(footer(&f.shell).contains(&strings::PROFILES_CLEAR_DEFAULT.to_owned()));
    let reopened = Env::<ButtonBar>::open(f.dir.path()).expect("env");
    assert_eq!(
        Shell::<Bars>::open(&reopened).default_id(),
        Some(id),
        "read back through the same source the selectors will use"
    );

    f.send(ShellMessage::ToggleDefault);
    assert_eq!(f.shell.default_id(), None);
    assert_eq!(f.shell.notice(), Some(&Notice::DefaultCleared));
}

#[test]
fn a_profile_that_is_not_saved_yet_cannot_be_the_default() {
    let mut f = BarFixture::new();
    f.send(ShellMessage::New);

    f.send(ShellMessage::ToggleDefault);

    assert_eq!(f.shell.default_id(), None);
}

#[test]
fn deleting_the_default_clears_it() {
    let mut f = BarFixture::new();
    f.create("A");
    f.send(ShellMessage::ToggleDefault);

    f.send(ShellMessage::Delete);
    assert!(f.shell.delete_question().is_some());
    f.send(ShellMessage::ConfirmDelete);

    assert!(f.shell.entries().iter().all(|e| e.builtin));
    assert_eq!(f.shell.default_id(), None);
    assert_eq!(f.shell.notice(), Some(&Notice::Deleted));
    assert!(f.shell.name().is_none());
    let reopened = Env::<ButtonBar>::open(f.dir.path()).expect("env");
    assert_eq!(Shell::<Bars>::open(&reopened).default_id(), None);
}

#[test]
fn a_type_without_a_default_of_its_own_offers_none_and_its_sessions_inherit() {
    let mut f = fixture();
    let id = f.create("A");
    let _ = f.shell.take_changes();

    let footer = texts(f.shell.footer_view(f.shell.current.as_ref().expect("open")));
    assert!(
        !footer.contains(&strings::PROFILES_SET_DEFAULT.to_owned()),
        "{footer:?}"
    );
    f.send(ShellMessage::ToggleDefault);
    assert_eq!(f.shell.default_id(), None);
    assert_eq!(f.shell.notice(), Some(&Notice::Saved), "nothing happened");
    assert!(f.shell.take_changes().is_empty(), "nothing is written");

    fn labels<T>(choices: Vec<Choice<T>>) -> Vec<String> {
        choices.into_iter().map(|choice| choice.label).collect()
    }
    // The built-in Network Gear profile is a valid replacement.
    assert_eq!(
        labels(f.shell.replacements(id)),
        [
            strings::EDITOR_INHERIT.to_owned(),
            strings::profile_builtin_name("Network Gear")
        ]
    );
    let bars = BarFixture::new();
    assert_eq!(
        labels(bars.shell.replacements(ButtonBarId::random())),
        [strings::EDITOR_USE_DEFAULT]
    );
}

#[test]
fn deleting_a_draft_that_was_never_saved_only_drops_it() {
    let mut f = fixture();
    f.send(ShellMessage::New);

    f.send(ShellMessage::Delete);

    assert!(f.shell.name().is_none());
    assert!(f.shell.delete_question().is_none());
}

/// The shell around an editor whose profile a session references (SSH algorithm profiles),
/// to test the guard end to end.
struct SshShellEditor;

impl ProfileEditor for SshShellEditor {
    type Profile = SshConfigProfile;
    type Edit = ();

    fn new_profile_name() -> &'static str {
        "New"
    }
    fn open(_: &SshConfigProfile) -> Self {
        Self
    }
    fn edit(&mut self, (): ()) {}
    fn build(&self, base: &SshConfigProfile) -> Result<SshConfigProfile, Vec<String>> {
        Ok(base.clone())
    }
    fn validator() -> &'static dyn ProfileValidator<SshConfigProfile> {
        &AcceptAll
    }
    fn is_dirty(&self) -> bool {
        false
    }
    fn mark_saved(&mut self, _: &SshConfigProfile) {}
    fn view(&self) -> Element<'_, ()> {
        space::horizontal().into()
    }
}

fn ssh_session(name: &str, profile: transitus_core::model::SshConfigProfileId) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.to_owned(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "h".to_owned(),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Agent),
            algorithm_profile: Some(profile),
            credential: None,
            proxy: None,
            transfer_mode: Some(transitus_core::model::TransferMode::default()),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

#[test]
fn deleting_a_profile_a_saved_session_uses_needs_a_replacement_first() {
    type SshMsg = ShellMessage<transitus_core::model::SshConfigProfileId, ()>;
    let dir = tempfile::tempdir().expect("tempdir");
    let mut env = Env::<SshConfigProfile>::open(dir.path()).expect("env");
    let mut shell = Shell::<SshShellEditor>::open(&env);
    let name_and_save =
        |shell: &mut Shell<SshShellEditor>, env: &mut Env<SshConfigProfile>, name: &str| {
            shell.update(SshMsg::New, env);
            shell.update(SshMsg::Name(name.to_owned()), env);
            shell.update(SshMsg::Save, env);
        };
    name_and_save(&mut shell, &mut env, "Legacy");
    name_and_save(&mut shell, &mut env, "Modern");
    let id_of = |shell: &Shell<SshShellEditor>, name: &str| {
        shell
            .entries()
            .iter()
            .find(|e| e.name == name)
            .expect("listed")
            .id
    };
    let (legacy, modern) = (id_of(&shell, "Legacy"), id_of(&shell, "Modern"));
    let sessions = TypedStore::<Session>::open(dir.path(), 1).expect("sessions");
    let session = ssh_session("core-sw", legacy);
    sessions.save(&session).expect("save session");

    shell.update(SshMsg::Select(legacy), &mut env);
    let stops = tab_stops(shell.view());
    shell.update(SshMsg::Delete, &mut env);
    let (referrers, choice) = shell.delete_question().expect("asks");
    assert_eq!(referrers.len(), 1);
    assert_eq!(referrers[0].name, "core-sw");
    assert_eq!(choice, None);
    assert_eq!(
        tab_stops(shell.view()),
        stops,
        "the footer is not swapped for the question"
    );
    assert_eq!(
        tab_stops(shell.question().expect("asks").view()),
        2,
        "the replacement picker and keep editing; the disabled delete takes no focus"
    );

    // No choice yet: the delete is blocked.
    shell.update(SshMsg::ConfirmDelete, &mut env);
    assert!(shell.delete_question().is_some(), "still asking");
    assert_eq!(shell.entries().len(), 2);

    shell.update(SshMsg::Replacement(Some(modern)), &mut env);
    assert_eq!(
        tab_stops(shell.question().expect("asks").view()),
        3,
        "the delete is enabled once a replacement is chosen"
    );
    shell.update(SshMsg::ConfirmDelete, &mut env);

    let names: Vec<&str> = shell.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["Modern"]);
    let stored = sessions.load(session.id).expect("load").into_value();
    assert_eq!(SshConfigProfile::referenced_by(&stored), Some(modern));
}

#[test]
fn a_session_that_starts_using_the_profile_during_the_question_blocks_the_delete() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut env = Env::<SshConfigProfile>::open(dir.path()).expect("env");
    let mut shell = Shell::<SshShellEditor>::open(&env);
    type SshMsg = ShellMessage<transitus_core::model::SshConfigProfileId, ()>;
    shell.update(SshMsg::New, &mut env);
    shell.update(SshMsg::Name("P".to_owned()), &mut env);
    shell.update(SshMsg::Save, &mut env);
    let id = shell.entries()[0].id;
    shell.update(SshMsg::Delete, &mut env);
    assert!(shell.delete_question().expect("asks").0.is_empty());
    TypedStore::<Session>::open(dir.path(), 1)
        .expect("sessions")
        .save(&ssh_session("late", id))
        .expect("save");

    shell.update(SshMsg::ConfirmDelete, &mut env);

    let (referrers, choice) = shell.delete_question().expect("asks again");
    assert_eq!(referrers.len(), 1);
    assert_eq!(choice, None);
    assert_eq!(shell.entries().len(), 1, "not deleted");
}

#[test]
fn a_builtin_or_managed_entry_is_labelled_in_the_list_and_a_user_entry_is_not() {
    let entry = |builtin, managed| ProfileEntry {
        id: 1,
        name: "Common".to_owned(),
        builtin,
        managed,
    };

    assert_eq!(entry_label(&entry(true, false)), "Common (built-in)");
    assert_eq!(entry_label(&entry(false, true)), "Common (managed)");
    assert_eq!(entry_label(&entry(false, false)), "Common");
    let protocol = ProfileEntry {
        id: 1,
        name: transitus_core::model::ProfileProtocol::Ssh.builtin_name(),
        builtin: true,
        managed: false,
    };
    assert_eq!(
        entry_label(&protocol),
        "Built-in (SSH)",
        "a name that says it is built in is not labelled twice"
    );
}

use super::super::highlight::{Edit as HighlightEdit, HighlightEditor};

type HighlightMsg = MessageOf<HighlightEditor>;

struct HighlightFixture {
    _dir: tempfile::TempDir,
    env: Env<HighlightProfile>,
    shell: Shell<HighlightEditor>,
}

fn highlight_rule(regex: &str) -> HighlightRule {
    HighlightRule {
        regex: regex.to_owned(),
        enabled: true,
        fg: None,
        bg: None,
        style: TextStyle::empty(),
        group: None,
    }
}

impl HighlightFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let env = Env::open(dir.path()).expect("env");
        let shell = Shell::open(&env);
        Self {
            _dir: dir,
            env,
            shell,
        }
    }

    fn send(&mut self, message: HighlightMsg) {
        self.shell.update(message, &mut self.env);
    }

    /// Stores a profile holding one rule per regex, bypassing the editor.
    fn store(&mut self, name: &str, regexes: &[&str]) -> HighlightProfileId {
        let profile = HighlightProfile {
            rules: regexes.iter().map(|regex| highlight_rule(regex)).collect(),
            ..HighlightProfile::blank(name.to_owned())
        };
        self.env
            .store
            .save_validated(&profile, HighlightEditor::validator())
            .expect("stored");
        self.shell.refresh(&self.env);
        profile.id
    }

    fn rules_of(&self, id: HighlightProfileId) -> Vec<String> {
        self.env
            .store
            .load(id)
            .expect("stored")
            .rules
            .into_iter()
            .map(|rule| rule.regex)
            .collect()
    }

    /// Opens `source`, asks to add its entries and picks `target`.
    fn pick(&mut self, source: HighlightProfileId, target: HighlightProfileId) {
        self.send(ShellMessage::Select(source));
        self.send(ShellMessage::AddEntries);
        self.send(ShellMessage::AddEntriesTarget(target));
    }
}

#[test]
fn add_entries_copies_into_the_chosen_profile_and_reports_a_saved_change() {
    let mut f = HighlightFixture::new();
    let source = f.store("Source", &["B", "C"]);
    let target = f.store("Target", &["A", "B"]);
    f.shell.take_changes();

    f.pick(source, target);
    f.send(ShellMessage::ConfirmAddEntries);

    assert_eq!(f.rules_of(target), ["A", "B", "C"]);
    assert_eq!(f.rules_of(source), ["B", "C"], "the source is untouched");
    assert_eq!(
        f.shell.notice(),
        Some(&Notice::EntriesAdded {
            added: 1,
            skipped: 1,
            target: "Target".to_owned()
        })
    );
    assert_eq!(f.shell.take_changes(), [StoredChange::Saved(target)]);
    assert!(!f.shell.is_confirming());
}

#[test]
fn adding_nothing_new_reports_it_and_writes_nothing() {
    let mut f = HighlightFixture::new();
    let source = f.store("Source", &["A"]);
    let target = f.store("Target", &["A", "B"]);
    f.shell.take_changes();

    f.pick(source, target);
    f.send(ShellMessage::ConfirmAddEntries);

    assert_eq!(f.rules_of(target), ["A", "B"]);
    assert!(f.shell.take_changes().is_empty());
    assert_eq!(
        f.shell.notice(),
        Some(&Notice::EntriesAdded {
            added: 0,
            skipped: 1,
            target: "Target".to_owned()
        })
    );
}

#[test]
fn add_entries_refuses_beyond_the_rule_cap_and_writes_nothing() {
    let mut f = HighlightFixture::new();
    let full: Vec<String> = (0..transitus_term::highlight::MAX_RULES)
        .map(|n| format!("rule{n}"))
        .collect();
    let full: Vec<&str> = full.iter().map(String::as_str).collect();
    let source = f.store("Source", &["one more"]);
    let target = f.store("Target", &full);
    f.shell.take_changes();

    f.pick(source, target);
    f.send(ShellMessage::ConfirmAddEntries);

    assert_eq!(f.rules_of(target).len(), full.len());
    assert!(f.shell.take_changes().is_empty());
    assert!(
        matches!(f.shell.notice(), Some(Notice::Error(text)) if text.contains("257")),
        "{:?}",
        f.shell.notice()
    );
}

#[test]
fn builtin_and_managed_profiles_are_not_offered_as_targets() {
    let mut f = HighlightFixture::new();
    let source = f.store("Source", &["A"]);
    f.store("Other", &["B"]);
    f.shell.entries.push(ProfileEntry {
        id: HighlightProfileId::random(),
        name: "Provided".to_owned(),
        builtin: false,
        managed: true,
    });
    assert!(
        f.shell.entries().iter().any(|entry| entry.builtin),
        "the built-in highlight profiles are listed"
    );
    f.send(ShellMessage::Select(source));

    let names: Vec<String> = f
        .shell
        .append_targets()
        .into_iter()
        .map(|choice| choice.label)
        .collect();

    assert_eq!(names, ["Other"]);
}

#[test]
fn the_source_may_be_a_builtin() {
    let mut f = HighlightFixture::new();
    let builtin = HighlightProfile::builtins().remove(0);
    let target = f.store("Mine", &["mine"]);

    f.pick(builtin.id, target);
    f.send(ShellMessage::ConfirmAddEntries);

    let mut expected = vec!["mine".to_owned()];
    expected.extend(builtin.rules.iter().map(|rule| rule.regex.clone()));
    assert_eq!(f.rules_of(target), expected);
}

#[test]
fn with_no_target_of_your_own_the_question_offers_only_keep_editing() {
    let mut f = HighlightFixture::new();
    let source = f.store("Only", &["A"]);
    f.send(ShellMessage::Select(source));

    f.send(ShellMessage::AddEntries);
    f.send(ShellMessage::ConfirmAddEntries);

    assert!(f.shell.append_targets().is_empty());
    assert!(f.shell.question().is_some());
    assert_eq!(f.rules_of(source), ["A"]);
    assert!(f.shell.take_changes().is_empty());
}

#[test]
fn add_entries_is_disabled_for_a_new_or_dirty_profile() {
    let mut f = HighlightFixture::new();
    let stored = f.store("Stored", &["A"]);
    f.store("Other", &["B"]);

    f.send(ShellMessage::New);
    f.send(ShellMessage::AddEntries);
    assert!(!f.shell.is_confirming(), "a new profile is not stored");

    f.send(ShellMessage::Select(stored));
    f.send(ShellMessage::Discard);
    f.send(ShellMessage::Edit(HighlightEdit::AddRule));
    assert!(f.shell.is_dirty());
    f.send(ShellMessage::AddEntries);
    assert!(!f.shell.is_confirming(), "the draft is not what is stored");
}

#[test]
fn escape_and_enter_on_the_add_entries_popup_keep_editing() {
    let mut f = HighlightFixture::new();
    let source = f.store("Source", &["A"]);
    f.store("Target", &["B"]);
    f.send(ShellMessage::Select(source));
    f.send(ShellMessage::AddEntries);
    assert!(f.shell.is_confirming());

    assert!(matches!(
        f.shell.escape_message(),
        Some(ShellMessage::KeepEditing)
    ));
    assert!(matches!(
        f.shell.default_message(),
        Some(ShellMessage::KeepEditing)
    ));
    f.send(ShellMessage::KeepEditing);

    assert!(!f.shell.is_confirming());
}

#[test]
fn only_a_kind_that_appends_shows_the_add_entries_button() {
    let mut highlight = HighlightFixture::new();
    let stored = highlight.store("Stored", &["A"]);
    highlight.send(ShellMessage::Select(stored));
    let mut keepalive = fixture();
    keepalive.create("Idle");

    assert!(texts(highlight.shell.view()).contains(&strings::PROFILES_ADD_ENTRIES.to_owned()));
    assert!(!texts(keepalive.shell.view()).contains(&strings::PROFILES_ADD_ENTRIES.to_owned()));
}
