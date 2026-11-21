use std::fs;
use std::path::Path;
use std::sync::Arc;

use transitus_core::model::ScriptIdentity;
use transitus_script::host::{EngineRegistry, ScriptIdentities};

use super::script_secrets::{add, allowed_of, form_of, go, on_secrets, read, script, select_and};
use super::*;
use crate::dialogs::vault_manager::allowed_scripts::{
    self as allowed, AllowedScripts, Browse, ScriptOffers,
};
use crate::dialogs::vault_manager::script_secrets as secrets;
use crate::import_export::picker::PickKind;
use crate::import_export::picker::test_support::RecordingPicker;
use crate::widgets::annotated::probe::collect;
use crate::widgets::ui::Part;

/// A script library, a built-in folder and a folder of neither, with one script in each.
struct Folders {
    dir: TempDir,
    offers: ScriptOffers,
}

impl Folders {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        for (folder, file) in [
            ("library/network", "library/job.lua"),
            ("library/network", "library/network/sync.py"),
            ("builtin/sysadmin", "builtin/sysadmin/disk.lua"),
            ("elsewhere", "elsewhere/x.py"),
        ] {
            fs::create_dir_all(dir.path().join(folder)).expect("folder");
            fs::write(dir.path().join(file), "print('x')\n").expect("script");
        }
        let names: Arc<[String]> = Arc::from(vec![
            "job.lua".to_owned(),
            "network/sync.py".to_owned(),
            "builtin:sysadmin/disk.lua".to_owned(),
        ]);
        let identities = ScriptIdentities::new(dir.path().join("library"))
            .with_builtin_root(dir.path().join("builtin"));
        let offers = ScriptOffers::new(Some(names), Some(identities));
        Self { dir, offers }
    }

    fn path(&self, relative: &str) -> String {
        self.dir.path().join(relative).display().to_string()
    }

    /// The identity of a file outside the library, as the host derives it.
    fn file_identity(&self, relative: &str) -> String {
        let canonical = fs::canonicalize(self.path(relative)).expect("canonical");
        ScriptIdentity::file(&canonical).expect("file").to_string()
    }

    fn browse() -> Browse {
        Browse::with_picker(Arc::new(RecordingPicker::default()))
    }

    /// An editor over `list`, after `messages`.
    fn edited(&self, list: &[&str], messages: Vec<allowed::Message>) -> AllowedScripts {
        let mut editor = AllowedScripts::new(list.iter().map(|text| script(text)).collect());
        for message in messages {
            let _ = editor.update(message, &self.offers, &Self::browse());
        }
        editor
    }
}

fn listed(editor: &AllowedScripts) -> Vec<String> {
    editor.list().iter().map(ToString::to_string).collect()
}

fn path_message(path: String) -> allowed::Message {
    allowed::Message::Path(path)
}

#[derive(Clone)]
enum Msg {
    Edit(allowed::Message),
    Save,
}

fn debug(messages: &[Msg]) -> Vec<String> {
    messages
        .iter()
        .map(|message| match message {
            Msg::Edit(inner) => format!("Edit({inner:?})"),
            Msg::Save => "Save".to_owned(),
        })
        .collect()
}

fn view<'a>(
    editor: &'a AllowedScripts,
    offers: &'a ScriptOffers,
    heading: &'static str,
) -> Element<'a, Msg> {
    editor.view(
        offers,
        heading,
        strings::ALLOWED_SCRIPTS_NONE,
        Msg::Edit,
        &Msg::Save,
    )
}

fn shown(editor: &AllowedScripts, offers: &ScriptOffers) -> Vec<String> {
    let mut texts = Texts::default();
    Probe::new(view(editor, offers, strings::ALLOWED_SCRIPTS_HEADING)).operate(&mut texts);
    texts.0
}

/// The ids of the focusable widgets of the editor.
fn focusable(editor: &AllowedScripts, offers: &ScriptOffers) -> Vec<String> {
    Ui::new(view(editor, offers, "x"))
        .focusables()
        .into_iter()
        .filter_map(|(id, _)| id)
        .collect()
}

#[test]
fn picking_from_the_library_adds_the_listed_name_and_hides_it_from_the_picker() {
    let folders = Folders::new();

    let editor = folders.edited(&[], vec![allowed::Message::Pick("job.lua".to_owned())]);

    assert_eq!(listed(&editor), ["job.lua"]);
    assert_eq!(
        folders.offers.options(editor.list(), ""),
        ["network/sync.py", "builtin:sysadmin/disk.lua"]
    );
    assert_eq!(
        folders.offers.options(editor.list(), "  SYNC "),
        ["network/sync.py"],
        "narrowed ignoring case"
    );
}

#[test]
fn a_builtin_script_is_picked_as_builtin_and_shown_with_its_tag() {
    let folders = Folders::new();

    let editor = folders.edited(
        &[],
        vec![allowed::Message::Pick(
            "builtin:sysadmin/disk.lua".to_owned(),
        )],
    );

    assert_eq!(listed(&editor), ["builtin:sysadmin/disk.lua"]);
    let shown = shown(&editor, &folders.offers);
    assert!(shown.contains(&"sysadmin/disk.lua".to_owned()), "{shown:?}");
    assert!(shown.contains(&strings::ALLOWED_SCRIPTS_BUILTIN_TAG.to_owned()));
    assert!(
        !shown.contains(&strings::ALLOWED_SCRIPTS_NOT_FOUND.to_owned()),
        "the built-in script is listed by the host"
    );
}

#[test]
fn a_typed_path_becomes_the_identity_the_host_derives() {
    let folders = Folders::new();

    let editor = folders.edited(
        &[],
        vec![
            path_message(folders.path("library/network/sync.py")),
            allowed::Message::Add,
            path_message(folders.path("builtin/sysadmin/disk.lua")),
            allowed::Message::Add,
            path_message(folders.path("elsewhere/x.py")),
            allowed::Message::Add,
        ],
    );

    assert_eq!(
        listed(&editor),
        [
            "network/sync.py".to_owned(),
            "builtin:sysadmin/disk.lua".to_owned(),
            folders.file_identity("elsewhere/x.py"),
        ],
        "inside the library, inside the built-in folder, anywhere else"
    );
    let mut ui = Ui::new(view(&editor, &folders.offers, "x"));
    ui.focus(allowed::PATH_ID);
    assert_eq!(
        debug(&ui.tap(Named::Enter)),
        ["Save"],
        "the path field was emptied by the adds"
    );
}

#[test]
fn a_missing_file_and_a_duplicate_show_their_notes_and_add_nothing() {
    let folders = Folders::new();

    let missing = folders.edited(
        &[],
        vec![
            path_message(folders.path("library/gone.lua")),
            allowed::Message::Add,
        ],
    );
    assert!(missing.list().is_empty());
    assert!(
        shown(&missing, &folders.offers)
            .contains(&strings::ALLOWED_SCRIPTS_MISSING_FILE.to_owned())
    );

    let twice = folders.edited(
        &["job.lua"],
        vec![
            path_message(folders.path("library/job.lua")),
            allowed::Message::Add,
        ],
    );
    assert_eq!(listed(&twice), ["job.lua"]);
    assert!(
        shown(&twice, &folders.offers).contains(&strings::ALLOWED_SCRIPTS_DUPLICATE.to_owned())
    );

    let again = folders.edited(
        &["job.lua"],
        vec![allowed::Message::Pick("job.lua".to_owned())],
    );
    assert_eq!(listed(&again), ["job.lua"]);
}

#[test]
fn a_listed_script_the_host_no_longer_finds_is_marked_not_found() {
    let folders = Folders::new();
    let gone = format!("file:{}", folders.path("elsewhere/gone.py"));
    let present = folders.file_identity("elsewhere/x.py");

    let editor = folders.edited(&["job.lua", "renamed.lua", &gone, &present], vec![]);

    let marked = shown(&editor, &folders.offers)
        .iter()
        .filter(|text| text.as_str() == strings::ALLOWED_SCRIPTS_NOT_FOUND)
        .count();
    assert_eq!(marked, 2, "the renamed library script and the missing file");
}

#[test]
fn without_a_script_library_the_picker_is_replaced_by_a_hint() {
    let folders = Folders::new();
    let offers = ScriptOffers::new(None, None);
    let editor = folders.edited(&["job.lua"], vec![]);

    let shown = shown(&editor, &offers);
    assert!(shown.contains(&strings::ALLOWED_SCRIPTS_NO_LIBRARY.to_owned()));
    assert!(
        !shown.contains(&strings::ALLOWED_SCRIPTS_NOT_FOUND.to_owned()),
        "an unlistable library does not mark every entry"
    );
    assert!(!focusable(&editor, &offers).contains(&Ui::<Msg>::named(allowed::QUERY_ID)));

    let mut with_path = folders.edited(&[], vec![]);
    let _ = with_path.update(
        path_message(folders.path("elsewhere/x.py")),
        &offers,
        &Folders::browse(),
    );
    let _ = with_path.update(allowed::Message::Add, &offers, &Folders::browse());
    assert!(
        with_path.list()[0].is_file(),
        "a path still becomes a file identity"
    );
}

#[test]
fn the_limit_disables_add_and_refuses_more_with_the_reason() {
    let folders = Folders::new();
    let many: Vec<String> = (0..transitus_vault::MAX_ALLOWED_SCRIPTS)
        .map(|index| format!("s{index}.lua"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let mut editor = folders.edited(&many, vec![path_message(folders.path("elsewhere/x.py"))]);

    assert!(!focusable(&editor, &folders.offers).contains(&Ui::<Msg>::named(allowed::ADD_ID)));
    assert!(shown(&editor, &folders.offers).contains(&strings::allowed_scripts_limit()));

    let _ = editor.update(allowed::Message::Add, &folders.offers, &Folders::browse());
    let _ = editor.update(
        allowed::Message::Pick("job.lua".to_owned()),
        &folders.offers,
        &Folders::browse(),
    );
    assert_eq!(editor.list().len(), transitus_vault::MAX_ALLOWED_SCRIPTS);
}

#[test]
fn add_is_available_only_with_a_path_typed() {
    let folders = Folders::new();
    let none = folders.edited(&[], vec![]);
    let typed = folders.edited(&[], vec![path_message(folders.path("elsewhere/x.py"))]);

    let add = Ui::<Msg>::named(allowed::ADD_ID);
    assert!(!focusable(&none, &folders.offers).contains(&add));
    assert!(focusable(&typed, &folders.offers).contains(&add));
}

#[test]
fn enter_in_the_picker_or_path_field_adds_and_with_nothing_typed_saves() {
    let folders = Folders::new();
    let tap = |editor: &AllowedScripts, field: &'static str| {
        let mut ui = Ui::new(view(editor, &folders.offers, "x"));
        ui.focus(field);
        debug(&ui.tap(Named::Enter))
    };

    let typed = folders.edited(&[], vec![allowed::Message::Query("sync".to_owned())]);
    assert_eq!(tap(&typed, allowed::QUERY_ID), ["Edit(SubmitQuery)"]);
    let empty = folders.edited(&[], vec![]);
    assert_eq!(tap(&empty, allowed::QUERY_ID), ["Save"]);

    let path = folders.edited(&[], vec![path_message(folders.path("elsewhere/x.py"))]);
    assert_eq!(tap(&path, allowed::PATH_ID), ["Edit(Add)"]);
    assert_eq!(tap(&empty, allowed::PATH_ID), ["Save"]);

    let submitted = folders.edited(
        &[],
        vec![
            allowed::Message::Query("sync".to_owned()),
            allowed::Message::SubmitQuery,
        ],
    );
    assert_eq!(listed(&submitted), ["network/sync.py"], "the first match");
}

#[test]
fn browse_asks_for_a_script_file_and_the_chosen_file_is_added() {
    let folders = Folders::new();
    let picker = RecordingPicker::default();
    let mut editor = AllowedScripts::new(Vec::new());
    let browse = Browse::with_picker(Arc::new(picker.clone()));

    let _ = editor.update(allowed::Message::Browse, &folders.offers, &browse);

    let requests = picker.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].kind, PickKind::OpenFile);
    assert_eq!(requests[0].title, strings::ALLOWED_SCRIPTS_BROWSE_TITLE);
    let mut known = EngineRegistry::builtin().extensions();
    known.push("py");
    known.sort_unstable();
    let mut offered = requests[0].filters[0].extensions.to_vec();
    offered.sort_unstable();
    assert_eq!(offered, known, "every extension the host runs");

    let chosen = Path::new(&folders.path("library/job.lua")).to_owned();
    let _ = editor.update(
        allowed::Message::Browsed(Some(chosen)),
        &folders.offers,
        &browse,
    );
    assert_eq!(listed(&editor), ["job.lua"]);
    let _ = editor.update(allowed::Message::Browsed(None), &folders.offers, &browse);
    assert_eq!(
        listed(&editor),
        ["job.lua"],
        "a cancelled dialog changes nothing"
    );
}

#[test]
fn removing_an_entry_drops_it_and_save_persists_the_list() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(
        &mut manager,
        &vault,
        "netbox",
        "tok-1",
        &["job.lua", "other.lua"],
    );

    select_and(&mut manager, &vault, "netbox", secrets::Message::Edit);
    assert_eq!(form_of(&manager).allowed.list().len(), 2);
    go(
        &mut manager,
        &vault,
        vec![secrets::Message::Allowed(allowed::Message::Remove(0))],
    );
    assert_eq!(form_of(&manager).allowed.list().len(), 1);
    assert_eq!(
        allowed_of(&vault, "netbox"),
        ["job.lua", "other.lua"],
        "nothing is written before Save"
    );
    send(&mut manager, &vault, Message::Save);

    assert_eq!(allowed_of(&vault, "netbox"), ["other.lua"]);
    assert_eq!(read(&vault, "netbox", "job.lua"), None);
    assert_eq!(
        read(&vault, "netbox", "other.lua").as_deref(),
        Some("tok-1")
    );
}

#[test]
fn the_heading_says_who_can_read_the_new_value_once_one_is_typed_for_an_existing_secret() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "netbox", "tok-1", &["job.lua"]);
    let heading = |manager: &VaultManager| {
        collect::<Part, _>(manager.view().expect("dialog"))
            .into_iter()
            .find_map(|part| match part {
                Part::SectionTitle(title) => Some(title),
                _ => None,
            })
    };

    go(
        &mut manager,
        &vault,
        vec![
            secrets::Message::New,
            secrets::Message::Value("typed".to_owned()),
        ],
    );
    assert_eq!(
        heading(&manager).as_deref(),
        Some(strings::ALLOWED_SCRIPTS_HEADING),
        "a new secret has no earlier readers"
    );
    send_all(&mut manager, &vault, vec![Message::Back, Message::Discard]);

    select_and(&mut manager, &vault, "netbox", secrets::Message::Edit);
    assert_eq!(
        heading(&manager).as_deref(),
        Some(strings::ALLOWED_SCRIPTS_HEADING),
        "nothing typed: the value stays as it was"
    );
    go(
        &mut manager,
        &vault,
        vec![secrets::Message::Value("new".to_owned())],
    );
    assert_eq!(
        heading(&manager).as_deref(),
        Some(strings::ALLOWED_SCRIPTS_NEW_VALUE_HEADING)
    );
}
