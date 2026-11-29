use std::io;
use std::sync::{Arc, Mutex};

use iced::keyboard::key::Named;

use super::*;
use crate::panels::focus_probe::{Probe, named};

/// The tab stop of the search box, ahead of the Open buttons.
const SEARCH_STOPS: usize = 1;

/// Records the folders it is asked to open, or fails every time.
#[derive(Clone, Default)]
struct FolderLog {
    opened: Arc<Mutex<Vec<PathBuf>>>,
    fail: bool,
}

impl FolderLog {
    fn opened(&self) -> Vec<PathBuf> {
        self.opened.lock().expect("lock").clone()
    }
}

impl Opener for FolderLog {
    fn open_url(&mut self, _: &str) -> io::Result<()> {
        Ok(())
    }

    fn open_folder(&mut self, dir: &Path) -> io::Result<()> {
        if self.fail {
            return Err(io::Error::other("no file manager"));
        }
        self.opened.lock().expect("lock").push(dir.to_path_buf());
        Ok(())
    }
}

/// Portable paths below a temp dir.
fn portable_paths() -> (AppPaths, crate::test_support::PortableDir) {
    let dir = crate::test_support::PortableDir::new();
    (dir.paths(), dir)
}

fn create_all(paths: &AppPaths) {
    for kind in FolderKind::ALL {
        std::fs::create_dir_all(kind.path(paths, &resolve_defaults())).expect("folder");
    }
}

fn model_for(paths: &AppPaths, log: &FolderLog) -> (SettingsModel, tempfile::TempDir) {
    let (model, dir) = model_with(LockedFields::default());
    let mut model = model.with_opener(log.clone());
    model.set_paths(paths.clone());
    model.selected = SettingsSection::FileSystem;
    (model, dir)
}

#[test]
fn the_section_lists_every_app_paths_folder() {
    let (paths, _exe) = portable_paths();
    let (model, _dir) = model_for(&paths, &FolderLog::default());

    let listed: Vec<_> = model.folders().into_iter().map(|f| f.path).collect();

    assert_eq!(
        listed,
        [
            paths.app_dir().to_path_buf(),
            paths.config_dir().to_path_buf(),
            paths.data_dir().to_path_buf(),
            paths.log_dir().to_path_buf(),
            paths.backup_dir().to_path_buf(),
            paths.vault_dir(),
            paths.scripts_dir(),
            paths.session_log_dir(),
            paths.themes_dir(),
        ]
    );
    let (bare, _dir) = model_with(LockedFields::default());
    assert!(
        bare.folders().is_empty(),
        "nothing before the app sets paths"
    );
}

#[test]
fn the_page_shows_only_the_intro_and_the_folders() {
    let (paths, _exe) = portable_paths();
    create_all(&paths);
    let (model, _dir) = model_for(&paths, &FolderLog::default());
    let themes = ThemeCatalog::builtin();

    let shown = view_texts(model.view(&themes));
    let list = view_texts(model.section_list()).len();

    let mut expected = vec![
        strings::SECTION_FILE_SYSTEM.to_owned(),
        strings::FILE_SYSTEM_INTRO.to_owned(),
        strings::FILE_SYSTEM_PORTABLE.to_owned(),
    ];
    for folder in model.folders() {
        expected.push(strings::BUTTON_OPEN_FOLDER.to_owned());
        expected.push(folder.kind.label().to_owned());
        expected.push(folder.path.display().to_string());
    }
    assert_eq!(shown[list..], expected[..]);
}

#[test]
fn each_folder_row_starts_with_its_open_button() {
    let (paths, _exe) = portable_paths();
    create_all(&paths);
    let (model, _dir) = model_for(&paths, &FolderLog::default());
    let themes = ThemeCatalog::builtin();

    let shown = view_texts(model.view(&themes));
    let rows = &shown[shown.len() - 3 * FolderKind::ALL.len()..];

    for (folder, row) in model.folders().iter().zip(rows.chunks(3)) {
        assert_eq!(
            row,
            [
                strings::BUTTON_OPEN_FOLDER,
                folder.kind.label(),
                &folder.path.display().to_string()
            ]
        );
    }
}

#[test]
fn the_scripts_folder_is_the_configured_script_library() {
    let (paths, exe) = portable_paths();
    let log = FolderLog::default();
    let (mut model, _dir) = model_for(&paths, &log);
    let scripts = |model: &SettingsModel| {
        model
            .folders()
            .into_iter()
            .find(|f| f.kind == FolderKind::Scripts)
            .expect("scripts folder")
    };
    assert_eq!(
        scripts(&model).path,
        paths.scripts_dir(),
        "unset: unchanged"
    );

    let library = exe.path().join("elsewhere");
    std::fs::create_dir_all(&library).expect("folder");
    model.update(Message::ScriptLibraryPicked(Some(library.clone())));

    let row = scripts(&model);
    assert_eq!(row.path, library);
    assert!(row.exists);
    model.update(Message::OpenFolder(FolderKind::Scripts));
    assert_eq!(log.opened(), [library], "Open shows the configured folder");

    model.update(Message::ScriptLibraryPicked(None));
    model.update(Message::ScriptLibraryEdited(String::new()));
    model.update(Message::ScriptLibrarySubmitted);
    assert_eq!(scripts(&model).path, paths.scripts_dir());
}

#[test]
fn each_open_button_opens_its_own_folder() {
    let (paths, _exe) = portable_paths();
    create_all(&paths);
    let log = FolderLog::default();
    let (mut model, _dir) = model_for(&paths, &log);
    let list = model.sections().len();
    let themes = ThemeCatalog::builtin();

    let sent = Probe::new(model.view(&themes))
        .activate_each(Named::Space)
        .split_off(list + SEARCH_STOPS);

    assert_eq!(sent.len(), FolderKind::ALL.len(), "one button per folder");
    for (kind, messages) in FolderKind::ALL.into_iter().zip(sent) {
        assert!(
            matches!(messages[..], [Message::OpenFolder(k)] if k == kind),
            "{kind:?}: {messages:?}"
        );
        model.update(Message::OpenFolder(kind));
    }
    let expected: Vec<_> = FolderKind::ALL
        .iter()
        .map(|k| k.path(&paths, &resolve_defaults()))
        .collect();
    assert_eq!(log.opened(), expected);
    assert!(model.open_error.is_none());
}

#[test]
fn a_missing_folder_has_no_usable_button_and_nothing_creates_it() {
    let (paths, _exe) = portable_paths();
    let log = FolderLog::default();
    let (model, _dir) = model_for(&paths, &log);
    let list = model.sections().len();
    let themes = ThemeCatalog::builtin();

    let existing: Vec<_> = model
        .folders()
        .iter()
        .filter(|f| f.exists)
        .map(|f| f.kind)
        .collect();
    let sent = Probe::new(model.view(&themes))
        .activate_each(Named::Space)
        .split_off(list + SEARCH_STOPS);

    // The program's own folder is the only one that exists.
    assert_eq!(existing, [FolderKind::Application]);
    assert_eq!(
        sent.len(),
        1,
        "only the existing folder has a usable button"
    );
    assert!(matches!(
        sent[0][..],
        [Message::OpenFolder(FolderKind::Application)]
    ));
    assert!(log.opened().is_empty());
    assert!(!paths.data_dir().exists(), "viewing creates nothing");
}

#[test]
fn an_open_failure_shows_in_the_error_line_until_the_next_success() {
    let (paths, _exe) = portable_paths();
    create_all(&paths);
    let failing = FolderLog {
        fail: true,
        ..FolderLog::default()
    };
    let (mut model, _dir) = model_for(&paths, &failing);

    model.update(Message::OpenFolder(FolderKind::Data));

    assert_eq!(model.open_error.as_deref(), Some("no file manager"));
    let _ = model.view(&ThemeCatalog::builtin());

    let working = FolderLog::default();
    model.opener = Box::new(working.clone());
    model.update(Message::OpenFolder(FolderKind::Data));
    assert!(model.open_error.is_none());
    assert_eq!(working.opened(), [paths.data_dir().to_path_buf()]);
}

#[test]
fn focus_follows_the_selection_after_up_and_down_in_the_section_list() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let themes = ThemeCatalog::builtin();
    assert_eq!(model.selected, SettingsSection::Appearance);

    let focused_after = |model: &SettingsModel| {
        let mut probe = Probe::new(model.view(&themes));
        let ran = probe.apply(model.focus_selected_section::<Message>());
        assert_eq!(ran, 1);
        probe.focused()
    };

    model.update(Message::SectionStepped(ArrowKey::Down));
    assert_eq!(model.selected, SettingsSection::Automation);
    assert_eq!(
        focused_after(&model),
        Some(named(SettingsSection::Automation.id()))
    );

    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(
        focused_after(&model),
        Some(named(SettingsSection::Appearance.id()))
    );
}
