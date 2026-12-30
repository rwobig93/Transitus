use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, ProtocolConfig, ProtocolProfileId, Session, SshProtocolProfile,
};
use transitus_core::profiles::DefaultFor;
use transitus_core::profiles::protocol::ProtocolDefaultsStore;
use transitus_core::storage::TypedStore;
use transitus_import::{ConflictResolution, ItemKind, ItemRef, ItemStatus};
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use super::super::import_wizard::{
    self, Choice, Effect, Field, ImportWizard, Locations, Message as Import, Origin, OriginChoice,
    SourceKind,
};
use super::super::picker::PickKind;
use super::super::picker::test_support::RecordingPicker;
use super::super::service::{Categories, Category, ImportExport, ImportFailure, ImportSource};
use super::super::window::{Direction, ImportExportWindow, Message};
use super::{Data, PASSPHRASE, passphrase};
use crate::dialogs::keys::harness::Ui;
use crate::session_lock::{STORE_BACKUPS, VaultState};
use crate::strings;
use crate::sync::Slot;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../transitus-import/tests/fixtures"
);

pub(super) fn fixture(path: &str) -> PathBuf {
    Path::new(FIXTURES).join(path)
}

/// A wizard over a data folder, with the effects' work run in place.
pub(super) struct Wizard {
    pub(super) wizard: ImportWizard,
    service: ImportExport,
    /// The data folder's sessions.
    sessions: TypedStore<Session>,
}

impl Wizard {
    /// A wizard over a new, empty data folder in `dir` with an optional vault.
    fn empty(dir: &Path, vault: Option<Arc<Mutex<Vault>>>, state: VaultState) -> Self {
        let data = dir.join("target-data");
        let mut service = ImportExport::default();
        service.set_data_dir(&data);
        service.set_vault(vault);
        Self::over(service, &data, state)
    }

    pub(super) fn over(service: ImportExport, data: &Path, state: VaultState) -> Self {
        Self {
            wizard: ImportWizard::new(state, Locations::default()),
            service,
            sessions: TypedStore::open(data, STORE_BACKUPS).expect("sessions"),
        }
    }

    /// Sends `message` and carries out the work its effects ask for, until an effect needs
    /// someone else (a dialog, a focus move, the vault) or none comes.
    pub(super) fn send(&mut self, message: Import) -> Option<Effect> {
        let effect = self.wizard.update(message);
        self.drive(effect)
    }

    fn drive(&mut self, mut effect: Option<Effect>) -> Option<Effect> {
        loop {
            let answer = match effect {
                Some(Effect::Read(generation, source)) => {
                    Import::Prepared(generation, handoff(read(&self.service, source)))
                }
                Some(Effect::Prepare(generation, loaded)) => {
                    Import::Prepared(generation, handoff(self.service.prepare(loaded)))
                }
                Some(Effect::Apply(job)) => Import::Applied(
                    self.service
                        .apply(job)
                        .map(Box::new)
                        .map_err(|e| e.to_string()),
                ),
                other => return other,
            };
            effect = self.wizard.update(answer);
        }
    }

    pub(super) fn choose(&mut self, kind: SourceKind, origin: Origin, path: &Path) {
        self.send(Import::Kind(kind));
        self.send(Import::Origin(OriginChoice { kind, origin }));
        self.send(Import::Path(path.display().to_string()));
    }

    pub(super) fn statuses(&self) -> Vec<ItemStatus> {
        self.wizard
            .preview_items()
            .expect("the preview shows")
            .iter()
            .map(|item| item.status)
            .collect()
    }

    fn items(&self, status: ItemStatus) -> Vec<ItemRef> {
        self.wizard
            .preview_items()
            .expect("the preview shows")
            .iter()
            .filter(|item| item.status == status)
            .map(|item| item.item)
            .collect()
    }

    fn session_names(&self) -> Vec<String> {
        session_names(&self.sessions)
    }
}

fn session_names(sessions: &TypedStore<Session>) -> Vec<String> {
    let mut names: Vec<String> = all_sessions(sessions)
        .into_iter()
        .map(|session| session.name)
        .collect();
    names.sort();
    names
}

fn all_sessions(sessions: &TypedStore<Session>) -> Vec<Session> {
    sessions
        .list()
        .expect("list")
        .into_iter()
        .map(|id| sessions.load(id).expect("load").into_value())
        .collect()
}

fn read(
    service: &ImportExport,
    source: ImportSource,
) -> Result<super::super::service::Prepared, ImportFailure> {
    service
        .read(source)
        .and_then(|loaded| service.prepare(loaded))
}

fn handoff<T>(result: Result<T, ImportFailure>) -> Result<Slot<T>, String> {
    result.map(Slot::new).map_err(|error| error.to_string())
}

/// A vault in `dir`, created unlocked, and the key that unlocks it again.
fn vault(dir: &Path) -> (Arc<Mutex<Vault>>, MasterPasswordKek) {
    let kek = MasterPasswordKek::for_tests(Secret::new("other".to_owned())).expect("kek");
    let vault = Vault::create(&dir.join("target-vault"), &kek).expect("vault");
    (Arc::new(Mutex::new(vault)), kek)
}

/// A wizard over an empty data folder with an unlocked vault, so the key file references
/// importers make go in as credentials.
pub(super) fn unlocked(dir: &Path) -> Wizard {
    Wizard::empty(dir, Some(vault(dir).0), VaultState::Unlocked)
}

/// Writes an export of everything in `data`, credentials included when `credentials`.
pub(super) fn export_file(data: &Data, credentials: bool) -> PathBuf {
    let mut categories = Categories::default();
    categories.set(Category::Credentials, credentials);
    data.export(categories, credentials).1
}

/// Gives every session in `data` other notes, so importing its export finds conflicts.
fn change_sessions(data_dir: &Path) {
    let sessions = TypedStore::<Session>::open(data_dir, STORE_BACKUPS).expect("store");
    for session in all_sessions(&sessions) {
        sessions
            .save(&Session {
                notes: "changed here".into(),
                ..session
            })
            .expect("save");
    }
}

pub(super) fn import_native(wizard: &mut Wizard, path: &Path) {
    wizard.choose(SourceKind::Transitus, Origin::File, path);
    wizard.send(Import::Passphrase(PASSPHRASE.to_owned()));
    wizard.send(Import::Preview);
    assert_eq!(wizard.wizard.error(), None);
}

#[test]
fn each_third_party_source_imports_its_fixtures_into_an_empty_data_folder() {
    let profile = fixture("remmina/lab-edge_ssh_bastion_bastion.example.test.remmina");
    let cases: [(SourceKind, Origin, PathBuf, bool); 7] = [
        (
            SourceKind::SecureCrt,
            Origin::Folder,
            fixture("securecrt"),
            false,
        ),
        (
            SourceKind::SecureCrt,
            Origin::File,
            fixture("securecrt-xml/export.xml"),
            false,
        ),
        (
            SourceKind::Putty,
            Origin::File,
            fixture("putty/sessions.reg"),
            true,
        ),
        (
            SourceKind::Remmina,
            Origin::Folder,
            fixture("remmina"),
            true,
        ),
        (SourceKind::Remmina, Origin::File, profile, true),
        (
            SourceKind::SshConfig,
            Origin::File,
            fixture("ssh_config/config"),
            true,
        ),
        (
            SourceKind::SshConfig,
            Origin::File,
            fixture("ssh_config/include/config"),
            true,
        ),
    ];
    for (kind, origin, path, stable_ids) in cases {
        let case = format!("{kind:?} {}", path.display());
        let dir = tempfile::tempdir().expect("tempdir");
        let mut wizard = unlocked(dir.path());
        wizard.choose(kind, origin, &path);
        let focus = wizard.send(Import::Preview);
        assert_eq!(wizard.wizard.error(), None, "{case}");
        assert!(matches!(focus, Some(Effect::Focus(_))), "{case}");
        let statuses = wizard.statuses();
        assert!(!statuses.is_empty(), "{case}");
        assert!(
            statuses.iter().all(|status| *status == ItemStatus::New),
            "{case}"
        );
        assert!(wizard.wizard.can_import(), "{case}");
        let sessions = wizard
            .items(ItemStatus::New)
            .into_iter()
            .filter(|item| item.kind == ItemKind::Session)
            .count();
        assert!(sessions > 0, "{case}");

        let ended = wizard.send(Import::Import);
        let report = wizard.wizard.report().expect("done").clone();
        let profiles = crate::import_export::import_wizard::wrote_profiles(&report);
        assert!(
            matches!(ended, Some(Effect::Applied { settings: false, profiles: written }) if written == profiles)
                || (!profiles && matches!(ended, Some(Effect::Focus(_)))),
            "{case}: {ended:?}"
        );
        assert_eq!(report.added.len(), statuses.len(), "{case}");
        assert!(
            report.overwritten.is_empty() && report.renamed.is_empty(),
            "{case}"
        );
        assert_eq!(
            wizard.session_names().len(),
            sessions,
            "{case}: in the store"
        );

        if stable_ids {
            wizard.send(Import::Back);
            wizard.send(Import::Preview);
            assert!(
                wizard
                    .statuses()
                    .iter()
                    .all(|status| *status == ItemStatus::Identical),
                "{case}: importing again finds the same items"
            );
        }
    }
}

#[test]
fn the_preview_lists_unmapped_fields_and_putty_host_keys_without_importing_the_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut wizard = unlocked(dir.path());
    wizard.choose(
        SourceKind::Putty,
        Origin::File,
        &fixture("putty/sessions.reg"),
    );
    wizard.send(Import::Preview);
    assert_eq!(wizard.wizard.host_keys(), 3, "the keys are listed");
    assert!(wizard.wizard.unmapped() > 0);
    let items = wizard.statuses().len();
    wizard.send(Import::Import);
    let report = wizard.wizard.report().expect("done");
    assert_eq!(report.added.len(), items, "host keys are no items");
}

#[test]
fn a_transitus_export_imports_and_a_changed_session_is_a_conflict_that_needs_a_choice() {
    let data = Data::new();
    let file = export_file(&data, false);

    let dir = tempfile::tempdir().expect("tempdir");
    let mut fresh = Wizard::empty(dir.path(), None, VaultState::Missing);
    import_native(&mut fresh, &file);
    assert!(fresh.statuses().iter().all(|s| *s == ItemStatus::New));
    fresh.send(Import::Import);
    assert_eq!(fresh.session_names(), ["jump", "web"]);

    // Back into the data it came from, after "web" changed there.
    let data_dir = data.dir.path().join("data");
    let sessions = TypedStore::<Session>::open(&data_dir, STORE_BACKUPS).expect("store");
    let web = all_sessions(&sessions)
        .into_iter()
        .find(|session| session.name == "web")
        .expect("web");
    sessions
        .save(&Session {
            description: "changed here".into(),
            ..web.clone()
        })
        .expect("save");
    let mut wizard = Wizard::over(data.service.clone(), &data_dir, VaultState::Unlocked);
    import_native(&mut wizard, &file);
    let conflicts = wizard.items(ItemStatus::Conflict);
    assert_eq!(
        conflicts,
        [ItemRef {
            kind: ItemKind::Session,
            id: web.id.0
        }]
    );
    assert!(!wizard.wizard.can_import(), "the conflict needs a choice");
    assert!(
        wizard.send(Import::Import).is_none(),
        "Import does nothing yet"
    );
    assert!(wizard.wizard.report().is_none());

    wizard.send(Import::Resolve(
        conflicts[0],
        Choice(ConflictResolution::Rename),
    ));
    assert!(wizard.wizard.can_import());
    wizard.send(Import::Import);
    let report = wizard.wizard.report().expect("done");
    assert_eq!(report.renamed.len(), 1);
    assert!(report.added.is_empty() && report.overwritten.is_empty());
    assert_eq!(wizard.session_names(), ["jump", "web", "web (imported)"]);
}

#[test]
fn apply_to_all_resolves_every_conflict_it_can_and_credentials_cannot_be_renamed() {
    let data = Data::new();
    let file = export_file(&data, true);
    let data_dir = data.dir.path().join("data");
    change_sessions(&data_dir);
    let sessions = TypedStore::<Session>::open(&data_dir, STORE_BACKUPS).expect("store");
    let credential: CredentialRef = all_sessions(&sessions)
        .into_iter()
        .find_map(|session| match session.protocol {
            ProtocolConfig::Ssh(ssh) => ssh.credential.and_then(|choice| choice.id()),
            _ => None,
        })
        .expect("web uses a credential");
    let changed = VaultEntry {
        id: credential,
        kind: EntryKind::Password(Secret::new("changed".to_owned())),
        label: Some("Router login".into()),
        username: None,
        tags: Vec::new(),
        host: None,
        fields: Vec::new(),
    };
    data.vault
        .lock()
        .expect("vault")
        .put_entry(&changed)
        .expect("put");

    let mut wizard = Wizard::over(data.service.clone(), &data_dir, VaultState::Unlocked);
    import_native(&mut wizard, &file);
    let conflicts = wizard.items(ItemStatus::Conflict);
    let credential_item = ItemRef {
        kind: ItemKind::Credential,
        id: credential.0,
    };
    assert_eq!(conflicts.len(), 3, "two sessions and one credential");
    assert!(conflicts.contains(&credential_item));

    wizard.send(Import::ResolveAll(Choice(ConflictResolution::Rename)));
    assert!(
        !wizard.wizard.can_import(),
        "Rename does not apply to the credential"
    );
    wizard.send(Import::Resolve(
        credential_item,
        Choice(ConflictResolution::Rename),
    ));
    assert!(!wizard.wizard.can_import(), "and cannot be chosen for it");
    wizard.send(Import::Resolve(
        credential_item,
        Choice(ConflictResolution::Overwrite),
    ));
    assert!(wizard.wizard.can_import());
    wizard.send(Import::Import);
    let report = wizard.wizard.report().expect("done");
    assert_eq!(report.overwritten, [credential_item]);
    assert_eq!(report.renamed.len(), 2);
    let restored = data
        .vault
        .lock()
        .expect("vault")
        .get_entry(credential)
        .expect("entry");
    assert!(matches!(
        &restored.value().kind,
        EntryKind::Password(secret) if secret.expose_secret() == "hunter2"
    ));
}

#[test]
fn credentials_wait_for_a_locked_vault_and_import_after_unlock_or_stay_out() {
    let data = Data::new();
    let file = export_file(&data, true);

    // Without them.
    let dir = tempfile::tempdir().expect("tempdir");
    let (target, _kek) = vault(dir.path());
    target.lock().expect("vault").lock();
    let mut wizard = Wizard::empty(dir.path(), Some(target.clone()), VaultState::Locked);
    import_native(&mut wizard, &file);
    assert_eq!(wizard.wizard.waiting_credentials(), 2);
    assert!(
        wizard.wizard.review().expect("preview").unmapped.is_empty(),
        "waiting credentials are not reported as lost"
    );
    assert!(
        !wizard.wizard.can_import(),
        "the credentials need a decision"
    );
    assert!(matches!(wizard.send(Import::Unlock), Some(Effect::Unlock)));
    wizard.send(Import::WithoutCredentials);
    assert_eq!(wizard.wizard.waiting_credentials(), 0);
    assert!(wizard.wizard.can_import());
    assert_eq!(
        wizard.wizard.review().expect("preview").unmapped,
        [("credential".to_owned(), 2)],
        "the web session and the Ops button"
    );
    wizard.send(Import::Import);
    let report = wizard.wizard.report().expect("done");
    assert_eq!(
        report.unmapped.len(),
        2,
        "the report lists the references that were cleared"
    );
    assert!(
        report
            .added
            .iter()
            .all(|item| item.kind != ItemKind::Credential)
    );
    assert_eq!(wizard.session_names(), ["jump", "web"]);
    assert!(
        all_sessions(&wizard.sessions)
            .iter()
            .all(|session| session.protocol.credential().is_none()),
        "no session points at a credential the vault lacks"
    );

    // After unlocking.
    let dir = tempfile::tempdir().expect("tempdir");
    let (target, kek) = vault(dir.path());
    target.lock().expect("vault").lock();
    let mut wizard = Wizard::empty(dir.path(), Some(target.clone()), VaultState::Locked);
    import_native(&mut wizard, &file);
    assert_eq!(wizard.wizard.waiting_credentials(), 2);
    target.lock().expect("vault").unlock(&kek).expect("unlock");
    let effect = wizard.wizard.set_vault(VaultState::Unlocked);
    assert!(matches!(effect, Some(Effect::Prepare(..))), "checked again");
    wizard.drive(effect);
    assert_eq!(wizard.wizard.waiting_credentials(), 0);
    let new_credentials = |wizard: &Wizard| {
        wizard
            .items(ItemStatus::New)
            .iter()
            .filter(|item| item.kind == ItemKind::Credential)
            .count()
    };
    assert_eq!(new_credentials(&wizard), 2);
    assert!(wizard.wizard.review().expect("preview").unmapped.is_empty());
    wizard.send(Import::Import);
    assert!(
        all_sessions(&wizard.sessions)
            .iter()
            .any(|session| session.protocol.credential().is_some()),
        "the references stay when the credentials are written"
    );
    let report = wizard.wizard.report().expect("done");
    assert_eq!(
        report
            .added
            .iter()
            .filter(|item| item.kind == ItemKind::Credential)
            .count(),
        2
    );
    assert_eq!(
        target
            .lock()
            .expect("vault")
            .list_entries()
            .expect("list")
            .len(),
        2
    );
}

#[test]
fn the_source_step_checks_its_fields_and_asks_for_the_right_dialog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config");
    let locations = Locations {
        ssh_config: Some(config.clone()),
        ..Locations::default()
    };
    let mut wizard = ImportWizard::new(VaultState::Missing, locations);

    wizard.update(Import::Preview);
    assert_eq!(wizard.error(), Some(strings::IMPORT_FILE_EMPTY));
    wizard.update(Import::Path("backup.txexport".into()));
    wizard.update(Import::Preview);
    assert_eq!(wizard.error(), Some(strings::EXPORT_PASSPHRASE_EMPTY));
    assert!(!wizard.is_reading());

    let Some(Effect::Pick(Field::Source, request)) = wizard.update(Import::Browse(Field::Source))
    else {
        panic!("a file dialog");
    };
    assert_eq!(request.kind, PickKind::OpenFile);
    assert_eq!(request.filters[0].extensions, ["txexport"]);
    assert!(wizard.update(Import::Path("ignored".into())).is_none());
    assert_eq!(
        wizard.path(),
        "backup.txexport",
        "no edits while the dialog is open"
    );
    wizard.update(Import::Picked(
        Field::Source,
        Some(dir.path().join("picked.txexport")),
    ));
    assert!(wizard.path().ends_with("picked.txexport"));
    wizard.update(Import::Browse(Field::Source));
    wizard.update(Import::Picked(Field::Source, None));
    assert!(
        wizard.path().ends_with("picked.txexport"),
        "a cancelled dialog changes nothing"
    );

    wizard.update(Import::Kind(SourceKind::SecureCrt));
    assert_eq!(wizard.path(), "", "no SecureCRT folder here");
    let Some(Effect::Pick(_, request)) = wizard.update(Import::Browse(Field::Source)) else {
        panic!("a folder dialog");
    };
    assert_eq!(request.kind, PickKind::Folder);
    wizard.update(Import::Picked(Field::Source, None));
    wizard.update(Import::Path("typed".into()));
    wizard.update(Import::Origin(OriginChoice {
        kind: SourceKind::SecureCrt,
        origin: Origin::Folder,
    }));
    assert_eq!(wizard.path(), "typed", "the same origin keeps the path");
    wizard.update(Import::Origin(OriginChoice {
        kind: SourceKind::SecureCrt,
        origin: Origin::File,
    }));
    assert_eq!(wizard.path(), "", "another origin starts at its default");

    wizard.update(Import::Kind(SourceKind::SshConfig));
    assert_eq!(
        wizard.path(),
        config.display().to_string(),
        "the default is prefilled"
    );

    wizard.update(Import::Kind(SourceKind::Remmina));
    wizard.update(Import::Path(fixture("remmina").display().to_string()));
    wizard.update(Import::Passwords(true));
    wizard.update(Import::Preview);
    assert_eq!(wizard.error(), Some(strings::IMPORT_PREF_EMPTY));
    let Some(Effect::Pick(Field::Pref, request)) = wizard.update(Import::Browse(Field::Pref))
    else {
        panic!("a dialog for remmina.pref");
    };
    assert_eq!(request.filters[0].extensions, ["pref"]);
    wizard.update(Import::Picked(
        Field::Pref,
        Some(fixture("remmina/remmina.pref")),
    ));
    assert!(matches!(
        wizard.update(Import::Preview),
        Some(Effect::Read(..))
    ));
    assert!(wizard.is_reading());
}

#[test]
fn each_import_source_offers_its_own_file_types_and_a_folder_none() {
    let mut wizard = ImportWizard::new(VaultState::Missing, Locations::default());
    let mut browse = |kind: SourceKind, origin: Origin| {
        wizard.update(Import::Kind(kind));
        wizard.update(Import::Origin(OriginChoice { kind, origin }));
        let Some(Effect::Pick(_, request)) = wizard.update(Import::Browse(Field::Source)) else {
            panic!("a dialog for {kind:?}");
        };
        wizard.update(Import::Picked(Field::Source, None));
        request
    };

    let request = browse(SourceKind::SecureCrt, Origin::File);
    assert_eq!(request.kind, PickKind::OpenFile);
    assert_eq!(request.filters.len(), 1);
    assert_eq!(request.filters[0].name, strings::IMPORT_FILTER_SECURECRT);
    assert_eq!(request.filters[0].extensions, ["xml", "ini"]);

    let request = browse(SourceKind::Putty, Origin::File);
    assert_eq!(request.filters[0].name, strings::IMPORT_FILTER_PUTTY);
    assert_eq!(request.filters[0].extensions, ["reg"]);

    let request = browse(SourceKind::Remmina, Origin::File);
    assert_eq!(request.filters[0].name, strings::IMPORT_FILTER_REMMINA);
    assert_eq!(request.filters[0].extensions, ["remmina"]);

    let request = browse(SourceKind::SshConfig, Origin::File);
    assert_eq!(request.kind, PickKind::OpenFile);
    assert!(request.filters.is_empty(), "the file has no extension");

    let request = browse(SourceKind::Remmina, Origin::Folder);
    assert_eq!(request.kind, PickKind::Folder);
}

#[test]
fn remmina_passwords_need_the_vault_and_go_into_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (target, _kek) = vault(dir.path());
    let mut wizard = Wizard::empty(dir.path(), Some(target.clone()), VaultState::Unlocked);
    wizard.choose(SourceKind::Remmina, Origin::Folder, &fixture("remmina"));
    wizard.send(Import::Passwords(true));
    wizard.send(Import::Pref(
        fixture("remmina/remmina.pref").display().to_string(),
    ));
    wizard.send(Import::Preview);
    assert_eq!(wizard.wizard.error(), None);
    let credentials = wizard
        .items(ItemStatus::New)
        .iter()
        .filter(|item| item.kind == ItemKind::Credential)
        .count();
    assert!(credentials > 0, "the saved passwords are credentials");
    wizard.send(Import::Import);
    assert!(wizard.wizard.report().is_some());
    assert_eq!(
        target
            .lock()
            .expect("vault")
            .list_entries()
            .expect("list")
            .len(),
        credentials
    );
}

#[test]
fn a_wrong_passphrase_or_a_missing_folder_stays_on_the_source_with_the_reason() {
    let data = Data::new();
    let file = export_file(&data, false);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut wizard = Wizard::empty(dir.path(), None, VaultState::Missing);
    wizard.choose(SourceKind::Transitus, Origin::File, &file);
    wizard.send(Import::Passphrase("wrong".into()));
    wizard.send(Import::Preview);
    let error = wizard.wizard.error().expect("an error").to_owned();
    assert!(error.starts_with("The source could not be read"), "{error}");
    assert!(wizard.wizard.preview_items().is_none());

    wizard.choose(
        SourceKind::Remmina,
        Origin::Folder,
        &dir.path().join("missing"),
    );
    wizard.send(Import::Preview);
    assert!(wizard.wizard.error().is_some());
    assert!(!wizard.wizard.is_reading());
}

#[test]
fn import_names_a_vault_that_could_not_be_opened() {
    let data = Data::new();
    let file = export_file(&data, true);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut wizard = Wizard::empty(dir.path(), None, VaultState::Unopened);

    import_native(&mut wizard, &file);

    let shown = crate::widgets::test_support::texts::texts(wizard.wizard.view());
    let has = |value: &str| shown.iter().any(|text| text == value);
    assert!(has(strings::IMPORT_CREDENTIALS_UNOPENED), "{shown:?}");
    assert!(!has(strings::IMPORT_CREDENTIALS_NO_VAULT), "{shown:?}");
}

#[test]
fn a_read_answer_nobody_waits_for_is_dropped() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut wizard = Wizard::empty(dir.path(), None, VaultState::Missing);
    wizard.choose(
        SourceKind::SshConfig,
        Origin::File,
        &fixture("ssh_config/config"),
    );
    let Some(Effect::Read(generation, source)) = wizard.wizard.update(Import::Preview) else {
        panic!("a read");
    };
    let prepared = read(&wizard.service, source);
    wizard
        .wizard
        .update(Import::Prepared(generation + 1, handoff(prepared)));
    assert!(
        wizard.wizard.is_reading(),
        "still waiting for its own answer"
    );
}

/// Opens the Import mode over `service`, reads `source` as the mode would and shows it.
pub(super) fn previewed(
    service: &ImportExport,
    path: &Path,
    source: ImportSource,
) -> ImportExportWindow {
    let mut window = ImportExportWindow::with_picker(Arc::new(RecordingPicker::default()));
    *window.service_mut() = service.clone();
    assert!(window.show(Direction::Import).is_some());
    let send = |window: &mut ImportExportWindow, message| {
        let _ = window.update(Message::Import(message), None);
    };
    let kind = match source {
        ImportSource::Native { .. } => SourceKind::Transitus,
        _ => SourceKind::SshConfig,
    };
    send(&mut window, Import::Kind(kind));
    send(&mut window, Import::Path(path.display().to_string()));
    send(&mut window, Import::Passphrase(PASSPHRASE.into()));
    send(&mut window, Import::Preview);
    send(
        &mut window,
        Import::Prepared(1, handoff(read(service, source))),
    );
    window
}

#[test]
fn the_import_mode_opens_and_asks_before_closing_while_it_writes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let picker = RecordingPicker::default();
    let mut window = ImportExportWindow::with_picker(Arc::new(picker.clone()));
    assert!(window.show(Direction::Import).is_some());
    assert_eq!(window.direction(), Some(Direction::Import));
    assert_eq!(
        window.title(),
        strings::import_export_title(Some(Direction::Import))
    );
    let _ = window.update(Message::Import(Import::Browse(Field::Source)), None);
    assert_eq!(picker.requests().len(), 1, "the window's picker shows it");

    let mut service = ImportExport::default();
    service.set_data_dir(&dir.path().join("data"));
    service.set_vault(Some(vault(dir.path()).0));
    let config = fixture("ssh_config/config");
    let mut window = previewed(
        &service,
        &config,
        ImportSource::SshConfig {
            path: config.clone(),
            usernames: false,
        },
    );
    let send = |window: &mut ImportExportWindow, message| {
        window.update(Message::Import(message), None).request
    };
    assert!(window.import_wizard().expect("import").can_import());
    send(&mut window, Import::Import);
    assert!(window.is_busy());

    let _ = window.update(Message::CloseRequested, None);
    assert!(window.is_asking(), "asks first");
    send(&mut window, Import::Applied(Err("disk full".into())));
    assert!(!window.is_asking(), "nothing runs any more");
    assert_eq!(
        window.import_wizard().expect("import").failure(),
        Some("disk full")
    );
    send(&mut window, Import::Close);
    assert!(!window.is_open(), "the Close button closes an idle window");
    assert_eq!(send(&mut window, Import::Passphrase("typed".into())), None);
}

#[test]
fn unlock_in_the_import_mode_asks_the_app_for_the_unlock_dialog() {
    let data = Data::new();
    let file = export_file(&data, true);
    let dir = tempfile::tempdir().expect("tempdir");
    let (target, _kek) = vault(dir.path());
    target.lock().expect("vault").lock();
    let mut service = ImportExport::default();
    service.set_data_dir(&dir.path().join("data"));
    service.set_vault(Some(target.clone()));
    let source = ImportSource::Native {
        path: file.clone(),
        passphrase: passphrase(),
    };
    let mut window = previewed(&service, &file, source);
    let _ = window.set_vault(VaultState::Locked, Some(target));
    assert_eq!(
        window
            .import_wizard()
            .expect("import")
            .waiting_credentials(),
        2
    );
    let update = window.update(Message::Import(Import::Unlock), None);
    assert_eq!(update.request, Some(super::super::Request::UnlockVault));
}

#[test]
fn the_import_mode_draws_a_keyboard_stop_for_every_control() {
    // Besides the mode tabs, the source list, Close and Preview:
    let cases = [
        // path, Browse, passphrase, Show
        (SourceKind::Transitus, 4),
        // origin list, path, Browse, Import user names
        (SourceKind::SecureCrt, 4),
        // origin list, and on Linux path and Browse (the registry has no path), Import user names
        (SourceKind::Putty, if cfg!(windows) { 2 } else { 4 }),
        // origin list, path, Browse, Import saved passwords, Import user names
        (SourceKind::Remmina, 5),
        // path, Browse, Import user names
        (SourceKind::SshConfig, 3),
    ];
    for (kind, extra) in cases {
        let mut window = ImportExportWindow::with_picker(Arc::new(RecordingPicker::default()));
        let _ = window.show(Direction::Import);
        let _ = window.update(Message::Import(Import::Kind(kind)), None);
        let mut ui = Ui::new(window.view().expect("open"));
        let focusables = ui.focusables();
        let first = Some(Ui::<Message>::named(import_wizard::FIRST_ID));
        assert!(
            focusables.iter().any(|(id, _)| *id == first),
            "{kind:?}: {focusables:?}"
        );
        assert_eq!(
            focusables.len(),
            TAB_STOPS + 3 + extra,
            "{kind:?}: {focusables:?}"
        );
    }
}

/// The stops the mode tabs add: one per mode.
const TAB_STOPS: usize = 2;

#[test]
fn the_preview_offers_a_resolution_list_per_conflict_and_apply_to_all() {
    let data = Data::new();
    let file = export_file(&data, false);
    change_sessions(&data.dir.path().join("data"));
    let source = ImportSource::Native {
        path: file.clone(),
        passphrase: passphrase(),
    };
    let mut window = previewed(&data.service, &file, source);
    let mut ui = Ui::new(window.view().expect("open"));
    let focusables = ui.focusables();
    let all = Some(Ui::<Message>::named(import_wizard::ALL_ID));
    assert!(
        focusables.iter().any(|(id, _)| *id == all),
        "{focusables:?}"
    );
    // Apply to all, a list per conflicting session, the Identical header, Back and Close;
    // Import is not offered yet.
    assert_eq!(
        focusables.len(),
        TAB_STOPS + 1 + 2 + 1 + 2,
        "{focusables:?}"
    );
    drop(ui);

    let _ = window.update(
        Message::Import(Import::ResolveAll(Choice(ConflictResolution::Skip))),
        None,
    );
    let mut ui = Ui::new(window.view().expect("open"));
    let import = Some(Ui::<Message>::named(import_wizard::IMPORT_ID));
    let focusables = ui.focusables();
    assert!(
        focusables.iter().any(|(id, _)| *id == import),
        "every conflict has a choice: {focusables:?}"
    );
}

#[test]
fn import_user_names_is_off_by_default_flips_only_while_editable_and_rides_with_the_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut wizard = Wizard::empty(dir.path(), None, VaultState::Unlocked);
    wizard.choose(
        SourceKind::SshConfig,
        Origin::File,
        &fixture("ssh_config/config"),
    );
    assert!(!wizard.wizard.usernames);

    let Some(Effect::Read(_, source)) = wizard.wizard.update(Import::Preview) else {
        panic!("a read");
    };
    assert!(matches!(
        source,
        ImportSource::SshConfig {
            usernames: false,
            ..
        }
    ));
    let _ = wizard.wizard.update(Import::Usernames(true));
    assert!(!wizard.wizard.usernames, "not while the source is read");

    let mut wizard = Wizard::empty(dir.path(), None, VaultState::Unlocked);
    wizard.choose(
        SourceKind::SshConfig,
        Origin::File,
        &fixture("ssh_config/config"),
    );
    let _ = wizard.wizard.update(Import::Usernames(true));
    assert!(wizard.wizard.usernames);
    let Some(Effect::Read(_, source)) = wizard.wizard.update(Import::Preview) else {
        panic!("a read");
    };
    assert!(matches!(
        source,
        ImportSource::SshConfig {
            usernames: true,
            ..
        }
    ));
}

#[test]
fn every_source_but_the_transitus_export_offers_the_user_names_option() {
    for kind in SourceKind::ALL {
        assert_eq!(
            kind.has_usernames(),
            kind != SourceKind::Transitus,
            "{kind:?}"
        );
    }
}

/// The fields of `item` the preview lists as not imported.
fn unmapped_of(prepared: &super::super::service::Prepared, item: &str) -> Vec<String> {
    prepared
        .unmapped()
        .iter()
        .filter(|field| field.item == item)
        .map(|field| field.field.clone())
        .collect()
}

#[test]
fn reading_passes_the_user_names_option_to_each_importer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut service = ImportExport::default();
    service.set_data_dir(&dir.path().join("data"));
    type SourceFor = fn(bool) -> ImportSource;
    let cases: [(&str, &str, SourceFor); 4] = [
        ("bastion", "User", |usernames| ImportSource::SshConfig {
            path: fixture("ssh_config/config"),
            usernames,
        }),
        ("web server", "UserName", |usernames| {
            ImportSource::PuttyRegFile {
                path: fixture("putty/sessions.reg"),
                usernames,
            }
        }),
        ("Datacenter/Core/core-sw-1", "Username", |usernames| {
            ImportSource::SecureCrt {
                path: fixture("securecrt"),
                usernames,
            }
        }),
        ("Lab/Edge/bastion", "username", |usernames| {
            ImportSource::Remmina {
                path: fixture("remmina"),
                secret: None,
                usernames,
            }
        }),
    ];
    for (item, field, source) in cases {
        let off = read(&service, source(false)).expect("reads");
        assert!(
            unmapped_of(&off, item).contains(&field.to_owned()),
            "{item}: {field} is reported without the option"
        );
        let on = read(&service, source(true)).expect("reads");
        assert!(
            !unmapped_of(&on, item).contains(&field.to_owned()),
            "{item}: {field} is imported with the option"
        );
    }
}

fn set_ssh_default(data_dir: &Path, id: Option<ProtocolProfileId>) {
    let mut defaults =
        <ProtocolDefaultsStore as DefaultFor<SshProtocolProfile>>::open_for(data_dir)
            .expect("open defaults");
    DefaultFor::<SshProtocolProfile>::set(&mut defaults, id).expect("set default");
}

fn ssh_default(data_dir: &Path) -> Option<ProtocolProfileId> {
    let defaults = <ProtocolDefaultsStore as DefaultFor<SshProtocolProfile>>::open_for(data_dir)
        .expect("open defaults");
    DefaultFor::<SshProtocolProfile>::get(&defaults)
}

/// The id of the SSH profile named `name` in `data_dir`.
fn ssh_profile_id(data_dir: &Path, name: &str) -> ProtocolProfileId {
    let store = TypedStore::<SshProtocolProfile>::open(data_dir, STORE_BACKUPS).expect("store");
    store
        .list()
        .expect("list")
        .into_iter()
        .map(|id| store.load(id).expect("load").into_value())
        .find(|profile| profile.name == name)
        .expect("profile")
        .id
}

#[test]
fn imported_default_profiles_become_the_defaults_only_when_the_option_is_ticked() {
    let data = Data::new();
    let data_dir = data.dir.path().join("data");
    let prod = ssh_profile_id(&data_dir, "Prod");
    set_ssh_default(&data_dir, Some(prod));
    let file = export_file(&data, false);

    let plain_dir = tempfile::tempdir().expect("tempdir");
    let mut plain = Wizard::empty(plain_dir.path(), None, VaultState::Missing);
    import_native(&mut plain, &file);
    assert!(plain.wizard.offers_defaults());
    plain.send(Import::Import);
    let plain_data = plain_dir.path().join("target-data");
    assert_eq!(ssh_profile_id(&plain_data, "Prod"), prod);
    assert_eq!(ssh_default(&plain_data), None, "off unless ticked");

    let adopting_dir = tempfile::tempdir().expect("tempdir");
    let mut adopting = Wizard::empty(adopting_dir.path(), None, VaultState::Missing);
    import_native(&mut adopting, &file);
    adopting.send(Import::MakeDefaults(true));
    adopting.send(Import::Import);
    assert!(adopting.wizard.report().is_some());
    assert_eq!(
        ssh_default(&adopting_dir.path().join("target-data")),
        Some(prod)
    );
}

#[test]
fn a_file_without_default_profiles_offers_no_option() {
    let data = Data::new();
    let file = export_file(&data, false);
    let source = || ImportSource::Native {
        path: file.clone(),
        passphrase: passphrase(),
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let mut wizard = Wizard::empty(dir.path(), None, VaultState::Missing);
    import_native(&mut wizard, &file);
    assert!(!wizard.wizard.offers_defaults());
    wizard.send(Import::MakeDefaults(true));
    wizard.send(Import::Import);
    assert_eq!(ssh_default(&dir.path().join("target-data")), None);

    let named = Some(Ui::<Message>::named(import_wizard::DEFAULTS_ID));
    let window = previewed(&data.service, &file, source());
    let mut ui = Ui::new(window.view().expect("open"));
    assert!(!ui.focusables().iter().any(|(id, _)| *id == named));
    drop(ui);

    let data_dir = data.dir.path().join("data");
    set_ssh_default(&data_dir, Some(ssh_profile_id(&data_dir, "Prod")));
    let with_default = export_file(&data, false);
    let source = ImportSource::Native {
        path: with_default.clone(),
        passphrase: passphrase(),
    };
    let window = previewed(&data.service, &with_default, source);
    let mut ui = Ui::new(window.view().expect("open"));
    assert!(
        ui.focusables().iter().any(|(id, _)| *id == named),
        "the preview offers the option as a checkbox"
    );
}

fn bundle_with_link() -> transitus_import::ImportBundle {
    use transitus_import::{Entities, ImportBundle, PortableLink};
    use transitus_vault::{ExternalKind, ExternalLink, LinkEntry, SourceId};

    let link = LinkEntry::new(ExternalLink {
        source: SourceId(uuid::Uuid::new_v4()),
        item: uuid::Uuid::new_v4(),
        expects: ExternalKind::Password,
    })
    .with_label("database")
    .expect("label");
    ImportBundle {
        entities: Entities {
            links: vec![PortableLink { entry: link }],
            ..Entities::default()
        },
        credentials: Vec::new(),
        unmapped: Vec::new(),
    }
}

#[test]
fn a_bundle_of_links_waits_for_the_vault_like_credentials() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (target, kek) = vault(dir.path());
    target.lock().expect("vault").lock();
    let mut service = ImportExport::default();
    service.set_data_dir(&dir.path().join("target-data"));
    service.set_vault(Some(target.clone()));

    let waiting = service
        .prepare(super::super::service::Loaded::new(bundle_with_link()))
        .map_err(|error| error.to_string())
        .expect("prepared");
    assert_eq!(waiting.waiting_credentials(), 1, "the link waits");
    assert!(
        waiting
            .items()
            .iter()
            .all(|item| item.item.kind != ItemKind::Credential),
        "nothing is classified without the vault"
    );

    target.lock().expect("vault").unlock(&kek).expect("unlock");
    let checked = service
        .prepare(super::super::service::Loaded::new(bundle_with_link()))
        .map_err(|error| error.to_string())
        .expect("prepared");
    assert_eq!(checked.waiting_credentials(), 0);
    assert_eq!(
        checked
            .items()
            .iter()
            .filter(|item| item.item.kind == ItemKind::Credential)
            .count(),
        1
    );
}
