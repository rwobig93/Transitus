use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use transitus_core::button_bar::{ButtonAction, EscapedString};
use transitus_core::logging::Secret;
use transitus_core::model::{
    BroadcastGroupId, Button, ButtonBar, ButtonBarId, ColorProfile, ColorProfileId, CredentialRef,
    Folder, FolderId, HighlightProfile, HighlightProfileId, KeepaliveProfile, KeepaliveProfileId,
    ProfileProtocol, ProtocolConfig, ProtocolProfileId, Rgb, Session, SessionId, SshAuthMethod,
    SshConfigProfile, SshConfigProfileId, SshProtocolProfile, SshSessionConfig, TerminalSettings,
};
use transitus_core::storage::{StoredEntity, TypedStore};
use transitus_import::{
    ImportBundle, Importer, ItemKind, NativeImporter, Passphrase, PortableScripts, ProfileRef,
    Selection, SettingKey,
};
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use super::export_view::{self, ExportState};
use super::picker::PickKind;
use super::picker::test_support::RecordingPicker;
use super::service::{
    Cancel, Categories, Category, ExportJob, ExportPlan, Exported, ImportExport, Preview,
    with_export_extension,
};
use super::window::{Direction, ImportExportWindow, Message};
use crate::dialogs::keys::harness::Ui;
use crate::session_lock::{STORE_BACKUPS, VaultState};
use crate::strings;

const PASSPHRASE: &str = "correct horse battery staple";

/// A data folder and vault with one item of every kind, a profile only a session uses, and two
/// credentials (one a session uses, one a button bar uses).
struct Data {
    dir: TempDir,
    vault: Arc<Mutex<Vault>>,
    service: ImportExport,
}

fn save<T: StoredEntity>(dir: &Path, item: &T) {
    TypedStore::<T>::open(dir, STORE_BACKUPS)
        .expect("store")
        .save(item)
        .expect("save");
}

fn credential(vault: &mut Vault, label: &str) -> CredentialRef {
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".to_owned())))
        .with_label(label)
        .expect("label");
    vault.put_entry(&entry).expect("put");
    entry.id
}

fn ssh_session(name: &str, folder: Option<FolderId>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.into(),
        folder,
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: format!("{name}.example"),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Password),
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

fn ssh_profile(name: &str) -> SshConfigProfile {
    SshConfigProfile {
        id: SshConfigProfileId::random(),
        name: name.into(),
        kex: vec!["curve25519-sha256".into()],
        host_key_algorithms: Vec::new(),
        ciphers: Vec::new(),
        macs: Vec::new(),
        compression: SshConfigProfile::compression_for(false),
        allow_legacy: false,
        schema_version: SshConfigProfile::SCHEMA_VERSION,
    }
}

impl Data {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let kek = MasterPasswordKek::for_tests(Secret::new("master".to_owned())).expect("kek");
        let mut vault = Vault::create(&dir.path().join("vault"), &kek).expect("vault");
        let session_credential = credential(&mut vault, "Router login");
        let bar_credential = credential(&mut vault, "Bar secret");
        credential(&mut vault, "Unused");

        let root = Folder {
            id: FolderId::random(),
            name: "Datacenter".into(),
            parent: None,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        };
        let child = Folder {
            id: FolderId::random(),
            name: "Core".into(),
            parent: Some(root.id),
            ..root.clone()
        };
        let used = ssh_profile("Modern");
        let prod = SshProtocolProfile::empty("Prod".into());
        let mut web = ssh_session("web", Some(child.id));
        web.protocol_profile = Some(prod.id);
        if let ProtocolConfig::Ssh(ssh) = &mut web.protocol {
            ssh.credential = Some(session_credential.into());
            ssh.algorithm_profile = Some(used.id);
        }
        let jump = ssh_session("jump", None);
        let bar = ButtonBar {
            id: ButtonBarId::random(),
            name: "Ops".into(),
            buttons: vec![Button {
                label: "Send".into(),
                action: ButtonAction::SendString(
                    EscapedString::parse(&format!("login {{vault:{}}}\\r", bar_credential.0))
                        .expect("button string"),
                ),
                hook_args: Default::default(),
                hook_ask: false,
            }],
            schema_version: ButtonBar::SCHEMA_VERSION,
        };
        for folder in [&root, &child] {
            save(&data, folder);
        }
        for session in [&web, &jump] {
            save(&data, session);
        }
        save(&data, &used);
        save(&data, &prod);
        // A profile that sets nothing and that no session names is left out of a full backup.
        let mut spare = SshProtocolProfile::empty("Spare".into());
        spare.endpoint.port = Some(2222);
        save(&data, &spare);
        save(&data, &ssh_profile("Spare"));
        save(
            &data,
            &ColorProfile {
                id: ColorProfileId::random(),
                name: "Solar".into(),
                palette: [Rgb::default(); 16],
                background: Rgb::default(),
                foreground: Rgb::default(),
                cursor: Rgb::default(),
                schema_version: ColorProfile::SCHEMA_VERSION,
            },
        );
        save(
            &data,
            &HighlightProfile {
                id: HighlightProfileId::random(),
                name: "Errors".into(),
                rules: Vec::new(),
                schema_version: HighlightProfile::SCHEMA_VERSION,
            },
        );
        save(
            &data,
            &KeepaliveProfile {
                id: KeepaliveProfileId::random(),
                name: "Firewall".into(),
                protocol_keepalive: None,
                protocol_keepalive_count_max: None,
                tcp_keepalive: None,
                custom: None,
                schema_version: KeepaliveProfile::SCHEMA_VERSION,
            },
        );
        save(&data, &bar);

        let vault = Arc::new(Mutex::new(vault));
        let mut service = ImportExport::default();
        service.set_data_dir(&data);
        service.set_vault(Some(vault.clone()));
        Self {
            dir,
            vault,
            service,
        }
    }

    fn lock(&self) {
        self.vault.lock().expect("vault").lock();
    }

    fn preview(&self, categories: Categories, credentials_available: bool) -> Preview {
        self.service
            .preview(ExportPlan {
                categories,
                credentials_available,
            })
            .expect("preview")
    }

    fn export(&self, categories: Categories, credentials_available: bool) -> (Exported, PathBuf) {
        let path = self.dir.path().join("out.txexport");
        let exported = self
            .service
            .export(&ExportJob {
                plan: ExportPlan {
                    categories,
                    credentials_available,
                },
                passphrase: passphrase(),
                path: path.clone(),
                cancel: Cancel::default(),
            })
            .expect("export");
        (exported, path)
    }
}

fn passphrase() -> Passphrase {
    Passphrase::new(Secret::new(PASSPHRASE.to_owned())).expect("passphrase")
}

fn without(categories: &[Category]) -> Categories {
    let mut ticked = Categories::default();
    for category in categories {
        ticked.set(*category, false);
    }
    ticked
}

/// The number of items of each kind in an export file, read back with the importer.
fn read_back(path: &Path) -> Vec<(ItemKind, usize)> {
    let bytes = std::fs::read(path).expect("read");
    let bundle = NativeImporter::new(passphrase())
        .parse(&bytes)
        .expect("parse");
    counts(&bundle)
}

fn counts(bundle: &ImportBundle) -> Vec<(ItemKind, usize)> {
    let entities = &bundle.entities;
    vec![
        (ItemKind::Folder, entities.folders.len()),
        (ItemKind::Session, entities.sessions.len()),
        (ItemKind::ColorProfile, entities.color_profiles.len()),
        (
            ItemKind::HighlightProfile,
            entities.highlight_profiles.len(),
        ),
        (
            ItemKind::KeepaliveProfile,
            entities.keepalive_profiles.len(),
        ),
        (
            ItemKind::KeyMappingProfile,
            entities.key_mapping_profiles.len(),
        ),
        (
            ItemKind::SshConfigProfile,
            entities.ssh_config_profiles.len(),
        ),
        (
            ItemKind::ProtocolProfile,
            entities.protocol_profile_labels().len(),
        ),
        (ItemKind::ButtonBar, entities.button_bars.len()),
        (ItemKind::BroadcastGroup, entities.broadcast_groups.len()),
        (
            ItemKind::BarAssignments,
            entities.bar_assignments.as_ref().map_or(0, |assignments| {
                usize::from(assignments.default_bar.is_some()) + assignments.overrides.len()
            }),
        ),
        (
            ItemKind::Settings,
            entities.settings.iter().count() * SettingKey::ALL.len(),
        ),
        (
            ItemKind::ScriptSettings,
            entities
                .script_settings
                .iter()
                .flat_map(PortableScripts::names)
                .count(),
        ),
        (ItemKind::Credential, bundle.credentials.len()),
    ]
}

fn preview_counts(preview: &Preview) -> Vec<(ItemKind, usize)> {
    preview
        .groups()
        .iter()
        .map(|group| (group.kind, group.names.len()))
        .collect()
}

#[test]
fn every_category_starts_ticked_and_unticking_one_empties_only_its_part_of_the_selection() {
    let ids = |n: usize| (0..n).map(|_| uuid::Uuid::new_v4()).collect::<Vec<_>>();
    let everything = Selection {
        folders: ids(2).into_iter().map(FolderId).collect(),
        sessions: ids(3).into_iter().map(SessionId).collect(),
        color_profiles: ids(1).into_iter().map(ColorProfileId).collect(),
        highlight_profiles: ids(1).into_iter().map(HighlightProfileId).collect(),
        keepalive_profiles: ids(1).into_iter().map(KeepaliveProfileId).collect(),
        key_mapping_profiles: Vec::new(),
        ssh_config_profiles: ids(2).into_iter().map(SshConfigProfileId).collect(),
        protocol_profiles: ids(2)
            .into_iter()
            .map(|id| ProfileRef {
                protocol: ProfileProtocol::Ssh,
                id: ProtocolProfileId(id),
            })
            .collect(),
        button_bars: ids(1).into_iter().map(ButtonBarId).collect(),
        broadcast_groups: ids(2).into_iter().map(BroadcastGroupId).collect(),
        bar_assignments: true,
        settings: true,
        include_credentials: false,
        skip_default_pull: true,
    };
    let sizes = |s: &Selection| {
        [
            s.folders.len(),
            s.sessions.len(),
            s.color_profiles.len(),
            s.highlight_profiles.len(),
            s.keepalive_profiles.len(),
            s.ssh_config_profiles.len(),
            s.protocol_profiles.len(),
            s.button_bars.len(),
            s.broadcast_groups.len(),
        ]
    };
    let all = [2, 3, 1, 1, 1, 2, 2, 1, 2];
    let defaults = Categories::default();
    for category in Category::ALL {
        assert!(defaults.contains(category), "{category:?} starts ticked");
    }
    let full = defaults.selection(everything.clone(), true);
    assert_eq!(sizes(&full), all);
    assert!(full.include_credentials);
    assert!(full.bar_assignments && full.settings);
    let flags = |category: Category| {
        let picked = without(&[category]).selection(everything.clone(), true);
        (picked.bar_assignments, picked.settings)
    };
    assert_eq!(flags(Category::BarAssignments), (false, true));
    assert_eq!(flags(Category::Settings), (true, false));

    let emptied: [(Category, &[usize]); 8] = [
        (Category::FoldersAndSessions, &[0, 1]),
        (Category::ColorProfiles, &[2]),
        (Category::HighlightProfiles, &[3]),
        (Category::KeepaliveProfiles, &[4]),
        (Category::SshConfigProfiles, &[5]),
        (Category::ProtocolProfiles, &[6]),
        (Category::ButtonBars, &[7]),
        (Category::BroadcastGroups, &[8]),
    ];
    for (category, parts) in emptied {
        let picked = without(&[category]).selection(everything.clone(), true);
        let mut expected = all;
        for part in parts {
            expected[*part] = 0;
        }
        assert_eq!(sizes(&picked), expected, "{category:?}");
        assert!(picked.include_credentials);
    }
}

#[test]
fn credentials_are_selected_only_when_ticked_and_the_vault_is_unlocked() {
    let ticked = Categories::default();
    let unticked = without(&[Category::Credentials]);
    assert!(
        ticked
            .selection(Selection::default(), true)
            .include_credentials
    );
    assert!(
        !ticked
            .selection(Selection::default(), false)
            .include_credentials
    );
    assert!(
        !unticked
            .selection(Selection::default(), true)
            .include_credentials
    );
}

#[test]
fn unticking_categories_leaves_them_out_of_the_file_and_the_counts_match_the_preview() {
    let data = Data::new();
    let categories = without(&[
        Category::ColorProfiles,
        Category::ButtonBars,
        Category::Credentials,
    ]);
    let preview = data.preview(categories, true);
    let (exported, path) = data.export(categories, true);

    let in_file = read_back(&path);
    assert_eq!(
        in_file,
        vec![
            (ItemKind::Folder, 2),
            (ItemKind::Session, 2),
            (ItemKind::ColorProfile, 0),
            (ItemKind::HighlightProfile, 1),
            (ItemKind::KeepaliveProfile, 1),
            (ItemKind::KeyMappingProfile, 0),
            (ItemKind::SshConfigProfile, 2),
            (ItemKind::ProtocolProfile, 2),
            (ItemKind::ButtonBar, 0),
            (ItemKind::BroadcastGroup, 0),
            (ItemKind::BarAssignments, 0),
            (ItemKind::Settings, 0),
            (ItemKind::ScriptSettings, 0),
            (ItemKind::Credential, 0),
        ]
    );
    assert_eq!(preview_counts(&preview), in_file);
    assert_eq!(exported.preview, preview);
    assert_eq!(exported.path, path);
}

#[test]
fn every_combination_of_categories_previews_exactly_what_the_exporter_bundles() {
    let data = Data::new();
    let toggled = &Category::ALL[..8];
    for mask in 0u32..(1 << toggled.len()) {
        let mut categories = without(&[Category::Credentials]);
        for (bit, category) in toggled.iter().enumerate() {
            categories.set(*category, mask & (1 << bit) != 0);
        }
        let preview = data.preview(categories, false);
        let count = |kind| preview.count(kind);
        let on = |category| categories.contains(category);
        let sessions = on(Category::FoldersAndSessions);
        assert_eq!(count(ItemKind::Folder), if sessions { 2 } else { 0 });
        assert_eq!(count(ItemKind::Session), if sessions { 2 } else { 0 });
        assert_eq!(
            count(ItemKind::ColorProfile),
            usize::from(on(Category::ColorProfiles))
        );
        assert_eq!(
            count(ItemKind::HighlightProfile),
            usize::from(on(Category::HighlightProfiles))
        );
        assert_eq!(
            count(ItemKind::KeepaliveProfile),
            usize::from(on(Category::KeepaliveProfiles))
        );
        assert_eq!(
            count(ItemKind::ButtonBar),
            usize::from(on(Category::ButtonBars))
        );
        // The profile the web session uses comes along even when its category is unticked.
        let ssh = match (on(Category::SshConfigProfiles), sessions) {
            (true, _) => 2,
            (false, true) => 1,
            (false, false) => 0,
        };
        assert_eq!(count(ItemKind::SshConfigProfile), ssh, "mask {mask:b}");
        // The profile the web session names comes along even when its category is unticked.
        let protocol = match (on(Category::ProtocolProfiles), sessions) {
            (true, _) => 2,
            (false, true) => 1,
            (false, false) => 0,
        };
        assert_eq!(count(ItemKind::ProtocolProfile), protocol, "mask {mask:b}");
        let group = |kind| {
            preview
                .groups()
                .iter()
                .find(|group| group.kind == kind)
                .expect("group")
        };
        assert_eq!(
            group(ItemKind::SshConfigProfile).referenced,
            ssh == 1,
            "a profile only references bring is marked"
        );
        assert_eq!(
            group(ItemKind::ProtocolProfile).referenced,
            protocol == 1,
            "a protocol profile only a session names is marked"
        );
        assert!(!group(ItemKind::Session).referenced);
        assert_eq!(count(ItemKind::Credential), 0);
    }
}

#[test]
fn credentials_go_into_the_file_only_with_an_unlocked_vault_and_a_ticked_box() {
    let data = Data::new();
    let all = Categories::default();
    let credentials = |preview: &Preview| preview.count(ItemKind::Credential);

    // The session's and the bar's credentials; the unused one stays out.
    let (exported, path) = data.export(all, true);
    assert_eq!(credentials(&exported.preview), 2);
    assert!(read_back(&path).contains(&(ItemKind::Credential, 2)));
    let names = &exported
        .preview
        .groups()
        .iter()
        .find(|group| group.kind == ItemKind::Credential)
        .expect("credentials")
        .names;
    assert_eq!(names, &["Bar secret", "Router login"]);

    assert_eq!(
        credentials(&data.preview(without(&[Category::Credentials]), true)),
        0
    );
    assert_eq!(credentials(&data.preview(all, false)), 0, "not available");

    data.lock();
    let error = data
        .service
        .preview(ExportPlan {
            categories: all,
            credentials_available: true,
        })
        .expect_err("a locked vault exports no credentials");
    assert_eq!(error.to_string(), strings::EXPORT_VAULT_LOCKED);
}

#[test]
fn sealing_runs_after_the_vault_is_released_and_the_file_still_holds_the_credentials() {
    let data = Data::new();
    let path = data.dir.path().join("sealed.txexport");
    let mut vault_free = None;

    let exported = data
        .service
        .export_with(
            &ExportJob {
                plan: ExportPlan {
                    categories: Categories::default(),
                    credentials_available: true,
                },
                passphrase: passphrase(),
                path: path.clone(),
                cancel: Cancel::default(),
            },
            |bundle, passphrase| {
                vault_free = Some(data.vault.try_lock().is_ok());
                bundle.seal(passphrase)
            },
        )
        .expect("export");

    assert_eq!(vault_free, Some(true), "the vault is free while sealing");
    assert_eq!(exported.preview.count(ItemKind::Credential), 2);
    assert!(read_back(&path).contains(&(ItemKind::Credential, 2)));
}

#[test]
fn a_cancelled_export_writes_nothing_and_a_name_without_extension_gets_one() {
    let data = Data::new();
    let path = data.dir.path().join("never.txexport");
    let cancel = Cancel::default();
    cancel.cancel();
    let result = data.service.export(&ExportJob {
        plan: ExportPlan {
            categories: without(&[Category::Credentials]),
            credentials_available: false,
        },
        passphrase: passphrase(),
        path: path.clone(),
        cancel,
    });
    assert_eq!(
        result.expect_err("cancelled").to_string(),
        strings::EXPORT_CANCELLED
    );
    assert!(!path.exists());

    assert_eq!(
        with_export_extension(PathBuf::from("backup")),
        PathBuf::from("backup.txexport")
    );
    assert_eq!(
        with_export_extension(PathBuf::from("backup.bin")),
        PathBuf::from("backup.bin")
    );
}

struct Mode {
    state: ExportState,
    picker: RecordingPicker,
    service: ImportExport,
}

impl Mode {
    fn new(vault: VaultState) -> Self {
        let service = ImportExport::default();
        let (state, _preview) = ExportState::new(vault, &service);
        Self {
            state,
            picker: RecordingPicker::default(),
            service,
        }
    }

    fn send(&mut self, message: export_view::Message) -> Option<export_view::Request> {
        let env = export_view::Env {
            service: &self.service,
            picker: &self.picker,
            window: None,
        };
        self.state.update(message, &env).1
    }

    /// Delivers a preview with one session, as the background work would.
    fn previewed(&mut self) {
        let data = Data::new();
        let preview = data.preview(Categories::default(), false);
        let generation = self.state.generation();
        self.send(export_view::Message::Previewed(generation, Ok(preview)));
    }

    fn type_passphrases(&mut self, first: &str, second: &str) {
        self.send(export_view::Message::Passphrase(first.to_owned()));
        self.send(export_view::Message::Confirm(second.to_owned()));
    }
}

#[test]
fn export_names_a_vault_that_could_not_be_opened() {
    let mut mode = Mode::new(VaultState::Unopened);
    mode.previewed();

    let shown = crate::widgets::test_support::texts::texts(mode.state.view());

    let has = |value: &str| shown.iter().any(|text| text == value);
    assert!(has(strings::EXPORT_CREDENTIALS_UNOPENED), "{shown:?}");
    assert!(!has(strings::EXPORT_CREDENTIALS_NO_VAULT), "{shown:?}");
}

#[test]
fn export_checks_the_passphrase_before_asking_where_to_save() {
    let mut mode = Mode::new(VaultState::Missing);
    mode.previewed();

    mode.send(export_view::Message::Export);
    assert_eq!(mode.state.error(), Some(strings::EXPORT_PASSPHRASE_EMPTY));
    mode.type_passphrases("one", "two");
    mode.send(export_view::Message::Export);
    assert_eq!(
        mode.state.error(),
        Some(strings::EXPORT_PASSPHRASE_MISMATCH)
    );
    assert!(mode.picker.requests().is_empty(), "no dialog yet");

    mode.type_passphrases(PASSPHRASE, PASSPHRASE);
    mode.send(export_view::Message::Export);
    assert_eq!(mode.state.error(), None);
    assert!(mode.state.is_picking());
    let requests = mode.picker.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].kind, PickKind::SaveFile);
    assert_eq!(requests[0].filters[0].extensions, ["txexport"]);
    assert!(
        requests[0]
            .file_name
            .as_deref()
            .is_some_and(|name| name.ends_with(".txexport"))
    );
}

#[test]
fn a_short_passphrase_is_refused_only_when_credentials_go_in() {
    let mut mode = Mode::new(VaultState::Unlocked);
    mode.previewed();
    mode.type_passphrases("short", "short");
    mode.send(export_view::Message::Export);
    assert_eq!(
        mode.state.error(),
        Some(strings::export_passphrase_too_short(5).as_str())
    );
    assert!(mode.picker.requests().is_empty(), "no dialog yet");

    mode.send(export_view::Message::CategoryToggled(
        Category::Credentials,
        false,
    ));
    mode.previewed();
    mode.send(export_view::Message::Export);
    assert_eq!(mode.state.error(), None);
    assert!(mode.state.is_picking());
}

#[test]
fn nothing_to_export_or_a_preview_still_loading_blocks_export() {
    let mut mode = Mode::new(VaultState::Missing);
    mode.type_passphrases(PASSPHRASE, PASSPHRASE);
    mode.send(export_view::Message::Export);
    assert_eq!(mode.state.error(), Some(strings::EXPORT_PREVIEW_PENDING));

    let generation = mode.state.generation();
    mode.send(export_view::Message::Previewed(
        generation,
        Ok(Preview::default()),
    ));
    mode.send(export_view::Message::Export);
    assert_eq!(mode.state.error(), Some(strings::EXPORT_NOTHING_SELECTED));

    mode.send(export_view::Message::CategoryToggled(
        Category::ButtonBars,
        false,
    ));
    let generation = mode.state.generation();
    mode.send(export_view::Message::Previewed(
        generation,
        Err("unreadable".to_owned()),
    ));
    mode.send(export_view::Message::Export);
    assert_eq!(mode.state.error(), Some("unreadable"));
    assert!(mode.picker.requests().is_empty());
}

#[test]
fn cancelling_the_save_dialog_changes_nothing() {
    let mut mode = Mode::new(VaultState::Missing);
    mode.previewed();
    mode.type_passphrases(PASSPHRASE, PASSPHRASE);
    mode.send(export_view::Message::Export);
    assert!(mode.state.is_picking());

    mode.send(export_view::Message::SavePicked(None));
    assert!(!mode.state.is_picking());
    assert!(!mode.state.is_busy(), "no export started");
    assert_eq!(mode.state.error(), None);
    assert!(mode.state.exported().is_none());

    // The typed passphrase is kept, so Export works again at once.
    mode.send(export_view::Message::Export);
    assert!(mode.state.is_picking());
}

#[test]
fn a_picked_path_starts_the_export_and_its_end_shows_the_result() {
    let mut mode = Mode::new(VaultState::Missing);
    mode.previewed();
    mode.type_passphrases(PASSPHRASE, PASSPHRASE);
    mode.send(export_view::Message::Export);
    mode.send(export_view::Message::SavePicked(Some(PathBuf::from("out"))));
    assert!(mode.state.is_busy());

    mode.send(export_view::Message::Finished(Err("disk full".to_owned())));
    assert!(!mode.state.is_busy());
    assert_eq!(mode.state.error(), Some("disk full"));

    mode.send(export_view::Message::Export);
    mode.send(export_view::Message::SavePicked(Some(PathBuf::from("out"))));
    let exported = Exported {
        path: PathBuf::from("out.txexport"),
        preview: Preview::default(),
    };
    mode.send(export_view::Message::Finished(Ok(exported.clone())));
    assert_eq!(mode.state.exported(), Some(&exported));

    mode.send(export_view::Message::ExportAnother);
    assert!(mode.state.exported().is_none());
    mode.send(export_view::Message::Export);
    assert_eq!(
        mode.state.error(),
        Some(strings::EXPORT_PREVIEW_PENDING),
        "the passphrase was wiped and the preview is read again"
    );
}

#[test]
fn credentials_follow_the_vault_and_only_a_locked_vault_offers_unlock() {
    let mut mode = Mode::new(VaultState::Missing);
    assert!(!mode.state.plan().credentials_available);
    assert_eq!(mode.send(export_view::Message::Unlock), None);

    let generation = mode.state.generation();
    let _ = mode.state.set_vault(VaultState::Locked, &mode.service);
    assert_eq!(
        mode.state.generation(),
        generation,
        "still no credentials: the preview stands"
    );
    assert_eq!(
        mode.send(export_view::Message::Unlock),
        Some(export_view::Request::UnlockVault)
    );

    let _ = mode.state.set_vault(VaultState::Unlocked, &mode.service);
    assert!(mode.state.plan().credentials_available);
    assert!(
        mode.state.generation() > generation,
        "the preview is read again"
    );
    assert_eq!(mode.send(export_view::Message::Unlock), None);

    mode.send(export_view::Message::CategoryToggled(
        Category::Credentials,
        false,
    ));
    assert!(!mode.state.categories().contains(Category::Credentials));
    let generation = mode.state.generation();
    let _ = mode.state.set_vault(VaultState::Locked, &mode.service);
    assert_eq!(
        mode.state.generation(),
        generation,
        "unticked credentials do not change the file"
    );
}

#[test]
fn an_answer_to_an_older_preview_is_dropped() {
    let mut mode = Mode::new(VaultState::Missing);
    let old = mode.state.generation();
    mode.send(export_view::Message::CategoryToggled(
        Category::ButtonBars,
        false,
    ));
    assert!(mode.state.generation() > old);
    mode.send(export_view::Message::Previewed(old, Ok(Preview::default())));
    assert!(
        mode.state.preview().is_none(),
        "still waiting for the newer one"
    );
}

#[test]
fn the_window_opens_once_and_asks_before_closing_while_an_export_runs() {
    let picker = RecordingPicker::default();
    let mut window = ImportExportWindow::with_picker(Arc::new(picker.clone()));
    assert!(window.show(Direction::Export).is_some());
    assert_eq!(window.direction(), Some(Direction::Export));
    assert_eq!(
        window.title(),
        strings::import_export_title(Some(Direction::Export))
    );
    let _ = window.show(Direction::Export);
    assert!(window.is_open());

    let data = Data::new();
    let preview = data.preview(Categories::default(), false);
    let generation = window.export_state().expect("export").generation();
    let send = |window: &mut ImportExportWindow, message| {
        window.update(Message::Export(message), None).request
    };
    send(
        &mut window,
        export_view::Message::Previewed(generation, Ok(preview)),
    );
    send(
        &mut window,
        export_view::Message::Passphrase(PASSPHRASE.to_owned()),
    );
    send(
        &mut window,
        export_view::Message::Confirm(PASSPHRASE.to_owned()),
    );
    send(&mut window, export_view::Message::Export);
    send(
        &mut window,
        export_view::Message::SavePicked(Some(PathBuf::from("out"))),
    );
    assert!(window.is_busy());

    let _ = window.update(Message::CloseRequested, None);
    assert!(window.is_open() && window.is_asking(), "asks first");
    send(
        &mut window,
        export_view::Message::Finished(Err("disk full".to_owned())),
    );
    assert!(!window.is_asking(), "nothing runs any more");
    send(&mut window, export_view::Message::Export);
    send(
        &mut window,
        export_view::Message::SavePicked(Some(PathBuf::from("out"))),
    );
    let _ = window.update(Message::CloseRequested, None);
    assert!(window.is_asking());
    let _ = window.update(Message::KeepOpen, None);
    assert!(window.is_open() && !window.is_asking());
    let _ = window.update(Message::CloseRequested, None);
    let _ = window.update(Message::CloseAnyway, None);
    assert!(!window.is_open());

    assert!(window.show(Direction::Export).is_some());
    let _ = window.update(Message::CloseRequested, None);
    assert!(!window.is_open(), "an idle window closes at once");

    assert!(window.show(Direction::Export).is_some());
    let _ = window.update(Message::Export(export_view::Message::Close), None);
    assert!(!window.is_open(), "so does its Close button");
}

#[test]
fn the_export_mode_draws_its_controls_for_every_vault_state() {
    for vault in [
        VaultState::Missing,
        VaultState::Locked,
        VaultState::Unlocked,
    ] {
        let mut window = ImportExportWindow::with_picker(Arc::new(RecordingPicker::default()));
        let _ = window.set_vault(vault, None);
        let _ = window.show(Direction::Export);
        let mut ui = Ui::new(window.view().expect("open"));
        let focusables = ui.focusables();
        let named = |id: &'static str| Some(Ui::<Message>::named(id));
        assert!(
            focusables
                .iter()
                .any(|(id, _)| *id == named(export_view::FIRST_ID)),
            "{vault:?}: {focusables:?}"
        );
        // Two mode tabs, twelve checkboxes, two passphrase fields, Show, Close and Export, plus
        // the credentials box when the vault is unlocked or Unlock when it is locked.
        let expected = if vault == VaultState::Missing { 19 } else { 20 };
        assert_eq!(focusables.len(), expected, "{vault:?}: {focusables:?}");
    }
}

#[test]
fn asking_for_the_other_mode_switches_unless_the_current_one_is_busy() {
    let mut window = ImportExportWindow::with_picker(Arc::new(RecordingPicker::default()));
    assert!(window.show(Direction::Import).is_some());
    assert_eq!(window.direction(), Some(Direction::Import));
    let _ = window.update(Message::Switch(Direction::Export), None);
    assert_eq!(window.direction(), Some(Direction::Export));

    let generation = window.export_state().expect("export").generation();
    let send = |window: &mut ImportExportWindow, message| {
        let _ = window.update(Message::Export(message), None);
    };
    send(
        &mut window,
        export_view::Message::Previewed(generation, Ok(Preview::of_sessions(&["web"]))),
    );
    send(
        &mut window,
        export_view::Message::Passphrase(PASSPHRASE.to_owned()),
    );
    send(
        &mut window,
        export_view::Message::Confirm(PASSPHRASE.to_owned()),
    );
    send(&mut window, export_view::Message::Export);
    send(
        &mut window,
        export_view::Message::SavePicked(Some(PathBuf::from("out"))),
    );
    assert!(window.is_busy());
    let _ = window.show(Direction::Import);
    assert_eq!(
        window.direction(),
        Some(Direction::Export),
        "a running export keeps its mode"
    );
}

mod host_keys;
mod import_mode;
mod portable;
