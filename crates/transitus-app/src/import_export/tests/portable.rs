//! Broadcast groups, button bar assignments and settings in the export window's categories,
//! counts and preview, and the import window's settings option.

use transitus_core::button_bar::{BarAssignments, SessionBar};
use transitus_core::model::{BroadcastGroup, BroadcastGroupId};
use transitus_core::settings::{
    self, ProxyConfig, ProxyKind, ProxyMode, ThemeChoice, UserSettings,
};
use transitus_core::storage::SingletonStore;
use transitus_import::{ImportError, ImportReport, ItemKind, ItemRef, Renamed, SettingKey};

use super::import_mode::{Wizard, export_file, import_native, previewed};
use super::*;
use crate::import_export::import_wizard::{Effect, Message as Import, wrote_profiles};
use crate::import_export::service::{ImportFailure, ImportSource};

fn data_dir(data: &Data) -> PathBuf {
    data.dir.path().join("data")
}

fn config_dir(data: &Data) -> PathBuf {
    data.dir.path().join("config")
}

fn session_named(dir: &Path, name: &str) -> Session {
    let store = TypedStore::<Session>::open(dir, STORE_BACKUPS).expect("store");
    store
        .list()
        .expect("list")
        .into_iter()
        .map(|id| store.load(id).expect("load").into_value())
        .find(|session| session.name == name)
        .expect("session")
}

fn bar_named(dir: &Path, name: &str) -> ButtonBar {
    let store = TypedStore::<ButtonBar>::open(dir, STORE_BACKUPS).expect("store");
    store
        .list()
        .expect("list")
        .into_iter()
        .map(|id| store.load(id).expect("load").into_value())
        .find(|bar| bar.name == name)
        .expect("bar")
}

fn assignments_store(dir: &Path) -> SingletonStore<BarAssignments> {
    SingletonStore::open(dir, BarAssignments::FILE_NAME, STORE_BACKUPS).expect("store")
}

fn user_store(config: &Path) -> SingletonStore<UserSettings> {
    settings::open_store(config).expect("settings store")
}

/// Adds a group of the `web` session, and assignments with the Ops bar as default and for `web`.
fn add_group_and_assignments(data: &Data) {
    let dir = data_dir(data);
    let web = session_named(&dir, "web");
    let ops = bar_named(&dir, "Ops");
    save(
        &dir,
        &BroadcastGroup {
            id: BroadcastGroupId::random(),
            name: "Web tier".into(),
            session_ids: vec![web.id],
            schema_version: BroadcastGroup::SCHEMA_VERSION,
        },
    );
    assignments_store(&dir)
        .save(&BarAssignments {
            default_bar: Some(ops.id),
            overrides: vec![SessionBar {
                session: web.id,
                bar: ops.id,
            }],
            schema_version: BarAssignments::SCHEMA_VERSION,
        })
        .expect("save assignments");
}

fn group_of(preview: &Preview, kind: ItemKind) -> &super::super::service::PreviewGroup {
    preview
        .groups()
        .iter()
        .find(|group| group.kind == kind)
        .expect("group")
}

#[test]
fn a_ticked_group_brings_its_sessions_and_marks_them_referenced() {
    let data = Data::new();
    add_group_and_assignments(&data);
    let mut categories = without(&[Category::FoldersAndSessions, Category::Credentials]);
    categories.set(Category::BarAssignments, false);

    let preview = data.preview(categories, false);

    assert_eq!(preview.count(ItemKind::BroadcastGroup), 1);
    assert_eq!(
        preview.count(ItemKind::Session),
        1,
        "only the group's session"
    );
    assert!(group_of(&preview, ItemKind::Session).referenced);
    assert_eq!(
        preview.count(ItemKind::Folder),
        2,
        "its folder chain comes along"
    );

    categories.set(Category::BroadcastGroups, false);
    let none = data.preview(categories, false);
    assert_eq!(none.count(ItemKind::BroadcastGroup), 0);
    assert_eq!(none.count(ItemKind::Session), 0);
}

#[test]
fn assignments_bring_the_default_bar_and_keep_only_what_the_export_holds() {
    let data = Data::new();
    add_group_and_assignments(&data);
    let mut categories = without(&[Category::ButtonBars, Category::Credentials]);

    let preview = data.preview(categories, false);
    assert_eq!(preview.count(ItemKind::ButtonBar), 1, "the default bar");
    assert!(group_of(&preview, ItemKind::ButtonBar).referenced);
    let lines = &group_of(&preview, ItemKind::BarAssignments).names;
    assert_eq!(lines, &["Default bar: Ops", "web: Ops"]);

    categories.set(Category::FoldersAndSessions, false);
    categories.set(Category::BroadcastGroups, false);
    let no_sessions = data.preview(categories, false);
    assert_eq!(
        group_of(&no_sessions, ItemKind::BarAssignments).names,
        ["Default bar: Ops"],
        "an override of a session that is not exported is left out"
    );

    categories.set(Category::BarAssignments, false);
    let none = data.preview(categories, false);
    assert_eq!(none.count(ItemKind::BarAssignments), 0);
    assert_eq!(none.count(ItemKind::ButtonBar), 0);
}

#[test]
fn settings_are_exported_when_ticked_without_the_local_ones_and_the_login_follows_credentials() {
    let mut data = Data::new();
    let config = config_dir(&data);
    data.service.set_config_dir(&config);
    let proxy_login = credential(&mut data.vault.lock().expect("vault"), "Proxy login");
    user_store(&config)
        .save(&UserSettings {
            theme: ThemeChoice::Light,
            custom_theme: Some("local-theme".into()),
            pkcs11_module_path: Some("/opt/module.so".into()),
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Http,
                host: "proxy.example".into(),
                port: 3128,
                credential: Some(proxy_login),
                username: Some("alice".into()),
                socks_version: Default::default(),
            }),
            ..UserSettings::default()
        })
        .expect("save settings");

    let preview = data.preview(Categories::default(), true);
    assert_eq!(preview.count(ItemKind::Settings), SettingKey::ALL.len());
    assert_eq!(
        preview.count(ItemKind::Credential),
        3,
        "the proxy login joins"
    );

    let (_, path) = data.export(Categories::default(), true);
    let bytes = std::fs::read(&path).expect("read");
    let bundle = NativeImporter::new(passphrase())
        .parse(&bytes)
        .expect("parse");
    let portable = bundle.entities.settings.expect("settings");
    assert_eq!(portable.theme, ThemeChoice::Light);
    assert_eq!(portable.credential(), Some(proxy_login));
    let json = serde_json::to_string(&portable).expect("json");
    for local in ["custom_theme", "local-theme", "pkcs11", "/opt/module.so"] {
        assert!(!json.contains(local), "{local} was exported");
    }

    let without_login = data.preview(Categories::default(), false);
    assert_eq!(without_login.count(ItemKind::Credential), 0);
    let mut categories = Categories::default();
    categories.set(Category::Settings, false);
    let unticked = data.preview(categories, true);
    assert_eq!(unticked.count(ItemKind::Settings), 0);
    assert_eq!(
        unticked.count(ItemKind::Credential),
        2,
        "only the sessions' and the bar's"
    );
}

#[test]
fn script_settings_are_exported_when_ticked_and_never_carry_a_secret_binding() {
    use transitus_core::model::{AskSetting, ScriptIdentity, ScriptSecretName, ScriptSettings};

    let mut data = Data::new();
    let config = config_dir(&data);
    data.service.set_config_dir(&config);
    let identity = ScriptIdentity::parse("network/backup.lua").expect("identity");
    ScriptSettings::in_config_dir(&config)
        .update(&identity, |entry| {
            entry.ask = Some(AskSetting::Always);
            entry.parameter_mut("token").secret =
                Some(ScriptSecretName::parse("netbox-token").expect("secret"));
        })
        .expect("script settings");

    let preview = data.preview(Categories::default(), false);
    assert_eq!(
        group_of(&preview, ItemKind::ScriptSettings).names,
        ["network/backup.lua"]
    );

    let (_, path) = data.export(Categories::default(), false);
    let bytes = std::fs::read(&path).expect("read");
    let bundle = NativeImporter::new(passphrase())
        .parse(&bytes)
        .expect("parse");
    let json = serde_json::to_string(&bundle.entities.script_settings).expect("json");
    assert!(json.contains("always"), "{json}");
    assert!(!json.contains("netbox-token"), "{json}");

    let mut categories = Categories::default();
    categories.set(Category::ScriptSettings, false);
    assert_eq!(
        data.preview(categories, false)
            .count(ItemKind::ScriptSettings),
        0
    );
}
#[test]
fn a_service_without_a_config_folder_leaves_the_settings_out() {
    let data = Data::new();

    let preview = data.preview(Categories::default(), false);

    assert_eq!(preview.count(ItemKind::Settings), 0);
}

/// A wizard over an empty data folder with its own config folder.
fn wizard_with_config(dir: &Path) -> Wizard {
    let data = dir.join("target-data");
    let mut service = ImportExport::default();
    service.set_data_dir(&data);
    service.set_config_dir(&dir.join("target-config"));
    Wizard::over(service, &data, VaultState::Missing)
}

fn settings_file(dir: &Path) -> UserSettings {
    let store = user_store(&dir.join("target-config"));
    match store.load() {
        Ok(loaded) => loaded.into_value(),
        Err(_) => UserSettings::default(),
    }
}

/// An export of `data` that carries settings with another theme and tooltip delay.
fn export_with_settings(data: &mut Data) -> PathBuf {
    let config = config_dir(data);
    data.service.set_config_dir(&config);
    user_store(&config)
        .save(&UserSettings {
            theme: ThemeChoice::Light,
            tooltip_delay_ms: 400,
            connect_confirm_above: 25,
            ..UserSettings::default()
        })
        .expect("save settings");
    export_file(data, false)
}

#[test]
fn imported_settings_are_applied_only_when_ticked_and_the_app_is_told_to_reload() {
    let mut data = Data::new();
    let file = export_with_settings(&mut data);

    let plain_dir = tempfile::tempdir().expect("tempdir");
    let mut plain = wizard_with_config(plain_dir.path());
    import_native(&mut plain, &file);
    assert!(plain.wizard.offers_settings());
    let lines = plain.wizard.settings_lines();
    assert!(
        lines
            .iter()
            .any(|line| line.contains("Theme: Dark to Light")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("Tooltip delay: 500 ms to 400 ms"))
    );
    let effect = plain.send(Import::Import);
    assert!(
        !matches!(effect, Some(Effect::Applied { settings: true, .. })),
        "nothing changed"
    );
    assert_eq!(settings_file(plain_dir.path()), UserSettings::default());
    assert!(
        plain
            .wizard
            .report()
            .expect("done")
            .skipped
            .contains(&ItemRef::singleton(ItemKind::Settings))
    );

    let adopting_dir = tempfile::tempdir().expect("tempdir");
    let mut adopting = wizard_with_config(adopting_dir.path());
    import_native(&mut adopting, &file);
    adopting.send(Import::ApplySettings(true));
    let effect = adopting.send(Import::Import);
    assert!(matches!(
        effect,
        Some(Effect::Applied { settings: true, .. })
    ));
    let saved = settings_file(adopting_dir.path());
    assert_eq!(saved.theme, ThemeChoice::Light);
    assert_eq!(saved.tooltip_delay_ms, 400);
    assert_eq!(saved.connect_confirm_above, 25);
    let report: &ImportReport = adopting.wizard.report().expect("done");
    assert!(report.settings_applied.contains(&SettingKey::Theme));
    assert!(report.settings_locked.is_empty());
}

#[test]
fn an_import_that_changed_no_settings_asks_for_no_reload() {
    let mut data = Data::new();
    let file = export_with_settings(&mut data);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut service = ImportExport::default();
    service.set_data_dir(&dir.path().join("data"));
    service.set_config_dir(&dir.path().join("config"));
    let source = ImportSource::Native {
        path: file.clone(),
        passphrase: passphrase(),
    };
    let mut window = previewed(&service, &file, source);
    let mut send = |message| window.update(Message::Import(message), None).request;
    send(Import::ApplySettings(true));
    send(Import::Import);

    let unchanged = send(Import::Applied(Ok(Box::new(
        ImportReport::default().into(),
    ))));
    assert_eq!(unchanged, None);
}

#[test]
fn a_report_that_changed_settings_asks_for_a_reload() {
    let mut data = Data::new();
    let file = export_with_settings(&mut data);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut service = ImportExport::default();
    service.set_data_dir(&dir.path().join("data"));
    service.set_config_dir(&dir.path().join("config"));
    let source = ImportSource::Native {
        path: file.clone(),
        passphrase: passphrase(),
    };
    let mut window = previewed(&service, &file, source);
    let mut send = |message| window.update(Message::Import(message), None).request;
    send(Import::ApplySettings(true));
    send(Import::Import);
    let report = ImportReport {
        settings_applied: vec![SettingKey::Theme],
        ..ImportReport::default()
    };

    let request = send(Import::Applied(Ok(Box::new(report.into()))));

    assert_eq!(
        request,
        Some(super::super::Request::ImportApplied {
            settings: true,
            profiles: false
        })
    );
}

#[test]
fn a_file_without_settings_offers_no_settings_option() {
    let data = Data::new();
    let file = export_file(&data, false);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut wizard = wizard_with_config(dir.path());

    import_native(&mut wizard, &file);

    assert!(!wizard.wizard.offers_settings());
    wizard.send(Import::ApplySettings(true));
    let effect = wizard.send(Import::Import);
    assert!(!matches!(
        effect,
        Some(Effect::Applied { settings: true, .. })
    ));
}

#[test]
fn settings_cannot_be_applied_where_the_service_has_no_config_folder() {
    let mut data = Data::new();
    let file = export_with_settings(&mut data);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut service = ImportExport::default();
    service.set_data_dir(&dir.path().join("data"));

    let failure = service
        .read(ImportSource::Native {
            path: file,
            passphrase: passphrase(),
        })
        .and_then(|loaded| service.prepare(loaded))
        .expect_err("refused");

    assert!(
        matches!(
            &failure,
            ImportFailure::Check(ImportError::SettingsUnavailable)
        ),
        "{failure}"
    );
}

/// The request the Import mode makes once an import with `report` has been applied.
fn request_after(report: ImportReport) -> Option<super::super::Request> {
    let mut data = Data::new();
    let file = export_with_settings(&mut data);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut service = ImportExport::default();
    service.set_data_dir(&dir.path().join("data"));
    service.set_config_dir(&dir.path().join("config"));
    let source = ImportSource::Native {
        path: file.clone(),
        passphrase: passphrase(),
    };
    let mut window = previewed(&service, &file, source);
    let mut send = |message| window.update(Message::Import(message), None).request;
    send(Import::Import);
    send(Import::Applied(Ok(Box::new(report.into()))))
}

fn item(kind: ItemKind) -> ItemRef {
    ItemRef {
        kind,
        id: uuid::Uuid::new_v4(),
    }
}

#[test]
fn an_import_that_wrote_a_profile_asks_the_app_to_reapply_profiles() {
    let wanted = Some(super::super::Request::ImportApplied {
        settings: false,
        profiles: true,
    });
    let added = ImportReport {
        added: vec![item(ItemKind::ProtocolProfile)],
        ..ImportReport::default()
    };

    assert_eq!(request_after(added), wanted);
}

#[test]
fn only_a_written_profile_that_tabs_resolve_counts_as_a_profile_import() {
    let report = |kind| ImportReport {
        added: vec![item(kind)],
        ..ImportReport::default()
    };
    for kind in [
        ItemKind::ColorProfile,
        ItemKind::HighlightProfile,
        ItemKind::KeepaliveProfile,
        ItemKind::ProtocolProfile,
    ] {
        assert!(wrote_profiles(&report(kind)), "{kind}");
        let overwritten = ImportReport {
            overwritten: vec![item(kind)],
            ..ImportReport::default()
        };
        assert!(wrote_profiles(&overwritten), "{kind}");
        let renamed = ImportReport {
            renamed: vec![Renamed {
                from: item(kind),
                to: item(kind),
            }],
            ..ImportReport::default()
        };
        assert!(wrote_profiles(&renamed), "{kind}");
    }
    assert!(!wrote_profiles(&report(ItemKind::Session)));
    assert!(!wrote_profiles(&report(ItemKind::SshConfigProfile)));
}

#[test]
fn an_import_of_settings_and_profiles_asks_for_both() {
    let report = ImportReport {
        added: vec![item(ItemKind::ColorProfile)],
        settings_applied: vec![SettingKey::Theme],
        ..ImportReport::default()
    };

    assert_eq!(
        request_after(report),
        Some(super::super::Request::ImportApplied {
            settings: true,
            profiles: true
        })
    );
}

#[test]
fn an_import_that_wrote_no_profile_asks_for_nothing() {
    let report = ImportReport {
        added: vec![item(ItemKind::Session), item(ItemKind::Folder)],
        skipped: vec![item(ItemKind::ColorProfile)],
        ..ImportReport::default()
    };

    assert_eq!(request_after(report), None);
}

#[test]
fn the_wizard_keeps_scripts_off_when_only_settings_are_ticked() {
    use transitus_core::model::{
        ScriptIdentity, ScriptSettings, ScriptTriggers, TriggerKind, TriggerSpec,
    };

    let identity = ScriptIdentity::parse("network/backup.lua").expect("identity");
    let mut data = Data::new();
    let config = config_dir(&data);
    data.service.set_config_dir(&config);
    ScriptSettings::in_config_dir(&config)
        .update(&identity, |entry| {
            entry.triggers = ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::AppStart)]);
        })
        .expect("script settings");
    let file = export_with_settings(&mut data);
    let dir = tempfile::tempdir().expect("tempdir");
    let library = dir
        .path()
        .join("target-data")
        .join("scripts")
        .join("network");
    std::fs::create_dir_all(&library).expect("library");
    std::fs::write(library.join("backup.lua"), "-- backup\n").expect("script");
    let mut wizard = wizard_with_config(dir.path());
    import_native(&mut wizard, &file);
    let risks = wizard.wizard.risk_lines();
    assert!(
        risks.iter().any(|line| line.contains("network/backup.lua")),
        "{risks:?}"
    );

    wizard.send(Import::ApplySettings(true));
    wizard.send(Import::Import);

    let target = ScriptSettings::in_config_dir(&dir.path().join("target-config")).load();
    let entry = target.entries().expect("readable").get(&identity);
    assert!(
        entry.is_none_or(|entry| entry.triggers.is_empty()),
        "{entry:?}"
    );
    assert_eq!(settings_file(dir.path()).theme, ThemeChoice::Light);
}

#[test]
fn the_app_proxy_and_host_key_checks_are_risks_only_while_settings_are_ticked() {
    let mut data = Data::new();
    let config = config_dir(&data);
    data.service.set_config_dir(&config);
    let mut settings = UserSettings {
        proxy: ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Http,
            host: "proxy.example".into(),
            port: 3128,
            credential: None,
            username: None,
            socks_version: Default::default(),
        }),
        ..UserSettings::default()
    };
    settings.ssh_host_key.strict_kex_required = Some(false);
    user_store(&config).save(&settings).expect("save settings");
    let file = export_file(&data, false);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut wizard = wizard_with_config(dir.path());
    import_native(&mut wizard, &file);
    let about_settings = |wizard: &Wizard| {
        let lines = wizard.wizard.risk_lines().into_iter();
        lines
            .filter(|line| line.starts_with("settings: "))
            .collect::<Vec<_>>()
    };
    assert!(about_settings(&wizard).is_empty());

    wizard.send(Import::ApplySettings(true));

    assert_eq!(
        about_settings(&wizard),
        [
            "settings: sets the proxy of the whole app to HTTP proxy.example:3128",
            "settings: changes the SSH host key checks: strict_kex_required default -> off",
        ]
    );
    wizard.send(Import::ApplySettings(false));
    assert!(about_settings(&wizard).is_empty());
}

#[test]
fn the_window_imports_nothing_when_an_item_changed_since_its_preview() {
    let data = Data::new();
    let file = export_file(&data, false);
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("target-data");
    let mut wizard = wizard_with_config(dir.path());
    import_native(&mut wizard, &file);
    let mut web = session_named(&data_dir(&data), "web");
    web.name = "made meanwhile".into();
    save(&target, &web);

    wizard.send(Import::Import);

    let error = wizard.wizard.failure().expect("refused");
    assert!(error.contains("changed since the preview"), "{error}");
    let store = TypedStore::<Session>::open(&target, STORE_BACKUPS).expect("store");
    assert_eq!(store.list().expect("list"), [web.id]);
}
