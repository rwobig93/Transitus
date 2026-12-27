//! Export and import of broadcast groups, button bar assignments and the portable settings.

use std::collections::BTreeSet;

use transitus_core::button_bar::{BarAssignments, SessionBar};
use transitus_core::model::{BroadcastGroup, BroadcastGroupId, SocksVersion};
use transitus_core::settings::{
    self, ConnectBarChord, LockedFields, Osc52Policy, ProxyConfig, ProxyKind, ProxyMode,
    SshHostKeySettings, ThemeChoice, TimeWindow, UpdateMode, UserSettings,
};

use super::*;
use crate::settings::SettingKey;

fn group(name: &str, sessions: &[&Session]) -> BroadcastGroup {
    BroadcastGroup {
        id: BroadcastGroupId::random(),
        name: name.into(),
        session_ids: sessions.iter().map(|session| session.id).collect(),
        schema_version: BroadcastGroup::SCHEMA_VERSION,
    }
}

fn assignments(
    default_bar: Option<&ButtonBar>,
    overrides: &[(&Session, &ButtonBar)],
) -> BarAssignments {
    BarAssignments {
        default_bar: default_bar.map(|bar| bar.id),
        overrides: overrides
            .iter()
            .map(|(session, bar)| SessionBar {
                session: session.id,
                bar: bar.id,
            })
            .collect(),
        schema_version: BarAssignments::SCHEMA_VERSION,
    }
}

impl Install {
    pub(super) fn config(&self) -> std::path::PathBuf {
        self._dir.path().join("config")
    }

    pub(super) fn settings_folder(&self) -> SettingsFolder {
        SettingsFolder::new(&self.config()).with_locked(LockedFields::default())
    }

    pub(super) fn set_settings(&self, user: &UserSettings) {
        settings::open_store(&self.config())
            .expect("settings store")
            .save(user)
            .expect("save settings");
    }

    fn user_settings(&self) -> UserSettings {
        self.settings_folder().current().expect("settings")
    }

    fn assignments(&self) -> Option<BarAssignments> {
        self.stores.assignments().expect("assignments")
    }

    fn save_assignments(&self, assignments: &BarAssignments) {
        self.stores
            .bar_assignments
            .save(assignments)
            .expect("save assignments");
    }

    pub(super) fn export_with_settings(&self, selection: &Selection) -> Vec<u8> {
        let folder = self.settings_folder();
        Exporter::new(&self.stores)
            .with_vault(&self.vault)
            .with_settings(&folder)
            .with_kdf(FAST)
            .export(selection, &passphrase(PASSPHRASE))
            .expect("export")
    }

    /// Imports with the settings folder of this install; `settings` is the opt-in.
    fn import_with_settings(
        &mut self,
        bytes: &[u8],
        resolutions: &Resolutions,
        locked: LockedFields,
        settings: bool,
    ) -> Result<ImportReport> {
        let folder = SettingsFolder::new(&self.config()).with_locked(locked);
        let bundle = NativeImporter::new(passphrase(PASSPHRASE)).parse(bytes)?;
        let target = ImportTarget::new(&self.stores, &NoScriptEngine)
            .with_vault(&mut self.vault)
            .with_settings(&folder);
        let mut preview = ImportPreview::new(bundle, &target)?;
        preview.apply_imported_settings(settings);
        let mut target = ImportTarget::new(&self.stores, &NoScriptEngine)
            .with_vault(&mut self.vault)
            .with_settings(&folder);
        preview.apply(resolutions, &mut target)
    }
}

fn renamed_to(report: &ImportReport, from: ItemRef) -> Uuid {
    report
        .renamed
        .iter()
        .find(|renamed| renamed.from == from)
        .expect("renamed")
        .to
        .id
}

fn item(kind: ItemKind, id: Uuid) -> ItemRef {
    ItemRef { kind, id }
}

#[test]
fn groups_and_assignments_follow_session_and_bar_renames() {
    let source = Install::new();
    let (a, b) = (ssh_session("a", None), ssh_session("b", None));
    let (one, two) = (bar("One", "one\\r"), bar("Two", "two\\r"));
    let team = group("Team", &[&a, &b]);
    for session in [&a, &b] {
        source.save(session);
    }
    for bar in [&one, &two] {
        source.save(bar);
    }
    source.save(&team);
    source.save_assignments(&assignments(Some(&one), &[(&a, &two)]));
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let mut target = Install::new();
    target.save(&Session {
        name: "a here".into(),
        ..a.clone()
    });
    target.save(&ButtonBar {
        name: "Two here".into(),
        ..two.clone()
    });
    let report = target
        .import(&file, &Resolutions::all(ConflictResolution::Rename))
        .expect("import");

    let new_a = renamed_to(&report, item(ItemKind::Session, a.id.0));
    let new_two = renamed_to(&report, item(ItemKind::ButtonBar, two.id.0));
    let stored = target.load(&team).expect("group imported");
    assert_eq!(stored.session_ids, [SessionId(new_a), b.id]);
    let stored = target.assignments().expect("assignments imported");
    assert_eq!(stored.default_bar, Some(one.id));
    assert_eq!(
        stored.overrides,
        [SessionBar {
            session: SessionId(new_a),
            bar: ButtonBarId(new_two)
        }]
    );
    assert!(
        report
            .added
            .contains(&ItemRef::singleton(ItemKind::BarAssignments))
    );
}

#[test]
fn a_renamed_group_gets_only_its_own_new_id() {
    let source = Install::new();
    let a = ssh_session("a", None);
    let team = group("Team", &[&a]);
    source.save(&a);
    source.save(&team);
    let file = source.export(&Selection {
        broadcast_groups: vec![team.id],
        ..Selection::default()
    });

    let mut target = Install::new();
    target.save(&BroadcastGroup {
        name: "Team here".into(),
        ..team.clone()
    });
    let report = target
        .import(&file, &Resolutions::all(ConflictResolution::Rename))
        .expect("import");

    let new_id = renamed_to(&report, item(ItemKind::BroadcastGroup, team.id.0));
    let copy = target
        .stores
        .broadcast_groups
        .load(BroadcastGroupId(new_id))
        .expect("copy")
        .into_value();
    assert_eq!(copy.session_ids, [a.id]);
    assert!(copy.name.ends_with(RENAMED_SUFFIX));
    assert_eq!(target.load(&team).expect("kept").name, "Team here");
}

#[test]
fn a_ticked_group_brings_every_session_it_lists() {
    let source = Install::new();
    let top = folder("Top", None);
    let (a, b) = (ssh_session("a", top.id), ssh_session("b", None));
    let stray = ssh_session("stray", None);
    let team = group("Team", &[&a, &b]);
    source.save(&top);
    for session in [&a, &b, &stray] {
        source.save(session);
    }
    source.save(&team);

    let bundle = Exporter::new(&source.stores)
        .bundle(&Selection {
            broadcast_groups: vec![team.id],
            ..Selection::default()
        })
        .expect("bundle");

    let names: BTreeSet<_> = bundle
        .entities
        .sessions
        .iter()
        .map(|session| session.name.as_str())
        .collect();
    assert_eq!(names, BTreeSet::from(["a", "b"]));
    assert_eq!(bundle.entities.folders, [top]);
    assert_eq!(bundle.entities.broadcast_groups, [team]);
}

#[test]
fn assignments_leave_out_what_the_export_does_not_hold_and_bring_the_default_bar() {
    let source = Install::new();
    let (a, b) = (ssh_session("a", None), ssh_session("b", None));
    let (default, kept, other) = (bar("Default", "d"), bar("Kept", "k"), bar("Other", "o"));
    for session in [&a, &b] {
        source.save(session);
    }
    for bar in [&default, &kept, &other] {
        source.save(bar);
    }
    source.save_assignments(&assignments(
        Some(&default),
        &[(&a, &kept), (&a, &other), (&b, &kept)],
    ));
    let selection = Selection {
        sessions: vec![a.id],
        button_bars: vec![kept.id],
        bar_assignments: true,
        ..Selection::default()
    };

    let bundle = Exporter::new(&source.stores)
        .bundle(&selection)
        .expect("bundle");

    let bars: HashSet<_> = bundle
        .entities
        .button_bars
        .iter()
        .map(|bar| bar.id)
        .collect();
    assert_eq!(bars, HashSet::from([default.id, kept.id]));
    let exported = bundle.entities.bar_assignments.expect("assignments");
    assert_eq!(exported.default_bar, Some(default.id));
    assert_eq!(
        exported.overrides,
        [SessionBar {
            session: a.id,
            bar: kept.id
        }],
        "the other bar and the other session are not in the file"
    );

    let none = Exporter::new(&source.stores)
        .bundle(&Selection {
            bar_assignments: false,
            ..selection
        })
        .expect("bundle");
    assert_eq!(none.entities.bar_assignments, None);
}

#[test]
fn assignments_merge_override_by_override_and_the_import_wins_only_for_sessions_it_writes() {
    let source = Install::new();
    let (new, kept, replaced) = (
        ssh_session("new", None),
        ssh_session("kept", None),
        ssh_session("replaced", None),
    );
    let (one, two, three) = (bar("One", "1"), bar("Two", "2"), bar("Three", "3"));
    for session in [&new, &kept, &replaced] {
        source.save(session);
    }
    for bar in [&one, &two, &three] {
        source.save(bar);
    }
    source.save_assignments(&assignments(
        Some(&one),
        &[(&new, &one), (&kept, &one), (&replaced, &one)],
    ));
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let mut target = Install::new();
    target.save(&kept);
    target.save(&Session {
        name: "replaced here".into(),
        ..replaced.clone()
    });
    let local = ssh_session("local", None);
    target.save(&local);
    target.save_assignments(&assignments(
        Some(&two),
        &[(&kept, &three), (&replaced, &three), (&local, &three)],
    ));

    let report = target
        .import(&file, &Resolutions::all(ConflictResolution::Overwrite))
        .expect("import");

    assert!(
        report
            .overwritten
            .contains(&item(ItemKind::Session, replaced.id.0))
    );
    let merged = target.assignments().expect("assignments");
    assert_eq!(merged.default_bar, Some(two.id), "the stored default stays");
    let of = |session: &Session| {
        merged
            .bar_for(Some(session.id))
            .filter(|_| merged.has_override(session.id))
    };
    assert_eq!(
        of(&new),
        Some(one.id),
        "an imported session gets its override"
    );
    assert_eq!(
        of(&replaced),
        Some(one.id),
        "a written session takes the imported one"
    );
    assert_eq!(
        of(&kept),
        Some(three.id),
        "an untouched session keeps its own"
    );
    assert_eq!(of(&local), Some(three.id), "other sessions are not touched");
}

#[test]
fn nothing_new_in_the_assignments_is_identical() {
    let source = Install::new();
    let a = ssh_session("a", None);
    let one = bar("One", "1");
    source.save(&a);
    source.save(&one);
    source.save_assignments(&assignments(Some(&one), &[(&a, &one)]));
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let mut target = Install::new();
    let first = target.import(&file, &Resolutions::new()).expect("first");
    let second = target.import(&file, &Resolutions::new()).expect("second");

    let singleton = ItemRef::singleton(ItemKind::BarAssignments);
    assert!(first.added.contains(&singleton));
    assert!(second.skipped.contains(&singleton));
    assert!(second.added.is_empty());
}

#[test]
fn a_bundle_without_the_new_kinds_writes_none_of_their_keys() {
    let json = serde_json::to_value(Entities::default()).expect("json");
    let keys: Vec<_> = json.as_object().expect("object").keys().cloned().collect();

    for key in ["broadcast_groups", "bar_assignments", "settings"] {
        assert!(!keys.contains(&key.to_owned()), "{key} written for nothing");
    }
    let empty = serde_json::from_value::<Entities>(json).expect("an older payload reads");
    assert_eq!(empty, Entities::default());
}

#[test]
fn an_unknown_key_in_the_settings_section_is_refused() {
    let user = UserSettings::default();
    let mut json = serde_json::to_value(Entities {
        settings: Some(PortableSettings::of(&user)),
        ..Entities::default()
    })
    .expect("json");
    assert!(serde_json::from_value::<Entities>(json.clone()).is_ok());

    json["settings"]["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<Entities>(json.clone()).is_err());
    json["settings"]
        .as_object_mut()
        .expect("settings")
        .remove("extra");
    json["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<Entities>(json).is_err());
}

fn custom_proxy(credential: Option<CredentialRef>) -> ProxyMode {
    ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Http,
        host: "proxy.example".into(),
        port: 3128,
        credential,
        username: Some("alice".into()),
        socks_version: SocksVersion::default(),
    })
}

/// Settings that differ from the defaults in every portable field.
pub(super) fn changed_settings(credential: Option<CredentialRef>) -> UserSettings {
    UserSettings {
        theme: ThemeChoice::Light,
        connect_bar_chord: ConnectBarChord::Off,
        tooltip_delay_ms: 5000,
        connect_confirm_above: 40,
        update_mode: UpdateMode::Auto {
            install_window: TimeWindow::try_new(2, 0, 4, 30).expect("window"),
        },
        update_checks: false,
        vault_idle_lock_minutes: Some(5),
        lock_vault_on_screen_lock: true,
        close_tab_on_disconnect: true,
        confirm_close_live_sessions: false,
        collapse_session_list_on_open: false,
        editor_collapse_sections: false,
        editor_expand_on_search: false,
        clear_scrollback_on_reconnect: true,
        history_max: 50,
        history_clear_on_exit: false,
        mark_downloads: false,
        session_log_retention_days: Some(30),
        app_log_retention_days: 30,
        session_log_name_format: Some("{date}_{host}.log".into()),
        osc52_policy: Osc52Policy::Deny,
        proxy: custom_proxy(credential),
        ssh_host_key: SshHostKeySettings {
            tofu: Some(false),
            strict_kex_required: Some(true),
            allow_legacy_hostkey_algos: Some(true),
        },
        ..UserSettings::default()
    }
}

/// A settings file that carries the machine-local and security settings too.
fn local_settings() -> UserSettings {
    UserSettings {
        custom_theme: Some("my-theme".into()),
        window_mode: settings::WindowMode::SessionList,
        title_bar: settings::TitleBarStyle::Native,
        local_api_enabled: false,
        log_level: settings::LogLevel::Trace,
        pkcs11_module_path: Some("/opt/pkcs11.so".into()),
        script_library_dir: Some("/srv/scripts".into()),
        ..UserSettings::default()
    }
}

#[test]
fn settings_are_applied_only_with_the_option() {
    let source = Install::new();
    source.set_settings(&UserSettings {
        ..changed_settings(None)
    });
    let file = source.export_with_settings(&Selection {
        settings: true,
        ..Selection::default()
    });
    let mut target = Install::new();
    let before = UserSettings::default();

    let report = target
        .import_with_settings(&file, &Resolutions::new(), LockedFields::default(), false)
        .expect("import");
    assert_eq!(
        target.user_settings(),
        before,
        "nothing changed without the option"
    );
    assert!(report.settings_applied.is_empty());
    assert!(
        report
            .skipped
            .contains(&ItemRef::singleton(ItemKind::Settings))
    );

    let report = target
        .import_with_settings(&file, &Resolutions::new(), LockedFields::default(), true)
        .expect("import");
    assert_eq!(report.settings_applied.len(), SettingKey::ALL.len());
    assert_eq!(
        PortableSettings::of(&target.user_settings()),
        PortableSettings::of(&changed_settings(None))
    );
}

#[test]
fn imported_settings_keep_every_setting_that_is_not_portable() {
    let source = Install::new();
    source.set_settings(&changed_settings(None));
    let file = source.export_with_settings(&Selection {
        settings: true,
        ..Selection::default()
    });
    let mut target = Install::new();
    target.set_settings(&local_settings());

    target
        .import_with_settings(&file, &Resolutions::new(), LockedFields::default(), true)
        .expect("import");

    let after = target.user_settings();
    let local = local_settings();
    assert_eq!(after.theme, ThemeChoice::Light);
    assert_eq!(after.custom_theme, local.custom_theme);
    assert_eq!(after.window_mode, local.window_mode);
    assert_eq!(after.title_bar, local.title_bar);
    assert_eq!(after.local_api_enabled, local.local_api_enabled);
    assert_eq!(after.log_level, local.log_level);
    assert_eq!(after.pkcs11_module_path, local.pkcs11_module_path);
    assert_eq!(after.script_library_dir, local.script_library_dir);
}

#[test]
fn locked_settings_are_skipped_and_listed() {
    let source = Install::new();
    source.set_settings(&changed_settings(None));
    let file = source.export_with_settings(&Selection {
        settings: true,
        ..Selection::default()
    });
    let mut target = Install::new();
    let locked = LockedFields {
        theme: true,
        proxy: true,
        ssh_host_key_tofu: true,
        connect_confirm_above: true,
        ..LockedFields::default()
    };

    let preview_folder = SettingsFolder::new(&target.config()).with_locked(locked);
    let bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&file)
        .expect("parse");
    let preview = ImportPreview::new(
        bundle,
        &ImportTarget::new(&target.stores, &NoScriptEngine).with_settings(&preview_folder),
    )
    .expect("preview");
    let marked: BTreeSet<_> = preview
        .settings_changes()
        .iter()
        .filter(|change| change.locked)
        .map(|change| change.key.name())
        .collect();
    assert_eq!(
        marked,
        BTreeSet::from([
            "theme",
            "proxy",
            "ssh_host_key.tofu",
            "connect_confirm_above"
        ])
    );
    let theme = preview
        .settings_changes()
        .iter()
        .find(|change| change.key == SettingKey::Theme)
        .expect("theme listed");
    assert_eq!((theme.old.as_str(), theme.new.as_str()), ("Dark", "Light"));

    let report = target
        .import_with_settings(&file, &Resolutions::new(), locked, true)
        .expect("import");

    let after = target.user_settings();
    let defaults = UserSettings::default();
    assert_eq!(after.theme, defaults.theme);
    assert_eq!(after.proxy, defaults.proxy);
    assert_eq!(after.ssh_host_key.tofu, defaults.ssh_host_key.tofu);
    assert_eq!(after.tooltip_delay_ms, 5000);
    assert_eq!(
        after.connect_confirm_above, defaults.connect_confirm_above,
        "a managed threshold stays"
    );
    assert_eq!(after.ssh_host_key.strict_kex_required, Some(true));
    let skipped: BTreeSet<_> = report
        .settings_locked
        .iter()
        .map(|key| key.name())
        .collect();
    assert_eq!(skipped, marked);
    assert_eq!(report.settings_applied.len(), SettingKey::ALL.len() - 4);
}

#[test]
fn settings_are_not_exported_unless_selected_and_need_a_settings_folder() {
    let source = Install::new();
    source.set_settings(&changed_settings(None));

    let without = Exporter::new(&source.stores)
        .bundle(&Selection::default())
        .expect("bundle");
    assert_eq!(without.entities.settings, None);
    let everything = Exporter::new(&source.stores)
        .bundle(&Selection::everything(&source.stores).expect("everything"))
        .expect("bundle");
    assert_eq!(everything.entities.settings, None);

    let wanted = Selection {
        settings: true,
        ..Selection::default()
    };
    assert!(matches!(
        Exporter::new(&source.stores).bundle(&wanted),
        Err(ImportError::SettingsUnavailable)
    ));
    let folder = source.settings_folder();
    let with = Exporter::new(&source.stores)
        .with_settings(&folder)
        .bundle(&wanted)
        .expect("bundle");
    assert!(with.entities.settings.is_some());
}

#[test]
fn a_file_with_settings_is_refused_where_there_is_no_settings_folder() {
    let source = Install::new();
    source.set_settings(&changed_settings(None));
    let file = source.export_with_settings(&Selection {
        settings: true,
        ..Selection::default()
    });

    let mut target = Install::new();

    assert!(matches!(
        target.preview(&file),
        Err(ImportError::SettingsUnavailable)
    ));
}

#[test]
fn the_proxy_login_joins_the_export_only_with_credentials_and_never_its_value() {
    let mut source = Install::new();
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(SENTINEL.to_owned())));
    source.vault.put_entry(&entry).expect("put entry");
    source.set_settings(&changed_settings(Some(entry.id)));
    let folder = source.settings_folder();
    let exporter = Exporter::new(&source.stores)
        .with_vault(&source.vault)
        .with_settings(&folder);
    let selection = Selection {
        settings: true,
        include_credentials: true,
        ..Selection::default()
    };

    let with = exporter.bundle(&selection).expect("bundle");
    assert_eq!(with.credentials.len(), 1);
    assert_eq!(with.credentials[0].id, entry.id);
    let settings = with.entities.settings.as_ref().expect("settings");
    assert_eq!(settings.credential(), Some(entry.id));
    let entities = serde_json::to_string(&with.entities).expect("json");
    assert!(entities.contains(&entry.id.0.to_string()));
    assert!(entities.contains("alice"));
    assert!(!entities.contains(SENTINEL), "no value in the entities");

    let without = exporter
        .bundle(&Selection {
            include_credentials: false,
            ..selection
        })
        .expect("bundle");
    assert!(without.credentials.is_empty());
}

#[test]
fn an_imported_proxy_login_that_is_left_out_is_cleared() {
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(SENTINEL.to_owned())));
    let mut bundle = ImportBundle {
        entities: Entities {
            settings: Some(PortableSettings::of(&changed_settings(Some(entry.id)))),
            ..Entities::default()
        },
        ..ImportBundle::default()
    };

    let cleared = bundle.without_credential_refs(&HashSet::from([entry.id]));

    assert_eq!(cleared.len(), 1);
    assert_eq!(
        bundle.entities.settings.expect("settings").credential(),
        None
    );
}

#[test]
fn an_invalid_imported_proxy_is_refused() {
    let mut user = changed_settings(Some(CredentialRef::random()));
    if let ProxyMode::Custom(config) = &mut user.proxy {
        config.kind = ProxyKind::Socks;
        config.socks_version = SocksVersion::V4;
    }
    let bundle = ImportBundle {
        entities: Entities {
            settings: Some(PortableSettings::of(&user)),
            ..Entities::default()
        },
        ..ImportBundle::default()
    };

    assert!(matches!(bundle.validate(), Err(ImportError::Invalid(_))));
}

/// Every field of [`UserSettings`] is either in the portable subset or listed as excluded, so a
/// new setting forces a decision here.
#[test]
fn every_user_setting_is_classified() {
    let full = UserSettings {
        custom_theme: Some("theme".into()),
        pkcs11_module_path: Some("/module".into()),
        script_library_dir: Some("/scripts".into()),
        session_log_retention_days: Some(1),
        session_log_name_format: Some("{session}.log".into()),
        windows_not_remembered: ["profiles".to_owned()].into(),
        ..UserSettings::default()
    };
    let json = serde_json::to_value(&full).expect("json");
    let fields: BTreeSet<&str> = json
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();

    let included: BTreeSet<&str> = PortableSettings::INCLUDED.into_iter().collect();
    let excluded: BTreeSet<&str> = PortableSettings::EXCLUDED.into_iter().collect();
    assert!(included.is_disjoint(&excluded), "a field is on both sides");
    let classified: BTreeSet<&str> = included.union(&excluded).copied().collect();
    assert_eq!(
        fields, classified,
        "a UserSettings field is neither portable nor excluded"
    );
}

#[test]
fn an_export_without_the_screen_lock_switch_imports_it_as_off() {
    let mut json =
        serde_json::to_value(PortableSettings::of(&changed_settings(None))).expect("json");
    assert_eq!(json["lock_vault_on_screen_lock"], true);
    json.as_object_mut()
        .expect("object")
        .remove("lock_vault_on_screen_lock");
    let old: PortableSettings = serde_json::from_value(json).expect("an older export loads");
    assert!(!old.lock_vault_on_screen_lock);
}

#[test]
fn an_import_leaves_the_vault_lock_settings_alone_while_a_policy_manages_them() {
    let locked = LockedFields {
        vault_idle_lock_minutes: true,
        lock_vault_on_screen_lock: true,
        ..LockedFields::default()
    };
    let mut user = UserSettings::default();
    let result = PortableSettings::of(&changed_settings(None)).apply_to(&mut user, &locked);

    assert_eq!(user.vault_idle_lock_minutes, Some(1_440));
    assert!(!user.lock_vault_on_screen_lock);
    assert!(result.locked.contains(&SettingKey::VaultIdleLock));
    assert!(result.locked.contains(&SettingKey::LockOnScreenLock));
}

#[test]
fn an_export_without_the_close_tab_switch_imports_it_as_off_and_a_current_one_applies() {
    let mut json =
        serde_json::to_value(PortableSettings::of(&changed_settings(None))).expect("json");
    assert_eq!(json["close_tab_on_disconnect"], true);
    json.as_object_mut()
        .expect("object")
        .remove("close_tab_on_disconnect");
    let old: PortableSettings = serde_json::from_value(json).expect("an older export loads");
    assert!(!old.close_tab_on_disconnect);

    let mut user = UserSettings::default();
    PortableSettings::of(&changed_settings(None)).apply_to(&mut user, &LockedFields::default());
    assert!(user.close_tab_on_disconnect);
}

#[test]
fn an_export_without_the_collapse_switch_imports_it_as_on_and_a_current_one_applies() {
    let mut json =
        serde_json::to_value(PortableSettings::of(&changed_settings(None))).expect("json");
    assert_eq!(json["collapse_session_list_on_open"], false);
    json.as_object_mut()
        .expect("object")
        .remove("collapse_session_list_on_open");
    let old: PortableSettings = serde_json::from_value(json).expect("an older export loads");
    assert!(old.collapse_session_list_on_open);

    let mut user = UserSettings::default();
    PortableSettings::of(&changed_settings(None)).apply_to(&mut user, &LockedFields::default());
    assert!(!user.collapse_session_list_on_open);

    let locked = LockedFields {
        collapse_session_list_on_open: true,
        ..LockedFields::default()
    };
    let mut user = UserSettings::default();
    let result = PortableSettings::of(&changed_settings(None)).apply_to(&mut user, &locked);
    assert!(user.collapse_session_list_on_open);
    assert!(
        result
            .locked
            .contains(&SettingKey::CollapseSessionListOnOpen)
    );
}

#[test]
fn an_export_without_the_editor_section_switches_imports_them_as_on_and_a_current_one_applies() {
    let mut json =
        serde_json::to_value(PortableSettings::of(&changed_settings(None))).expect("json");
    assert_eq!(json["editor_collapse_sections"], false);
    assert_eq!(json["editor_expand_on_search"], false);
    let object = json.as_object_mut().expect("object");
    object.remove("editor_collapse_sections");
    object.remove("editor_expand_on_search");
    let old: PortableSettings = serde_json::from_value(json).expect("an older export loads");
    assert!(old.editor_collapse_sections);
    assert!(old.editor_expand_on_search);

    let mut user = UserSettings::default();
    PortableSettings::of(&changed_settings(None)).apply_to(&mut user, &LockedFields::default());
    assert!(!user.editor_collapse_sections);
    assert!(!user.editor_expand_on_search);

    let locked = LockedFields {
        editor_collapse_sections: true,
        editor_expand_on_search: true,
        ..LockedFields::default()
    };
    let mut user = UserSettings::default();
    let result = PortableSettings::of(&changed_settings(None)).apply_to(&mut user, &locked);
    assert!(user.editor_collapse_sections);
    assert!(user.editor_expand_on_search);
    assert!(result.locked.contains(&SettingKey::EditorCollapseSections));
    assert!(result.locked.contains(&SettingKey::EditorExpandOnSearch));
}

#[test]
fn an_export_without_the_clear_scrollback_switch_imports_it_as_off_and_a_current_one_applies() {
    let mut json =
        serde_json::to_value(PortableSettings::of(&changed_settings(None))).expect("json");
    assert_eq!(json["clear_scrollback_on_reconnect"], true);
    json.as_object_mut()
        .expect("object")
        .remove("clear_scrollback_on_reconnect");
    let old: PortableSettings = serde_json::from_value(json).expect("an older export loads");
    assert!(!old.clear_scrollback_on_reconnect);

    let mut user = UserSettings::default();
    PortableSettings::of(&changed_settings(None)).apply_to(&mut user, &LockedFields::default());
    assert!(user.clear_scrollback_on_reconnect);

    let locked = LockedFields {
        clear_scrollback_on_reconnect: true,
        ..LockedFields::default()
    };
    let mut user = UserSettings::default();
    let result = PortableSettings::of(&changed_settings(None)).apply_to(&mut user, &locked);
    assert!(!user.clear_scrollback_on_reconnect);
    assert!(
        result
            .locked
            .contains(&SettingKey::ClearScrollbackOnReconnect)
    );
}

#[test]
fn an_export_without_the_history_settings_imports_the_defaults_and_a_current_one_applies() {
    let mut json =
        serde_json::to_value(PortableSettings::of(&changed_settings(None))).expect("json");
    assert_eq!(json["history_max"], 50);
    assert_eq!(json["history_clear_on_exit"], false);
    let object = json.as_object_mut().expect("object");
    object.remove("history_max");
    object.remove("history_clear_on_exit");
    let old: PortableSettings = serde_json::from_value(json).expect("an older export loads");
    assert_eq!(old.history_max, UserSettings::DEFAULT_HISTORY_MAX);
    assert!(old.history_clear_on_exit);

    let mut user = UserSettings::default();
    let applied =
        PortableSettings::of(&changed_settings(None)).apply_to(&mut user, &LockedFields::default());
    assert_eq!(user.history_max, 50);
    assert!(!user.history_clear_on_exit);
    assert!(applied.applied.contains(&SettingKey::HistoryMax));
    assert!(applied.applied.contains(&SettingKey::HistoryClearOnExit));
    assert!(applied.locked.is_empty(), "no policy manages them");
    assert_eq!(SettingKey::HistoryMax.name(), "history_max");
    assert_eq!(
        SettingKey::HistoryClearOnExit.name(),
        "history_clear_on_exit"
    );
}

#[test]
fn an_export_without_the_mark_downloads_setting_imports_it_as_on_and_a_current_one_applies() {
    let mut json =
        serde_json::to_value(PortableSettings::of(&changed_settings(None))).expect("json");
    assert_eq!(json["mark_downloads"], false);
    json.as_object_mut()
        .expect("object")
        .remove("mark_downloads");
    let old: PortableSettings = serde_json::from_value(json).expect("an older export loads");
    assert!(old.mark_downloads);

    let mut user = UserSettings::default();
    let applied =
        PortableSettings::of(&changed_settings(None)).apply_to(&mut user, &LockedFields::default());
    assert!(!user.mark_downloads);
    assert!(applied.applied.contains(&SettingKey::MarkDownloads));
    assert_eq!(SettingKey::MarkDownloads.name(), "mark_downloads");
}

#[test]
fn an_export_without_the_log_name_format_imports_the_default_name() {
    let mut json =
        serde_json::to_value(PortableSettings::of(&changed_settings(None))).expect("json");
    assert_eq!(json["session_log_name_format"], "{date}_{host}.log");
    json.as_object_mut()
        .expect("object")
        .remove("session_log_name_format");
    let old: PortableSettings = serde_json::from_value(json).expect("an older export loads");
    assert_eq!(old.session_log_name_format, None);

    let mut user = changed_settings(None);
    old.apply_to(&mut user, &LockedFields::default());
    assert_eq!(
        user.session_log_name_format, None,
        "the import sets it back"
    );
}

#[test]
fn an_export_without_the_connect_confirm_threshold_imports_the_default() {
    let mut json =
        serde_json::to_value(PortableSettings::of(&changed_settings(None))).expect("json");
    assert_eq!(json["connect_confirm_above"], 40);
    json.as_object_mut()
        .expect("object")
        .remove("connect_confirm_above");
    let old: PortableSettings = serde_json::from_value(json).expect("an older export loads");
    assert_eq!(old.connect_confirm_above, 5);
}

#[test]
fn every_portable_field_has_a_key_and_nothing_else_is_written() {
    let portable = PortableSettings::of(&changed_settings(Some(CredentialRef::random())));
    let changes = portable.changes(&UserSettings::default(), &LockedFields::default());
    assert_eq!(changes.len(), SettingKey::ALL.len(), "{changes:?}");

    let json = serde_json::to_value(&portable).expect("json");
    let written: BTreeSet<&str> = json
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        written.len(),
        SettingKey::ALL.len(),
        "one written field per key"
    );
    for excluded in PortableSettings::EXCLUDED {
        assert!(!written.contains(excluded), "{excluded} is exported");
    }
    // Only a reference to the vault can be held, never a value.
    let PortableSettings {
        theme: _,
        connect_bar_chord: _,
        tooltip_delay_ms: _,
        connect_confirm_above: _,
        update_mode: _,
        update_checks: _,
        vault_idle_lock_minutes: _,
        lock_vault_on_screen_lock: _,
        close_tab_on_disconnect: _,
        confirm_close_live_sessions: _,
        collapse_session_list_on_open: _,
        editor_collapse_sections: _,
        editor_expand_on_search: _,
        clear_scrollback_on_reconnect: _,
        history_max: _,
        history_clear_on_exit: _,
        mark_downloads: _,
        session_log_retention_days: _,
        app_log_retention_days: _,
        osc52_policy: _,
        proxy,
        host_key_tofu: _,
        host_key_strict_kex_required: _,
        host_key_allow_legacy_algorithms: _,
        session_log_name_format: _,
    } = portable;
    let ProxyMode::Custom(ProxyConfig { credential, .. }) = proxy else {
        unreachable!("the sample proxy is custom")
    };
    let _: Option<CredentialRef> = credential;
}

/// Reads like a settings folder but cannot be written, so the settings step - the last write
/// of an import - fails after everything else was written.
struct UnwritableSettings(SettingsFolder);

impl SettingsAccess for UnwritableSettings {
    fn current(&self) -> Result<UserSettings> {
        self.0.current()
    }

    fn locked(&self) -> Result<LockedFields> {
        self.0.locked()
    }

    fn update(&self, _change: &mut dyn FnMut(&mut UserSettings)) -> Result<()> {
        Err(ImportError::SettingsUnavailable)
    }
}

impl Install {
    fn import_failing_at_the_settings_step(&mut self, bytes: &[u8]) -> Result<ImportReport> {
        let settings = UnwritableSettings(self.settings_folder());
        let bundle = NativeImporter::new(passphrase(PASSPHRASE)).parse(bytes)?;
        let target = ImportTarget::new(&self.stores, &NoScriptEngine).with_settings(&settings);
        let mut preview = ImportPreview::new(bundle, &target)?;
        preview.apply_imported_settings(true);
        let mut target = ImportTarget::new(&self.stores, &NoScriptEngine)
            .with_vault(&mut self.vault)
            .with_settings(&settings);
        preview.apply(&Resolutions::new(), &mut target)
    }
}

#[test]
fn a_failed_settings_step_restores_the_assignments_and_removes_the_written_items() {
    let source = Install::new();
    let (a, one) = (ssh_session("a", None), bar("One", "one\r"));
    source.save(&a);
    source.save(&one);
    source.save_assignments(&assignments(Some(&one), &[(&a, &one)]));
    source.set_settings(&changed_settings(None));
    let file = source.export_with_settings(&Selection {
        sessions: vec![a.id],
        button_bars: vec![one.id],
        bar_assignments: true,
        settings: true,
        ..Selection::default()
    });

    // Nothing stored before the import: no assignments are left afterwards.
    let mut empty = Install::new();
    let result = empty.import_failing_at_the_settings_step(&file);
    assert!(
        matches!(&result, Err(ImportError::Aborted(cause)) if matches!(**cause, ImportError::SettingsUnavailable)),
        "{result:?}"
    );
    assert_eq!(
        empty.assignments().unwrap_or_default(),
        BarAssignments::new()
    );
    assert_eq!(empty.count::<Session>(), 0);
    assert_eq!(empty.count::<ButtonBar>(), 0);

    // Assignments stored before the import come back exactly.
    let mut stored = Install::new();
    let (other, kept) = (ssh_session("other", None), bar("Kept", "kept\r"));
    stored.save(&other);
    stored.save(&kept);
    let before = assignments(None, &[(&other, &kept)]);
    stored.save_assignments(&before);
    let result = stored.import_failing_at_the_settings_step(&file);
    assert!(matches!(result, Err(ImportError::Aborted(_))));
    assert_eq!(stored.assignments(), Some(before));
    assert_eq!(stored.count::<Session>(), 1);
    assert!(stored.load(&a).is_none());
    assert_eq!(stored.user_settings(), UserSettings::default());
}

#[test]
fn an_export_without_the_live_close_switch_imports_it_as_on_and_a_current_one_applies() {
    let settings = UserSettings {
        confirm_close_live_sessions: false,
        ..UserSettings::default()
    };
    let mut json = serde_json::to_value(PortableSettings::of(&settings)).expect("json");
    assert_eq!(json["confirm_close_live_sessions"], false);
    let current: PortableSettings = serde_json::from_value(json.clone()).expect("current");
    assert!(!current.confirm_close_live_sessions);

    json.as_object_mut()
        .expect("object")
        .remove("confirm_close_live_sessions");
    let old: PortableSettings = serde_json::from_value(json).expect("older");

    assert!(old.confirm_close_live_sessions);
}
