//! Export and import of the script choices and triggers.

use std::collections::BTreeMap;

use transitus_core::model::{
    AskSetting, DefaultValue, ScriptEntry, ScriptIdentity, ScriptResultWindow, ScriptSecretName,
    ScriptSettings, ScriptTriggers, SessionScope, TriggerKind, TriggerSpec,
};
use transitus_core::settings::{Weekday, Weekdays};

use super::*;
use crate::scripts::{ScriptCatalog, ScriptConfigAccess, ScriptConfigFolder, ScriptState};

const SECRET_NAME: &str = "netbox-token";
const LIBRARY: &str = "network/backup.lua";
const BUILTIN: &str = "builtin:sysadmin/audit.py";
const GONE: &str = "network/gone.lua";

struct Installed(&'static [&'static str]);

impl ScriptCatalog for Installed {
    fn contains(&self, id: &ScriptIdentity) -> bool {
        self.0.contains(&id.as_str())
    }
}

fn id(text: &str) -> ScriptIdentity {
    ScriptIdentity::parse(text).expect("identity")
}

fn triggers() -> ScriptTriggers {
    ScriptTriggers::new(vec![
        TriggerSpec::new(TriggerKind::AppStart),
        TriggerSpec {
            enabled: false,
            ..TriggerSpec::new(TriggerKind::Every { minutes: 30 })
        },
    ])
}

impl Install {
    fn scripts(&self) -> ScriptSettings {
        ScriptSettings::in_config_dir(&self.config())
    }

    fn choose(&self, script: &str, change: impl FnOnce(&mut ScriptEntry)) {
        self.scripts().update(&id(script), change).expect("update");
    }

    fn entry(&self, script: &str) -> ScriptEntry {
        self.scripts().load().for_script(&id(script))
    }

    /// Choices for three library scripts, one of them with a secret binding, and one outside
    /// the library.
    fn choose_everything(&self) {
        self.choose(LIBRARY, |entry| {
            entry.ask = Some(AskSetting::Always);
            entry.result_window = Some(ScriptResultWindow::Never);
            entry.parameter_mut("folder").default = Some(DefaultValue::Text("/srv".into()));
            entry.parameter_mut("limit").default = Some(DefaultValue::Integer(7));
            entry.parameter_mut("token").secret =
                Some(ScriptSecretName::parse(SECRET_NAME).expect("secret"));
            entry.triggers = triggers();
        });
        self.choose(BUILTIN, |entry| entry.ask = Some(AskSetting::Never));
        self.choose(GONE, |entry| entry.ask = Some(AskSetting::Always));
        self.choose("file:/home/me/tool.py", |entry| {
            entry.ask = Some(AskSetting::Always)
        });
    }

    fn export_scripts(&self, catalog: &dyn ScriptCatalog) -> Vec<u8> {
        let folder = ScriptConfigFolder::new(&self.config(), catalog);
        Exporter::new(&self.stores)
            .with_script_settings(&folder)
            .with_kdf(FAST)
            .export(&Selection::default(), &passphrase(PASSPHRASE))
            .expect("export")
    }

    fn import_scripts(
        &mut self,
        bytes: &[u8],
        catalog: &dyn ScriptCatalog,
        apply: bool,
    ) -> Result<Outcome> {
        let folder = ScriptConfigFolder::new(&self.config(), catalog);
        let bundle = NativeImporter::new(passphrase(PASSPHRASE)).parse(bytes)?;
        let mut target =
            ImportTarget::new(&self.stores, &NoScriptEngine).with_script_settings(&folder);
        let mut preview = ImportPreview::new(bundle, &target)?;
        preview.apply_imported_scripts(apply);
        let seen = Outcome {
            has_scripts: preview.has_script_settings(),
            changes: preview.script_changes().to_vec(),
            items: preview.items().to_vec(),
            report: ImportReport::default(),
        };
        let report = preview.apply(&Resolutions::all(ConflictResolution::Skip), &mut target)?;
        Ok(Outcome { report, ..seen })
    }
}

struct Outcome {
    has_scripts: bool,
    changes: Vec<crate::ScriptChange>,
    items: Vec<PreviewItem>,
    report: ImportReport,
}

const ALL: Installed = Installed(&[LIBRARY, BUILTIN, GONE]);
const WITHOUT_GONE: Installed = Installed(&[LIBRARY, BUILTIN]);

#[test]
fn script_triggers_stay_unless_apply_scripts_is_set() {
    let source = Install::new();
    source.choose_everything();
    let file = source.export_scripts(&ALL);
    let target = Install::new();
    let folder = ScriptConfigFolder::new(&target.config(), &ALL);
    let bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&file)
        .expect("parse");
    let mut import_target =
        ImportTarget::new(&target.stores, &NoScriptEngine).with_script_settings(&folder);
    let mut preview = ImportPreview::new(bundle, &import_target).expect("preview");

    preview.apply_imported_settings(true);
    preview
        .apply(&Resolutions::new(), &mut import_target)
        .expect("apply");

    assert!(target.entry(LIBRARY).triggers.is_empty());
}

#[test]
fn script_choices_and_triggers_round_trip() {
    let source = Install::new();
    source.choose_everything();
    let file = source.export_scripts(&ALL);

    let mut target = Install::new();
    let Outcome {
        changes, report, ..
    } = target
        .import_scripts(&file, &WITHOUT_GONE, true)
        .expect("import");

    let kept = target.entry(LIBRARY);
    assert_eq!(kept.ask, Some(AskSetting::Always));
    assert_eq!(kept.result_window, Some(ScriptResultWindow::Never));
    assert_eq!(
        kept.parameter("folder").and_then(|p| p.default.clone()),
        Some(DefaultValue::Text("/srv".into()))
    );
    assert_eq!(
        kept.parameter("limit").and_then(|p| p.default.clone()),
        Some(DefaultValue::Integer(7))
    );
    assert_eq!(kept.triggers, triggers());
    assert_eq!(target.entry(BUILTIN).ask, Some(AskSetting::Never));

    assert_eq!(report.scripts_applied, [id(BUILTIN), id(LIBRARY)]);
    assert_eq!(report.scripts_missing, [id(GONE)]);
    assert_eq!(
        changes
            .iter()
            .filter(|change| change.state == ScriptState::Missing)
            .count(),
        1
    );
    assert!(
        target.entry(GONE).is_empty(),
        "a missing script is not written"
    );
    assert!(
        target.entry("file:/home/me/tool.py").is_empty(),
        "a script outside the library is not exported"
    );
}

#[test]
fn no_secret_binding_is_exported_or_imported() {
    let source = Install::new();
    source.choose_everything();
    let folder = ScriptConfigFolder::new(&source.config(), &ALL);
    let bundle = Exporter::new(&source.stores)
        .with_script_settings(&folder)
        .bundle(&Selection::default())
        .expect("bundle");
    let json = serde_json::to_string(&bundle.entities).expect("json");
    assert!(json.contains("/srv"), "the defaults are exported: {json}");
    assert!(!json.contains(SECRET_NAME), "{json}");
    assert!(!json.contains("secret"), "{json}");

    let mut target = Install::new();
    target.choose(LIBRARY, |entry| {
        entry.parameter_mut("token").secret =
            Some(ScriptSecretName::parse("local-token").expect("secret"));
    });
    let file = source.export_scripts(&ALL);
    target
        .import_scripts(&file, &WITHOUT_GONE, true)
        .expect("import");
    let entry = target.entry(LIBRARY);
    assert_eq!(
        entry.parameter("token").and_then(|p| p.secret.clone()),
        Some(ScriptSecretName::parse("local-token").expect("secret")),
        "a binding made here stays"
    );
    assert_eq!(entry.ask, Some(AskSetting::Always));
}

#[test]
fn the_choices_apply_only_when_asked() {
    let source = Install::new();
    source.choose_everything();
    let file = source.export_scripts(&ALL);

    let mut target = Install::new();
    let Outcome {
        has_scripts,
        report,
        ..
    } = target
        .import_scripts(&file, &WITHOUT_GONE, false)
        .expect("import");
    assert!(has_scripts);
    assert!(report.scripts_applied.is_empty());
    assert!(target.entry(LIBRARY).is_empty());
    assert!(
        report
            .skipped
            .contains(&ItemRef::singleton(ItemKind::ScriptSettings))
    );
}

#[test]
fn choices_already_here_are_identical() {
    let source = Install::new();
    source.choose_everything();
    let file = source.export_scripts(&ALL);

    let mut target = Install::new();
    target
        .import_scripts(&file, &ALL, true)
        .expect("first import");
    let Outcome { items, report, .. } = target
        .import_scripts(&file, &ALL, true)
        .expect("second import");
    let item = items
        .iter()
        .find(|item| item.item.kind == ItemKind::ScriptSettings)
        .expect("item");
    assert_eq!(item.status, ItemStatus::Identical);
    assert!(report.scripts_applied.is_empty());
}

#[test]
fn an_export_from_before_script_settings_still_imports() {
    let mut source = Install::new();
    source.save(&ssh_session("a", None));
    source.choose_everything();
    // No script access attached: the file is what builds without this category write.
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&file)
        .expect("parse");
    let json = serde_json::to_string(&bundle.entities).expect("json");
    assert!(!json.contains("script_settings"), "{json}");
    assert!(bundle.entities.script_settings.is_none());

    let Outcome {
        has_scripts,
        report,
        ..
    } = source
        .import_scripts(&file, &ALL, true)
        .expect("import with script access");
    assert!(!has_scripts);
    assert!(
        !report
            .added
            .contains(&ItemRef::singleton(ItemKind::ScriptSettings))
    );
}

#[test]
fn triggers_that_do_not_read_are_dropped_and_ones_over_the_limit_are_left_out() {
    let ok = r#"{"kind":"app_start"}"#;
    let bad = r#"{"kind":"someday"}"#;
    let read = |triggers: String| -> PortableScripts {
        serde_json::from_str(&format!(
            r#"{{"scripts":[{{"id":"{LIBRARY}","ask":"always","triggers":[{triggers}]}}]}}"#
        ))
        .expect("scripts")
    };

    let scripts = read(format!("{ok},{bad}"));
    assert_eq!(scripts.scripts[0].triggers.specs().len(), 1);

    let many = [r#"{"kind":"every","minutes":10}"#; ScriptTriggers::MAX + 1].join(",");
    let scripts = read(many);
    let target = Install::new();
    target.choose(LIBRARY, |entry| entry.triggers = triggers());
    let folder = ScriptConfigFolder::new(&target.config(), &WITHOUT_GONE);
    let changes = scripts
        .changes(&folder, &crate::scripts::VaultLabels::default())
        .expect("changes");
    assert_eq!(changes.len(), 1);
    assert!(changes[0].triggers_dropped);

    let mut written = Vec::new();
    scripts
        .apply(
            &folder,
            &crate::scripts::VaultLabels::default(),
            &mut written,
        )
        .expect("apply");
    let entry = target.entry(LIBRARY);
    assert_eq!(entry.ask, Some(AskSetting::Always));
    assert_eq!(entry.triggers, triggers(), "the triggers here stay");
}

#[test]
fn an_unreadable_settings_file_is_not_overwritten() {
    let source = Install::new();
    source.choose_everything();
    let file = source.export_scripts(&ALL);

    let mut target = Install::new();
    std::fs::create_dir_all(target.config()).expect("config");
    let path = target.config().join(ScriptSettings::FILE_NAME);
    std::fs::write(&path, "version = 1\n[[script]]\nbogus").expect("write");
    assert!(target.import_scripts(&file, &ALL, true).is_err());
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        "version = 1\n[[script]]\nbogus"
    );
}

#[test]
fn weekdays_jitter_and_ac_power_survive_an_export() {
    let weekdays = Weekdays::try_from_days([Weekday::Monday, Weekday::Thursday]).expect("days");
    let fancy = ScriptTriggers::new(vec![
        TriggerSpec {
            days: weekdays,
            jitter_secs: 90,
            ac_power_only: true,
            ..TriggerSpec::new(TriggerKind::DailyAt { hour: 7, minute: 5 })
        },
        TriggerSpec {
            jitter_secs: 30,
            ..TriggerSpec::new(TriggerKind::EveryUnlock)
        },
    ]);
    let source = Install::new();
    source.choose(LIBRARY, |entry| entry.triggers = fancy.clone());
    let file = source.export_scripts(&ALL);

    let mut target = Install::new();
    target
        .import_scripts(&file, &WITHOUT_GONE, true)
        .expect("import");
    assert_eq!(target.entry(LIBRARY).triggers, fancy);

    let plain = Install::new();
    plain.choose(LIBRARY, |entry| entry.triggers = triggers());
    let bundle = Exporter::new(&plain.stores)
        .with_script_settings(&ScriptConfigFolder::new(&plain.config(), &ALL))
        .bundle(&Selection::default())
        .expect("bundle");
    let json = serde_json::to_string(&bundle.entities).expect("json");
    assert!(
        !json.contains("days") && !json.contains("jitter") && !json.contains("ac_power"),
        "triggers without the new choices export as before: {json}"
    );
    let old: PortableScripts = serde_json::from_str(&format!(
        r#"{{"scripts":[{{"id":"{LIBRARY}","triggers":[{{"kind":"daily_at","time":"08:00"}}]}}]}}"#
    ))
    .expect("an export from before the new choices");
    let read = old.scripts[0].triggers.specs()[0].clone();
    assert!(read.days.is_all() && read.jitter_secs == 0 && !read.ac_power_only);
}

#[test]
fn session_trigger_scopes_are_exported_with_the_ids_and_apply_on_import() {
    use transitus_core::model::{FolderId, SessionId};

    let (session, folder) = (SessionId::random(), FolderId::random());
    let scoped = ScriptTriggers::new(vec![
        TriggerSpec {
            scope: SessionScope::Sessions(vec![session]),
            ..TriggerSpec::new(TriggerKind::SessionConnected)
        },
        TriggerSpec {
            scope: SessionScope::Folder(folder),
            ..TriggerSpec::new(TriggerKind::SessionDisconnected)
        },
    ]);
    let source = Install::new();
    source.choose(LIBRARY, |entry| entry.triggers = scoped.clone());
    let file = source.export_scripts(&ALL);

    let mut target = Install::new();
    target
        .import_scripts(&file, &WITHOUT_GONE, true)
        .expect("import");
    assert_eq!(
        target.entry(LIBRARY).triggers,
        scoped,
        "the ids travel as they are and the scopes come back whole"
    );

    let bundle = Exporter::new(&source.stores)
        .with_script_settings(&ScriptConfigFolder::new(&source.config(), &ALL))
        .bundle(&Selection::default())
        .expect("bundle");
    let json = serde_json::to_string(&bundle.entities).expect("json");
    assert!(
        json.contains(&session.0.to_string()) && json.contains(&folder.0.to_string()),
        "{json}"
    );

    let none: PortableScripts = serde_json::from_str(&format!(
        r#"{{"scripts":[{{"id":"{LIBRARY}","triggers":[{{"kind":"session_connected","sessions":[]}},{{"kind":"session_disconnected"}}]}}]}}"#
    ))
    .expect("a scope that cannot be read drops only its trigger");
    let kept: Vec<_> = none.scripts[0]
        .triggers
        .specs()
        .iter()
        .map(|spec| spec.kind)
        .collect();
    assert_eq!(kept, [TriggerKind::SessionDisconnected]);
}

#[test]
fn network_change_and_cron_triggers_are_exported_and_apply_on_import() {
    let triggers = ScriptTriggers::new(vec![
        TriggerSpec::new(TriggerKind::NetworkChange),
        TriggerSpec {
            cron: "*/15 8-18 * * mon-fri".to_owned(),
            ..TriggerSpec::new(TriggerKind::Cron)
        },
    ]);
    let source = Install::new();
    source.choose(LIBRARY, |entry| entry.triggers = triggers.clone());
    let file = source.export_scripts(&ALL);

    let mut target = Install::new();
    target
        .import_scripts(&file, &WITHOUT_GONE, true)
        .expect("import");
    assert_eq!(target.entry(LIBRARY).triggers, triggers);

    let bundle = Exporter::new(&source.stores)
        .with_script_settings(&ScriptConfigFolder::new(&source.config(), &ALL))
        .bundle(&Selection::default())
        .expect("bundle");
    let json = serde_json::to_string(&bundle.entities).expect("json");
    assert!(
        json.contains("network_change") && json.contains("*/15 8-18 * * mon-fri"),
        "{json}"
    );
}

#[test]
fn a_cron_trigger_that_cannot_be_read_is_not_imported_and_one_stored_here_stays() {
    let unreadable: PortableScripts = serde_json::from_str(&format!(
        r#"{{"scripts":[{{"id":"{LIBRARY}","triggers":[{{"kind":"cron"}},{{"kind":"cron","cron":"0 0 5, * *"}},{{"kind":"network_change"}}]}}]}}"#
    ))
    .expect("scripts");
    let labels = crate::scripts::VaultLabels::default();

    let target = Install::new();
    let folder = ScriptConfigFolder::new(&target.config(), &ALL);
    unreadable
        .apply(&folder, &labels, &mut Vec::new())
        .expect("apply");
    assert_eq!(
        target.entry(LIBRARY).triggers,
        ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::NetworkChange)]),
        "the cron trigger drops only itself"
    );

    let here = Install::new();
    let settings = ScriptSettings::in_config_dir(&here.config());
    let stored = format!(
        "version = 1\n\n[[script]]\nid = \"{LIBRARY}\"\n\n\
         [[script.trigger]]\nkind = \"cron\"\ncron = \"0 0 5, * *\"\n"
    );
    std::fs::create_dir_all(here.config()).expect("config folder");
    std::fs::write(settings.file(), &stored).expect("write");
    let folder = ScriptConfigFolder::new(&here.config(), &ALL);
    let changes = unreadable
        .apply(&folder, &labels, &mut Vec::new())
        .expect("apply");
    assert!(changes[0].triggers_dropped);
    assert_eq!(
        std::fs::read_to_string(settings.file()).expect("read"),
        stored
    );
}

/// Refuses to write the script `fails`.
struct FailingScripts<'a> {
    inner: &'a ScriptConfigFolder<'a>,
    fails: ScriptIdentity,
}

impl ScriptConfigAccess for FailingScripts<'_> {
    fn exists(&self, id: &ScriptIdentity) -> bool {
        self.inner.exists(id)
    }

    fn current(&self) -> Result<BTreeMap<ScriptIdentity, ScriptEntry>> {
        self.inner.current()
    }

    fn update(&self, id: &ScriptIdentity, change: &mut dyn FnMut(&mut ScriptEntry)) -> Result<()> {
        if *id == self.fails {
            return Err(ImportError::SettingsUnavailable);
        }
        self.inner.update(id, change)
    }
}

/// An install whose script has a cron trigger that cannot be read, written by hand.
fn with_unreadable_cron() -> (Install, String) {
    let here = Install::new();
    let stored = format!(
        "version = 1\n\n[[script]]\nid = \"{LIBRARY}\"\n\n\
         [[script.trigger]]\nkind = \"cron\"\ncron = \"0 0 5, * *\"\n"
    );
    std::fs::create_dir_all(here.config()).expect("config folder");
    std::fs::write(here.scripts().file(), &stored).expect("write");
    (here, stored)
}

#[test]
fn readable_or_no_triggers_of_a_file_do_not_delete_a_cron_trigger_that_cannot_be_read() {
    for triggers in [r#",{"kind":"cron","cron":"0 3 * * *"}"#, ""] {
        let list = triggers.trim_start_matches(',');
        let file: PortableScripts = serde_json::from_str(&format!(
            r#"{{"scripts":[{{"id":"{LIBRARY}","ask":"always","triggers":[{list}]}}]}}"#
        ))
        .expect("scripts");
        let (here, _) = with_unreadable_cron();
        let before = here.entry(LIBRARY).triggers;
        let folder = ScriptConfigFolder::new(&here.config(), &ALL);
        let mut written = Vec::new();
        let changes = file
            .apply(
                &folder,
                &crate::scripts::VaultLabels::default(),
                &mut written,
            )
            .expect("apply");
        assert!(changes[0].triggers_dropped, "{list}");
        let entry = here.entry(LIBRARY);
        assert_eq!(entry.ask, Some(AskSetting::Always));
        assert_eq!(entry.triggers, before, "{list}");
    }
}

#[test]
fn a_failed_import_over_a_cron_trigger_that_cannot_be_read_rolls_back_completely() {
    let source = Install::new();
    source.choose(GONE, |entry| entry.ask = Some(AskSetting::Never));
    source.choose(LIBRARY, |entry| entry.ask = Some(AskSetting::Always));
    let file = source.export_scripts(&ALL);

    let (here, _) = with_unreadable_cron();
    let before = here.entry(LIBRARY);
    let folder = ScriptConfigFolder::new(&here.config(), &ALL);
    // Scripts are written in identity order, so the library one is written before this fails.
    let access = FailingScripts {
        inner: &folder,
        fails: id(GONE),
    };
    let bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&file)
        .expect("parse");
    let mut target = ImportTarget::new(&here.stores, &NoScriptEngine).with_script_settings(&access);
    let mut preview = ImportPreview::new(bundle, &target).expect("preview");
    preview.apply_imported_scripts(true);
    let result = preview.apply(&Resolutions::new(), &mut target);

    assert!(matches!(result, Err(ImportError::Aborted(_))), "{result:?}");
    assert_eq!(here.entry(LIBRARY), before);
}

#[test]
fn an_own_export_with_a_cron_trigger_that_cannot_be_read_imports_as_the_same() {
    let (mut here, stored) = with_unreadable_cron();
    let file = here.export_scripts(&ALL);

    let Outcome { changes, .. } = here.import_scripts(&file, &ALL, true).expect("import");

    assert_eq!(changes[0].state, ScriptState::Same);
    assert!(!changes[0].triggers_dropped);
    assert_eq!(
        std::fs::read_to_string(here.scripts().file()).expect("read"),
        stored
    );
}

#[test]
fn an_own_export_over_a_kept_trigger_that_holds_nan_imports_as_the_same() {
    let mut here = Install::new();
    let stored = format!(
        "version = 1\n\n[[script]]\nid = \"{LIBRARY}\"\nask = \"always\"\n\n\
         [[script.trigger]]\nkind = \"on_full_moon\"\nphase = nan\n"
    );
    std::fs::create_dir_all(here.config()).expect("config folder");
    std::fs::write(here.scripts().file(), &stored).expect("write");
    assert_eq!(here.entry(LIBRARY).triggers.unread_count(), 1);
    let file = here.export_scripts(&ALL);

    let Outcome { changes, .. } = here.import_scripts(&file, &ALL, true).expect("import");

    assert_eq!(changes[0].state, ScriptState::Same);
    assert_eq!(
        std::fs::read_to_string(here.scripts().file()).expect("read"),
        stored
    );
}

#[test]
fn an_app_exit_trigger_is_exported_and_applies_on_import() {
    let triggers = ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::AppExit)]);
    let source = Install::new();
    source.choose(LIBRARY, |entry| entry.triggers = triggers.clone());
    let file = source.export_scripts(&ALL);

    let mut target = Install::new();
    target
        .import_scripts(&file, &WITHOUT_GONE, true)
        .expect("import");
    assert_eq!(target.entry(LIBRARY).triggers, triggers);

    let bundle = Exporter::new(&source.stores)
        .with_script_settings(&ScriptConfigFolder::new(&source.config(), &ALL))
        .bundle(&Selection::default())
        .expect("bundle");
    let json = serde_json::to_string(&bundle.entities).expect("json");
    assert!(json.contains("app_exit"), "{json}");
}

mod scoped {
    use transitus_core::model::{
        ParamOverride, ProtocolProfileId, ScopeTarget, ScriptScope, SessionId,
    };

    use super::*;

    fn scope(target: ScopeTarget, defaults: &[(&str, DefaultValue)]) -> ScriptScope {
        let mut scope = ScriptScope::new(target);
        for (name, value) in defaults {
            scope.parameters.push(ParamOverride {
                name: (*name).to_owned(),
                default: Some(value.clone()),
                secret: None,
                vault: None,
            });
        }
        scope
    }

    fn folder(path: &str) -> [(&'static str, DefaultValue); 1] {
        [("folder", DefaultValue::Text(path.into()))]
    }

    fn bundle_json(source: &Install) -> String {
        let bundle = Exporter::new(&source.stores)
            .with_script_settings(&ScriptConfigFolder::new(&source.config(), &ALL))
            .bundle(&Selection::default())
            .expect("bundle");
        serde_json::to_string(&bundle.entities).expect("json")
    }

    struct Targets {
        shared: SessionId,
        profile: ScopeTarget,
        local: ScopeTarget,
    }

    impl Targets {
        fn new() -> Self {
            Self {
                shared: SessionId::random(),
                profile: ScopeTarget::Profile(ProtocolProfileId::random()),
                local: ScopeTarget::Session(SessionId::random()),
            }
        }

        fn shared(&self) -> ScopeTarget {
            ScopeTarget::Session(self.shared)
        }

        /// The source's choices: a session scope and a profile scope next to a script default.
        fn source(&self) -> Install {
            let source = Install::new();
            source.choose(LIBRARY, |entry| {
                entry.parameter_mut("folder").default = Some(DefaultValue::Text("/srv".into()));
                entry.scopes = vec![
                    scope(self.shared(), &folder("/srv/web")),
                    scope(self.profile, &[("limit", DefaultValue::Integer(9))]),
                ];
            });
            source
        }

        /// The target's own choices: another value for the shared session and a session the
        /// source does not know.
        fn target(&self) -> Install {
            let target = Install::new();
            target.choose(LIBRARY, |entry| {
                entry.scopes = vec![
                    scope(self.shared(), &folder("/old")),
                    scope(self.local, &folder("/local")),
                ];
            });
            target
        }
    }

    #[test]
    fn scoped_defaults_export_with_their_ids_and_apply_on_import() {
        let targets = Targets::new();
        let source = targets.source();
        let json = bundle_json(&source);
        assert!(
            json.contains("\"scopes\"") && json.contains(&targets.shared.0.to_string()),
            "{json}"
        );

        let file = source.export_scripts(&ALL);
        let mut target = targets.target();
        let Outcome {
            changes, report, ..
        } = target
            .import_scripts(&file, &WITHOUT_GONE, true)
            .expect("import");
        assert_eq!(report.scripts_applied, [id(LIBRARY)]);
        let change = changes
            .iter()
            .find(|change| change.id == id(LIBRARY))
            .expect("change");
        assert_eq!(change.state, ScriptState::Changed);
        assert_eq!(change.scopes_added, 2, "one replaced, one new");

        let entry = target.entry(LIBRARY);
        assert_eq!(
            entry.scope(targets.shared()),
            Some(&scope(targets.shared(), &folder("/srv/web"))),
            "the file's scope replaces the one here"
        );
        assert_eq!(
            entry.scope(targets.profile),
            Some(&scope(
                targets.profile,
                &[("limit", DefaultValue::Integer(9))]
            ))
        );
        assert_eq!(
            entry.scope(targets.local),
            Some(&scope(targets.local, &folder("/local"))),
            "a scope the file does not hold stays"
        );

        let Outcome { changes, items, .. } = target
            .import_scripts(&file, &WITHOUT_GONE, true)
            .expect("again");
        let item = items
            .iter()
            .find(|item| item.item.kind == ItemKind::ScriptSettings)
            .expect("item");
        assert_eq!(item.status, ItemStatus::Identical);
        assert_eq!(changes[0].scopes_added, 0);
    }

    #[test]
    fn scoped_defaults_change_nothing_without_apply_settings() {
        let targets = Targets::new();
        let file = targets.source().export_scripts(&ALL);
        let mut target = targets.target();
        let before = target.entry(LIBRARY);

        let Outcome {
            changes, report, ..
        } = target
            .import_scripts(&file, &WITHOUT_GONE, false)
            .expect("import");
        assert_eq!(changes[0].scopes_added, 2, "the preview lists them");
        assert!(report.scripts_applied.is_empty());
        assert_eq!(target.entry(LIBRARY), before);
    }

    #[test]
    fn an_export_without_scopes_leaves_the_scopes_here() {
        let targets = Targets::new();
        let source = Install::new();
        source.choose(LIBRARY, |entry| entry.ask = Some(AskSetting::Always));
        let json = bundle_json(&source);
        assert!(!json.contains("scopes"), "{json}");

        let old: PortableScripts = serde_json::from_str(&format!(
            r#"{{"scripts":[{{"id":"{LIBRARY}","ask":"always"}}]}}"#
        ))
        .expect("an export from before scopes");
        assert!(old.scripts[0].scopes.is_empty());

        let mut target = targets.target();
        let before = target.entry(LIBRARY).scopes;
        let file = source.export_scripts(&ALL);
        let Outcome { changes, .. } = target
            .import_scripts(&file, &WITHOUT_GONE, true)
            .expect("import");
        assert_eq!(changes[0].scopes_added, 0);
        let entry = target.entry(LIBRARY);
        assert_eq!(entry.ask, Some(AskSetting::Always));
        assert_eq!(entry.scopes, before);
    }

    #[test]
    fn a_scope_listed_twice_or_with_a_secret_is_refused() {
        let session = SessionId::random().0;
        let scope = format!(
            r#"{{"target":{{"session":"{session}"}},"parameters":[{{"name":"folder","default":"/a"}}]}}"#
        );
        let twice: PortableScripts = serde_json::from_str(&format!(
            r#"{{"scripts":[{{"id":"{LIBRARY}","scopes":[{scope},{scope}]}}]}}"#
        ))
        .expect("reads");
        let problem = twice.validate().expect_err("refused").to_string();
        assert!(problem.contains("more than one scope"), "{problem}");

        let secret = serde_json::from_str::<PortableScripts>(&format!(
            r#"{{"scripts":[{{"id":"{LIBRARY}","scopes":[{{"target":{{"session":"{session}"}},"parameters":[{{"name":"token","default":"x","secret":"{SECRET_NAME}"}}]}}]}}]}}"#
        ));
        assert!(secret.is_err(), "a scoped parameter has no secret field");
    }
}

mod vault_bound {
    use std::collections::BTreeMap;

    use transitus_core::model::{CredentialRef, VaultField, VaultRef};

    use super::*;
    use crate::scripts::VaultLabels;

    fn bound(entry: CredentialRef) -> BTreeMap<ScriptIdentity, ScriptEntry> {
        let mut chosen = ScriptEntry::default();
        chosen.parameter_mut("folder").vault = Some(VaultRef {
            entry,
            field: VaultField::Host,
        });
        chosen.parameter_mut("limit").default = Some(DefaultValue::Integer(7));
        BTreeMap::from([(id(LIBRARY), chosen)])
    }

    fn exported(entry: CredentialRef) -> PortableScripts {
        PortableScripts::of(
            &bound(entry),
            &VaultLabels::from_labels(vec![(entry, "web".to_owned())]),
        )
        .expect("scripts")
    }

    #[test]
    fn a_vault_field_travels_by_label_and_reads_the_entry_of_that_label_here() {
        let there = CredentialRef::random();
        let here = CredentialRef::random();
        let scripts = exported(there);
        let json = serde_json::to_string(&scripts).expect("json");
        let target = Install::new();
        target.choose(LIBRARY, |entry| entry.ask = Some(AskSetting::Never));
        let folder = ScriptConfigFolder::new(&target.config(), &WITHOUT_GONE);
        let labels = VaultLabels::from_labels(vec![(here, "web".to_owned())]);

        let changes = scripts.changes(&folder, &labels).expect("changes");
        scripts
            .apply(&folder, &labels, &mut Vec::new())
            .expect("apply");

        assert!(
            json.contains(r#""vault":{"entry":"web","field":"host"}"#),
            "{json}"
        );
        assert!(!json.contains(&there.0.to_string()), "no entry id: {json}");
        assert!(changes[0].vault_unmatched.is_empty());
        assert_eq!(
            target
                .entry(LIBRARY)
                .parameter("folder")
                .and_then(|p| p.vault.clone()),
            Some(VaultRef {
                entry: here,
                field: VaultField::Host
            })
        );
        assert_eq!(
            target
                .entry(LIBRARY)
                .parameter("limit")
                .and_then(|p| p.default.clone()),
            Some(DefaultValue::Integer(7))
        );
    }

    #[test]
    fn a_missing_or_ambiguous_entry_is_listed_and_imported_without_the_field() {
        let scripts = exported(CredentialRef::random());
        let ambiguous = VaultLabels::from_labels(vec![
            (CredentialRef::random(), "web".to_owned()),
            (CredentialRef::random(), "web".to_owned()),
        ]);
        for (case, labels) in [
            ("missing", VaultLabels::default()),
            ("ambiguous", ambiguous),
        ] {
            let target = Install::new();
            target.choose(LIBRARY, |entry| {
                entry.parameter_mut("folder").vault = Some(VaultRef {
                    entry: CredentialRef::random(),
                    field: VaultField::Username,
                });
            });
            let folder = ScriptConfigFolder::new(&target.config(), &WITHOUT_GONE);

            let changes = scripts.changes(&folder, &labels).expect("changes");
            scripts
                .apply(&folder, &labels, &mut Vec::new())
                .expect("apply");

            assert_eq!(changes[0].vault_unmatched, ["folder"], "{case}");
            assert_eq!(
                target.entry(LIBRARY).parameter("folder"),
                None,
                "{case}: the field here is replaced, so the next default applies"
            );
        }
    }

    #[test]
    fn a_vault_field_whose_entry_has_no_label_is_not_exported() {
        let scripts = PortableScripts::of(&bound(CredentialRef::random()), &VaultLabels::default())
            .expect("scripts");

        let names: Vec<_> = scripts.scripts[0]
            .parameters
            .iter()
            .map(|param| param.name.as_str())
            .collect();
        assert_eq!(names, ["limit"]);
    }

    #[test]
    fn a_parameter_with_both_or_neither_a_default_and_a_vault_field_is_refused() {
        for parameter in [
            r#"{"name":"folder","default":"/a","vault":{"entry":"web","field":"host"}}"#,
            r#"{"name":"folder"}"#,
        ] {
            let scripts: PortableScripts = serde_json::from_str(&format!(
                r#"{{"scripts":[{{"id":"{LIBRARY}","parameters":[{parameter}]}}]}}"#
            ))
            .expect("reads");

            let problem = scripts.validate().expect_err("refused").to_string();

            assert!(
                problem.contains("either a default or a vault field"),
                "{problem}"
            );
        }
        let password = serde_json::from_str::<PortableScripts>(&format!(
            r#"{{"scripts":[{{"id":"{LIBRARY}","parameters":[{{"name":"folder","vault":{{"entry":"web","field":"password"}}}}]}}]}}"#
        ));
        assert!(password.is_err(), "no password field can be expressed");
    }
}

/// An install whose script has a readable trigger and one of a kind this version does not know.
fn with_kept_trigger() -> Install {
    let here = Install::new();
    let stored = format!(
        "version = 1\n\n[[script]]\nid = \"{LIBRARY}\"\n\n\
         [[script.trigger]]\nkind = \"every_unlock\"\n\n\
         [[script.trigger]]\nkind = \"on_full_moon\"\nphase = 3\n"
    );
    std::fs::create_dir_all(here.config()).expect("config folder");
    std::fs::write(here.scripts().file(), stored).expect("write");
    here
}

fn file_with_triggers(triggers: &str) -> PortableScripts {
    serde_json::from_str(&format!(
        r#"{{"scripts":[{{"id":"{LIBRARY}","ask":"always","triggers":[{triggers}]}}]}}"#
    ))
    .expect("scripts")
}

#[test]
fn an_import_keeps_the_unread_triggers_here_and_takes_none_of_the_file() {
    let file = file_with_triggers(r#"{"kind":"app_start"},{"kind":"someday"}"#);
    let here = with_kept_trigger();
    let kept = here.entry(LIBRARY).triggers.with_specs(Vec::new());
    let folder = ScriptConfigFolder::new(&here.config(), &ALL);
    let changes = file
        .apply(
            &folder,
            &crate::scripts::VaultLabels::default(),
            &mut Vec::new(),
        )
        .expect("apply");

    assert!(!changes[0].triggers_dropped);
    let expected = kept.with_specs(vec![TriggerSpec::new(TriggerKind::AppStart)]);
    assert_eq!(here.entry(LIBRARY).triggers, expected);
    assert_eq!(expected.unread_count(), 1);
}

#[test]
fn a_file_with_only_unread_triggers_leaves_the_triggers_here() {
    for trigger in [
        r#"{"kind":"someday"}"#,
        r#"{"kind":"cron","cron":"0 0 5, * *"}"#,
    ] {
        let file = file_with_triggers(trigger);
        let here = with_kept_trigger();
        let before = here.entry(LIBRARY).triggers;
        let folder = ScriptConfigFolder::new(&here.config(), &ALL);
        let changes = file
            .apply(
                &folder,
                &crate::scripts::VaultLabels::default(),
                &mut Vec::new(),
            )
            .expect("apply");

        assert!(changes[0].triggers_dropped, "{trigger}");
        let entry = here.entry(LIBRARY);
        assert_eq!(entry.ask, Some(AskSetting::Always));
        assert_eq!(entry.triggers, before, "{trigger}");
    }
}

#[test]
fn a_failed_import_restores_the_triggers_and_the_unread_ones() {
    let source = Install::new();
    source.choose(GONE, |entry| entry.ask = Some(AskSetting::Never));
    source.choose(LIBRARY, |entry| entry.triggers = triggers());
    let file = source.export_scripts(&ALL);

    let here = with_kept_trigger();
    let before = here.entry(LIBRARY);
    let folder = ScriptConfigFolder::new(&here.config(), &ALL);
    let access = FailingScripts {
        inner: &folder,
        fails: id(GONE),
    };
    let bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&file)
        .expect("parse");
    let mut target = ImportTarget::new(&here.stores, &NoScriptEngine).with_script_settings(&access);
    let mut preview = ImportPreview::new(bundle, &target).expect("preview");
    preview.apply_imported_scripts(true);
    let result = preview.apply(&Resolutions::new(), &mut target);

    assert!(matches!(result, Err(ImportError::Aborted(_))), "{result:?}");
    assert_eq!(here.entry(LIBRARY), before);
}

#[test]
fn an_export_leaves_out_unread_triggers_and_a_script_holding_nothing_else() {
    let here = with_kept_trigger();
    here.choose(BUILTIN, |entry| entry.ask = Some(AskSetting::Never));
    let text = std::fs::read_to_string(here.scripts().file()).expect("read");
    std::fs::write(
        here.scripts().file(),
        format!("{text}\n[[script]]\nid = \"{GONE}\"\n[[script.trigger]]\nkind = \"someday\"\n"),
    )
    .expect("write");

    let bundle = Exporter::new(&here.stores)
        .with_script_settings(&ScriptConfigFolder::new(&here.config(), &ALL))
        .bundle(&Selection::default())
        .expect("bundle");
    let json = serde_json::to_string(&bundle.entities).expect("json");

    assert!(
        json.contains("every_unlock") && json.contains(BUILTIN),
        "{json}"
    );
    assert!(
        !json.contains("on_full_moon") && !json.contains("someday") && !json.contains(GONE),
        "{json}"
    );
}
