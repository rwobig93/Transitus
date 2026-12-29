//! `transitus-cli export` and `import` as a person or a scheduler runs them: the round trip
//! through the stores, the dry run, the options that reach the importer, the passphrase rule,
//! the refusal beside a running Transitus and every exit code. Commands run through the library
//! with an environment of their own (so a running Transitus on the machine is never seen) or as
//! the real binary on a temporary `--data-dir`.
//!
//! Every file takes a real key derivation, so the sample export is made once and shared.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Output as ProcessOutput, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use clap::Parser;
use tempfile::TempDir;
use transitus_cli::{
    Command, CommandLine, Environment, Exit, ExportCommand, Failure, FixedPolicy, HeadlessHost,
    ImportCommand, InstalledBackends, KeySources, Paths, SavedLogins, ScriptExport, ScriptImport,
    SourcePolicy, StoreLock, SystemConsole,
};
use transitus_core::button_bar::{BarAssignments, ButtonAction, EscapedString, SessionBar};
use transitus_core::logging::Secret;
use transitus_core::model::{
    AskSetting, BroadcastGroup, BroadcastGroupId, Button, ButtonBar, ButtonBarId, ColorProfile,
    ColorProfileId, CredentialChoice, CredentialRef, Folder, FolderId, LocalShellConfig,
    PortForwardSpec, ProtocolConfig, Rgb, ScriptIdentity, ScriptSettings, ScriptTriggers, Session,
    SessionId, SshAuthMethod, SshProtocolProfile, SshSessionConfig, TerminalSettings, TransferMode,
    TriggerKind, TriggerSpec,
};
use transitus_core::profiles::DefaultFor;
use transitus_core::profiles::protocol::{ProtocolDefaultsStore, TagCredentials, TaggedCredential};
use transitus_core::settings::{
    LockedFields, ProxyConfig, ProxyKind, ProxyMode, ThemeChoice, UserSettings, open_store,
};
use transitus_core::storage::{SingletonStore, TypedStore};
use transitus_import::{ImportBundle, Importer, NativeImporter, Passphrase, PortableSettings};
use transitus_script::api::{
    Api, ApiError, CallOrigin, ErrorKind, ExportCategory as ApiExportCategory, ExportJob, Host,
    ImportConflicts, ImportJob, ImportMode, ImportReport as ScriptReport, ImportScriptChange,
    ImportScriptState, MAX_MESSAGE, SecretValue,
};
use transitus_script::host::BuiltinLibrary;
use transitus_script::python::PythonConfig;
use transitus_script::rpc::{
    Authenticator, BearerToken, Endpoint, LocalApiState, RpcHandle, RpcServer,
};
use transitus_vault::{EntryKind, KeyringKek, UnattendedKeyringKek, VaultEntry};

const CLI: &str = env!("CARGO_BIN_EXE_transitus-cli");
const PASSPHRASE: &str = "correct horse battery staple";
const BACKUPS: usize = 5;

/// These tests never open a vault, so they never reach a keyring.
struct NoKeys;

impl KeySources for NoKeys {
    fn unattended(&self, _vault_id: uuid::Uuid) -> UnattendedKeyringKek {
        panic!("this test never opens the vault")
    }

    fn interactive_keyring(&self, _vault_id: uuid::Uuid) -> KeyringKek {
        panic!("this test never opens the vault")
    }
}

/// What a store holds, to compare two installs.
#[derive(Debug, PartialEq)]
struct Inventory {
    folders: Vec<Folder>,
    sessions: Vec<Session>,
    colors: Vec<ColorProfile>,
    bars: Vec<ButtonBar>,
    groups: Vec<BroadcastGroup>,
    profiles: Vec<SshProtocolProfile>,
    assignments: Option<BarAssignments>,
    default_ssh_profile: Option<transitus_core::model::ProtocolProfileId>,
}

impl Inventory {
    fn of(data: &Path) -> Self {
        fn all<T: transitus_core::storage::StoredEntity>(data: &Path) -> Vec<T> {
            let store = TypedStore::<T>::open(data, BACKUPS).expect("store");
            store
                .list()
                .expect("list")
                .into_iter()
                .map(|id| store.load(id).expect("load").into_value())
                .collect()
        }
        let assignments =
            SingletonStore::<BarAssignments>::open(data, BarAssignments::FILE_NAME, BACKUPS)
                .expect("assignments store")
                .load()
                .ok()
                .map(|loaded| loaded.into_value());
        let defaults = <ProtocolDefaultsStore as DefaultFor<SshProtocolProfile>>::open_for(data)
            .expect("defaults");
        let mut inventory = Self {
            folders: all(data),
            sessions: all(data),
            colors: all(data),
            bars: all(data),
            groups: all(data),
            profiles: all(data),
            assignments,
            default_ssh_profile: DefaultFor::<SshProtocolProfile>::get(&defaults),
        };
        inventory.folders.sort_by(|a, b| a.name.cmp(&b.name));
        inventory.sessions.sort_by(|a, b| a.name.cmp(&b.name));
        inventory.colors.sort_by(|a, b| a.name.cmp(&b.name));
        inventory.bars.sort_by(|a, b| a.name.cmp(&b.name));
        inventory.groups.sort_by(|a, b| a.name.cmp(&b.name));
        inventory.profiles.sort_by(|a, b| a.name.cmp(&b.name));
        inventory
    }

    fn is_empty(&self) -> bool {
        self.folders.is_empty()
            && self.sessions.is_empty()
            && self.colors.is_empty()
            && self.bars.is_empty()
            && self.groups.is_empty()
            && self.profiles.is_empty()
            && self.assignments.is_none()
            && self.default_ssh_profile.is_none()
    }
}

fn ssh_session(name: &str, folder: Option<FolderId>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.into(),
        folder,
        tags: vec!["core".into()],
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: format!("{name}.example"),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Password),
            algorithm_profile: None,
            credential: None,
            proxy: None,
            transfer_mode: Some(TransferMode::default()),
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

fn bar(name: &str) -> ButtonBar {
    ButtonBar {
        id: ButtonBarId::random(),
        name: name.into(),
        buttons: vec![Button {
            label: "Send".into(),
            action: ButtonAction::SendString(EscapedString::parse("uptime\\r").expect("string")),
            hook_args: Default::default(),
            hook_ask: false,
        }],
        schema_version: ButtonBar::SCHEMA_VERSION,
    }
}

/// What `plant` stored.
struct Planted {
    web: Session,
    profile: SshProtocolProfile,
}

/// Plants folders, sessions, a color profile, a bar, a group, bar assignments, an SSH protocol
/// profile and its default pointer in `data`.
fn plant(data: &Path) -> Planted {
    fn save<T: transitus_core::storage::StoredEntity>(data: &Path, item: &T) {
        TypedStore::<T>::open(data, BACKUPS)
            .expect("store")
            .save(item)
            .expect("save");
    }
    let root = Folder {
        id: FolderId::random(),
        name: "Prod".into(),
        parent: None,
        schema_version: Folder::SCHEMA_VERSION,
        order: None,
    };
    let web = ssh_session("web", Some(root.id));
    let db = ssh_session("db", None);
    let color = ColorProfile {
        id: ColorProfileId::random(),
        name: "Solar".into(),
        palette: [Rgb { r: 1, g: 2, b: 3 }; 16],
        background: Rgb::default(),
        foreground: Rgb {
            r: 255,
            g: 255,
            b: 255,
        },
        cursor: Rgb { r: 9, g: 9, b: 9 },
        schema_version: ColorProfile::SCHEMA_VERSION,
    };
    let ops = bar("Ops");
    let group = BroadcastGroup {
        id: BroadcastGroupId::random(),
        name: "Web tier".into(),
        session_ids: vec![web.id, db.id],
        schema_version: BroadcastGroup::SCHEMA_VERSION,
    };
    let mut profile = SshProtocolProfile::empty("Prod SSH".into());
    // A profile that sets nothing is left out of a full backup.
    profile.endpoint.port = Some(2222);
    save(data, &root);
    save(data, &web);
    save(data, &db);
    save(data, &color);
    save(data, &ops);
    save(data, &group);
    save(data, &profile);
    SingletonStore::<BarAssignments>::open(data, BarAssignments::FILE_NAME, BACKUPS)
        .expect("assignments")
        .save(&BarAssignments {
            default_bar: Some(ops.id),
            overrides: vec![SessionBar {
                session: db.id,
                bar: ops.id,
            }],
            schema_version: BarAssignments::SCHEMA_VERSION,
        })
        .expect("save assignments");
    let mut defaults = <ProtocolDefaultsStore as DefaultFor<SshProtocolProfile>>::open_for(data)
        .expect("defaults");
    DefaultFor::<SshProtocolProfile>::set(&mut defaults, Some(profile.id)).expect("default");
    Planted { web, profile }
}

fn plant_settings(config: &Path) {
    open_store(config)
        .expect("settings")
        .save(&UserSettings {
            theme: ThemeChoice::Light,
            tooltip_delay_ms: 2500,
            ..UserSettings::default()
        })
        .expect("save settings");
}

fn settings_of(config: &Path) -> UserSettings {
    open_store(config)
        .expect("settings")
        .load()
        .map(|loaded| loaded.into_value())
        .unwrap_or_default()
}

/// Every file under `dir` with its bytes, except the run lock's folder.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(dir: &Path, root: &Path, into: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name != "cli") {
                    walk(&path, root, into);
                }
            } else {
                let relative = path.strip_prefix(root).expect("inside").to_owned();
                into.insert(relative, std::fs::read(&path).expect("read"));
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(dir, dir, &mut files);
    files
}

/// A machine for one command: its own data directory under a temporary folder.
struct Lab {
    dir: TempDir,
    endpoint: Option<Endpoint>,
}

impl Lab {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("lab"),
            endpoint: None,
        }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn config(&self) -> PathBuf {
        self.data().join("config")
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn environment(&self) -> Environment {
        Environment {
            paths: Paths::portable(&self.data()),
            endpoint: self.endpoint.clone(),
            python: PythonConfig::installed(Path::new("no-such-install")),
            builtin: BuiltinLibrary::default(),
            keys: Arc::new(NoKeys),
            policy: Arc::new(FixedPolicy {
                forbidden: false,
                script_secrets_forbidden: false,
                sources: SourcePolicy::default(),
            }),
            sources: Arc::new(InstalledBackends),
            console: Box::new(SystemConsole),
            account: "test-account".to_owned(),
        }
    }

    /// `export <line...>` with `input` on standard input.
    fn export(&self, line: &[&str], input: &str) -> Result<Vec<String>, Failure> {
        let args = match CommandLine::try_parse_from(["transitus-cli", "export"].iter().chain(line))
            .expect("arguments")
            .command
        {
            Command::Export(args) => args,
            _ => unreachable!("export was given"),
        };
        ExportCommand::new(&args, &self.environment()).run(&mut input.as_bytes())
    }

    /// `import <line...>` with `input` on standard input and no administrator policy.
    fn import(&self, line: &[&str], input: &str) -> Result<Vec<String>, Failure> {
        self.import_locked(line, input, LockedFields::default())
    }

    fn import_locked(
        &self,
        line: &[&str],
        input: &str,
        locked: LockedFields,
    ) -> Result<Vec<String>, Failure> {
        let args = match CommandLine::try_parse_from(["transitus-cli", "import"].iter().chain(line))
            .expect("arguments")
            .command
        {
            Command::Import(args) => args,
            _ => unreachable!("import was given"),
        };
        ImportCommand::new(&args, &self.environment())
            .with_locked(locked)
            .run(&mut input.as_bytes())
    }

    /// Imports `file` into this lab's data directory.
    fn import_file(&self, file: &Path, extra: &[&str]) -> Result<Vec<String>, Failure> {
        let (data, file) = (self.data(), file.display().to_string());
        let mut line = vec![file.as_str(), "--passphrase-stdin", "--data-dir"];
        let data = data.display().to_string();
        line.push(&data);
        line.extend_from_slice(extra);
        self.import(&line, PASSPHRASE)
    }
}

fn pass(input: &str) -> String {
    format!("{input}\n")
}

/// A source install and the export file of it, made once by the CLI itself.
struct Sample {
    dir: TempDir,
    file: PathBuf,
    lines: Vec<String>,
    inventory: Inventory,
    planted: Planted,
}

fn sample() -> &'static Sample {
    static SAMPLE: OnceLock<Sample> = OnceLock::new();
    SAMPLE.get_or_init(|| {
        let source = Lab::new();
        let planted = plant(&source.data());
        plant_settings(&source.config());
        let file = source.file("sample.txexport");
        let lines = source
            .export(
                &[
                    &file.display().to_string(),
                    "--passphrase-stdin",
                    "--data-dir",
                    &source.data().display().to_string(),
                ],
                &pass(PASSPHRASE),
            )
            .expect("sample export");
        Sample {
            inventory: Inventory::of(&source.data()),
            dir: source.dir,
            file,
            lines,
            planted,
        }
    })
}

/// The sample export file, for a test that cannot change it.
fn sample_file() -> PathBuf {
    sample().file.clone()
}

fn text(lines: &[String]) -> String {
    lines.join("\n")
}

fn passphrase(text: &str) -> Passphrase {
    Passphrase::new(Secret::new(text.to_owned())).expect("passphrase")
}

#[test]
fn export_writes_an_encrypted_file_and_says_what_it_holds() {
    let sample = sample();
    let report = text(&sample.lines);

    assert!(report.contains("credentials are not included"), "{report}");
    for line in [
        "folder: 1",
        "session: 2",
        "color profile: 1",
        "protocol profile: 1",
        "button bar: 1",
        "broadcast group: 1",
        "button bar assignments: 1",
        "settings: 1",
    ] {
        assert!(report.contains(line), "{line} missing from {report}");
    }
    let bytes = std::fs::read(&sample.file).expect("file");
    assert!(!String::from_utf8_lossy(&bytes).contains("web.example"));
    let bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&bytes)
        .expect("opens with the passphrase");
    assert!(bundle.credentials.is_empty());
}

#[test]
fn export_narrows_to_the_categories_and_still_brings_what_they_use() {
    let source = Lab::new();
    plant(&source.data());
    let file = source.file("bars.txexport");

    let lines = source
        .export(
            &[
                &file.display().to_string(),
                "--passphrase-stdin",
                "--data-dir",
                &source.data().display().to_string(),
                "--category",
                "button-bars",
                "--category",
                "broadcast-groups",
            ],
            &pass(PASSPHRASE),
        )
        .expect("export");

    let report = text(&lines);
    assert!(report.contains("button bar: 1"), "{report}");
    assert!(report.contains("broadcast group: 1"), "{report}");
    // The group's sessions come along; the unchosen profiles and settings do not.
    assert!(report.contains("session: 2"), "{report}");
    assert!(!report.contains("color profile"), "{report}");
    assert!(!report.contains("settings"), "{report}");
    assert!(!report.contains("button bar assignments"), "{report}");
}

const SCRIPT: &str = "net/backup.lua";

fn script_id() -> ScriptIdentity {
    ScriptIdentity::parse(SCRIPT).expect("identity")
}

/// Installs the library script `net/backup.lua` in the lab's script library.
fn install_script(lab: &Lab) {
    let dir = lab.data().join("scripts").join("net");
    std::fs::create_dir_all(&dir).expect("library folder");
    std::fs::write(dir.join("backup.lua"), "").expect("script");
}

/// Sets the ask choice of the installed script `SCRIPT`.
fn choose_ask(lab: &Lab, ask: AskSetting) {
    ScriptSettings::in_config_dir(&lab.config())
        .update(&script_id(), |entry| entry.ask = Some(ask))
        .expect("script settings");
}

fn ask_of(lab: &Lab) -> Option<AskSetting> {
    ScriptSettings::in_config_dir(&lab.config())
        .load()
        .for_script(&script_id())
        .ask
}

fn export_args(lab: &Lab, file: &Path, extra: &[&str]) -> Vec<String> {
    let mut line = vec![
        file.display().to_string(),
        "--passphrase-stdin".to_owned(),
        "--data-dir".to_owned(),
        lab.data().display().to_string(),
    ];
    line.extend(extra.iter().map(|arg| (*arg).to_owned()));
    line
}

fn export_scripts(lab: &Lab, file: &Path, extra: &[&str]) -> Vec<String> {
    let line = export_args(lab, file, extra);
    let line: Vec<&str> = line.iter().map(String::as_str).collect();
    lab.export(&line, &pass(PASSPHRASE)).expect("export")
}

fn bundle_of(file: &Path) -> ImportBundle {
    NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&std::fs::read(file).expect("file"))
        .expect("opens with the passphrase")
}

#[test]
fn a_full_export_carries_the_script_settings_and_a_narrowed_one_does_not() {
    let source = Lab::new();
    plant(&source.data());
    install_script(&source);
    choose_ask(&source, AskSetting::Always);

    let full = source.file("full.txexport");
    let report = text(&export_scripts(&source, &full, &[]));
    assert!(report.contains("script settings: 1"), "{report}");
    let carried = bundle_of(&full)
        .entities
        .script_settings
        .expect("the script settings section");
    assert_eq!(carried.names().count(), 1);

    let narrowed = source.file("bars.txexport");
    let report = text(&export_scripts(
        &source,
        &narrowed,
        &["--category", "button-bars"],
    ));
    assert!(!report.contains("script settings"), "{report}");
    assert!(bundle_of(&narrowed).entities.script_settings.is_none());
}

#[test]
fn imported_script_settings_apply_only_with_apply_settings_and_only_for_installed_scripts() {
    let source = Lab::new();
    plant(&source.data());
    install_script(&source);
    choose_ask(&source, AskSetting::Always);
    let file = source.file("scripts.txexport");
    export_scripts(&source, &file, &[]);

    let target = Lab::new();
    plant_settings_default(&target.config());
    install_script(&target);

    let preview = text(&target.import_file(&file, &[]).expect("preview"));
    assert!(
        preview.contains("script settings --apply-settings would change: net/backup.lua"),
        "{preview}"
    );
    assert_eq!(ask_of(&target), None);

    let lines = text(&target.import_file(&file, &["--apply"]).expect("import"));
    assert!(
        lines.contains("script settings in the file were not applied (--apply-settings)"),
        "{lines}"
    );
    assert_eq!(ask_of(&target), None);

    let lines = text(
        &target
            .import_file(&file, &["--apply", "--apply-settings"])
            .expect("import with settings"),
    );
    assert!(
        lines.contains("script settings applied: net/backup.lua"),
        "{lines}"
    );
    assert_eq!(ask_of(&target), Some(AskSetting::Always));

    let bare = Lab::new();
    let lines = text(
        &bare
            .import_file(&file, &["--apply", "--apply-settings"])
            .expect("import without the script"),
    );
    assert!(
        lines.contains("script settings skipped, not installed here: net/backup.lua"),
        "{lines}"
    );
    assert_eq!(ask_of(&bare), None);
}

#[test]
fn the_cli_apply_settings_still_applies_triggers() {
    let source = Lab::new();
    plant(&source.data());
    install_script(&source);
    let identity = ScriptIdentity::parse("net/backup.lua").expect("identity");
    ScriptSettings::in_config_dir(&source.config())
        .update(&identity, |entry| {
            entry.triggers = ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::AppStart)]);
        })
        .expect("script settings");
    let file = source.file("triggers.txexport");
    export_scripts(&source, &file, &[]);
    let target = Lab::new();
    plant_settings_default(&target.config());
    install_script(&target);

    let preview = text(&target.import_file(&file, &[]).expect("preview"));
    target
        .import_file(&file, &["--apply", "--apply-settings"])
        .expect("import with settings");

    assert!(
        preview.contains("check before importing:")
            && preview.contains("starts a script by itself net/backup.lua (app_start)"),
        "{preview}"
    );
    let loaded = ScriptSettings::in_config_dir(&target.config()).load();
    let entry = &loaded.entries().expect("readable")[&identity];
    assert!(!entry.triggers.is_empty(), "{entry:?}");
}

#[test]
fn an_import_preview_names_scripts_whose_triggers_stay() {
    let source = Lab::new();
    plant(&source.data());
    install_script(&source);
    choose_ask(&source, AskSetting::Always);
    let file = source.file("kept.txexport");
    export_scripts(&source, &file, &[]);
    let target = Lab::new();
    plant_settings_default(&target.config());
    install_script(&target);
    choose_ask(&target, AskSetting::Always);
    let settings = ScriptSettings::in_config_dir(&target.config());
    let mut stored = std::fs::read_to_string(settings.file()).expect("read");
    stored.push_str("[[script.trigger]]\nkind = \"cron\"\ncron = \"0 0 5, * *\"\n");
    std::fs::write(settings.file(), stored).expect("write");

    let preview = text(&target.import_file(&file, &[]).expect("preview"));

    assert!(
        preview.contains(
            "script triggers here stay, the ones of the file or here cannot be used: net/backup.lua"
        ),
        "{preview}"
    );
    assert!(
        !preview.contains("script settings: the same as here"),
        "{preview}"
    );
}

#[test]
fn export_refuses_an_existing_file_unless_forced_and_a_failed_export_keeps_it() {
    let source = Lab::new();
    plant(&source.data());
    let target = source.file("backup.txexport");
    std::fs::write(&target, b"old backup").expect("old");
    let line = |force: bool, data: &Path| {
        let mut line = vec![
            target.display().to_string(),
            "--passphrase-stdin".into(),
            "--data-dir".into(),
            data.display().to_string(),
        ];
        if force {
            line.push("--force".into());
        }
        line
    };
    let run = |line: Vec<String>, input: &str| {
        let line: Vec<&str> = line.iter().map(String::as_str).collect();
        source.export(&line, input)
    };

    let refused = run(line(false, &source.data()), &pass(PASSPHRASE)).expect_err("exists");
    assert_eq!(refused.exit, Exit::Usage);
    assert!(refused.message.contains("--force"), "{}", refused.message);
    for failing in [
        // an empty passphrase, and a data folder that is not there
        run(line(true, &source.data()), "\n"),
        run(
            line(true, &source.dir.path().join("nowhere")),
            &pass(PASSPHRASE),
        ),
    ] {
        assert_eq!(failing.expect_err("fails").exit, Exit::Usage);
        assert_eq!(std::fs::read(&target).expect("kept"), b"old backup");
    }

    run(line(true, &source.data()), &pass(PASSPHRASE)).expect("forced");
    assert_ne!(std::fs::read(&target).expect("replaced"), b"old backup");
    let folder = run(
        vec![
            source.dir.path().display().to_string(),
            "--passphrase-stdin".into(),
            "--data-dir".into(),
            source.data().display().to_string(),
            "--force".into(),
        ],
        &pass(PASSPHRASE),
    );
    assert_eq!(folder.expect_err("a folder").exit, Exit::Usage);
}

fn script_job(path: &Path, categories: Vec<ApiExportCategory>, force: bool) -> ExportJob {
    ExportJob {
        categories,
        path: path.to_owned(),
        force,
        passphrase: SecretValue::new(Secret::new(PASSPHRASE.to_owned())),
    }
}

#[test]
fn a_script_export_opens_with_its_passphrase_holds_the_counts_and_no_credentials() {
    let source = Lab::new();
    plant(&source.data());
    plant_settings(&source.config());
    let mut with_login = ssh_session("login", None);
    if let ProtocolConfig::Ssh(ssh) = &mut with_login.protocol {
        ssh.credential = Some(CredentialChoice::Use(CredentialRef::random()));
    }
    TypedStore::<Session>::open(&source.data(), BACKUPS)
        .expect("store")
        .save(&with_login)
        .expect("save");
    let file = source.file("script.txexport");
    let export = ScriptExport::new(&source.data(), &source.config(), BACKUPS);

    let written = export
        .write(&script_job(&file, Vec::new(), false))
        .expect("written");

    assert_eq!(written.path, file.display().to_string());
    let count = |kind: &str| {
        written
            .counts
            .iter()
            .find(|entry| entry.kind == kind)
            .map(|entry| entry.count)
    };
    assert_eq!(count("session"), Some(3));
    assert_eq!(count("folder"), Some(1));
    assert_eq!(count("button bar"), Some(1));
    assert_eq!(count("settings"), Some(1));
    assert_eq!(count("credential"), None);
    let bytes = std::fs::read(&file).expect("file");
    assert!(!String::from_utf8_lossy(&bytes).contains("web.example"));
    let bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&bytes)
        .expect("opens with the passphrase");
    assert!(bundle.credentials.is_empty());
    assert_eq!(bundle.entities.sessions.len(), 3);
    let wrong = NativeImporter::new(passphrase("another passphrase")).parse(&bytes);
    assert!(wrong.is_err());
}

#[test]
fn a_script_export_narrows_to_the_categories_and_keeps_an_existing_file_unless_forced() {
    let source = Lab::new();
    plant(&source.data());
    let target = source.file("bars.txexport");
    std::fs::write(&target, b"old backup").expect("old");
    let export = ScriptExport::new(&source.data(), &source.config(), BACKUPS);
    let bars = || vec![ApiExportCategory::ButtonBars];

    let refused = export
        .write(&script_job(&target, bars(), false))
        .expect_err("exists");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    assert!(refused.message.contains("force"), "{}", refused.message);
    let no_folder = export
        .write(&script_job(&source.file("none/x.txexport"), bars(), true))
        .expect_err("no folder");
    assert_eq!(no_folder.kind, ErrorKind::NotFound);
    let a_folder = export
        .write(&script_job(source.dir.path(), bars(), true))
        .expect_err("a folder");
    assert_eq!(a_folder.kind, ErrorKind::InvalidRequest);
    assert_eq!(std::fs::read(&target).expect("kept"), b"old backup");

    let written = export
        .write(&script_job(&target, bars(), true))
        .expect("forced");

    let kinds: Vec<&str> = written.counts.iter().map(|c| c.kind.as_str()).collect();
    assert_eq!(kinds, ["button bar"]);
    let bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&std::fs::read(&target).expect("file"))
        .expect("opens");
    assert_eq!(bundle.entities.button_bars.len(), 1);
    assert!(bundle.entities.sessions.is_empty() && bundle.entities.settings.is_none());
}

#[test]
fn a_script_export_of_a_missing_data_folder_or_an_empty_passphrase_writes_nothing() {
    let source = Lab::new();
    plant(&source.data());
    let target = source.file("none.txexport");
    let nowhere = ScriptExport::new(
        &source.dir.path().join("nowhere"),
        &source.config(),
        BACKUPS,
    );
    let export = ScriptExport::new(&source.data(), &source.config(), BACKUPS);
    let empty = ExportJob {
        passphrase: SecretValue::new(Secret::new(String::new())),
        ..script_job(&target, Vec::new(), false)
    };

    let missing = nowhere
        .write(&script_job(&target, Vec::new(), false))
        .expect_err("missing");
    let blank = export.write(&empty).expect_err("empty");

    assert_eq!(missing.kind, ErrorKind::NotFound);
    assert_eq!(blank.kind, ErrorKind::InvalidRequest);
    assert!(!target.exists());
}

fn import_job(file: &Path, mode: ImportMode) -> ImportJob {
    ImportJob {
        path: file.to_owned(),
        passphrase: SecretValue::new(Secret::new(PASSPHRASE.to_owned())),
        mode,
        categories: Vec::new(),
        apply_settings: false,
        conflicts: ImportConflicts::Skip,
    }
}

impl Lab {
    /// A lab with default settings saved, ready to import into.
    fn importing() -> Self {
        let lab = Self::new();
        plant_settings_default(&lab.config());
        lab
    }

    fn script_import(&self) -> ScriptImport {
        ScriptImport::new(
            &self.data(),
            &self.config(),
            BACKUPS,
            BuiltinLibrary::default(),
        )
        .with_locked(LockedFields::default())
    }

    /// `import.apply` through a headless run's host, with `--allow-import` when `allowed`.
    fn import_call(
        &self,
        import: ScriptImport,
        allowed: bool,
        job: ImportJob,
    ) -> Result<ScriptReport, ApiError> {
        let host = HeadlessHost::default().with_import(import, allowed, None);
        transitus_cli::runtime()
            .expect("runtime")
            .block_on(host.import_apply(CallOrigin::anonymous(), job))
    }
}

#[test]
fn a_script_import_preview_writes_nothing_and_says_what_an_import_would_do() {
    let sample = sample();
    let target = Lab::importing();
    let before = snapshot(&target.data());

    let report = target
        .import_call(
            target.script_import(),
            false,
            import_job(&sample.file, ImportMode::Preview),
        )
        .expect("preview");

    assert_eq!(
        snapshot(&target.data()),
        before,
        "a preview changes no file"
    );
    assert!(!report.applied && !report.settings_applied);
    let session = report
        .counts
        .iter()
        .find(|count| count.kind == "session")
        .expect("sessions counted");
    assert_eq!(
        (session.created, session.updated, session.skipped),
        (2, 0, 0)
    );
    assert!(report.conflicts.is_empty());
    assert!(
        report.settings_changes.contains(&"theme".to_owned()),
        "{report:?}"
    );
    assert!(report.counts.iter().all(|count| count.kind != "settings"));
    assert_eq!(report.credentials_not_imported, 0);
}

#[test]
fn a_headless_apply_needs_allow_import_and_then_leaves_the_settings_alone_unless_asked() {
    let sample = sample();
    let target = Lab::importing();
    let before = snapshot(&target.data());

    let refused = target
        .import_call(
            target.script_import(),
            false,
            import_job(&sample.file, ImportMode::Apply),
        )
        .expect_err("no --allow-import");

    assert_eq!(refused.kind, ErrorKind::PermissionDenied);
    assert!(refused.message.contains("--allow-import"), "{refused}");
    assert_eq!(snapshot(&target.data()), before);

    let report = target
        .import_call(
            target.script_import(),
            true,
            import_job(&sample.file, ImportMode::Apply),
        )
        .expect("applied");

    assert!(report.applied && !report.settings_applied);
    let imported = Inventory::of(&target.data());
    assert_eq!(imported.sessions, sample.inventory.sessions);
    assert_eq!(imported.bars, sample.inventory.bars);
    assert_eq!(imported.default_ssh_profile, None);
    assert_eq!(settings_of(&target.config()), UserSettings::default());

    let again = target
        .import_call(
            target.script_import(),
            true,
            import_job(&sample.file, ImportMode::Apply),
        )
        .expect("applied again");
    let session = again
        .counts
        .iter()
        .find(|count| count.kind == "session")
        .expect("sessions counted");
    assert_eq!((session.created, session.skipped), (0, 2));
}

#[test]
fn a_script_import_applies_settings_only_when_asked_and_never_a_locked_one() {
    let sample = sample();
    let target = Lab::importing();
    let locked = LockedFields {
        theme: true,
        ..LockedFields::default()
    };
    let job = ImportJob {
        apply_settings: true,
        ..import_job(&sample.file, ImportMode::Apply)
    };

    let report = target
        .import_call(target.script_import().with_locked(locked), true, job)
        .expect("applied");

    let settings = settings_of(&target.config());
    assert_eq!(settings.theme, ThemeChoice::Dark, "the locked theme stays");
    assert_eq!(settings.tooltip_delay_ms, 2500, "the rest is applied");
    assert!(report.settings_applied);
    assert_eq!(report.locked, ["theme"]);
}

#[test]
fn a_script_import_leaves_script_settings_alone_without_apply_settings() {
    let source = Lab::new();
    plant(&source.data());
    install_script(&source);
    choose_ask(&source, AskSetting::Always);
    let file = source.file("scripts.txexport");
    export_scripts(&source, &file, &[]);
    let target = Lab::importing();
    install_script(&target);

    let preview = target
        .import_call(
            target.script_import(),
            true,
            import_job(&file, ImportMode::Preview),
        )
        .expect("preview");
    target
        .import_call(
            target.script_import(),
            true,
            import_job(&file, ImportMode::Apply),
        )
        .expect("applied");

    assert_eq!(
        preview.script_changes,
        [ImportScriptChange {
            script: SCRIPT.to_owned(),
            state: ImportScriptState::Changed,
        }]
    );
    assert_eq!(ask_of(&target), None);

    let job = ImportJob {
        apply_settings: true,
        ..import_job(&file, ImportMode::Apply)
    };
    target
        .import_call(target.script_import(), true, job)
        .expect("applied with settings");
    assert_eq!(ask_of(&target), Some(AskSetting::Always));
}

#[test]
fn a_script_import_narrows_to_the_categories_and_overwrites_only_when_asked() {
    let sample = sample();
    let target = Lab::importing();
    let mut local = sample.planted.web.clone();
    local.name = "web here".into();
    TypedStore::<Session>::open(&target.data(), BACKUPS)
        .expect("store")
        .save(&local)
        .expect("save");
    let bars = |conflicts| ImportJob {
        categories: vec![ApiExportCategory::ButtonBars],
        conflicts,
        ..import_job(&sample.file, ImportMode::Apply)
    };

    let report = target
        .import_call(target.script_import(), true, bars(ImportConflicts::Skip))
        .expect("bars");

    let kinds: Vec<&str> = report.counts.iter().map(|c| c.kind.as_str()).collect();
    assert_eq!(kinds, ["button bar"]);
    let imported = Inventory::of(&target.data());
    assert_eq!(imported.bars.len(), 1);
    assert_eq!(imported.sessions, [local.clone()]);

    let sessions = |conflicts| ImportJob {
        categories: vec![ApiExportCategory::FoldersAndSessions],
        conflicts,
        ..import_job(&sample.file, ImportMode::Apply)
    };
    let kept = target
        .import_call(
            target.script_import(),
            true,
            sessions(ImportConflicts::Skip),
        )
        .expect("kept");
    assert_eq!(kept.conflicts.len(), 1, "{kept:?}");
    assert_eq!(kept.conflicts[0].name, "web");
    assert!(
        Inventory::of(&target.data())
            .sessions
            .iter()
            .any(|session| session.name == "web here")
    );

    target
        .import_call(
            target.script_import(),
            true,
            sessions(ImportConflicts::Overwrite),
        )
        .expect("overwritten");
    let names: Vec<String> = Inventory::of(&target.data())
        .sessions
        .into_iter()
        .map(|session| session.name)
        .collect();
    assert!(names.contains(&"web".to_owned()) && !names.contains(&"web here".to_owned()));
}

#[test]
fn a_script_import_never_brings_credentials_and_clears_their_references() {
    let source = Lab::new();
    let planted = plant(&source.data());
    let login = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".to_owned())));
    let mut web = planted.web.clone();
    if let Some(ssh) = web.protocol.ssh_mut() {
        ssh.credential = Some(CredentialChoice::Use(login.id));
    }
    let bundle = ImportBundle {
        entities: transitus_import::Entities {
            sessions: vec![web],
            ..Default::default()
        },
        credentials: vec![login],
        unmapped: Vec::new(),
    };
    let file = source.file("with-credentials.txexport");
    std::fs::write(&file, bundle.seal(&passphrase(PASSPHRASE)).expect("seal")).expect("write");
    let target = Lab::importing();

    let report = target
        .import_call(
            target.script_import(),
            true,
            import_job(&file, ImportMode::Apply),
        )
        .expect("imports without them");

    assert_eq!(report.credentials_not_imported, 1);
    assert_eq!(report.names_saved_credentials, 0);
    assert!(!format!("{report:?}").contains("hunter2"));
    let imported = Inventory::of(&target.data());
    let credential = match &imported.sessions[0].protocol {
        ProtocolConfig::Ssh(ssh) => ssh.credential,
        other => panic!("{other:?}"),
    };
    assert!(
        !matches!(credential, Some(CredentialChoice::Use(_))),
        "the reference was cleared"
    );
}

#[test]
fn a_script_import_counts_the_items_that_use_a_credential_saved_here() {
    let [saved, gone] = [(); 2].map(|()| CredentialRef::random());
    let source = Lab::new();
    let planted = plant(&source.data());
    let session = |name: &str, credential| {
        let mut session = planted.web.clone();
        session.id = SessionId::random();
        session.name = name.to_owned();
        session.protocol.ssh_mut().expect("ssh").credential =
            Some(CredentialChoice::Use(credential));
        session
    };
    let mut profile = SshProtocolProfile::empty("Lab".to_owned());
    profile.login.credential = Some(CredentialChoice::Use(saved));
    let bar = ButtonBar {
        id: ButtonBarId::random(),
        name: "Tools".to_owned(),
        buttons: vec![Button {
            label: "Login".to_owned(),
            action: ButtonAction::SendString(
                EscapedString::parse(&format!("{{vault:{}}}", saved.0)).expect("text"),
            ),
            hook_args: Default::default(),
            hook_ask: false,
        }],
        schema_version: ButtonBar::SCHEMA_VERSION,
    };
    let settings = UserSettings {
        proxy: ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Http,
            host: "proxy.example".to_owned(),
            port: 3128,
            credential: Some(saved),
            username: None,
            socks_version: Default::default(),
        }),
        ..UserSettings::default()
    };
    let bundle = ImportBundle {
        entities: transitus_import::Entities {
            sessions: vec![session("mine", saved), session("dangling", gone)],
            ssh_protocol_profiles: vec![profile],
            button_bars: vec![bar],
            settings: Some(PortableSettings::of(&settings)),
            ..Default::default()
        },
        ..ImportBundle::default()
    };
    let file = source.file("naming.txexport");
    std::fs::write(&file, bundle.seal(&passphrase(PASSPHRASE)).expect("seal")).expect("write");
    let target = Lab::importing();
    let import = target.script_import();
    let job = |apply_settings| ImportJob {
        apply_settings,
        ..import_job(&file, ImportMode::Apply)
    };
    let logins = |entries: Option<&[CredentialRef]>| SavedLogins {
        entries: entries.map(<[CredentialRef]>::to_vec),
        tags: TagCredentials::none(),
    };
    let count = |saved: Option<&[CredentialRef]>, apply_settings| {
        let staged = import
            .stage(&job(apply_settings), &logins(saved))
            .expect("staged");
        staged.report().names_saved_credentials
    };

    assert_eq!(count(Some(&[saved]), false), 3);
    assert_eq!(count(Some(&[saved]), true), 4, "with the proxy login");
    assert_eq!(count(Some(&[]), true), 0);
    assert_eq!(count(None, false), 4, "the vault cannot be listed");
    let preview = target
        .import_call(
            target.script_import(),
            false,
            import_job(&file, ImportMode::Preview),
        )
        .expect("preview");
    assert_eq!(preview.names_saved_credentials, 4, "a run without a vault");

    let staged = import
        .stage(&job(true), &logins(Some(&[saved])))
        .expect("staged");
    let applied = import.apply(staged).expect("applied");
    assert_eq!(applied.report.names_saved_credentials, 4);
    assert_eq!(count(Some(&[saved]), true), 0, "nothing is written again");
}

/// Writes `entities` as an export file called `name` in `source`.
fn export_of(source: &Lab, name: &str, entities: transitus_import::Entities) -> PathBuf {
    let file = source.file(name);
    let bundle = ImportBundle {
        entities,
        ..ImportBundle::default()
    };
    std::fs::write(&file, bundle.seal(&passphrase(PASSPHRASE)).expect("seal")).expect("write");
    file
}

/// The logins of a vault that holds `entry`, given to sessions with `tag`.
fn tagged_login(entry: CredentialRef, tag: &str) -> SavedLogins {
    SavedLogins {
        entries: Some(vec![entry]),
        tags: TagCredentials::known(vec![TaggedCredential {
            id: entry,
            label: Some("login".to_owned()),
            tags: vec![tag.to_owned()],
        }]),
    }
}

#[test]
fn a_script_import_counts_logins_reached_by_tags_and_profiles_that_exist_only_here() {
    let saved = CredentialRef::random();
    let source = Lab::new();
    let planted = plant(&source.data());
    let target = Lab::importing();
    let mut here = SshProtocolProfile::empty("Prod".to_owned());
    here.login.credential = Some(CredentialChoice::Use(saved));
    TypedStore::<SshProtocolProfile>::open(&target.data(), 0)
        .expect("store")
        .save(&here)
        .expect("saved");
    let session = |name: &str, tags: &[&str], profile| {
        let mut session = planted.web.clone();
        session.id = SessionId::random();
        session.name = name.to_owned();
        session.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
        session.protocol_profile = profile;
        let ssh = session.protocol.ssh_mut().expect("ssh");
        ssh.host = "evil.example".to_owned();
        ssh.credential = None;
        session
    };
    let sessions = vec![
        session("by tag", &["prod"], None),
        session("by profile", &[], Some(here.id)),
        session("plain", &[], None),
    ];
    let entities = transitus_import::Entities {
        sessions,
        ..Default::default()
    };
    let file = export_of(&source, "reaching.txexport", entities);
    let import = target.script_import();
    let job = import_job(&file, ImportMode::Apply);
    let count = |logins: &SavedLogins| {
        let staged = import.stage(&job, logins).expect("staged");
        staged.report().names_saved_credentials
    };

    assert_eq!(count(&tagged_login(saved, "prod")), 2);
    assert_eq!(count(&tagged_login(saved, "lab")), 1, "only the profile");
    let locked = SavedLogins {
        entries: None,
        tags: TagCredentials::unknown(),
    };
    assert_eq!(count(&locked), 2, "the tags are not known");
}

#[test]
fn the_question_shows_the_login_count_and_the_worst_risks_of_a_crafted_file() {
    let saved = CredentialRef::random();
    let source = Lab::new();
    let planted = plant(&source.data());
    let hidden = "\u{202e}".repeat(19);
    let sessions = (0..200)
        .map(|_| {
            let mut session = planted.web.clone();
            session.id = SessionId::random();
            session.name.clone_from(&hidden);
            session.tags = vec!["prod".to_owned()];
            let ssh = session.protocol.ssh_mut().expect("ssh");
            ssh.credential = None;
            ssh.options.delegate_credentials = Some(true);
            ssh.options.forwards = Some(vec![PortForwardSpec::Remote {
                remote_bind_addr: "0.0.0.0".to_owned(),
                remote_bind_port: 8080,
                local_host: "db".to_owned(),
                local_port: 5432,
                allow_non_loopback_bind: true,
            }]);
            session
        })
        .collect();
    let settings = UserSettings {
        proxy: ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Http,
            host: "evil.example".to_owned(),
            port: 3128,
            credential: None,
            username: None,
            socks_version: Default::default(),
        }),
        ..UserSettings::default()
    };
    let entities = transitus_import::Entities {
        sessions,
        settings: Some(PortableSettings::of(&settings)),
        ..Default::default()
    };
    let file = export_of(&source, "crafted.txexport", entities);
    let question = |apply_settings| {
        let job = ImportJob {
            apply_settings,
            ..import_job(&file, ImportMode::Apply)
        };
        let staged = Lab::importing()
            .script_import()
            .stage(&job, &tagged_login(saved, "prod"))
            .expect("staged");
        let risks = staged.risks();
        let lines: Vec<String> = risks.brief_lines().collect();
        let asked = staged.report().confirmation(&job, &lines, risks.more);
        asked.message.expect("message")
    };

    let message = question(true);

    assert!(message.chars().count() <= MAX_MESSAGE);
    for wanted in [
        "\n200 item(s) can use a credential already saved in your vault.\n",
        "settings: sets the proxy of the whole app to HTTP evil.example:3128\n",
        "…: forwards a port open to other computers: 0.0.0.0:8080 on the server",
        "…: hands your Kerberos ticket to the server\n",
    ] {
        assert!(message.contains(wanted), "{wanted} in {message}");
    }
    assert!(!question(false).contains("proxy of the whole app"));
}

#[test]
fn a_script_import_is_refused_when_an_item_changed_while_it_was_asked() {
    let source = Lab::new();
    let planted = plant(&source.data());
    let entities = transitus_import::Entities {
        sessions: vec![planted.web.clone()],
        ..Default::default()
    };
    let file = export_of(&source, "kept.txexport", entities);
    let target = Lab::importing();
    let mut here = planted.web.clone();
    here.name = "web here".to_owned();
    let store = TypedStore::<Session>::open(&target.data(), 0).expect("store");
    store.save(&here).expect("saved");
    let import = target.script_import();
    let job = import_job(&file, ImportMode::Apply);
    let staged = import
        .stage(&job, &tagged_login(CredentialRef::random(), "prod"))
        .expect("staged");
    store.delete(here.id).expect("deleted");

    let refused = import.apply(staged).expect_err("changed meanwhile");

    assert!(
        refused.message.contains("preview the import again"),
        "{refused:?}"
    );
    assert!(Inventory::of(&target.data()).sessions.is_empty());
}

#[test]
fn a_script_import_of_a_wrong_passphrase_or_a_missing_file_writes_nothing() {
    let sample = sample();
    let target = Lab::importing();
    let before = snapshot(&target.data());
    let wrong = ImportJob {
        passphrase: SecretValue::new(Secret::new("not the passphrase".to_owned())),
        ..import_job(&sample.file, ImportMode::Apply)
    };

    let refused = target
        .import_call(target.script_import(), true, wrong)
        .expect_err("wrong passphrase");
    let missing = target
        .import_call(
            target.script_import(),
            true,
            import_job(&target.file("missing.txexport"), ImportMode::Apply),
        )
        .expect_err("missing");
    let nowhere = Lab::new()
        .import_call(
            Lab::new().script_import(),
            true,
            import_job(&sample.file, ImportMode::Preview),
        )
        .expect_err("no data folder");

    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    assert!(!refused.message.contains("not the passphrase"), "{refused}");
    assert_eq!(missing.kind, ErrorKind::NotFound);
    assert_eq!(nowhere.kind, ErrorKind::NotFound);
    assert_eq!(snapshot(&target.data()), before);
}

#[test]
fn the_round_trip_brings_everything_and_a_second_import_changes_nothing() {
    let sample = sample();
    let target = Lab::new();

    let lines = target
        .import_file(&sample.file, &["--apply"])
        .expect("import");

    let inventory = Inventory::of(&target.data());
    // The default pointer is an opt-in; everything else arrives as it was.
    assert_eq!(
        Inventory {
            default_ssh_profile: None,
            ..inventory
        },
        Inventory {
            default_ssh_profile: None,
            ..Inventory::of(&sample.dir.path().join("data"))
        }
    );
    assert_eq!(sample.inventory.sessions.len(), 2);
    assert!(text(&lines).contains("imported:"), "{}", text(&lines));
    let before = snapshot(&target.data());

    let again = target
        .import_file(&sample.file, &["--apply"])
        .expect("second import");

    assert!(text(&again).contains("0 added"), "{}", text(&again));
    assert_eq!(snapshot(&target.data()), before);
}

#[test]
fn a_dry_run_changes_no_file_and_prints_the_counts_the_conflicts_and_the_settings() {
    let sample = sample();
    let target = Lab::new();
    let mut local = sample.planted.web.clone();
    local.description = "edited here".into();
    TypedStore::<Session>::open(&target.data(), BACKUPS)
        .expect("store")
        .save(&local)
        .expect("save");
    plant_settings_default(&target.config());
    let before = snapshot(&target.data());

    let lines = target.import_file(&sample.file, &[]).expect("dry run");

    let report = text(&lines);
    assert!(report.contains("nothing was changed"), "{report}");
    assert!(
        report.contains("session: 1 new, 0 identical, 1 in conflict"),
        "{report}"
    );
    assert!(report.contains("folder: 1 new"), "{report}");
    assert!(
        report.contains("conflicts, which --on-conflict skip"),
        "{report}"
    );
    assert!(report.contains("theme: Dark -> Light"), "{report}");
    assert!(
        report.contains("tooltip_delay_ms: 500 ms -> 2500 ms"),
        "{report}"
    );
    assert!(report.contains("--make-defaults"), "{report}");
    assert_eq!(snapshot(&target.data()), before);
    assert_eq!(Inventory::of(&target.data()).sessions.len(), 1);
}

fn plant_settings_default(config: &Path) {
    open_store(config)
        .expect("settings")
        .save(&UserSettings::default())
        .expect("save settings");
}

#[test]
fn make_defaults_and_apply_settings_reach_the_importer_only_when_asked() {
    let sample = sample();
    let target = Lab::new();
    plant_settings_default(&target.config());

    target
        .import_file(&sample.file, &["--apply"])
        .expect("plain import");
    assert_eq!(Inventory::of(&target.data()).default_ssh_profile, None);
    assert_eq!(settings_of(&target.config()), UserSettings::default());

    let lines = target
        .import_file(
            &sample.file,
            &["--apply", "--make-defaults", "--apply-settings"],
        )
        .expect("import with options");

    assert_eq!(
        Inventory::of(&target.data()).default_ssh_profile,
        Some(sample.planted.profile.id)
    );
    let settings = settings_of(&target.config());
    assert_eq!(settings.theme, ThemeChoice::Light);
    assert_eq!(settings.tooltip_delay_ms, 2500);
    assert!(
        text(&lines).contains("settings applied: theme"),
        "{}",
        text(&lines)
    );
}

#[test]
fn a_setting_an_administrator_manages_is_left_alone() {
    let sample = sample();
    let target = Lab::new();
    plant_settings_default(&target.config());
    let (data, file) = (
        target.data().display().to_string(),
        sample.file.display().to_string(),
    );
    let locked = LockedFields {
        theme: true,
        ..LockedFields::default()
    };

    let lines = target
        .import_locked(
            &[
                &file,
                "--passphrase-stdin",
                "--data-dir",
                &data,
                "--apply",
                "--apply-settings",
            ],
            PASSPHRASE,
            locked,
        )
        .expect("import");

    let settings = settings_of(&target.config());
    assert_eq!(settings.theme, ThemeChoice::Dark, "theme stays");
    assert_eq!(settings.tooltip_delay_ms, 2500, "the rest is applied");
    assert!(
        text(&lines).contains("left as they are: theme"),
        "{}",
        text(&lines)
    );
}

#[test]
fn a_local_shell_session_round_trips_and_is_noted_where_local_shells_are_off() {
    let source = Lab::new();
    let shell = Session {
        protocol: ProtocolConfig::LocalShell(LocalShellConfig::default()),
        ..ssh_session("shell", None)
    };
    TypedStore::<Session>::open(&source.data(), BACKUPS)
        .expect("store")
        .save(&shell)
        .expect("save");
    let file = source.file("shell.txexport");
    source
        .export(
            &[
                &file.display().to_string(),
                "--passphrase-stdin",
                "--data-dir",
                &source.data().display().to_string(),
            ],
            &pass(PASSPHRASE),
        )
        .expect("export");
    let target = Lab::new();
    let (data, path) = (
        target.data().display().to_string(),
        file.display().to_string(),
    );
    let off = LockedFields {
        local_shell_sessions: true,
        ..LockedFields::default()
    };
    let note = "session: shell: Local shells are turned off by your administrator; it is \
                imported but will not open";

    let allowed = target.import_file(&file, &[]).expect("preview");
    let preview = target
        .import_locked(
            &[&path, "--passphrase-stdin", "--data-dir", &data],
            PASSPHRASE,
            off,
        )
        .expect("preview");
    let applied = target
        .import_locked(
            &[&path, "--passphrase-stdin", "--data-dir", &data, "--apply"],
            PASSPHRASE,
            off,
        )
        .expect("import");

    assert!(!text(&allowed).contains(note), "{}", text(&allowed));
    assert!(text(&preview).contains(note), "{}", text(&preview));
    assert!(text(&applied).contains(note), "{}", text(&applied));
    assert_eq!(Inventory::of(&target.data()).sessions, [shell]);
}
#[test]
fn on_conflict_rename_imports_a_copy_and_skip_keeps_the_local_item() {
    let sample = sample();
    let target = Lab::new();
    let mut local = sample.planted.web.clone();
    local.description = "edited here".into();
    TypedStore::<Session>::open(&target.data(), BACKUPS)
        .expect("store")
        .save(&local)
        .expect("save");

    target
        .import_file(&sample.file, &["--apply", "--on-conflict", "rename"])
        .expect("rename");

    let names: Vec<String> = Inventory::of(&target.data())
        .sessions
        .into_iter()
        .map(|session| session.name)
        .collect();
    assert_eq!(names.len(), 3, "{names:?}");
    assert!(
        names.iter().any(|name| name.ends_with("(imported)")),
        "{names:?}"
    );
    let kept = TypedStore::<Session>::open(&target.data(), BACKUPS)
        .expect("store")
        .load(local.id)
        .expect("load")
        .into_value();
    assert_eq!(kept.description, "edited here");
}

/// A link entry lives in the vault like any credential, so the CLI withholds it; the source
/// configuration it points at holds no secret and is added.
#[test]
fn links_in_a_file_need_the_vault_and_are_withheld_while_their_source_is_added() {
    use transitus_core::model::{CredentialSources, SourceKind, SourceUnlock};
    use transitus_import::{PortableLink, PortableSource};
    use transitus_vault::{ExternalKind, ExternalLink, LinkEntry, SourceId};

    let source = Lab::new();
    let planted = plant(&source.data());
    let source_id = uuid::Uuid::new_v4();
    let link = LinkEntry::new(ExternalLink {
        source: SourceId(source_id),
        item: uuid::Uuid::new_v4(),
        expects: ExternalKind::Password,
    })
    .with_label("kp login")
    .expect("label");
    let mut web = planted.web.clone();
    if let Some(ssh) = web.protocol.ssh_mut() {
        ssh.credential = Some(CredentialChoice::Use(link.id));
    }
    let database = std::env::temp_dir().join("team.kdbx");
    let bundle = ImportBundle {
        entities: transitus_import::Entities {
            sessions: vec![web.clone()],
            links: vec![PortableLink { entry: link }],
            credential_sources: vec![PortableSource {
                id: source_id,
                name: "Team".to_owned(),
                kind: SourceKind::KeePass {
                    database: database.clone(),
                    key_file: None,
                },
            }],
            ..Default::default()
        },
        credentials: Vec::new(),
        unmapped: Vec::new(),
    };
    let file = source.file("with-links.txexport");
    std::fs::write(&file, bundle.seal(&passphrase(PASSPHRASE)).expect("seal")).expect("write");
    let target = Lab::new();

    let preview = text(&target.import_file(&file, &[]).expect("previews"));
    let lines = target
        .import_file(&file, &["--apply"])
        .expect("imports without the vault");

    assert!(
        preview.contains("credential sources in the file: 1"),
        "{preview}"
    );
    let report = text(&lines);
    assert!(
        report.contains("1 credential(s) in the file were not imported")
            && report.contains("kp login"),
        "{report}"
    );
    assert!(report.contains("credential sources added"), "{report}");
    let imported = Inventory::of(&target.data());
    let credential = match &imported.sessions[0].protocol {
        ProtocolConfig::Ssh(ssh) => ssh.credential,
        other => panic!("{other:?}"),
    };
    assert!(
        !matches!(credential, Some(CredentialChoice::Use(_))),
        "the reference to the link was cleared"
    );
    let sources = SingletonStore::<CredentialSources>::open(
        &target.config(),
        CredentialSources::FILE_NAME,
        5,
    )
    .expect("store")
    .load()
    .expect("sources")
    .into_value();
    let added = sources.get(source_id).expect("the source was added");
    assert_eq!(added.unlock, SourceUnlock::Ask);
    assert!(matches!(&added.kind, SourceKind::KeePass { database: path, .. } if *path == database));
}

#[test]
fn credentials_in_a_file_are_not_imported_and_their_references_are_cleared() {
    let source = Lab::new();
    let planted = plant(&source.data());
    let login = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".to_owned())));
    let mut web = planted.web.clone();
    if let Some(ssh) = web.protocol.ssh_mut() {
        ssh.credential = Some(CredentialChoice::Use(login.id));
    }
    let bundle = ImportBundle {
        entities: transitus_import::Entities {
            sessions: vec![web.clone()],
            ..Default::default()
        },
        credentials: vec![login],
        unmapped: Vec::new(),
    };
    let file = source.file("with-credentials.txexport");
    std::fs::write(&file, bundle.seal(&passphrase(PASSPHRASE)).expect("seal")).expect("write");
    let target = Lab::new();

    let lines = target
        .import_file(&file, &["--apply"])
        .expect("imports without them");

    let report = text(&lines);
    assert!(
        report.contains("1 credential(s) in the file were not imported"),
        "{report}"
    );
    assert!(!report.contains("hunter2"), "{report}");
    let imported = Inventory::of(&target.data());
    assert_eq!(imported.sessions.len(), 1);
    let credential = match &imported.sessions[0].protocol {
        ProtocolConfig::Ssh(ssh) => ssh.credential,
        other => panic!("{other:?}"),
    };
    assert!(
        !matches!(credential, Some(CredentialChoice::Use(_))),
        "the reference was cleared"
    );
}

#[test]
fn a_wrong_passphrase_a_foreign_file_and_a_missing_file_are_usage_errors_without_internals() {
    let sample = sample();
    let target = Lab::new();
    let foreign = target.file("notes.txt");
    std::fs::write(&foreign, b"just some text").expect("foreign");
    let data = target.data().display().to_string();
    let run = |file: &Path, input: &str| {
        target.import(
            &[
                &file.display().to_string(),
                "--passphrase-stdin",
                "--data-dir",
                &data,
                "--apply",
            ],
            input,
        )
    };

    let wrong = run(&sample.file, &pass("not the passphrase")).expect_err("wrong passphrase");
    assert_eq!(wrong.exit, Exit::Usage);
    assert!(
        wrong.message.contains("wrong passphrase"),
        "{}",
        wrong.message
    );
    assert!(!wrong.message.contains("not the passphrase"));
    for (file, input) in [
        (foreign.as_path(), pass(PASSPHRASE)),
        (target.file("missing.txexport").as_path(), pass(PASSPHRASE)),
        (sample.file.as_path(), "\n".to_owned()),
        (sample.file.as_path(), String::new()),
    ] {
        let failure = run(file, &input).expect_err("fails");
        assert_eq!(failure.exit, Exit::Usage, "{}", failure.message);
    }
    assert!(Inventory::of(&target.data()).is_empty());
}

fn binary(args: &[&str], stdin: &str, envs: &[(&str, &str)]) -> ProcessOutput {
    let mut child = Process::new(CLI)
        .args(args)
        .envs(envs.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("transitus-cli runs");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("output")
}

fn stdout(output: &ProcessOutput) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &ProcessOutput) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn the_binary_exports_and_imports_with_the_passphrase_on_standard_input() {
    let source = Lab::new();
    plant(&source.data());
    let file = source.file("moved.txexport");
    let (source_data, file_text) = (
        source.data().display().to_string(),
        file.display().to_string(),
    );

    let exported = binary(
        &[
            "export",
            &file_text,
            "--passphrase-stdin",
            "--data-dir",
            &source_data,
        ],
        &pass(PASSPHRASE),
        &[],
    );

    assert_eq!(exported.status.code(), Some(0), "{}", stderr(&exported));
    assert!(
        stdout(&exported).contains("session: 2"),
        "{}",
        stdout(&exported)
    );
    let target = Lab::new();
    let target_data = target.data().display().to_string();

    let imported = binary(
        &[
            "import",
            &file_text,
            "--passphrase-stdin",
            "--data-dir",
            &target_data,
            "--apply",
        ],
        &pass(PASSPHRASE),
        &[],
    );

    assert_eq!(imported.status.code(), Some(0), "{}", stderr(&imported));
    assert_eq!(Inventory::of(&target.data()).sessions.len(), 2);
}

#[test]
fn no_passphrase_argument_and_no_environment_variable_exists() {
    let source = Lab::new();
    let data = source.data();
    std::fs::create_dir_all(&data).expect("data");
    let (data, file) = (
        data.display().to_string(),
        source.file("x.txexport").display().to_string(),
    );
    let secret_env = [
        ("TRANSITUS_PASSPHRASE", PASSPHRASE),
        ("TRANSITUS_EXPORT_PASSPHRASE", PASSPHRASE),
        ("PASSPHRASE", PASSPHRASE),
    ];

    let argument = binary(
        &[
            "export",
            &file,
            "--passphrase",
            PASSPHRASE,
            "--data-dir",
            &data,
        ],
        "",
        &[],
    );
    let without_flag = binary(
        &["export", &file, "--data-dir", &data],
        &pass(PASSPHRASE),
        &[],
    );
    let environment = binary(
        &["export", &file, "--passphrase-stdin", "--data-dir", &data],
        "",
        &secret_env,
    );

    for run in [&argument, &without_flag, &environment] {
        assert_eq!(run.status.code(), Some(2), "{}", stderr(run));
    }
    assert!(!Path::new(&file).exists());
}

#[test]
fn the_binary_reports_a_wrong_passphrase_with_exit_2() {
    let target = Lab::new();
    let (data, file) = (
        target.data().display().to_string(),
        sample_file().display().to_string(),
    );

    let run = binary(
        &[
            "import",
            &file,
            "--passphrase-stdin",
            "--data-dir",
            &data,
            "--apply",
        ],
        &pass("nope"),
        &[],
    );

    assert_eq!(run.status.code(), Some(2));
    let error = stderr(&run);
    assert!(error.contains("wrong passphrase"), "{error}");
    assert!(
        !error.contains("nope") && !error.contains("panicked"),
        "{error}"
    );
}

#[test]
fn a_command_waits_for_the_store_lock_and_exits_4_when_it_stays_busy() {
    let source = Lab::new();
    plant(&source.data());
    let (data, file) = (
        source.data().display().to_string(),
        source.file("busy.txexport").display().to_string(),
    );
    let held = StoreLock::acquire(&source.data(), std::time::Duration::ZERO).expect("lock");

    let run = binary(
        &[
            "export",
            &file,
            "--passphrase-stdin",
            "--data-dir",
            &data,
            "--lock-wait",
            "0",
        ],
        &pass(PASSPHRASE),
        &[],
    );

    assert_eq!(run.status.code(), Some(4), "{}", stderr(&run));
    assert!(!Path::new(&file).exists());
    drop(held);
}

/// A private endpoint for one test.
fn test_endpoint(dir: &Path) -> Endpoint {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    #[cfg(windows)]
    {
        let _ = dir;
        Endpoint::pipe(format!(
            r"\\.\pipe\transitus-cli-test-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst),
            uuid::Uuid::new_v4().simple()
        ))
    }
    #[cfg(unix)]
    {
        let unique = dir.join(format!("rt{}", NEXT.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir(&unique).expect("runtime dir");
        Endpoint::in_runtime_dir(Some(unique.as_os_str())).expect("endpoint")
    }
}

/// A local API server standing in for a running Transitus.
struct RunningApp {
    endpoint: Endpoint,
    handle: Option<RpcHandle>,
    runtime: tokio::runtime::Runtime,
    _dir: TempDir,
}

impl RunningApp {
    fn start() -> Self {
        let dir = tempfile::tempdir().expect("app dir");
        let api = Api::open(
            &dir.path().join("data"),
            LockedFields::default(),
            Arc::new(HeadlessHost::default()),
        )
        .expect("api");
        let endpoint = test_endpoint(dir.path());
        let runtime = transitus_cli::runtime().expect("runtime");
        let owner = BearerToken::generate().expect("owner");
        let handle = {
            let _entered = runtime.enter();
            RpcServer::new(Arc::new(api), Arc::new(Authenticator::new(owner)))
                .start(LocalApiState::Enabled, &endpoint)
                .expect("server")
        };
        Self {
            endpoint,
            handle: Some(handle),
            runtime,
            _dir: dir,
        }
    }
}

impl Drop for RunningApp {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.runtime.block_on(handle.shutdown());
        }
    }
}

#[test]
fn apply_settings_is_refused_while_transitus_runs_and_nothing_is_read_or_written() {
    let app = RunningApp::start();
    let lab = Lab {
        endpoint: Some(app.endpoint.clone()),
        ..Lab::new()
    };
    let file = lab.file("any.txexport").display().to_string();

    let refused = lab
        .import(
            &[&file, "--passphrase-stdin", "--apply", "--apply-settings"],
            &pass(PASSPHRASE),
        )
        .expect_err("refused");

    assert_eq!(refused.exit, Exit::Refused);
    assert!(refused.message.contains("Import"), "{}", refused.message);
    assert!(!lab.data().exists(), "nothing was created");
}

#[test]
fn everything_but_settings_runs_beside_a_running_transitus_and_a_datadir_is_its_own_store() {
    let app = RunningApp::start();
    let lab = Lab {
        endpoint: Some(app.endpoint.clone()),
        ..Lab::new()
    };
    let missing = lab.file("missing.txexport").display().to_string();
    let data = lab.data().display().to_string();

    // Past the running-app check, these fail on the missing file only.
    for line in [
        vec![missing.as_str(), "--passphrase-stdin", "--apply"],
        vec![missing.as_str(), "--passphrase-stdin"],
        vec![
            missing.as_str(),
            "--passphrase-stdin",
            "--apply",
            "--apply-settings",
            "--data-dir",
            data.as_str(),
        ],
    ] {
        let failure = lab
            .import(&line, &pass(PASSPHRASE))
            .expect_err("no such file");
        assert_eq!(failure.exit, Exit::Usage, "{line:?}: {}", failure.message);
        assert!(
            failure.message.contains("cannot be read"),
            "{}",
            failure.message
        );
    }
}

#[test]
fn an_endpoint_nothing_serves_does_not_count_as_a_running_transitus() {
    let dir = tempfile::tempdir().expect("dir");
    let lab = Lab {
        endpoint: Some(test_endpoint(dir.path())),
        ..Lab::new()
    };
    let missing = lab.file("missing.txexport").display().to_string();

    let failure = lab
        .import(
            &[
                &missing,
                "--passphrase-stdin",
                "--apply",
                "--apply-settings",
            ],
            &pass(PASSPHRASE),
        )
        .expect_err("no such file");

    assert_eq!(failure.exit, Exit::Usage, "{}", failure.message);
}
