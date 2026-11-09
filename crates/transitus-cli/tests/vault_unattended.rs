//! Unattended vault unlock end to end through the library: `vault unattended enable`, `disable`
//! and `status` against a real vault in a temporary data folder, an in-memory keyring (never
//! the OS keyring) and a scripted terminal; headless Lua runs and `export --with-credentials`
//! using the slot; and that no secret reaches any output or the audit log.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use clap::Parser;
use tempfile::TempDir;
use transitus_cli::{
    AuditEvent, CONFIRMATION, Command, CommandLine, Console, Environment, Exit, ExportCommand,
    Failure, InstalledBackends, KeySources, Output, Paths, ScriptRun, SourcePolicy,
    UnattendedAction, UnattendedUnlock, UnattendedVault, UnlockPolicy, VaultAction, VaultAudit,
};
use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialChoice, CredentialRef, ProtocolConfig, ScriptIdentity, ScriptSecretName, Session,
    SessionId, SshAuthMethod, SshSessionConfig, TerminalSettings,
};
use transitus_core::storage::TypedStore;
use transitus_import::{Importer, NativeImporter, Passphrase};
use transitus_script::api::CancelToken;
use transitus_script::host::BuiltinLibrary;
use transitus_script::python::PythonConfig;
use transitus_script::rpc::{AuthError, TokenStore};
use transitus_vault::{
    EntryKind, KeyringKek, KeyringStore, MasterPasswordKek, Slot, UnattendedKeyringKek, Vault,
    VaultEntry, VaultError,
};
use uuid::Uuid;

const MASTER: &str = "correct master password";
const SECRET: &str = "hunter2-unattended-secret";
const USERNAME: &str = "deploy";
const LABEL: &str = "deploy-key";
const ACCOUNT: &str = "svc-transitus";
const PASSPHRASE: &str = "export file passphrase";

// ---- fixtures ----------------------------------------------------------------------------

type Entries = HashMap<(String, String), Vec<u8>>;

/// The OS keyring of the test account, in memory; clones share it. `broken` makes every call
/// fail as an unreachable Secret Service would.
#[derive(Clone, Default)]
struct MemoryKeyring {
    entries: Arc<Mutex<Entries>>,
    broken: Arc<Mutex<Option<String>>>,
    reads: Arc<AtomicUsize>,
}

impl MemoryKeyring {
    fn len(&self) -> usize {
        self.entries.lock().expect("lock").len()
    }

    fn values(&self) -> Vec<Vec<u8>> {
        self.entries
            .lock()
            .expect("lock")
            .values()
            .cloned()
            .collect()
    }

    /// How many times the keyring was asked for an entry.
    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn clear(&self) {
        self.entries.lock().expect("lock").clear();
    }

    fn break_with(&self, text: &str) {
        *self.broken.lock().expect("lock") = Some(text.to_owned());
    }

    fn check(&self) -> Result<(), VaultError> {
        match self.broken.lock().expect("lock").clone() {
            Some(text) => Err(VaultError::Keyring(text)),
            None => Ok(()),
        }
    }
}

impl KeyringStore for MemoryKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret<Vec<u8>>>, VaultError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.check()?;
        let entries = self.entries.lock().expect("lock");
        Ok(entries
            .get(&(service.to_owned(), account.to_owned()))
            .map(|bytes| Secret::new(bytes.clone())))
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), VaultError> {
        self.check()?;
        let mut entries = self.entries.lock().expect("lock");
        entries.insert((service.to_owned(), account.to_owned()), secret.to_vec());
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), VaultError> {
        self.check()?;
        let mut entries = self.entries.lock().expect("lock");
        entries.remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}

/// The admin policy of the test machine, switched while a test runs.
#[derive(Clone, Default)]
struct TogglePolicy {
    forbidden: Arc<AtomicBool>,
    script_secrets_forbidden: Arc<AtomicBool>,
    warnings: Arc<Mutex<Vec<String>>>,
}

impl TogglePolicy {
    /// A problem the policy has not reported yet.
    fn warn(&self, line: &str) {
        self.warnings.lock().expect("lock").push(line.to_owned());
    }

    fn unreported(&self) -> usize {
        self.warnings.lock().expect("lock").len()
    }
}

impl UnlockPolicy for TogglePolicy {
    fn forbids_unattended_unlock(&self) -> bool {
        self.forbidden.load(Ordering::SeqCst)
    }

    fn forbids_script_secrets(&self) -> bool {
        self.script_secrets_forbidden.load(Ordering::SeqCst)
    }

    fn sources(&self) -> SourcePolicy {
        SourcePolicy::default()
    }

    fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut *self.warnings.lock().expect("lock"))
    }
}

struct MemoryKeys(MemoryKeyring);

impl KeySources for MemoryKeys {
    fn unattended(&self, vault_id: Uuid) -> UnattendedKeyringKek {
        UnattendedKeyringKek::with_store(Box::new(self.0.clone()), vault_id)
    }

    fn interactive_keyring(&self, vault_id: Uuid) -> KeyringKek {
        KeyringKek::with_store(Box::new(self.0.clone()), vault_id)
    }
}

/// What the scripted terminal was given and what happened on it, in order: `> line` printed,
/// `< line` and `< password` read.
#[derive(Default)]
struct Terminal {
    terminal: bool,
    superuser: bool,
    lines: VecDeque<String>,
    passwords: VecDeque<String>,
    events: Vec<String>,
}

#[derive(Clone, Default)]
struct ScriptedConsole(Arc<Mutex<Terminal>>);

impl ScriptedConsole {
    fn events(&self) -> Vec<String> {
        self.0.lock().expect("lock").events.clone()
    }

    fn printed(&self) -> String {
        self.events()
            .iter()
            .filter_map(|event| event.strip_prefix("> "))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn answer(&self, terminal: bool, lines: &[&str], passwords: &[&str]) {
        let mut state = self.0.lock().expect("lock");
        state.terminal = terminal;
        state.lines = lines.iter().map(|line| (*line).to_owned()).collect();
        state.passwords = passwords.iter().map(|line| (*line).to_owned()).collect();
        state.events.clear();
    }
}

impl Console for ScriptedConsole {
    fn is_terminal(&self) -> bool {
        self.0.lock().expect("lock").terminal
    }

    fn is_superuser(&self) -> bool {
        self.0.lock().expect("lock").superuser
    }

    fn say(&self, line: &str) {
        self.0
            .lock()
            .expect("lock")
            .events
            .push(format!("> {line}"));
    }

    fn read_line(&self) -> io::Result<Secret<String>> {
        let mut state = self.0.lock().expect("lock");
        state.events.push("< line".to_owned());
        state
            .lines
            .pop_front()
            .map(Secret::new)
            .ok_or_else(|| io::Error::other("no more input"))
    }

    fn read_password(&self, _prompt: &str) -> io::Result<Secret<String>> {
        let mut state = self.0.lock().expect("lock");
        state.events.push("< password".to_owned());
        state
            .passwords
            .pop_front()
            .map(Secret::new)
            .ok_or_else(|| io::Error::other("no more input"))
    }
}

struct NoToken;

impl TokenStore for NoToken {
    fn load(&self) -> Result<Option<Secret<String>>, AuthError> {
        Ok(None)
    }

    fn save(&self, _token: &str) -> Result<(), AuthError> {
        panic!("never written")
    }
}

/// One account's machine: a data folder, its keyring and its terminal.
struct Lab {
    dir: TempDir,
    keyring: MemoryKeyring,
    console: ScriptedConsole,
    policy: TogglePolicy,
}

impl Lab {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("lab"),
            keyring: MemoryKeyring::default(),
            console: ScriptedConsole::default(),
            policy: TogglePolicy::default(),
        }
    }

    /// A lab with a password vault holding one password entry with a username.
    fn with_vault() -> (Self, CredentialRef) {
        let lab = Self::new();
        let id = lab.create_vault();
        (lab, id)
    }

    /// A lab whose vault has unattended unlock turned on for its account.
    fn enabled() -> (Self, CredentialRef) {
        let (lab, id) = Self::with_vault();
        lab.console.answer(true, &[CONFIRMATION], &[MASTER]);
        assert_eq!(lab.enable().expect("enable"), Exit::Success);
        (lab, id)
    }

    fn create_vault(&self) -> CredentialRef {
        let kek = MasterPasswordKek::for_tests(Secret::new(MASTER.to_owned())).expect("kek");
        let mut vault = Vault::create(&self.vault_dir(), &kek).expect("create");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new(SECRET.to_owned())))
            .with_username(USERNAME)
            .expect("username")
            .with_label(LABEL)
            .expect("label");
        vault.put_entry(&entry).expect("put");
        entry.id
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn data_arg(&self) -> String {
        self.data().display().to_string()
    }

    fn vault_dir(&self) -> PathBuf {
        self.data().join("vault")
    }

    /// The installed built-in scripts of this lab's runs; empty until a test writes one.
    fn builtin_dir(&self) -> PathBuf {
        self.dir.path().join(BuiltinLibrary::DIR_NAME)
    }

    fn vault_id(&self) -> Uuid {
        Vault::open(&self.vault_dir()).expect("open").id()
    }

    fn slots(&self) -> Vec<Slot> {
        Vault::open(&self.vault_dir())
            .expect("open")
            .slots()
            .expect("slots")
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.data().join("logs").join(VaultAudit::FILE)).unwrap_or_default()
    }

    /// The admin policy forbids unattended unlock from now on.
    fn forbid(&self) {
        self.policy.forbidden.store(true, Ordering::SeqCst);
    }

    fn keys(&self) -> MemoryKeys {
        MemoryKeys(self.keyring.clone())
    }

    fn environment(&self) -> Environment {
        Environment {
            paths: Paths::portable(&self.data()),
            endpoint: None,
            tokens: Box::new(NoToken),
            python: PythonConfig::installed(Path::new("no-such-install")),
            builtin: if self.builtin_dir().is_dir() {
                BuiltinLibrary::new(self.builtin_dir())
            } else {
                BuiltinLibrary::default()
            },
            keys: Arc::new(self.keys()),
            policy: Arc::new(self.policy.clone()),
            sources: Arc::new(InstalledBackends),
            console: Box::new(self.console.clone()),
            account: ACCOUNT.to_owned(),
        }
    }

    /// `vault unattended <line...>`.
    fn vault(&self, line: &[&str]) -> Result<Exit, Failure> {
        let action = unattended(line);
        UnattendedUnlock::new(&self.environment()).run(&action)
    }

    fn enable(&self) -> Result<Exit, Failure> {
        self.vault(&["enable", "--data-dir", &self.data_arg()])
    }

    fn disable(&self, extra: &[&str]) -> Result<Exit, Failure> {
        let data = self.data_arg();
        let mut line = vec!["disable", "--data-dir", &data];
        line.extend_from_slice(extra);
        self.vault(&line)
    }

    fn status(&self) -> Result<Exit, Failure> {
        self.vault(&["status", "--data-dir", &self.data_arg()])
    }

    /// Whether this account's unattended key opens the vault and reads the entry.
    fn unattended_reads(&self, id: CredentialRef) -> bool {
        let mut vault = Vault::open(&self.vault_dir()).expect("open");
        let key = self.keys().unattended(vault.id());
        vault.unlock(&key).is_ok()
            && matches!(
                &vault.get_entry(id).expect("entry").into_value().kind,
                EntryKind::Password(password) if password.expose_secret() == SECRET
            )
    }

    /// Runs a Lua script headless from no terminal and returns how it ended and its log.
    fn run_lua(&self, source: &str) -> (Exit, String) {
        let script = self.dir.path().join("job.lua");
        std::fs::write(&script, source).expect("script");
        self.run_script(&script.display().to_string())
    }

    /// Runs the script `script` (a path or `builtin:<name>`) headless from no terminal.
    fn run_script(&self, script: &str) -> (Exit, String) {
        let line = [
            "transitus-cli",
            "run-script",
            script,
            "--data-dir",
            &self.data_arg(),
        ];
        let Command::RunScript(args) = CommandLine::try_parse_from(line).expect("args").command
        else {
            unreachable!("run-script was given")
        };
        let log = self.dir.path().join("run.log");
        let output = Arc::new(Output::new(Some(&log)).expect("log"));
        let runtime = transitus_cli::runtime().expect("runtime");
        let env = self.environment();
        let exit = ScriptRun::new(&args, &env, output, &runtime, CancelToken::new())
            .with_terminal(false)
            .execute();
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        std::fs::remove_file(&log).ok();
        (exit, text)
    }

    /// `export <file> --passphrase-stdin --data-dir <data> <extra...>`.
    fn export(&self, file: &Path, extra: &[&str]) -> Result<Vec<String>, Failure> {
        let (file, data) = (file.display().to_string(), self.data_arg());
        let mut line = vec![
            "transitus-cli",
            "export",
            &file,
            "--passphrase-stdin",
            "--data-dir",
            &data,
        ];
        line.extend_from_slice(extra);
        let Command::Export(args) = CommandLine::try_parse_from(line).expect("args").command else {
            unreachable!("export was given")
        };
        ExportCommand::new(&args, &self.environment())
            .run(&mut format!("{PASSPHRASE}\n").as_bytes())
    }

    /// Saves an SSH session that signs in with credential `id`.
    fn plant_session(&self, id: CredentialRef) {
        let session = Session {
            accent: None,
            id: SessionId::random(),
            name: "web".into(),
            folder: None,
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "web.example".into(),
                port: Some(22),
                auth_method: Some(SshAuthMethod::Password),
                credential: Some(CredentialChoice::Use(id)),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        };
        TypedStore::<Session>::open(&self.data(), 5)
            .expect("store")
            .save(&session)
            .expect("save");
    }
}

fn unattended(line: &[&str]) -> UnattendedAction {
    let full = ["transitus-cli", "vault", "unattended"].iter().chain(line);
    match CommandLine::try_parse_from(full)
        .expect("arguments")
        .command
    {
        Command::Vault(args) => match args.command {
            VaultAction::Unattended { action } => action,
        },
        _ => unreachable!("vault was given"),
    }
}

fn exit_of(result: Result<Exit, Failure>) -> (Exit, String) {
    match result {
        Ok(exit) => (exit, String::new()),
        Err(failure) => (failure.exit, failure.message),
    }
}

fn assert_no_secret(text: &str) {
    for secret in [MASTER, SECRET, PASSPHRASE] {
        assert!(!text.contains(secret), "a secret leaked: {text}");
    }
}

// ---- arguments ---------------------------------------------------------------------------

#[test]
fn the_vault_commands_parse_and_a_bad_vault_id_is_a_usage_error() {
    let id = Uuid::new_v4().to_string();
    assert!(matches!(
        unattended(&["enable"]),
        UnattendedAction::Enable(args) if args.lock_wait == 5 && args.data_dir.is_none()
    ));
    assert!(matches!(
        unattended(&["disable", "--vault-id", &id]),
        UnattendedAction::Disable(args) if args.vault_id.map(|v| v.to_string()) == Some(id.clone())
    ));
    assert!(matches!(
        unattended(&["status", "--data-dir", "d"]),
        UnattendedAction::Status(_)
    ));
    for bad in [
        &["vault", "unattended", "disable", "--vault-id", "not-an-id"][..],
        &["vault", "unattended", "enable", "--password", "x"],
        &["vault", "unattended"],
    ] {
        let err = CommandLine::try_parse_from(["transitus-cli"].iter().chain(bad))
            .expect_err(&format!("{bad:?}"));
        assert_eq!(err.exit_code(), 2, "{bad:?}");
    }
}

// ---- enable ------------------------------------------------------------------------------

#[test]
fn enable_refuses_a_non_terminal_and_root_before_printing_or_changing_anything() {
    let (lab, _) = Lab::with_vault();

    lab.console.answer(false, &[CONFIRMATION], &[MASTER]);
    let (piped, message) = exit_of(lab.enable());
    assert_eq!(piped, Exit::Usage, "{message}");
    assert!(message.contains("interactively"), "{message}");

    lab.console.answer(true, &[CONFIRMATION], &[MASTER]);
    lab.console.0.lock().expect("lock").superuser = true;
    let (root, message) = exit_of(lab.enable());
    assert_eq!(root, Exit::Refused, "{message}");

    assert!(
        lab.console.events().is_empty(),
        "{:?}",
        lab.console.events()
    );
    assert_eq!(lab.slots(), [Slot::Interactive]);
    assert_eq!(lab.keyring.len(), 0);
}

#[test]
fn enable_with_another_answer_than_the_phrase_changes_nothing() {
    let (lab, _) = Lab::with_vault();
    lab.console.answer(true, &["yes"], &[MASTER]);

    let (exit, message) = exit_of(lab.enable());

    assert_eq!(exit, Exit::Interrupted, "{message}");
    assert_eq!(exit.code(), 130);
    let printed = lab.console.printed();
    assert!(
        printed.starts_with("WARNING: unattended vault unlock"),
        "{printed}"
    );
    assert!(
        printed.contains(&format!("Type {CONFIRMATION} to continue")),
        "{printed}"
    );
    assert!(
        !lab.console.events().contains(&"< password".to_owned()),
        "no password is asked for after a cancel"
    );
    assert_eq!(lab.slots(), [Slot::Interactive]);
    assert_eq!(lab.keyring.len(), 0);
    assert!(
        lab.audit().contains("reason=\"cancelled\""),
        "{}",
        lab.audit()
    );
}

#[test]
fn enable_with_a_wrong_master_password_exits_8_and_leaves_no_key() {
    let (lab, _) = Lab::with_vault();
    lab.console
        .answer(true, &[CONFIRMATION], &["not the master password"]);

    let (exit, message) = exit_of(lab.enable());

    assert_eq!(exit, Exit::VaultUnavailable, "{message}");
    assert!(message.contains("wrong master password"), "{message}");
    assert_eq!(lab.slots(), [Slot::Interactive]);
    assert_eq!(lab.keyring.len(), 0, "no key is made");
    assert!(!lab.audit().contains("not the master password"));
}

#[test]
fn enable_warns_first_turns_it_on_and_logs_no_secret() {
    let (lab, id) = Lab::with_vault();
    lab.console.answer(true, &[CONFIRMATION], &[MASTER]);

    let exit = lab.enable().expect("enable");

    assert_eq!(exit, Exit::Success);
    let events = lab.console.events();
    let at = |wanted: &str| {
        events
            .iter()
            .position(|event| event.starts_with(wanted))
            .unwrap_or_else(|| panic!("{wanted} missing from {events:?}"))
    };
    assert!(at("> WARNING") < at("< line"));
    assert!(at("< line") < at("< password"));
    assert!(at("< password") < at("> unattended unlock is on"));
    let printed = lab.console.printed();
    for named in [ACCOUNT, &lab.vault_dir().display().to_string()] {
        assert!(printed.contains(named), "{named} not in {printed}");
    }
    assert!(printed.contains("vault unattended disable"), "{printed}");
    assert_eq!(lab.slots(), [Slot::Interactive, Slot::Unattended]);
    assert_eq!(lab.keyring.len(), 1);
    assert!(lab.unattended_reads(id));
    let audit = lab.audit();
    assert!(
        audit.contains(&format!(
            " enable vault={} account=\"{ACCOUNT}\" result=ok",
            lab.vault_id()
        )),
        "{audit}"
    );
    assert_no_secret(&audit);
    assert_no_secret(&printed);
}

#[test]
fn a_second_enable_says_already_on_without_asking() {
    let (lab, _) = Lab::enabled();
    lab.console.answer(true, &[], &[]);

    assert_eq!(lab.enable().expect("again"), Exit::Success);

    assert!(
        lab.console.printed().contains("already on"),
        "{}",
        lab.console.printed()
    );
    assert!(
        lab.console
            .events()
            .iter()
            .all(|event| event.starts_with('>'))
    );
    assert_eq!(lab.keyring.len(), 1);
}

#[test]
fn enable_with_the_slot_on_for_another_account_says_to_disable_first() {
    let (lab, _) = Lab::enabled();
    lab.keyring.clear();
    lab.console.answer(true, &[], &[]);

    let (exit, message) = exit_of(lab.enable());

    assert_eq!(exit, Exit::VaultUnavailable, "{message}");
    assert!(
        message.contains("run transitus-cli vault unattended disable first"),
        "{message}"
    );
}

#[test]
fn enable_reuses_an_existing_key_entry_and_never_overwrites_it() {
    let (lab, id) = Lab::with_vault();
    lab.keys()
        .unattended(lab.vault_id())
        .provision()
        .expect("a copy of this vault folder made the entry");
    let before = lab.keyring.values();
    lab.console.answer(true, &[CONFIRMATION], &[MASTER]);

    assert_eq!(lab.enable().expect("enable"), Exit::Success);

    assert_eq!(lab.keyring.values(), before);
    assert!(lab.unattended_reads(id));
}

#[test]
fn enable_without_a_vault_exits_8_and_creates_nothing() {
    let lab = Lab::new();
    lab.console.answer(true, &[CONFIRMATION], &[MASTER]);

    let (exit, message) = exit_of(lab.enable());

    assert_eq!(exit, Exit::VaultUnavailable, "{message}");
    assert!(message.contains("there is no vault in"), "{message}");
    assert!(
        !lab.data().exists(),
        "nothing is created in a mistyped folder"
    );
}

// ---- disable -----------------------------------------------------------------------------

#[test]
fn disable_revokes_the_slot_and_removes_the_key_without_asking() {
    let (lab, id) = Lab::enabled();
    lab.console.answer(false, &[], &[]);

    assert_eq!(lab.disable(&[]).expect("disable"), Exit::Success);

    assert_eq!(lab.slots(), [Slot::Interactive]);
    assert_eq!(lab.keyring.len(), 0);
    assert!(!lab.unattended_reads(id));
    assert!(lab.console.printed().contains("unattended unlock is off"));
    assert!(lab.audit().contains(" disable vault="), "{}", lab.audit());
}

#[test]
fn disable_falls_back_to_the_master_password_on_standard_input() {
    let (lab, _) = Lab::enabled();
    // Turned on by another account: this one holds no key.
    lab.keyring.clear();

    lab.console.answer(false, &["wrong password"], &[]);
    let (wrong, message) = exit_of(lab.disable(&[]));
    assert_eq!(wrong, Exit::VaultUnavailable, "{message}");
    assert_eq!(lab.slots(), [Slot::Interactive, Slot::Unattended]);

    lab.console.answer(false, &[MASTER], &[]);
    assert_eq!(lab.disable(&[]).expect("disable"), Exit::Success);

    assert_eq!(lab.slots(), [Slot::Interactive]);
    let printed = lab.console.printed();
    assert!(printed.contains("account that turned it on"), "{printed}");
    assert_no_secret(&printed);
    assert_no_secret(&lab.audit());
}

#[test]
fn disable_on_a_vault_without_the_slot_removes_a_stale_key() {
    let (lab, _) = Lab::with_vault();
    lab.keys()
        .unattended(lab.vault_id())
        .provision()
        .expect("stale");
    lab.console.answer(false, &[], &[]);

    assert_eq!(lab.disable(&[]).expect("disable"), Exit::Success);

    assert!(lab.console.printed().contains("was not on"));
    assert_eq!(lab.keyring.len(), 0);
}

#[test]
fn disable_with_a_vault_id_and_no_vault_only_removes_that_key() {
    let lab = Lab::new();
    let gone = Uuid::new_v4();
    lab.keys()
        .unattended(gone)
        .provision()
        .expect("left behind");
    lab.console.answer(false, &[], &[]);

    let (without, message) = exit_of(lab.disable(&[]));
    assert_eq!(without, Exit::VaultUnavailable, "{message}");
    assert!(message.contains("--vault-id"), "{message}");
    assert_eq!(lab.keyring.len(), 1);

    let id = gone.to_string();
    assert_eq!(
        lab.disable(&["--vault-id", &id]).expect("disable"),
        Exit::Success
    );
    assert_eq!(lab.keyring.len(), 0);

    let (lab, _) = Lab::enabled();
    let (other, message) = exit_of(lab.disable(&["--vault-id", &id]));
    assert_eq!(other, Exit::Usage, "{message}");
    assert_eq!(lab.slots(), [Slot::Interactive, Slot::Unattended]);
}

// ---- status ------------------------------------------------------------------------------

#[test]
fn status_exits_0_only_when_on_and_usable_and_says_why_not() {
    let lab = Lab::new();
    let (none, message) = exit_of(lab.status());
    assert_eq!(none, Exit::VaultUnavailable, "{message}");

    lab.create_vault();
    let (off, message) = exit_of(lab.status());
    assert_eq!(off, Exit::VaultUnavailable);
    assert!(message.contains("vault unattended enable"), "{message}");
    assert!(lab.console.printed().contains("unattended unlock: off"));

    lab.console.answer(true, &[CONFIRMATION], &[MASTER]);
    lab.enable().expect("enable");
    lab.console.answer(false, &[], &[]);
    assert_eq!(lab.status().expect("on"), Exit::Success);
    let printed = lab.console.printed();
    assert!(printed.contains("unattended unlock: on"), "{printed}");
    assert!(printed.contains(&format!("usable by the account {ACCOUNT} here: yes")));

    let held = lab.keyring.values();
    lab.keyring.clear();
    let (no_key, message) = exit_of(lab.status());
    assert_eq!(no_key, Exit::VaultUnavailable);
    assert!(
        message.contains("this account holds no unattended key for this vault"),
        "{message}"
    );
    assert!(!held.is_empty());

    lab.keyring.break_with("no D-Bus session bus");
    let (unreachable, message) = exit_of(lab.status());
    assert_eq!(unreachable, Exit::VaultUnavailable);
    assert!(
        message.contains("the OS keyring of this account is not reachable"),
        "{message}"
    );
    assert!(message.contains("no D-Bus session bus"), "{message}");
    if cfg!(windows) {
        assert!(message.contains("S4U"), "{message}");
    } else if cfg!(target_os = "linux") {
        assert!(
            message.contains("cron jobs usually have neither"),
            "{message}"
        );
    }
}

// ---- headless runs -----------------------------------------------------------------------

fn vault_script(id: CredentialRef) -> String {
    format!(
        r#"
        -- transitus:capabilities
        -- api = ["vault:list"]
        -- vault = ["{id}"]
        for _, entry in ipairs(transitus.vault.list()) do
            print(entry.id, tostring(entry.username))
        end
        local secret = transitus.vault.resolve{{ id = "{id}" }}
        print(tostring(secret))
        "#,
        id = id.0
    )
}

#[test]
fn a_headless_lua_run_lists_and_resolves_with_the_unattended_key() {
    let (lab, id) = Lab::enabled();

    let (exit, log) = lab.run_lua(&vault_script(id));

    assert_eq!(exit, Exit::Success, "{log}");
    let output: Vec<&str> = log.lines().filter(|line| !line.starts_with('[')).collect();
    assert_eq!(
        output[..2],
        [format!("{}\t{USERNAME}", id.0).as_str(), "<secret>"],
        "{log}"
    );
    assert!(
        log.contains("vault opened with this account's unattended key"),
        "{log}"
    );
    assert_no_secret(&log);
    let audit = lab.audit();
    assert!(audit.contains(" unlock vault="), "{audit}");
    assert!(audit.contains("job.lua\" result=ok"), "{audit}");
    assert_no_secret(&audit);
}

#[test]
fn with_unattended_unlock_off_a_headless_run_is_told_how_to_turn_it_on() {
    let (lab, id) = Lab::with_vault();
    let source = format!(
        r#"
        -- transitus:capabilities
        -- api = ["vault:list"]
        -- vault = ["{id}"]
        local ok, err = pcall(transitus.vault.list)
        print(ok, string.find(tostring(err), "vault unattended enable", 1, true) ~= nil)
        ok, err = pcall(transitus.vault.resolve, {{ id = "{id}" }})
        print(ok, string.find(tostring(err), "vault unattended enable", 1, true) ~= nil)
        "#,
        id = id.0
    );

    let (exit, log) = lab.run_lua(&source);

    assert_eq!(exit, Exit::Success, "{log}");
    let output: Vec<&str> = log.lines().filter(|line| !line.starts_with('[')).collect();
    assert_eq!(output, ["false\ttrue", "false\ttrue"], "{log}");
    assert!(!log.contains("vault opened"), "{log}");
}

fn find_script() -> String {
    format!(
        r#"
        -- transitus:capabilities
        -- api = ["vault:list"]
        local found = transitus.vault.find{{ labels = {{ "{LABEL}", "nothing" }} }}
        for _, match in ipairs(found.matches) do
            print(match.label, match.reason or tostring(match.id))
        end
        "#
    )
}

#[test]
fn a_headless_run_finds_a_label_with_the_unattended_key_and_gets_no_username() {
    let (lab, id) = Lab::enabled();

    let (exit, log) = lab.run_lua(&find_script());

    assert_eq!(exit, Exit::Success, "{log}");
    let output: Vec<&str> = log.lines().filter(|line| !line.starts_with('[')).collect();
    assert_eq!(
        output[..2],
        [format!("{LABEL}\t{}", id.0).as_str(), "nothing\tmissing"],
        "{log}"
    );
    assert_no_secret(&log);
}

#[test]
fn without_the_unattended_key_every_label_is_unavailable_and_nothing_fails() {
    let (lab, _) = Lab::with_vault();

    let (exit, log) = lab.run_lua(&find_script());

    assert_eq!(exit, Exit::Success, "{log}");
    let output: Vec<&str> = log.lines().filter(|line| !line.starts_with('[')).collect();
    assert_eq!(
        output,
        [
            format!("{LABEL}\tunavailable").as_str(),
            "nothing\tunavailable"
        ],
        "{log}"
    );
}

#[test]
fn the_vault_of_a_run_is_locked_for_good_when_it_ends() {
    let (lab, id) = Lab::enabled();
    let vault = UnattendedVault::new(lab.vault_dir(), Arc::new(lab.keys())).with_audit(
        VaultAudit::new(&lab.data().join("logs"), ACCOUNT),
        AuditEvent::Unlock,
        Some("job.lua".to_owned()),
    );

    assert_eq!(vault.entries().expect("entries"), [id]);
    assert!(!vault.lock(), "listing ids does not unlock");
    let vault = UnattendedVault::new(lab.vault_dir(), Arc::new(lab.keys()));
    let unlocked = vault.with_unlocked(Vault::is_unlocked).expect("unlocks");

    assert!(unlocked);
    assert!(vault.lock(), "it had been unlocked");
    let after = vault
        .with_unlocked(Vault::is_unlocked)
        .expect_err("locked for good");
    assert!(after.message().contains("locked"), "{after}");
}

#[test]
fn an_unlock_that_cannot_be_audited_does_not_happen() {
    let (lab, _) = Lab::enabled();
    // A file where the log folder should be.
    let blocked = lab.dir.path().join("not-a-folder");
    std::fs::write(&blocked, "x").expect("file");
    let vault = UnattendedVault::new(lab.vault_dir(), Arc::new(lab.keys())).with_audit(
        VaultAudit::new(&blocked, ACCOUNT),
        AuditEvent::Unlock,
        None,
    );

    let reason = vault
        .with_unlocked(Vault::is_unlocked)
        .expect_err("no audit, no unlock");

    assert!(reason.message().contains("audit log"), "{reason}");
    assert!(!vault.lock(), "the vault was never left unlocked");
}

// ---- export ------------------------------------------------------------------------------

#[test]
fn export_with_credentials_needs_unattended_unlock_and_then_includes_them() {
    let (lab, id) = Lab::with_vault();
    lab.plant_session(id);
    let file = lab.dir.path().join("backup.txexport");

    let off = lab.export(&file, &["--with-credentials"]).expect_err("off");
    assert_eq!(off.exit, Exit::VaultUnavailable, "{}", off.message);
    assert!(!file.exists(), "nothing is written");

    lab.console.answer(true, &[CONFIRMATION], &[MASTER]);
    lab.enable().expect("enable");
    let lines = lab
        .export(&file, &["--with-credentials"])
        .expect("export with credentials");

    let report = lines.join("\n");
    assert!(report.contains("credential: 1"), "{report}");
    assert_no_secret(&report);
    let bundle = NativeImporter::new(
        Passphrase::new(Secret::new(PASSPHRASE.to_owned())).expect("passphrase"),
    )
    .parse(&std::fs::read(&file).expect("file"))
    .expect("opens");
    assert_eq!(bundle.credentials.len(), 1);
    assert!(matches!(
        &bundle.credentials[0].kind,
        EntryKind::Password(password) if password.expose_secret() == SECRET
    ));
    let audit = lab.audit();
    assert!(audit.contains(" export-with-credentials vault="), "{audit}");
    assert_no_secret(&audit);
}

// ---- admin policy ------------------------------------------------------------------------

const FORBIDDEN: &str = "your administrator does not allow unattended vault unlock";

#[test]
fn a_forbidding_policy_refuses_enable_before_any_prompt_or_keyring_access() {
    let (lab, _) = Lab::with_vault();
    lab.forbid();
    lab.console.answer(true, &[CONFIRMATION], &[MASTER]);

    let (exit, message) = exit_of(lab.enable());

    assert_eq!(exit, Exit::Refused, "{message}");
    assert_eq!(exit.code(), 6);
    assert!(message.contains(FORBIDDEN), "{message}");
    assert!(
        lab.console.events().is_empty(),
        "no warning and no prompt: {:?}",
        lab.console.events()
    );
    assert_eq!(lab.slots(), [Slot::Interactive]);
    assert_eq!(lab.keyring.len(), 0);
    assert_eq!(lab.keyring.reads(), 0, "the keyring is never touched");
    let audit = lab.audit();
    assert!(
        audit.contains(&format!(
            " enable vault={} account=\"{ACCOUNT}\" result=forbidden-by-policy",
            lab.vault_id()
        )),
        "{audit}"
    );
}

#[test]
fn a_forbidding_policy_refuses_enable_even_where_a_terminal_check_would_fail_first() {
    let lab = Lab::new();
    lab.forbid();
    lab.console.answer(false, &[], &[]);

    let (exit, message) = exit_of(lab.enable());

    assert_eq!(exit, Exit::Refused, "{message}");
    assert!(lab.audit().contains("result=forbidden-by-policy"));
    assert!(lab.audit().contains(" enable vault=- "), "{}", lab.audit());
}

#[test]
fn status_under_a_forbidding_policy_names_it_and_exits_8_without_the_keyring() {
    let (lab, _) = Lab::enabled();
    lab.forbid();
    lab.console.answer(false, &[], &[]);
    let reads = lab.keyring.reads();

    let (exit, message) = exit_of(lab.status());

    assert_eq!(exit, Exit::VaultUnavailable, "{message}");
    assert!(message.contains(FORBIDDEN), "{message}");
    let printed = lab.console.printed();
    assert!(
        printed.contains("forbidden by administrator policy"),
        "{printed}"
    );
    assert!(
        printed.contains("vault unattended disable"),
        "an existing slot is pointed at disable: {printed}"
    );
    assert_eq!(lab.keyring.reads(), reads, "the key is not tried");
}

#[test]
fn a_forbidding_policy_stops_a_headless_run_from_using_an_enabled_key() {
    let (lab, id) = Lab::enabled();
    lab.forbid();
    let reads = lab.keyring.reads();
    let source = format!(
        r#"
        -- transitus:capabilities
        -- api = ["vault:list"]
        -- vault = ["{id}"]
        local ok, err = pcall(transitus.vault.list)
        print(ok, string.find(tostring(err), "your administrator does not allow", 1, true) ~= nil)
        ok, err = pcall(transitus.vault.resolve, {{ id = "{id}" }})
        print(ok, string.find(tostring(err), "your administrator does not allow", 1, true) ~= nil)
        "#,
        id = id.0
    );

    let (exit, log) = lab.run_lua(&source);

    assert_eq!(exit, Exit::Success, "{log}");
    let output: Vec<&str> = log.lines().filter(|line| !line.starts_with('[')).collect();
    assert_eq!(output, ["false\ttrue", "false\ttrue"], "{log}");
    assert!(!log.contains("vault opened"), "{log}");
    assert_eq!(lab.keyring.reads(), reads, "the keyring is never read");
    let audit = lab.audit();
    assert!(
        audit.contains(" unlock vault=- ") && audit.contains("result=forbidden-by-policy"),
        "{audit}"
    );
    assert_no_secret(&log);
    assert_no_secret(&audit);
}

#[test]
fn a_forbidding_policy_stops_export_with_credentials_but_not_a_plain_export() {
    let (lab, id) = Lab::enabled();
    lab.plant_session(id);
    lab.forbid();
    let reads = lab.keyring.reads();
    let file = lab.dir.path().join("backup.txexport");

    let refused = lab
        .export(&file, &["--with-credentials"])
        .expect_err("forbidden");

    assert_eq!(refused.exit, Exit::VaultUnavailable, "{}", refused.message);
    assert!(refused.message.contains(FORBIDDEN), "{}", refused.message);
    assert!(!file.exists(), "nothing is written");
    assert_eq!(lab.keyring.reads(), reads, "the keyring is never read");
    assert!(
        lab.audit().contains(" export-with-credentials vault=- "),
        "{}",
        lab.audit()
    );
    assert!(lab.audit().contains("result=forbidden-by-policy"));

    lab.export(&file, &[])
        .expect("an export without credentials");
    assert!(file.exists());
}

#[test]
fn disable_stays_possible_under_a_forbidding_policy() {
    let (lab, id) = Lab::enabled();
    lab.forbid();
    lab.console.answer(false, &[], &[]);

    assert_eq!(lab.disable(&[]).expect("disable"), Exit::Success);

    assert_eq!(lab.slots(), [Slot::Interactive]);
    assert_eq!(lab.keyring.len(), 0);
    assert!(!lab.unattended_reads(id));
}

#[test]
fn without_the_policy_the_unattended_use_is_unchanged() {
    let (lab, id) = Lab::enabled();
    lab.policy.forbidden.store(false, Ordering::SeqCst);

    let (exit, log) = lab.run_lua(&vault_script(id));

    assert_eq!(exit, Exit::Success, "{log}");
    assert!(log.contains("vault opened with this account's unattended key"));
    assert!(!lab.audit().contains("forbidden-by-policy"));
}

// ---- admin policy problems ---------------------------------------------------------------

const PROBLEM: &str = "administrator policy: ForbidUnattendedVaultUnlock = 2 (from registry): \
                       expected 0 or 1";

#[test]
fn policy_problems_are_printed_once_per_process() {
    let lab = Lab::new();
    lab.policy.warn(PROBLEM);
    let log = lab.dir.path().join("warn.log");
    let output = Output::new(Some(&log)).expect("log");
    let env = lab.environment();

    env.policy_warnings(&output);
    env.policy_warnings(&output);

    let text = std::fs::read_to_string(&log).expect("read");
    assert_eq!(text, format!("warning: {PROBLEM}\n"));
}

#[test]
fn a_headless_run_prints_the_policy_problems_once_to_its_log() {
    let (lab, id) = Lab::enabled();
    lab.policy.warn(PROBLEM);

    let (exit, log) = lab.run_lua(&vault_script(id));

    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(
        log.matches(&format!("warning: {PROBLEM}")).count(),
        1,
        "{log}"
    );
}

#[test]
fn enable_status_and_export_consult_the_policy_problems() {
    let (lab, _) = Lab::with_vault();
    lab.console.answer(true, &[CONFIRMATION], &[MASTER]);
    lab.policy.warn(PROBLEM);
    lab.enable().expect("enable");
    assert_eq!(lab.policy.unreported(), 0, "enable reports them");

    lab.policy.warn(PROBLEM);
    lab.status().expect("status");
    assert_eq!(lab.policy.unreported(), 0, "status reports them");

    lab.policy.warn(PROBLEM);
    lab.export(
        &lab.dir.path().join("out.txexport"),
        &["--with-credentials"],
    )
    .expect("export");
    assert_eq!(lab.policy.unreported(), 0, "export reports them");
}

// ---- script secrets ----------------------------------------------------------------------

const NETBOX_TOKEN: &str = "nbt_headless-netbox-token";
const OTHER_TOKEN: &str = "other-headless-token";
const FRESH_TOKEN: &str = "fresh-headless-token";

/// Reads `netbox` (listed, allowed), `other` (listed, not allowed) and `unlisted` (not in the
/// manifest), then creates `fresh`.
const SECRETS_SCRIPT: &str = r#"
-- transitus:capabilities
-- api = ["secrets:read", "secrets:write"]
-- secrets = ["netbox", "other", "fresh"]
local value = transitus.secrets.get{ name = "netbox" }.value
print("netbox", value == "nbt_headless-netbox-token", value)
local function says(err, text)
    return string.find(tostring(err), text, 1, true) ~= nil
end
local ok, err = pcall(transitus.secrets.get, { name = "other" })
print("other", ok, says(err, "is not allowed to use script secret `other`"))
ok, err = pcall(transitus.secrets.get, { name = "unlisted" })
print("unlisted", ok, says(err, "`unlisted` is not listed in this script's manifest"))
print("fresh", transitus.secrets.set{ name = "fresh", value = "fresh-headless-token" }.created)
"#;

fn secret_name(name: &str) -> ScriptSecretName {
    ScriptSecretName::parse(name).expect("name")
}

impl Lab {
    /// The vault unlocked with the master password, as the window has it.
    fn master_vault(&self) -> Vault {
        let kek = MasterPasswordKek::for_tests(Secret::new(MASTER.to_owned())).expect("kek");
        let mut vault = Vault::open(&self.vault_dir()).expect("open");
        vault.unlock(&kek).expect("unlock");
        vault
    }

    /// Saves the script secret `name` holding `value` and allowing `allowed`.
    fn save_script_secret(&self, name: &str, value: &str, allowed: &[ScriptIdentity]) {
        self.master_vault()
            .save_script_secret(
                &secret_name(name),
                Some(Secret::new(value.to_owned())),
                allowed.to_vec(),
            )
            .expect("save");
    }

    /// The scripts the script secret `name` allows.
    fn script_secret_allowed(&self, name: &str) -> Vec<ScriptIdentity> {
        self.master_vault()
            .script_secret_allowed(&secret_name(name))
            .expect("allowed")
    }

    /// Writes `source` at `relative` below `root` and returns its path.
    fn write_script(root: &Path, relative: &str, source: &str) -> PathBuf {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("folder");
        std::fs::write(&path, source).expect("script");
        path
    }

    /// The `script-secret-*` lines of the audit log.
    fn secret_audit(&self) -> Vec<String> {
        self.audit()
            .lines()
            .filter(|line| line.contains(" script-secret-"))
            .map(str::to_owned)
            .collect()
    }
}

fn file_identity(path: &Path) -> ScriptIdentity {
    ScriptIdentity::file(&std::fs::canonicalize(path).expect("real path")).expect("identity")
}

fn assert_no_script_secret(text: &str) {
    for secret in [NETBOX_TOKEN, OTHER_TOKEN, FRESH_TOKEN] {
        assert!(!text.contains(secret), "a script secret leaked: {text}");
    }
}

#[test]
fn a_headless_run_reads_only_the_listed_secrets_that_allow_it_and_audits_each_without_values() {
    let (lab, _) = Lab::enabled();
    let script = Lab::write_script(lab.dir.path(), "jobs/sync.lua", SECRETS_SCRIPT);
    let identity = file_identity(&script);
    let elsewhere = ScriptIdentity::parse("network/other.lua").expect("identity");
    lab.save_script_secret("netbox", NETBOX_TOKEN, std::slice::from_ref(&identity));
    lab.save_script_secret("other", OTHER_TOKEN, &[elsewhere]);

    let (exit, log) = lab.run_script(&script.display().to_string());

    assert_eq!(exit, Exit::Success, "{log}");
    let output: Vec<&str> = log.lines().filter(|line| !line.starts_with('[')).collect();
    assert_eq!(
        output[..4],
        [
            "netbox\ttrue\t<secret>",
            "other\tfalse\ttrue",
            "unlisted\tfalse\ttrue",
            "fresh\ttrue"
        ],
        "{log}"
    );
    assert_eq!(
        lab.script_secret_allowed("fresh"),
        std::slice::from_ref(&identity)
    );
    assert_no_script_secret(&log);

    let audit = lab.secret_audit();
    let quoted = format!("identity=\"{identity}\"");
    let expect = [
        ("script-secret-read", "netbox", "result=ok"),
        (
            "script-secret-read",
            "other",
            "result=denied condition=not-on-allowed-list",
        ),
        (
            "script-secret-read",
            "unlisted",
            "result=denied condition=not-in-manifest",
        ),
        ("script-secret-write", "fresh", "result=ok"),
    ];
    assert_eq!(audit.len(), expect.len(), "{audit:#?}");
    for (line, (event, name, result)) in audit.iter().zip(expect) {
        assert!(
            line.contains(&format!(" {event} "))
                && line.contains("script=\"sync.lua\"")
                && line.contains(&quoted)
                && line.contains(&format!("secret=\"{name}\""))
                && line.ends_with(result),
            "{line}"
        );
    }
    assert_no_script_secret(&lab.audit());
}

#[test]
fn library_and_built_in_scripts_have_their_own_identity_in_a_headless_run() {
    let (lab, _) = Lab::enabled();
    let read = "-- transitus:capabilities\n-- api = [\"secrets:read\"]\n\
                -- secrets = [\"netbox\"]\n\
                print(transitus.secrets.get{ name = \"netbox\" }.value == \"nbt_headless-netbox-token\")\n";
    let library = Lab::write_script(&lab.data().join("scripts"), "network/sync.lua", read);
    Lab::write_script(&lab.builtin_dir(), "network/sync.lua", read);
    lab.save_script_secret(
        "netbox",
        NETBOX_TOKEN,
        &[
            ScriptIdentity::parse("network/sync.lua").expect("library"),
            ScriptIdentity::parse("builtin:network/sync.lua").expect("built-in"),
        ],
    );

    let (from_library, library_log) = lab.run_script(&library.display().to_string());
    let (from_builtin, builtin_log) = lab.run_script("builtin:network/sync.lua");

    for (exit, log) in [(from_library, &library_log), (from_builtin, &builtin_log)] {
        assert_eq!(exit, Exit::Success, "{log}");
        let output: Vec<&str> = log.lines().filter(|line| !line.starts_with('[')).collect();
        assert_eq!(output[0], "true", "{log}");
    }
    let audit = lab.secret_audit();
    assert_eq!(audit.len(), 2, "{audit:#?}");
    assert!(
        audit[0].contains("identity=\"network/sync.lua\""),
        "{audit:#?}"
    );
    assert!(
        audit[1].contains("identity=\"builtin:network/sync.lua\""),
        "{audit:#?}"
    );
}

#[test]
fn without_unattended_unlock_a_script_secret_read_says_how_to_turn_it_on() {
    let (lab, _) = Lab::with_vault();
    let script = Lab::write_script(lab.dir.path(), "jobs/sync.lua", SECRETS_SCRIPT);
    lab.save_script_secret("netbox", NETBOX_TOKEN, &[file_identity(&script)]);

    let (exit, log) = lab.run_script(&script.display().to_string());

    assert_ne!(exit, Exit::Success, "{log}");
    assert!(log.contains("vault unattended enable"), "{log}");
    assert!(lab.secret_audit().is_empty());
    assert_no_script_secret(&log);
}

#[test]
fn the_admin_policy_refuses_script_secrets_before_the_vault_is_opened() {
    let (lab, _) = Lab::enabled();
    let script = Lab::write_script(lab.dir.path(), "jobs/sync.lua", SECRETS_SCRIPT);
    lab.save_script_secret("netbox", NETBOX_TOKEN, &[file_identity(&script)]);
    lab.policy
        .script_secrets_forbidden
        .store(true, Ordering::SeqCst);

    let (exit, log) = lab.run_script(&script.display().to_string());

    assert_ne!(exit, Exit::Success, "{log}");
    assert!(
        log.contains("your administrator does not allow scripts to use script secrets"),
        "{log}"
    );
    assert!(!log.contains("vault opened"), "{log}");
    assert!(lab.secret_audit().is_empty(), "{}", lab.audit());
}

// ---- script secrets bound to parameters --------------------------------------------------

/// A script whose required secret parameter `token` is printed, which shows its handle.
const BOUND_SCRIPT: &str = "-- transitus:parameters\n\
    -- [[parameter]]\n-- name = \"token\"\n-- type = \"secret\"\n-- required = true\n\
    print(transitus.args.token)\n";

impl Lab {
    /// Binds the parameter `token` of the script file at `script` to the script secret
    /// `netbox` in this lab's settings file.
    fn bind_token(&self, script: &Path) {
        transitus_core::model::ScriptSettings::in_config_dir(&self.environment().paths.config)
            .update(&file_identity(script), |entry| {
                entry.parameter_mut("token").secret = Some(secret_name("netbox"));
            })
            .expect("settings");
    }

    /// A script file `bound.lua` reading its bound `token`, with `netbox` allowing it or not.
    fn bound_script(&self, allowed: bool) -> PathBuf {
        let script = Lab::write_script(self.dir.path(), "bound.lua", BOUND_SCRIPT);
        let identity = if allowed {
            file_identity(&script)
        } else {
            ScriptIdentity::parse("network/other.lua").expect("identity")
        };
        self.save_script_secret("netbox", NETBOX_TOKEN, &[identity]);
        self.bind_token(&script);
        script
    }
}

#[test]
fn a_headless_run_reads_a_bound_secret_with_the_unattended_key_and_gets_a_handle() {
    let (lab, _) = Lab::enabled();
    let script = lab.bound_script(true);

    let (exit, log) = lab.run_script(&script.display().to_string());

    assert_eq!(exit, Exit::Success, "{log}");
    let output: Vec<&str> = log.lines().filter(|line| !line.starts_with('[')).collect();
    assert!(output[0].starts_with("sec_"), "{log}");
    assert_no_script_secret(&log);
    let audit = lab.secret_audit();
    assert!(
        audit
            .iter()
            .any(|line| line.contains("script-secret-read") && line.contains("result=ok")),
        "{audit:?}"
    );
    assert_no_script_secret(&lab.audit());
}

#[test]
fn a_bound_secret_that_cannot_be_read_fails_the_run_before_it_starts_without_prompting() {
    let (enabled, _) = Lab::enabled();
    let refused = enabled.bound_script(false);
    let (locked, _) = Lab::with_vault();
    let unreadable = locked.bound_script(true);

    let (before_enabled, before_locked) = (enabled.console.events(), locked.console.events());
    let (not_allowed, not_allowed_log) = enabled.run_script(&refused.display().to_string());
    let (no_key, no_key_log) = locked.run_script(&unreadable.display().to_string());

    assert_eq!(not_allowed, Exit::Usage, "{not_allowed_log}");
    assert!(
        not_allowed_log.contains("`token` is bound to the script secret `netbox`")
            && not_allowed_log.contains("allowed scripts"),
        "{not_allowed_log}"
    );
    let refusals = enabled.secret_audit();
    assert!(
        refusals
            .iter()
            .any(|line| line.contains("secret=\"netbox\"")
                && line.ends_with("result=denied condition=not-on-allowed-list")),
        "{refusals:#?}"
    );
    assert_no_script_secret(&enabled.audit());
    assert_eq!(no_key, Exit::VaultUnavailable, "{no_key_log}");
    assert!(
        no_key_log.contains("`token`") && no_key_log.contains("`netbox`"),
        "{no_key_log}"
    );
    for (lab, log, before) in [
        (&enabled, &not_allowed_log, &before_enabled),
        (&locked, &no_key_log, &before_locked),
    ] {
        assert!(!log.contains("sec_"), "the script never ran: {log}");
        assert_eq!(lab.console.events(), *before, "nothing was prompted");
        assert_no_script_secret(log);
    }
}

#[test]
fn a_forbidding_policy_fails_a_required_bound_secret_without_reading_it() {
    let (lab, _) = Lab::enabled();
    let script = lab.bound_script(true);
    lab.policy
        .script_secrets_forbidden
        .store(true, Ordering::SeqCst);

    let (exit, log) = lab.run_script(&script.display().to_string());

    assert_eq!(exit, Exit::Refused, "{log}");
    assert!(
        log.contains("`token`") && log.contains("administrator"),
        "{log}"
    );
    assert!(
        lab.secret_audit().is_empty(),
        "nothing was read: {}",
        lab.audit()
    );
}
