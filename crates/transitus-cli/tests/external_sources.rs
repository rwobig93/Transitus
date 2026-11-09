//! External credential sources in headless runs: a link entry's password read from a
//! `FakeSource` through `vault.resolve` and the headless host, the source unlocked only with the
//! password of its configured vault entry and never by asking, the admin policy that forbids
//! that, and the audit lines that trace every source unlock and link read and block them when
//! they cannot be written.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use clap::Parser;
use tempfile::TempDir;
use transitus_cli::{
    AuditEvent, Command, CommandLine, Environment, Exit, FixedPolicy, HeadlessHost,
    HeadlessSources, KeySources, Output, Paths, ScriptRun, SourceBackends, SourcePolicy,
    SystemConsole, UnattendedVault, VaultAudit,
};
use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, CredentialSources, SourceConfig, SourceKind, SourceUnlock,
};
use transitus_core::storage::SingletonStore;
use transitus_script::api::{CallOrigin, CancelToken, ErrorKind, Host};
use transitus_script::host::BuiltinLibrary;
use transitus_script::python::PythonConfig;
use transitus_script::rpc::{AuthError, TokenStore};
use transitus_vault::{
    CredentialSource, EntryKind, ExternalKind, ExternalLink, FakeSource, KeyringKek, KeyringStore,
    LinkEntry, MasterPasswordKek, UnattendedKeyringKek, Vault, VaultEntry, VaultError,
};
use uuid::Uuid;

const MASTER: &str = "master password of the vault";
const SOURCE_PASSWORD: &str = "kdbx-SENTINEL-unlock";
const ITEM_SECRET: &str = "db-SENTINEL-secret";
const ACCOUNT: &str = "svc-transitus";

// ---- fixtures ----------------------------------------------------------------------------

/// Keyring entries by service and account.
type Entries = HashMap<(String, String), Vec<u8>>;

/// The OS keyring of the test account, in memory; clones share it.
#[derive(Clone, Default)]
struct MemoryKeyring(Arc<Mutex<Entries>>);

impl KeyringStore for MemoryKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret<Vec<u8>>>, VaultError> {
        let entries = self.0.lock().expect("lock");
        Ok(entries
            .get(&(service.to_owned(), account.to_owned()))
            .map(|bytes| Secret::new(bytes.clone())))
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), VaultError> {
        let mut entries = self.0.lock().expect("lock");
        entries.insert((service.to_owned(), account.to_owned()), secret.to_vec());
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), VaultError> {
        let mut entries = self.0.lock().expect("lock");
        entries.remove(&(service.to_owned(), account.to_owned()));
        Ok(())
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

/// Builds the fake source for its configuration, as the real backends build theirs.
struct FakeBackends(Arc<FakeSource>);

impl SourceBackends for FakeBackends {
    fn build(&self, config: &SourceConfig, _: &Path) -> Option<Arc<dyn CredentialSource>> {
        (config.id == self.0.id().0).then(|| Arc::clone(&self.0) as Arc<dyn CredentialSource>)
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

/// How the configured source is unlocked.
enum Unlock {
    /// With the local password entry that holds the source's password.
    PasswordEntry,
    /// With a link entry, which must be refused.
    LinkEntry,
    Ask,
}

/// One account's machine: an unattended-enabled vault with a link to an item of a fake source
/// and the local entry holding the source's password, and the source's configuration.
struct Lab {
    dir: TempDir,
    keyring: MemoryKeyring,
    fake: Arc<FakeSource>,
    item: Uuid,
    link: CredentialRef,
    unlock_entry: CredentialRef,
}

impl Lab {
    fn new(unlock: Unlock) -> Self {
        let dir = tempfile::tempdir().expect("lab");
        let keyring = MemoryKeyring::default();
        let fake = FakeSource::new(SOURCE_PASSWORD);
        let item = fake.add_item("db", Some("dbadmin"), ITEM_SECRET);
        let kek = MasterPasswordKek::for_tests(Secret::new(MASTER.to_owned())).expect("kek");
        let mut vault =
            Vault::create(&dir.path().join("data").join("vault"), &kek).expect("create");
        let password =
            VaultEntry::new(EntryKind::Password(Secret::new(SOURCE_PASSWORD.to_owned())))
                .with_label("kdbx password")
                .expect("label");
        vault.put_entry(&password).expect("put");
        let link = LinkEntry::new(ExternalLink {
            source: fake.id(),
            item,
            expects: ExternalKind::Password,
        })
        .with_label("db login")
        .expect("label");
        vault.put_link(&link).expect("link");
        let key = UnattendedKeyringKek::with_store(Box::new(keyring.clone()), vault.id());
        key.provision().expect("provision");
        vault.enroll(&key).expect("enroll");
        vault.lock();
        let unlock_entry = match unlock {
            Unlock::PasswordEntry | Unlock::Ask => password.id,
            Unlock::LinkEntry => link.id,
        };
        let lab = Self {
            dir,
            keyring,
            fake,
            item,
            link: link.id,
            unlock_entry,
        };
        lab.configure(match unlock {
            Unlock::Ask => SourceUnlock::Ask,
            Unlock::PasswordEntry | Unlock::LinkEntry => SourceUnlock::VaultEntry(unlock_entry),
        });
        lab
    }

    fn configure(&self, unlock: SourceUnlock) {
        let sources = CredentialSources {
            sources: vec![SourceConfig {
                id: self.fake.id().0,
                name: "Team".to_owned(),
                kind: SourceKind::KeePass {
                    database: self.dir.path().join("team.kdbx"),
                    key_file: None,
                },
                unlock,
            }],
            ..CredentialSources::default()
        };
        SingletonStore::<CredentialSources>::open(
            &self.paths().config,
            CredentialSources::FILE_NAME,
            5,
        )
        .expect("store")
        .save(&sources)
        .expect("save");
    }

    fn paths(&self) -> Paths {
        Paths::portable(&self.dir.path().join("data"))
    }

    fn audit_path(&self) -> PathBuf {
        self.paths().logs.join(VaultAudit::FILE)
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.audit_path()).unwrap_or_default()
    }

    /// Makes the audit log unwritable from now on: a folder where the file is.
    fn break_audit(&self) {
        std::fs::remove_file(self.audit_path()).ok();
        std::fs::create_dir_all(self.audit_path()).expect("folder");
    }

    fn keys(&self) -> Arc<dyn KeySources> {
        Arc::new(MemoryKeys(self.keyring.clone()))
    }

    /// The vault of a headless run, as `run-script` builds it.
    fn vault(&self, policy: &SourcePolicy) -> Arc<UnattendedVault> {
        let paths = self.paths();
        Arc::new(
            UnattendedVault::new(paths.vault(), self.keys())
                .with_audit(
                    VaultAudit::new(&paths.logs, ACCOUNT),
                    AuditEvent::Unlock,
                    Some("job.lua".to_owned()),
                )
                .with_sources(HeadlessSources::load(
                    &paths.config,
                    &paths.data,
                    policy,
                    &FakeBackends(self.fake.clone()),
                )),
        )
    }

    fn environment(&self, policy: SourcePolicy) -> Environment {
        Environment {
            paths: self.paths(),
            endpoint: None,
            tokens: Box::new(NoToken),
            python: PythonConfig::installed(Path::new("no-such-install")),
            builtin: BuiltinLibrary::default(),
            keys: self.keys(),
            policy: Arc::new(FixedPolicy {
                forbidden: false,
                script_secrets_forbidden: false,
                sources: policy,
            }),
            sources: Arc::new(FakeBackends(self.fake.clone())),
            console: Box::new(SystemConsole),
            account: ACCOUNT.to_owned(),
        }
    }

    /// Runs a Lua script headless from no terminal and returns how it ended and its log.
    fn run_lua(&self, policy: SourcePolicy, source: &str) -> (Exit, String) {
        let script = self.dir.path().join("job.lua");
        std::fs::write(&script, source).expect("script");
        let (script, data) = (
            script.display().to_string(),
            self.paths().data.display().to_string(),
        );
        let line = ["transitus-cli", "run-script", &script, "--data-dir", &data];
        let Command::RunScript(args) = CommandLine::try_parse_from(line).expect("args").command
        else {
            unreachable!("run-script was given")
        };
        let log = self.dir.path().join("run.log");
        let output = Arc::new(Output::new(Some(&log)).expect("log"));
        let runtime = transitus_cli::runtime().expect("runtime");
        let env = self.environment(policy);
        let exit = ScriptRun::new(&args, &env, output, &runtime, CancelToken::new())
            .with_terminal(false)
            .execute();
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        (exit, text)
    }

    /// The password `vault.resolve` gives a headless run for the link.
    fn resolve(&self, vault: &Arc<UnattendedVault>) -> Result<String, (ErrorKind, String)> {
        let host = HeadlessHost::with_vault(vault.clone());
        let runtime = transitus_cli::runtime().expect("runtime");
        runtime
            .block_on(host.resolve_password(CallOrigin::anonymous(), self.link))
            .map(|secret| secret.expose_secret().clone())
            .map_err(|err| (err.kind, err.message))
    }

    /// The audit line of `event` about this lab's source, which must be there.
    fn line(&self, event: &str) -> String {
        let audit = self.audit();
        audit
            .lines()
            .find(|line| line.contains(&format!(" {event} ")))
            .unwrap_or_else(|| panic!("no {event} line: {audit}"))
            .to_owned()
    }

    fn source_field(&self) -> String {
        format!("source={}", self.fake.id().0.hyphenated())
    }

    fn entry_field(&self, id: CredentialRef) -> String {
        format!("entry={}", id.0.hyphenated())
    }

    /// Nothing secret and no item id in `text`.
    fn assert_clean(&self, text: &str) {
        for secret in [MASTER, SOURCE_PASSWORD, ITEM_SECRET] {
            assert!(!text.contains(secret), "a secret leaked: {text}");
        }
        assert!(
            !text.contains(&self.item.hyphenated().to_string()),
            "the item id leaked: {text}"
        );
    }
}

fn resolve_script(id: CredentialRef) -> String {
    format!(
        r#"
        -- transitus:capabilities
        -- api = ["vault:list"]
        -- vault = ["{id}"]
        local ok, secret = pcall(transitus.vault.resolve, {{ id = "{id}" }})
        print(ok, tostring(secret))
        "#,
        id = id.0
    )
}

fn script_output(log: &str) -> Vec<&str> {
    log.lines().filter(|line| !line.starts_with('[')).collect()
}

// ---- reads ---------------------------------------------------------------------------------

#[test]
fn a_headless_lua_run_resolves_a_link_after_unlocking_its_source_from_the_vault_entry() {
    let lab = Lab::new(Unlock::PasswordEntry);

    let (exit, log) = lab.run_lua(SourcePolicy::default(), &resolve_script(lab.link));

    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(script_output(&log)[..1], ["true\t<secret>"], "{log}");
    assert_eq!(lab.fake.unlocks(), 1);
    assert!(!lab.fake.is_unlocked(), "the run's end locked the source");
    let unlock = lab.line("external-source-unlock");
    assert!(
        unlock.contains(&lab.source_field())
            && unlock.contains(&lab.entry_field(lab.unlock_entry))
            && unlock.contains("script=\"")
            && unlock.ends_with(" result=ok"),
        "{unlock}"
    );
    let read = lab.line("external-read");
    assert!(
        read.contains(&lab.source_field())
            && read.contains(&lab.entry_field(lab.link))
            && read.ends_with(" result=ok"),
        "{read}"
    );
    lab.assert_clean(&lab.audit());
    lab.assert_clean(&log);
}

#[test]
fn the_headless_host_reads_the_password_with_the_vault_released_and_unlocks_once() {
    let lab = Lab::new(Unlock::PasswordEntry);
    let vault = lab.vault(&SourcePolicy::default());
    let released = Arc::new(AtomicBool::new(false));
    let (weak, seen) = (Arc::downgrade(&vault), released.clone());
    lab.fake.during_fetch(move || {
        let weak: Weak<UnattendedVault> = weak.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        // Another thread takes the vault's mutex; it only gets it if the fetch does not hold it.
        std::thread::spawn(move || {
            if let Some(vault) = weak.upgrade() {
                let _ = sender.send(vault.opened_id().is_some());
            }
        });
        if receiver.recv_timeout(Duration::from_secs(5)) == Ok(true) {
            seen.store(true, Ordering::SeqCst);
        }
    });

    let first = lab.resolve(&vault);
    let second = lab.resolve(&vault);

    assert_eq!(first.as_deref(), Ok(ITEM_SECRET));
    assert_eq!(second.as_deref(), Ok(ITEM_SECRET));
    assert!(
        released.load(Ordering::SeqCst),
        "the vault was held while fetching"
    );
    assert_eq!(
        lab.fake.unlocks(),
        1,
        "the source stays unlocked for the run"
    );
    assert_eq!(lab.audit().matches(" external-read ").count(), 2);
    assert!(vault.lock());
    assert!(
        !lab.fake.is_unlocked(),
        "locking the vault locks the source"
    );
}

// ---- refusals ------------------------------------------------------------------------------

#[test]
fn a_forbidding_policy_leaves_the_source_locked_and_the_read_says_so() {
    let lab = Lab::new(Unlock::PasswordEntry);
    let policy = SourcePolicy {
        forbid_unattended: true,
        ..SourcePolicy::default()
    };

    let (exit, log) = lab.run_lua(policy, &resolve_script(lab.link));

    assert_eq!(exit, Exit::Success, "{log}");
    let output = script_output(&log);
    assert!(
        output[0].starts_with("false\t") && output[0].contains("the credential source is locked"),
        "{log}"
    );
    assert_eq!(lab.fake.unlocks(), 0);
    let unlock = lab.line("external-source-unlock");
    assert!(
        unlock.contains("entry=-") && unlock.ends_with(" result=forbidden-by-policy"),
        "{unlock}"
    );
    let read = lab.line("external-read");
    assert!(
        read.contains(" result=failed reason=\"the credential source is locked"),
        "{read}"
    );
    lab.assert_clean(&lab.audit());
}

#[test]
fn a_source_set_to_ask_is_never_unlocked_by_a_headless_run() {
    let lab = Lab::new(Unlock::Ask);
    let vault = lab.vault(&SourcePolicy::default());

    let (kind, message) = lab.resolve(&vault).expect_err("locked");

    assert_eq!(kind, ErrorKind::Unavailable);
    assert!(
        message.starts_with("the credential source is locked"),
        "{message}"
    );
    assert_eq!(lab.fake.unlocks(), 0);
    assert!(!lab.audit().contains(" external-source-unlock "));
    assert!(lab.line("external-read").contains(" result=failed "));
}

#[test]
fn a_link_never_unlocks_a_source() {
    let lab = Lab::new(Unlock::LinkEntry);
    let vault = lab.vault(&SourcePolicy::default());

    let (_, message) = lab.resolve(&vault).expect_err("refused");

    assert!(message.contains("is a link"), "{message}");
    assert_eq!(lab.fake.unlocks(), 0);
    let unlock = lab.line("external-source-unlock");
    assert!(
        unlock.contains(&lab.entry_field(lab.link)) && unlock.contains(" result=failed "),
        "{unlock}"
    );
}

#[test]
fn a_kind_the_policy_forbids_is_not_attached_and_its_links_say_policy() {
    let lab = Lab::new(Unlock::PasswordEntry);
    let policy = SourcePolicy {
        forbid_keepass: true,
        ..SourcePolicy::default()
    };
    let vault = lab.vault(&policy);

    let (_, message) = lab.resolve(&vault).expect_err("forbidden");

    assert_eq!(message, "policy forbids this credential source");
    assert_eq!(lab.fake.fetches(), 0, "the source was never asked");
    assert!(lab.line("external-read").contains(" result=failed "));
}

// ---- audit ---------------------------------------------------------------------------------

#[test]
fn a_source_unlock_that_cannot_be_audited_is_undone() {
    let lab = Lab::new(Unlock::PasswordEntry);
    let vault = lab.vault(&SourcePolicy::default());
    assert!(
        vault
            .with_unlocked(Vault::is_unlocked)
            .expect("vault unlocks")
    );
    lab.break_audit();

    let (_, message) = lab.resolve(&vault).expect_err("no audit, no unlock");

    assert!(message.contains("audit log"), "{message}");
    assert_eq!(lab.fake.unlocks(), 1);
    assert!(!lab.fake.is_unlocked(), "the source was locked again");
}

#[test]
fn a_link_read_that_cannot_be_audited_returns_no_value() {
    let lab = Lab::new(Unlock::PasswordEntry);
    let vault = lab.vault(&SourcePolicy::default());
    assert_eq!(lab.resolve(&vault).as_deref(), Ok(ITEM_SECRET));
    let fetches = lab.fake.fetches();
    lab.break_audit();

    let (kind, message) = lab.resolve(&vault).expect_err("no audit, no value");

    assert_eq!(kind, ErrorKind::Unavailable);
    assert!(message.contains("audit log"), "{message}");
    assert!(!message.contains(ITEM_SECRET));
    assert_eq!(lab.fake.fetches(), fetches + 1, "the source was read");
}

// ---- export --------------------------------------------------------------------------------

#[test]
fn export_with_credentials_carries_the_link_and_its_source_but_no_secret() {
    use transitus_cli::ExportCommand;
    use transitus_core::model::{
        CredentialChoice, ProtocolConfig, Session, SessionId, SshAuthMethod, SshSessionConfig,
        TerminalSettings,
    };
    use transitus_core::storage::TypedStore;
    use transitus_import::{Importer, NativeImporter, Passphrase};

    const PASSPHRASE: &str = "export file passphrase";
    let lab = Lab::new(Unlock::PasswordEntry);
    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "db".into(),
        folder: None,
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "db.example".into(),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Password),
            credential: Some(CredentialChoice::Use(lab.link)),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    TypedStore::<Session>::open(&lab.paths().data, 5)
        .expect("store")
        .save(&session)
        .expect("save");
    let file = lab.dir.path().join("links.txexport");
    let (file_arg, data) = (
        file.display().to_string(),
        lab.paths().data.display().to_string(),
    );
    let line = [
        "transitus-cli",
        "export",
        &file_arg,
        "--passphrase-stdin",
        "--data-dir",
        &data,
        "--with-credentials",
    ];
    let Command::Export(args) = CommandLine::try_parse_from(line).expect("args").command else {
        unreachable!("export was given")
    };

    let lines = ExportCommand::new(&args, &lab.environment(SourcePolicy::default()))
        .run(&mut format!("{PASSPHRASE}\n").as_bytes())
        .expect("export");

    let counted = format!("{}: 1", transitus_import::ItemKind::Credential);
    assert!(
        lines.iter().any(|line| line.ends_with(&counted)),
        "{lines:?}"
    );
    let bundle = NativeImporter::new(
        Passphrase::new(Secret::new(PASSPHRASE.to_owned())).expect("passphrase"),
    )
    .parse(&std::fs::read(&file).expect("file"))
    .expect("parse");
    assert!(bundle.credentials.is_empty());
    assert_eq!(bundle.entities.links.len(), 1);
    assert_eq!(bundle.entities.links[0].entry.id, lab.link);
    assert_eq!(bundle.entities.credential_sources.len(), 1);
    assert_eq!(bundle.entities.credential_sources[0].id, lab.fake.id().0);
    assert_eq!(lab.fake.fetches(), 0, "an export never reads a source");
    assert_eq!(lab.fake.unlocks(), 0);
}
