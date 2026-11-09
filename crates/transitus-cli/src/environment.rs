use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use transitus_core::logging::Secret;
use transitus_core::paths::AppPaths;
use transitus_core::settings::{AdminPolicy, PolicyIssue, UserSettings, resolve_settings};
use transitus_script::host::BuiltinLibrary;
use transitus_script::python::PythonConfig;
use transitus_script::rpc::{Endpoint, KeyringTokenStore, TokenStore};
use transitus_vault::{KeyringKek, UnattendedKeyringKek};
use uuid::Uuid;

use crate::exit::Failure;
use crate::output::Output;
use crate::sources::{InstalledBackends, SourceBackends, SourcePolicy};

/// The directories a run uses: the store, the settings, and where a detached run logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub data: PathBuf,
    pub config: PathBuf,
    pub logs: PathBuf,
}

impl Paths {
    /// A self-contained data directory laid out like a portable install's `data` folder
    /// (the `AppPaths`): settings in `config/`, logs in `logs/`. What `--data-dir` selects.
    pub fn portable(dir: &Path) -> Self {
        Self {
            data: dir.to_owned(),
            config: dir.join("config"),
            logs: dir.join("logs"),
        }
    }

    fn from_app(paths: &AppPaths) -> Self {
        Self {
            data: paths.data_dir().to_owned(),
            config: paths.config_dir().to_owned(),
            logs: paths.log_dir().to_owned(),
        }
    }

    /// The credential vault's folder, where the window keeps it (`AppPaths::vault_dir`).
    pub fn vault(&self) -> PathBuf {
        self.data.join("vault")
    }
}

/// Where the keys that open the vault without a window come from: the OS keyring of the account
/// the CLI runs as ([`OsKeySources`]). Tests give in-memory keyrings instead.
pub trait KeySources: Send + Sync {
    /// The unattended key slot's key of vault `vault_id`.
    fn unattended(&self, vault_id: Uuid) -> UnattendedKeyringKek;

    /// The interactive key slot's key of vault `vault_id`, for a vault that opens with the
    /// keyring instead of a master password.
    fn interactive_keyring(&self, vault_id: Uuid) -> KeyringKek;
}

/// Windows Credential Manager or the Secret Service of the current account.
pub struct OsKeySources;

impl KeySources for OsKeySources {
    fn unattended(&self, vault_id: Uuid) -> UnattendedKeyringKek {
        UnattendedKeyringKek::new(vault_id)
    }

    fn interactive_keyring(&self, vault_id: Uuid) -> KeyringKek {
        KeyringKek::new(vault_id)
    }
}

/// What the machine's admin policy says about unattended vault unlock, script secrets and
/// external credential sources. Asked at every use, so a policy set after unlock was turned on
/// stops that use at once.
pub trait UnlockPolicy: Send + Sync {
    /// Whether unattended vault unlock is forbidden: it cannot be turned on and an existing key
    /// is never used.
    fn forbids_unattended_unlock(&self) -> bool;

    /// Whether scripts are forbidden to read or write script secrets (`ForbidScriptSecrets`).
    fn forbids_script_secrets(&self) -> bool;

    /// Which external credential sources a headless run attaches, and whether it may unlock
    /// them.
    fn sources(&self) -> SourcePolicy;

    /// The problems found in the policy as ready-to-print lines (see [`policy_issue_line`]),
    /// returned on the first call only so a process reports them once.
    fn take_warnings(&self) -> Vec<String> {
        Vec::new()
    }
}

/// One policy problem as a line: `administrator policy: KEY = VALUE (from SOURCE): REASON`,
/// without ` = VALUE` when the problem has no value (a whole file that was skipped).
pub fn policy_issue_line(issue: &PolicyIssue) -> String {
    let value = if issue.value.is_empty() {
        String::new()
    } else {
        format!(" = {}", issue.value)
    };
    format!(
        "administrator policy: {}{value} (from {}): {}",
        issue.key, issue.source, issue.reason
    )
}

/// What one read of the admin policy gave: its vault answers and the problems to report.
struct LoadedPolicy {
    forbids: bool,
    forbids_script_secrets: bool,
    sources: SourcePolicy,
    warnings: Vec<String>,
}

/// The admin policy of this machine (`HKLM\Software\Policies\Transitus` or
/// `/etc/transitus/policy.d`), read once per process and independent of the user's settings.
#[derive(Default)]
pub struct SystemPolicy {
    loaded: OnceLock<LoadedPolicy>,
    reported: AtomicBool,
}

impl SystemPolicy {
    fn loaded(&self) -> &LoadedPolicy {
        self.loaded.get_or_init(|| {
            let (policy, issues) = AdminPolicy::load();
            let effective = resolve_settings(&policy, None, &UserSettings::default()).0;
            LoadedPolicy {
                forbids: effective.forbid_unattended_vault_unlock,
                forbids_script_secrets: effective.forbid_script_secrets,
                sources: SourcePolicy::of(&effective),
                warnings: issues
                    .iter()
                    .filter(|issue| !issue.is_user_setting())
                    .map(policy_issue_line)
                    .collect(),
            }
        })
    }
}

impl UnlockPolicy for SystemPolicy {
    fn forbids_unattended_unlock(&self) -> bool {
        self.loaded().forbids
    }

    fn forbids_script_secrets(&self) -> bool {
        self.loaded().forbids_script_secrets
    }

    fn sources(&self) -> SourcePolicy {
        self.loaded().sources.clone()
    }

    fn take_warnings(&self) -> Vec<String> {
        let loaded = self.loaded();
        if self.reported.swap(true, Ordering::SeqCst) {
            Vec::new()
        } else {
            loaded.warnings.clone()
        }
    }
}

/// A fixed answer, for tests that must not read the machine's policy.
pub struct FixedPolicy {
    /// Unattended vault unlock is forbidden.
    pub forbidden: bool,
    /// Scripts may not use script secrets.
    pub script_secrets_forbidden: bool,
    /// The rules on external credential sources.
    pub sources: SourcePolicy,
}

impl UnlockPolicy for FixedPolicy {
    fn forbids_unattended_unlock(&self) -> bool {
        self.forbidden
    }

    fn forbids_script_secrets(&self) -> bool {
        self.script_secrets_forbidden
    }

    fn sources(&self) -> SourcePolicy {
        self.sources.clone()
    }
}

/// The person at the terminal, for the commands that ask (`vault unattended`). Never a source
/// of secrets for a script run.
pub trait Console: Send + Sync {
    /// Whether standard input is a terminal.
    fn is_terminal(&self) -> bool;

    /// Whether the process runs as root (Unix); never on Windows.
    fn is_superuser(&self) -> bool;

    /// Prints one line to standard output.
    fn say(&self, line: &str);

    /// One line of standard input without its line end.
    fn read_line(&self) -> io::Result<Secret<String>>;

    /// A password typed on the terminal after `prompt`, without echo.
    fn read_password(&self, prompt: &str) -> io::Result<Secret<String>>;
}

/// The process's own standard streams and terminal.
pub struct SystemConsole;

impl SystemConsole {
    /// The longest line read from standard input.
    const MAX_LINE: u64 = 4096;
}

impl Console for SystemConsole {
    fn is_terminal(&self) -> bool {
        io::stdin().is_terminal()
    }

    fn is_superuser(&self) -> bool {
        #[cfg(unix)]
        {
            rustix::process::geteuid().is_root()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn say(&self, line: &str) {
        let _ = writeln!(io::stdout().lock(), "{line}");
    }

    fn read_line(&self) -> io::Result<Secret<String>> {
        let mut buffer = String::new();
        let read = io::stdin()
            .lock()
            .take(Self::MAX_LINE + 1)
            .read_line(&mut buffer);
        // Moved at once, so a typed password is wiped with the secret.
        let line = Secret::new(buffer);
        if read? as u64 > Self::MAX_LINE {
            return Err(io::Error::other(format!(
                "the line on standard input is longer than {} bytes",
                Self::MAX_LINE
            )));
        }
        Ok(Secret::new(
            line.expose_secret()
                .trim_end_matches(['\r', '\n'])
                .to_owned(),
        ))
    }

    fn read_password(&self, prompt: &str) -> io::Result<Secret<String>> {
        rpassword::prompt_password(prompt).map(Secret::new)
    }
}

/// What a run takes from the machine. [`Environment::system`] is the installed one, resolved
/// like the GUI resolves its own (portable marker, OS user directories, the per-user local
/// API endpoint, the OS keyring); tests build their own.
pub struct Environment {
    pub paths: Paths,
    /// The local API endpoint a running Transitus serves; `None` where there can be none
    /// (Linux without `XDG_RUNTIME_DIR`).
    pub endpoint: Option<Endpoint>,
    /// Where Transitus keeps its local API owner token: read only when a running Transitus
    /// was found, never written.
    pub tokens: Box<dyn TokenStore + Send + Sync>,
    /// The Python interpreter and client package for `.py` scripts.
    pub python: PythonConfig,
    /// The scripts installed with Transitus, run as `builtin:<name>`.
    pub builtin: BuiltinLibrary,
    /// The keys of unattended vault unlock, and of a keyring vault for `vault unattended`.
    pub keys: Arc<dyn KeySources>,
    /// The admin policy on unattended vault unlock.
    pub policy: Arc<dyn UnlockPolicy>,
    /// What builds the external credential sources a headless run attaches to its vault.
    pub sources: Arc<dyn SourceBackends>,
    /// The terminal `vault unattended` prints to and asks on.
    pub console: Box<dyn Console>,
    /// The name of the account the CLI runs as, for messages and the audit log only.
    pub account: String,
}

impl Environment {
    pub fn system() -> Result<Self, Failure> {
        let exe = std::env::current_exe()
            .map_err(|err| Failure::internal(format!("the program path is unknown: {err}")))?;
        let exe_dir = exe.parent().unwrap_or(Path::new("."));
        let paths = AppPaths::resolve_from(exe_dir).map_err(|err| {
            Failure::internal(format!("the Transitus folders cannot be found: {err}"))
        })?;
        Ok(Self {
            paths: Paths::from_app(&paths),
            endpoint: Endpoint::for_current_user().ok(),
            tokens: Box::new(KeyringTokenStore),
            python: PythonConfig::installed(exe_dir),
            builtin: BuiltinLibrary::installed(exe_dir),
            keys: Arc::new(OsKeySources),
            policy: Arc::new(SystemPolicy::default()),
            sources: Arc::new(InstalledBackends),
            console: Box::new(SystemConsole),
            account: current_account(),
        })
    }

    /// Prints the admin policy's problems as warnings, once per process; call before a policy
    /// answer is used so a mistyped value does not pass silently.
    pub fn policy_warnings(&self, out: &Output) {
        for line in self.policy.take_warnings() {
            out.warning(&line);
        }
    }

    /// The directories of a run: `--data-dir` when given, else the environment's.
    pub fn paths_for(&self, data_dir: Option<&Path>) -> Paths {
        data_dir.map_or_else(|| self.paths.clone(), Paths::portable)
    }
}

/// The account name the environment gives (`USERNAME` on Windows, `USER` or `LOGNAME`
/// elsewhere). Display only: nothing is decided by it.
fn current_account() -> String {
    let names: &[&str] = if cfg!(windows) {
        &["USERNAME"]
    } else {
        &["USER", "LOGNAME"]
    };
    names
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
        .unwrap_or_else(|| "this account".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_problem_line_names_key_value_and_source() {
        let issue = PolicyIssue {
            source: "registry".to_owned(),
            key: "ForbidUnattendedVaultUnlock".to_owned(),
            value: "2".to_owned(),
            reason: "expected 0 or 1".to_owned(),
        };

        assert_eq!(
            policy_issue_line(&issue),
            "administrator policy: ForbidUnattendedVaultUnlock = 2 (from registry): expected 0 or 1"
        );
    }

    #[test]
    fn a_policy_problem_without_a_value_leaves_out_the_equals_sign() {
        let issue = PolicyIssue {
            source: "/etc/transitus/policy.d/10-bad.toml".to_owned(),
            key: "policy file".to_owned(),
            value: String::new(),
            reason: "not valid TOML: expected a value".to_owned(),
        };

        assert_eq!(
            policy_issue_line(&issue),
            "administrator policy: policy file (from /etc/transitus/policy.d/10-bad.toml): not valid TOML: expected a value"
        );
    }

    #[test]
    fn a_data_dir_is_laid_out_like_a_portable_install() {
        let paths = Paths::portable(Path::new("/srv/transitus"));

        assert_eq!(paths.config, Path::new("/srv/transitus/config"));
        assert_eq!(paths.logs, Path::new("/srv/transitus/logs"));
        assert_eq!(paths.vault(), Path::new("/srv/transitus/vault"));
    }
}
