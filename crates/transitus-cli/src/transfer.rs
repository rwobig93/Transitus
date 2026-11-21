//! What `export` and `import` share: the passphrase read from standard input, the store they
//! work on under the headless store lock, and how a failure of the import library ends a
//! command.

use std::io::{BufRead, Read};
use std::path::Path;
use std::time::Duration;

use transitus_core::logging::Secret;
use transitus_core::model::ScriptIdentity;
use transitus_core::paths::SCRIPTS_DIR_NAME;
use transitus_core::settings::{EffectiveSettings, LockedFields, ScriptLibrarySetting};
use transitus_core::storage::{LockError, StoreError};
use transitus_import::{ImportError, Passphrase, ScriptCatalog, SettingsFolder, Stores};
use transitus_script::host::{BuiltinLibrary, ScriptLibrary};

use crate::environment::{Environment, Paths};
use crate::exit::{Exit, Failure};
use crate::headless::StoreLock;

/// The number of backups each entity file keeps, like the app's stores.
pub(crate) const STORE_BACKUPS: usize = 5;

/// Where the passphrase of an export file comes from: the first line of standard input, never
/// the command line (other users can read it) and never the environment.
pub struct PassphraseInput;

impl PassphraseInput {
    /// The longest passphrase line accepted.
    pub(crate) const MAX_BYTES: u64 = 4096;

    /// The first line of `input` without its line end. Spaces are part of the passphrase.
    pub fn read(input: &mut dyn BufRead) -> Result<Passphrase, Failure> {
        let line = Self::line(input)?;
        Passphrase::new(Secret::new(line)).map_err(|err| Failure::usage(err.to_string()))
    }

    /// [`Self::read`] for a new export file; one that includes credentials needs the minimum
    /// length.
    pub fn read_for_export(
        input: &mut dyn BufRead,
        includes_credentials: bool,
    ) -> Result<Passphrase, Failure> {
        let line = Self::line(input)?;
        Passphrase::new_for_export(Secret::new(line), includes_credentials)
            .map_err(|err| Failure::usage(err.to_string()))
    }

    fn line(input: &mut dyn BufRead) -> Result<String, Failure> {
        let mut line = String::new();
        let read = input
            .take(Self::MAX_BYTES + 1)
            .read_line(&mut line)
            .map_err(|err| {
                Failure::usage(format!(
                    "the passphrase on standard input cannot be read: {err}"
                ))
            })?;
        if read as u64 > Self::MAX_BYTES {
            return Err(Failure::usage(format!(
                "the passphrase on standard input is longer than {} bytes",
                Self::MAX_BYTES
            )));
        }
        for end in ["\n", "\r"] {
            if line.ends_with(end) {
                line.truncate(line.len() - end.len());
            }
        }
        if line.is_empty() {
            return Err(Failure::usage(
                "standard input holds no passphrase: give it as the first line (for example \
                 `< passphrase-file`)",
            ));
        }
        Ok(line)
    }
}

/// The stores of one run on a data directory, held under the headless store lock.
pub struct Workspace {
    pub paths: Paths,
    pub stores: Stores,
    settings: SettingsFolder,
    _lock: StoreLock,
}

impl Workspace {
    /// Takes the store lock (waiting up to `lock_wait` seconds) and opens the stores of the
    /// directories `--data-dir` selects, else the installed ones. `locked` replaces the keys
    /// the platform's administrator policy locks.
    pub fn open(
        env: &Environment,
        data_dir: Option<&Path>,
        lock_wait: u64,
        locked: Option<LockedFields>,
    ) -> Result<Self, Failure> {
        let paths = env.paths_for(data_dir);
        let lock = StoreLock::acquire(&paths.data, Duration::from_secs(lock_wait))?;
        let stores = Stores::open(&paths.data, STORE_BACKUPS).map_err(|err| {
            Failure::internal(format!(
                "the store in {} cannot be opened: {err}",
                paths.data.display()
            ))
        })?;
        let settings = match locked {
            Some(locked) => SettingsFolder::new(&paths.config).with_locked(locked),
            None => SettingsFolder::new(&paths.config),
        };
        Ok(Self {
            paths,
            stores,
            settings,
            _lock: lock,
        })
    }

    pub fn settings(&self) -> &SettingsFolder {
        &self.settings
    }
}

/// The scripts installed here, which exported script settings are read for and imported ones
/// are matched against: the user library and the built-in scripts.
pub struct InstalledScripts {
    library: ScriptLibrary,
    builtin: BuiltinLibrary,
}

impl InstalledScripts {
    /// The library folder the settings name, else `scripts` in the data directory, as the app
    /// resolves it.
    pub fn new(effective: &EffectiveSettings, data: &Path, builtin: &BuiltinLibrary) -> Self {
        let root = ScriptLibrarySetting::new(effective.script_library_dir.as_deref())
            .root_or(data.join(SCRIPTS_DIR_NAME));
        Self {
            library: ScriptLibrary::new(root),
            builtin: builtin.clone(),
        }
    }

    pub fn library(&self) -> &ScriptLibrary {
        &self.library
    }
}

impl ScriptCatalog for InstalledScripts {
    fn contains(&self, id: &ScriptIdentity) -> bool {
        if id.is_builtin() {
            self.builtin.resolve(id.as_str()).is_ok()
        } else {
            !id.is_file() && self.library.resolve(id.as_str()).is_ok()
        }
    }
}

/// How a failure of the import library ends a command: a file that is not usable (foreign,
/// damaged, wrong passphrase, invalid content) is a usage error, a busy store is its own code,
/// and a store that cannot be read or written is internal.
pub fn failure(err: &ImportError) -> Failure {
    Failure::new(exit_of(err), err.to_string())
}

fn exit_of(err: &ImportError) -> Exit {
    match err {
        ImportError::Store(StoreError::Lock(LockError::TimedOut(..))) => Exit::StoreBusy,
        ImportError::Aborted(cause) => exit_of(cause),
        ImportError::TooLarge { .. }
        | ImportError::NotAnExport
        | ImportError::UnsupportedVersion(_)
        | ImportError::Malformed(_)
        | ImportError::Invalid(_)
        | ImportError::EmptyPassphrase
        | ImportError::PassphraseTooShort { .. }
        | ImportError::Decrypt
        | ImportError::TooMany(_)
        | ImportError::DuplicateId(_)
        | ImportError::SchemaVersion { .. }
        | ImportError::UnknownHook { .. }
        | ImportError::Unresolved(_)
        | ImportError::CannotRename(_) => Exit::Usage,
        _ => Exit::Internal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<String, Failure> {
        PassphraseInput::line(&mut text.as_bytes())
    }

    #[test]
    fn the_passphrase_is_the_first_line_without_its_line_end() {
        for text in ["secret\n", "secret\r\n", "secret", "secret\nsecond line\n"] {
            assert_eq!(read(text).expect(text), "secret", "{text:?}");
        }
        assert_eq!(
            read(" two words \r\n").expect("spaces count"),
            " two words "
        );
        assert!(PassphraseInput::read(&mut "secret\n".as_bytes()).is_ok());
    }

    #[test]
    fn an_export_with_credentials_refuses_a_short_passphrase() {
        let short = &mut "short\n".as_bytes();
        let failure = PassphraseInput::read_for_export(short, true)
            .err()
            .expect("refused");
        assert_eq!(failure.exit, Exit::Usage);
        assert!(PassphraseInput::read_for_export(&mut "short\n".as_bytes(), false).is_ok());
        assert!(
            PassphraseInput::read_for_export(&mut "long enough passphrase\n".as_bytes(), true)
                .is_ok()
        );
    }

    #[test]
    fn an_empty_or_missing_passphrase_is_a_usage_error_that_names_no_secret() {
        for text in ["", "\n", "\r\n"] {
            let failure = read(text).expect_err(text);
            assert_eq!(failure.exit, Exit::Usage, "{text:?}");
        }
    }

    #[test]
    fn a_huge_or_non_text_line_is_refused() {
        let huge = "x".repeat(5000);
        assert_eq!(read(&huge).expect_err("huge").exit, Exit::Usage);
        let binary = PassphraseInput::line(&mut &[0xff_u8, 0xfe, b'\n'][..]);
        assert_eq!(binary.expect_err("binary").exit, Exit::Usage);
    }

    #[test]
    fn library_errors_map_to_the_documented_exits() {
        assert_eq!(failure(&ImportError::Decrypt).exit, Exit::Usage);
        assert_eq!(failure(&ImportError::NotAnExport).exit, Exit::Usage);
        assert_eq!(
            failure(&ImportError::Io(std::io::Error::other("disk"))).exit,
            Exit::Internal
        );
        let busy = ImportError::Store(StoreError::Lock(LockError::TimedOut(
            Duration::ZERO,
            std::path::PathBuf::from("x"),
        )));
        assert_eq!(failure(&busy).exit, Exit::StoreBusy);
        assert_eq!(
            failure(&ImportError::Aborted(Box::new(busy))).exit,
            Exit::StoreBusy
        );
    }
}
