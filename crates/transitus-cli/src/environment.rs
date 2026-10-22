use std::path::{Path, PathBuf};

use transitus_core::paths::AppPaths;
use transitus_script::host::BuiltinLibrary;
use transitus_script::python::PythonConfig;
use transitus_script::rpc::{Endpoint, KeyringTokenStore, TokenStore};

use crate::exit::Failure;

/// The directories a run uses: the store, the settings, and where a detached run logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub data: PathBuf,
    pub config: PathBuf,
    pub logs: PathBuf,
}

impl Paths {
    /// A self-contained data directory laid out like a portable install's `data` folder
    /// (2-1's `AppPaths`): settings in `config/`, logs in `logs/`. What `--data-dir` selects.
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
        })
    }

    /// The directories of a run: `--data-dir` when given, else the environment's.
    pub fn paths_for(&self, data_dir: Option<&Path>) -> Paths {
        data_dir.map_or_else(|| self.paths.clone(), Paths::portable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_data_dir_is_laid_out_like_a_portable_install() {
        let paths = Paths::portable(Path::new("/srv/transitus"));

        assert_eq!(paths.config, Path::new("/srv/transitus/config"));
        assert_eq!(paths.logs, Path::new("/srv/transitus/logs"));
    }
}
