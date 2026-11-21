//! Python scripts in the GUI. The runner gets its scoped tokens from the app's local API
//! [`Authenticator`] and hands the child the server's endpoint, so a `.py` run needs the local
//! API to be serving. While it is not (turned off by the user or the administrator policy, or
//! not started yet) a run fails at once with a notice instead of starting a child that could
//! not connect.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use transitus_script::api::{EngineId, ErrorKind, ScriptError};
use transitus_script::host::{BuiltinLibrary, ExternalRun, ExternalRunner};
use transitus_script::python::{PythonConfig, PythonRunner};
use transitus_script::rpc::{Authenticator, Endpoint};

use crate::strings;

/// The authenticator and endpoint of a running local API server.
pub type Served = (Arc<Authenticator>, Endpoint);

/// The local API as Python runs see it: [`Served`] while the server runs.
#[derive(Clone, Default)]
pub struct ServedApi(Arc<Mutex<Option<Served>>>);

impl ServedApi {
    pub fn set(&self, served: Option<Served>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = served;
    }

    pub fn get(&self) -> Option<Served> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The `.py` runner of the GUI's script registry: the [`PythonRunner`] over the local API
/// that is serving when the run starts.
pub struct GuiPython {
    /// `None` when the installed layout cannot be found, which makes Python unavailable.
    config: Option<PythonConfig>,
    api: ServedApi,
}

impl GuiPython {
    /// The bundled interpreter and client package of the installed app.
    pub fn installed(api: ServedApi) -> Self {
        Self::installed_in(ExeDir::current().as_ref(), api)
    }

    /// The bundled interpreter and client package of the layout that starts at `dir`; Python is
    /// unavailable without one.
    fn installed_in(dir: Option<&ExeDir>, api: ServedApi) -> Self {
        Self {
            config: dir.map(|dir| PythonConfig::installed(dir.path())),
            api,
        }
    }

    /// The interpreter and client package runs use, or why Python cannot run.
    fn config(&self) -> Result<&PythonConfig, ScriptError> {
        self.config.as_ref().ok_or_else(|| {
            ScriptError::new(
                EngineId::Python,
                ErrorKind::Unavailable,
                strings::SCRIPTS_PYTHON_NO_INSTALL_DIR,
            )
        })
    }
}

/// The directory of the running binary, where the installed layout starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExeDir(PathBuf);

impl ExeDir {
    /// The running binary's directory; `None` when its path is unknown or relative, so nothing
    /// of the installed layout is looked up relative to the working directory.
    pub fn current() -> Option<Self> {
        Self::of(std::env::current_exe())
    }

    fn of(exe: io::Result<PathBuf>) -> Option<Self> {
        let exe = exe.ok()?;
        let dir = exe.parent()?;
        dir.is_absolute().then(|| Self(dir.to_owned()))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// The `transitus-cli` installed with the running binary.
    pub fn cli(&self) -> PathBuf {
        self.0
            .join(format!("transitus-cli{}", std::env::consts::EXE_SUFFIX))
    }

    /// The built-in scripts installed with the running binary; none when its directory is
    /// unknown.
    pub fn builtin_library() -> BuiltinLibrary {
        Self::current().map_or_else(BuiltinLibrary::default, |dir| {
            BuiltinLibrary::installed(dir.path())
        })
    }
}

impl ExternalRunner for GuiPython {
    fn engine(&self) -> EngineId {
        EngineId::Python
    }

    fn run(&self, run: ExternalRun<'_>) -> Result<(), ScriptError> {
        let config = self.config()?;
        let Some((auth, endpoint)) = self.api.get() else {
            return Err(ScriptError::new(
                EngineId::Python,
                ErrorKind::Unavailable,
                strings::SCRIPTS_PYTHON_NEEDS_LOCAL_API,
            ));
        };
        PythonRunner::new(config.clone(), auth, endpoint).run(run)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An absolute path of an installed binary on this platform.
    fn installed_exe() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\Transitus\transitus.exe")
        } else {
            PathBuf::from("/opt/transitus/transitus")
        }
    }

    #[test]
    fn an_unknown_or_relative_binary_path_gives_no_install_dir() {
        assert_eq!(ExeDir::of(Err(io::Error::other("deleted"))), None);
        for relative in ["transitus", "bin/transitus", ""] {
            assert_eq!(ExeDir::of(Ok(PathBuf::from(relative))), None, "{relative}");
        }
        let exe = installed_exe();
        assert_eq!(
            ExeDir::of(Ok(exe.clone())).map(|dir| dir.0).as_deref(),
            exe.parent()
        );
    }

    #[test]
    fn python_is_unavailable_without_an_install_dir_and_never_relative() {
        let none = GuiPython::installed_in(None, ServedApi::default());
        let err = none.config().expect_err("unavailable");
        assert_eq!(err.kind, ErrorKind::Unavailable);
        assert_eq!(err.message, strings::SCRIPTS_PYTHON_NO_INSTALL_DIR);

        let dir = ExeDir::of(Ok(installed_exe())).expect("absolute");
        let found = GuiPython::installed_in(Some(&dir), ServedApi::default());
        let config = found.config().expect("config");
        assert!(config.interpreter.executable().is_absolute());
        assert!(config.client_dir.is_absolute());
    }
}
