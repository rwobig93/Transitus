//! Python scripts in the GUI (8-7). The runner gets its scoped tokens from the app's local API
//! [`Authenticator`] and hands the child the server's endpoint, so a `.py` run needs the local
//! API to be serving. While it is not (turned off by the user or the administrator policy, or
//! not started yet) a run fails at once with a notice instead of starting a child that could
//! not connect.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use transitus_script::api::{EngineId, ErrorKind, ScriptError};
use transitus_script::host::{ExternalRun, ExternalRunner};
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

/// The `.py` runner of the GUI's script registry: 8-7's [`PythonRunner`] over the local API
/// that is serving when the run starts.
pub struct GuiPython {
    config: PythonConfig,
    api: ServedApi,
}

impl GuiPython {
    pub fn new(config: PythonConfig, api: ServedApi) -> Self {
        Self { config, api }
    }

    /// The bundled interpreter and client package of the installed app.
    pub fn installed(api: ServedApi) -> Self {
        Self::new(PythonConfig::installed(&current_exe_dir()), api)
    }
}

/// The directory of the running binary, where the installed layout starts (empty when unknown).
pub fn current_exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(ToOwned::to_owned))
        .unwrap_or_default()
}

impl ExternalRunner for GuiPython {
    fn engine(&self) -> EngineId {
        EngineId::Python
    }

    fn run(&self, run: ExternalRun<'_>) -> Result<(), ScriptError> {
        let Some((auth, endpoint)) = self.api.get() else {
            return Err(ScriptError::new(
                EngineId::Python,
                ErrorKind::Unavailable,
                strings::SCRIPTS_PYTHON_NEEDS_LOCAL_API,
            ));
        };
        PythonRunner::new(self.config.clone(), auth, endpoint).run(run)
    }
}
