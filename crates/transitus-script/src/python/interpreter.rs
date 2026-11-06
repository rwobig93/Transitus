use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::api::{ApiError, ErrorKind};

/// The oldest Python the client package supports: its stubs use `typing.Self` and
/// `typing.NotRequired`.
pub const MIN_VERSION: (u32, u32) = (3, 11);

/// How long the version probe may take before the interpreter counts as broken.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Prints `major minor micro`; free of `%` and quotes so a batch-file stand-in can take it.
const PROBE: &str =
    "import sys; print(sys.version_info[0], sys.version_info[1], sys.version_info[2])";

/// Where the interpreter comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InterpreterSource {
    /// The python-build-standalone runtime packaging ships as a `python-runtime/` directory.
    Bundled(PathBuf),
    /// A Python the user configured explicitly, by its executable.
    System(PathBuf),
}

impl InterpreterSource {
    /// The interpreter executable: `python.exe` at the top of a bundled runtime on Windows,
    /// `bin/python3` elsewhere (python-build-standalone's `install_only` layout).
    pub fn executable(&self) -> PathBuf {
        match self {
            Self::Bundled(runtime) if cfg!(windows) => runtime.join("python.exe"),
            Self::Bundled(runtime) => runtime.join("bin").join("python3"),
            Self::System(executable) => executable.clone(),
        }
    }
}

/// Which interpreter runs Python scripts, and where the `transitus` client package is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonConfig {
    pub interpreter: InterpreterSource,
    /// The directory holding the `transitus` package directory, put first on `sys.path`.
    pub client_dir: PathBuf,
}

impl PythonConfig {
    /// The bundled interpreter's directory in every package kind.
    pub const RUNTIME_DIR: &'static str = "python-runtime";
    /// The client package's directory, next to [`PythonConfig::RUNTIME_DIR`].
    pub const CLIENT_DIR: &'static str = "python-client";

    /// The installed layout, found from the directory of the running binary (the paths layer's
    /// `AppPaths` start from the same place): the runtime next to the binary (Windows installer,
    /// portable zip, tarball) or in `../lib/transitus` (deb, AppImage). Nothing is checked
    /// here; a missing interpreter fails the run with a clear error instead.
    pub fn installed(exe_dir: &Path) -> Self {
        let lib = exe_dir
            .parent()
            .map(|prefix| prefix.join("lib").join("transitus"));
        let root = std::iter::once(exe_dir.to_owned())
            .chain(lib)
            .find(|root| root.join(Self::RUNTIME_DIR).is_dir())
            .unwrap_or_else(|| exe_dir.to_owned());
        Self {
            interpreter: InterpreterSource::Bundled(root.join(Self::RUNTIME_DIR)),
            client_dir: root.join(Self::CLIENT_DIR),
        }
    }

    /// Runs scripts with the system Python at `executable` instead of the bundled one.
    #[must_use]
    pub fn with_system_python(mut self, executable: impl Into<PathBuf>) -> Self {
        self.interpreter = InterpreterSource::System(executable.into());
        self
    }

    /// The client directory, once it is known to hold the package.
    pub(super) fn client_package(&self) -> Result<&Path, ApiError> {
        if self
            .client_dir
            .join("transitus")
            .join("__init__.py")
            .is_file()
        {
            Ok(&self.client_dir)
        } else {
            Err(unavailable(format!(
                "the Python client package `transitus` is not in {}",
                self.client_dir.display()
            )))
        }
    }
}

/// A Python interpreter known to be new enough.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interpreter {
    executable: PathBuf,
    version: (u32, u32, u32),
}

impl Interpreter {
    /// Runs `executable` once (isolated, with a timeout) to read its version, and fails closed
    /// unless it is a working Python of at least [`MIN_VERSION`].
    pub fn probe(executable: &Path) -> Result<Self, ApiError> {
        let shown = executable.display();
        let mut command = Command::new(executable);
        command
            .args(["-I", "-c", PROBE])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        hide_console(&mut command);
        let mut child = command
            .spawn()
            .map_err(|err| unavailable(format!("no Python interpreter at {shown}: {err}")))?;
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if started.elapsed() < PROBE_TIMEOUT => {
                    thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let mut output = String::new();
        if let Some(stdout) = child.stdout.take() {
            let _ = stdout.take(256).read_to_string(&mut output);
        }
        let version = status
            .filter(|status| status.success())
            .and_then(|_| parse_version(&output))
            .ok_or_else(|| unavailable(format!("{shown} is not a working Python interpreter")))?;
        if (version.0, version.1) < MIN_VERSION {
            let (major, minor) = MIN_VERSION;
            return Err(unavailable(format!(
                "{shown} is Python {}.{}.{}; Python scripts need {major}.{minor} or newer",
                version.0, version.1, version.2
            )));
        }
        Ok(Self {
            executable: executable.to_owned(),
            version,
        })
    }

    pub fn executable(&self) -> &Path {
        &self.executable
    }

    /// `(major, minor, micro)`.
    pub fn version(&self) -> (u32, u32, u32) {
        self.version
    }
}

fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split_whitespace().map(|part| part.parse().ok());
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

pub(super) fn unavailable(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorKind::Unavailable, message)
}

/// Keeps a console interpreter from opening a window when the GUI starts it.
#[cfg(windows)]
pub(super) fn hide_console(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
pub(super) fn hide_console(_command: &mut Command) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_line_is_three_numbers() {
        assert_eq!(parse_version("3 12 14\n"), Some((3, 12, 14)));
        assert_eq!(parse_version("3 12"), None);
        assert_eq!(parse_version("3 12 14 1"), None);
        assert_eq!(parse_version("Python was not found"), None);
    }

    #[test]
    fn the_installed_layout_is_found_next_to_the_binary_or_under_lib() {
        let portable = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(portable.path().join(PythonConfig::RUNTIME_DIR)).expect("runtime");
        let deb = tempfile::tempdir().expect("tempdir");
        let bin = deb.path().join("bin");
        let lib = deb.path().join("lib").join("transitus");
        std::fs::create_dir_all(&bin).expect("bin");
        std::fs::create_dir_all(lib.join(PythonConfig::RUNTIME_DIR)).expect("runtime");

        let next_to = PythonConfig::installed(portable.path());
        let under_lib = PythonConfig::installed(&bin);

        assert_eq!(
            next_to.interpreter,
            InterpreterSource::Bundled(portable.path().join(PythonConfig::RUNTIME_DIR))
        );
        assert_eq!(
            next_to.client_dir,
            portable.path().join(PythonConfig::CLIENT_DIR)
        );
        assert_eq!(
            under_lib.interpreter,
            InterpreterSource::Bundled(lib.join(PythonConfig::RUNTIME_DIR))
        );
        let executable = under_lib.interpreter.executable();
        if cfg!(windows) {
            assert!(executable.ends_with("python-runtime/python.exe"));
        } else {
            assert!(executable.ends_with("python-runtime/bin/python3"));
        }
        let system = under_lib.with_system_python("/usr/bin/python3.12");
        assert_eq!(
            system.interpreter.executable(),
            Path::new("/usr/bin/python3.12")
        );
    }

    #[test]
    fn a_missing_interpreter_or_client_package_is_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = PythonConfig::installed(dir.path());

        let interpreter = Interpreter::probe(&config.interpreter.executable()).expect_err("none");
        let client = config.client_package().expect_err("none");

        assert_eq!(interpreter.kind, ErrorKind::Unavailable);
        assert!(interpreter.message.contains("no Python interpreter"));
        assert_eq!(client.kind, ErrorKind::Unavailable);
    }
}
