//! Which shell a local session starts and with which folder and environment.
//!
//! The rules are fixed (no user-supplied program, arguments or folder):
//! - Unix: `$SHELL` when absolute and executable, else the passwd entry's
//!   shell under the same condition, else `/bin/sh`; started interactive,
//!   non-login (no `-l`), as Konsole and GNOME Terminal do.
//! - Windows: `pwsh.exe` from absolute `PATH` entries only, else Windows
//!   PowerShell 5.1, else `%COMSPEC%` when absolute and present, else
//!   `cmd.exe`; no arguments.
//!
//! All lookups go through [`ShellEnv`], so both rule sets are plain string
//! logic that tests exercise on every OS.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// Variables the AppImage runtime sets for the application itself; a shell
/// started from inside the AppImage must not inherit them.
const APPIMAGE_VARS: [&str; 4] = ["APPDIR", "APPIMAGE", "ARGV0", "OWD"];

const UNIX_FALLBACK_SHELL: &str = "/bin/sh";
const WINDOWS_DEFAULT_ROOT: &str = r"C:\Windows";

/// The environment shell detection reads from.
pub trait ShellEnv {
    /// One environment variable of this process.
    fn var(&self, key: &str) -> Option<OsString>;
    /// Every environment variable of this process.
    fn vars(&self) -> Vec<(OsString, OsString)>;
    /// Whether `path` is a file this user may execute.
    fn is_executable(&self, path: &Path) -> bool;
    /// The login shell recorded for the current user (Unix passwd entry).
    fn account_shell(&self) -> Option<PathBuf>;

    /// The user's home folder: `$HOME` on Unix, `%USERPROFILE%` on Windows.
    fn home(&self, os: TargetOs) -> Option<PathBuf> {
        let key = match os {
            TargetOs::Unix => "HOME",
            TargetOs::Windows => "USERPROFILE",
        };
        self.var(key)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }
}

/// The real process environment.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemEnv;

impl ShellEnv for SystemEnv {
    fn var(&self, key: &str) -> Option<OsString> {
        std::env::var_os(key)
    }

    fn vars(&self) -> Vec<(OsString, OsString)> {
        std::env::vars_os().collect()
    }

    fn is_executable(&self, path: &Path) -> bool {
        let Ok(metadata) = std::fs::metadata(path) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            metadata.is_file()
        }
    }

    fn account_shell(&self) -> Option<PathBuf> {
        #[cfg(unix)]
        {
            use nix::unistd::{Uid, User};
            User::from_uid(Uid::current())
                .ok()
                .flatten()
                .map(|user| user.shell)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
}

/// Which rule set applies; [`TargetOs::current`] outside tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetOs {
    Unix,
    Windows,
}

impl TargetOs {
    /// The OS this build runs on.
    pub fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::Unix
        }
    }
}

/// The shell program a local session runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellChoice {
    /// Absolute path of the program.
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// Short display name (the program's file stem, e.g. `bash`, `pwsh`).
    pub label: String,
}

impl ShellChoice {
    /// The user's default shell on this OS.
    pub fn detect(env: &dyn ShellEnv) -> Self {
        Self::detect_for(env, TargetOs::current())
    }

    /// The default shell under the rules of `os`.
    pub fn detect_for(env: &dyn ShellEnv, os: TargetOs) -> Self {
        match os {
            TargetOs::Unix => Self::detect_unix(env),
            TargetOs::Windows => Self::detect_windows(env),
        }
    }

    fn detect_unix(env: &dyn ShellEnv) -> Self {
        // String test, not `Path::is_absolute`, so the rule reads the same on a Windows test host.
        let usable =
            |path: &Path| path.to_string_lossy().starts_with('/') && env.is_executable(path);
        let program = env
            .var("SHELL")
            .map(PathBuf::from)
            .filter(|path| usable(path))
            .or_else(|| env.account_shell().filter(|path| usable(path)))
            .unwrap_or_else(|| PathBuf::from(UNIX_FALLBACK_SHELL));
        Self::from_program(program)
    }

    fn detect_windows(env: &dyn ShellEnv) -> Self {
        let root = env
            .var("SystemRoot")
            .and_then(|value| value.into_string().ok())
            .filter(|value| WindowsPath::is_absolute(value))
            .unwrap_or_else(|| WINDOWS_DEFAULT_ROOT.to_owned());
        let exists = |path: &str| env.is_executable(Path::new(path));

        let pwsh = env
            .var("PATH")
            .and_then(|value| value.into_string().ok())
            .and_then(|path| {
                path.split(';')
                    .map(|entry| entry.trim().trim_matches('"'))
                    .filter(|entry| WindowsPath::is_absolute(entry))
                    .map(|entry| WindowsPath::join(entry, "pwsh.exe"))
                    .find(|candidate| exists(candidate))
            });
        let windows_powershell = || {
            Some(WindowsPath::join(
                &root,
                r"System32\WindowsPowerShell\v1.0\powershell.exe",
            ))
            .filter(|candidate| exists(candidate))
        };
        let comspec = || {
            env.var("COMSPEC")
                .and_then(|value| value.into_string().ok())
                .filter(|value| WindowsPath::is_absolute(value) && exists(value))
        };
        let program = pwsh
            .or_else(windows_powershell)
            .or_else(comspec)
            .unwrap_or_else(|| WindowsPath::join(&root, r"System32\cmd.exe"));
        let label = WindowsPath::stem(&program).to_owned();
        Self {
            program: PathBuf::from(program),
            args: Vec::new(),
            label,
        }
    }

    fn from_program(program: PathBuf) -> Self {
        let label = program
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| program.to_string_lossy().into_owned());
        Self {
            program,
            args: Vec::new(),
            label,
        }
    }

    /// The program's file name, the only part of the launch that is logged.
    pub fn file_name(&self) -> String {
        let text = self.program.to_string_lossy();
        text.rsplit(['/', '\\']).next().unwrap_or(&text).to_owned()
    }
}

/// Windows path rules as string logic, so they behave the same when tests
/// run on Unix (where `Path` does not know drive letters).
struct WindowsPath;

impl WindowsPath {
    /// `C:\...`, `C:/...` or a UNC path; never relative or drive-relative.
    fn is_absolute(path: &str) -> bool {
        let bytes = path.as_bytes();
        let drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/');
        drive || path.starts_with(r"\\")
    }

    fn join(dir: &str, name: &str) -> String {
        format!("{}\\{name}", dir.trim_end_matches(['\\', '/']))
    }

    fn stem(path: &str) -> &str {
        let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
        name.rsplit_once('.').map_or(name, |(stem, _)| stem)
    }
}

/// Everything a backend needs to start the shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellLaunch {
    pub choice: ShellChoice,
    /// Start folder; `None` keeps the process's own current folder.
    pub cwd: Option<PathBuf>,
    /// The complete environment of the shell (nothing else is inherited).
    pub env: Vec<(OsString, OsString)>,
}

impl ShellLaunch {
    /// The launch for this OS: detected shell, home folder, cleaned environment.
    pub fn detect(env: &dyn ShellEnv) -> Self {
        Self::detect_for(env, TargetOs::current())
    }

    /// The launch under the rules of `os`.
    pub fn detect_for(env: &dyn ShellEnv, os: TargetOs) -> Self {
        Self {
            choice: ShellChoice::detect_for(env, os),
            cwd: env.home(os),
            env: Self::environment(env, os),
        }
    }

    fn environment(env: &dyn ShellEnv, os: TargetOs) -> Vec<(OsString, OsString)> {
        let terminal: &[(&str, &str)] = match os {
            TargetOs::Unix => &[("TERM", "xterm-256color"), ("COLORTERM", "truecolor")],
            TargetOs::Windows => &[],
        };
        let replaced = |key: &OsStr| {
            APPIMAGE_VARS.iter().any(|name| key == *name)
                || terminal.iter().any(|(name, _)| key == *name)
        };
        let mut vars: Vec<(OsString, OsString)> = env
            .vars()
            .into_iter()
            .filter(|(key, _)| !replaced(key))
            .collect();
        vars.extend(
            terminal
                .iter()
                .map(|(key, value)| (OsString::from(key), OsString::from(value))),
        );
        vars
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    #[derive(Default)]
    struct TestEnv {
        vars: BTreeMap<String, String>,
        executables: BTreeSet<String>,
        account_shell: Option<String>,
    }

    impl TestEnv {
        fn var(mut self, key: &str, value: &str) -> Self {
            self.vars.insert(key.to_owned(), value.to_owned());
            self
        }

        fn executable(mut self, path: &str) -> Self {
            self.executables.insert(path.to_owned());
            self
        }

        fn account(mut self, shell: &str) -> Self {
            self.account_shell = Some(shell.to_owned());
            self
        }

        fn unix(&self) -> ShellChoice {
            ShellChoice::detect_for(self, TargetOs::Unix)
        }

        fn windows(&self) -> ShellChoice {
            ShellChoice::detect_for(self, TargetOs::Windows)
        }
    }

    impl ShellEnv for TestEnv {
        fn var(&self, key: &str) -> Option<OsString> {
            self.vars.get(key).map(OsString::from)
        }

        fn vars(&self) -> Vec<(OsString, OsString)> {
            self.vars
                .iter()
                .map(|(key, value)| (key.into(), value.into()))
                .collect()
        }

        fn is_executable(&self, path: &Path) -> bool {
            self.executables.contains(&*path.to_string_lossy())
        }

        fn account_shell(&self) -> Option<PathBuf> {
            self.account_shell.as_ref().map(PathBuf::from)
        }
    }

    fn program(choice: &ShellChoice) -> String {
        choice.program.to_string_lossy().into_owned()
    }

    #[test]
    fn unix_uses_an_absolute_executable_shell_variable() {
        let env = TestEnv::default()
            .var("SHELL", "/usr/bin/zsh")
            .executable("/usr/bin/zsh")
            .account("/bin/bash")
            .executable("/bin/bash");
        let choice = env.unix();
        assert_eq!(program(&choice), "/usr/bin/zsh");
        assert_eq!(choice.label, "zsh");
        assert!(choice.args.is_empty(), "interactive non-login: no -l");
    }

    #[test]
    fn unix_skips_a_relative_shell_variable_for_the_account_shell() {
        let env = TestEnv::default()
            .var("SHELL", "zsh")
            .executable("zsh")
            .account("/bin/bash")
            .executable("/bin/bash");
        assert_eq!(program(&env.unix()), "/bin/bash");
    }

    #[test]
    fn unix_skips_a_missing_or_not_executable_shell_variable() {
        let missing = TestEnv::default()
            .account("/bin/bash")
            .executable("/bin/bash");
        assert_eq!(program(&missing.unix()), "/bin/bash");

        let not_executable = TestEnv::default()
            .var("SHELL", "/usr/bin/fish")
            .account("/bin/bash")
            .executable("/bin/bash");
        assert_eq!(program(&not_executable.unix()), "/bin/bash");
    }

    #[test]
    fn unix_falls_back_to_bin_sh() {
        let unusable_account = TestEnv::default()
            .var("SHELL", "/usr/bin/fish")
            .account("/bin/bash");
        assert_eq!(program(&unusable_account.unix()), "/bin/sh");

        let relative_account = TestEnv::default().account("bash").executable("bash");
        assert_eq!(program(&relative_account.unix()), "/bin/sh");
        assert_eq!(TestEnv::default().unix().label, "sh");
    }

    const PWSH: &str = r"C:\Program Files\PowerShell\7\pwsh.exe";
    const WINDOWS_POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

    #[test]
    fn windows_finds_pwsh_on_an_absolute_path_entry() {
        let env = TestEnv::default()
            .var("SystemRoot", r"C:\Windows")
            .var(
                "PATH",
                r#"C:\Windows\system32;"C:\Program Files\PowerShell\7\""#,
            )
            .executable(PWSH)
            .executable(WINDOWS_POWERSHELL);
        let choice = env.windows();
        assert_eq!(program(&choice), PWSH);
        assert_eq!(choice.label, "pwsh");
        assert!(choice.args.is_empty());
    }

    #[test]
    fn windows_skips_empty_relative_and_drive_relative_path_entries() {
        let env = TestEnv::default()
            .var("SystemRoot", r"C:\Windows")
            .var("PATH", r";.;tools;C:tools;\tools")
            .executable(r".\pwsh.exe")
            .executable(r"tools\pwsh.exe")
            .executable(r"C:tools\pwsh.exe")
            .executable(r"\tools\pwsh.exe")
            .executable(r"\pwsh.exe")
            .executable(WINDOWS_POWERSHELL);
        assert_eq!(program(&env.windows()), WINDOWS_POWERSHELL);
    }

    #[test]
    fn windows_uses_windows_powershell_without_pwsh() {
        let env = TestEnv::default()
            .var("SystemRoot", r"D:\WINNT\")
            .var("PATH", r"C:\Program Files\PowerShell\7")
            .executable(r"D:\WINNT\System32\WindowsPowerShell\v1.0\powershell.exe");
        let choice = env.windows();
        assert_eq!(
            program(&choice),
            r"D:\WINNT\System32\WindowsPowerShell\v1.0\powershell.exe"
        );
        assert_eq!(choice.label, "powershell");
    }

    #[test]
    fn windows_uses_an_absolute_existing_comspec_next() {
        let env = TestEnv::default()
            .var("SystemRoot", r"C:\Windows")
            .var("COMSPEC", r"C:\Tools\tcc.exe")
            .executable(r"C:\Tools\tcc.exe");
        assert_eq!(program(&env.windows()), r"C:\Tools\tcc.exe");
    }

    #[test]
    fn windows_refuses_a_relative_or_missing_comspec_and_ends_at_cmd() {
        let relative = TestEnv::default()
            .var("SystemRoot", r"C:\Windows")
            .var("COMSPEC", "tcc.exe")
            .executable("tcc.exe");
        assert_eq!(program(&relative.windows()), r"C:\Windows\System32\cmd.exe");

        let missing = TestEnv::default().var("COMSPEC", r"C:\Tools\tcc.exe");
        let choice = missing.windows();
        assert_eq!(program(&choice), r"C:\Windows\System32\cmd.exe");
        assert_eq!(choice.label, "cmd");
    }

    #[test]
    fn windows_ignores_a_relative_system_root() {
        let env = TestEnv::default()
            .var("SystemRoot", "Windows")
            .executable(r"Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        assert_eq!(program(&env.windows()), r"C:\Windows\System32\cmd.exe");
    }

    fn env_map(launch: &ShellLaunch) -> BTreeMap<String, String> {
        launch
            .env
            .iter()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.to_string_lossy().into_owned(),
                )
            })
            .collect()
    }

    fn appimage_env() -> TestEnv {
        TestEnv::default()
            .var("APPDIR", "/tmp/.mount_x")
            .var("APPIMAGE", "/home/u/transitus.AppImage")
            .var("ARGV0", "transitus")
            .var("OWD", "/home/u")
            .var("TERM", "dumb")
            .var("LANG", "en_US.UTF-8")
            .var("PATH", "/usr/bin")
    }

    #[test]
    fn unix_environment_sets_terminal_variables_and_drops_appimage_ones() {
        let launch = ShellLaunch::detect_for(&appimage_env(), TargetOs::Unix);
        let vars = env_map(&launch);
        assert_eq!(vars.get("TERM").map(String::as_str), Some("xterm-256color"));
        assert_eq!(vars.get("COLORTERM").map(String::as_str), Some("truecolor"));
        assert_eq!(vars.get("LANG").map(String::as_str), Some("en_US.UTF-8"));
        assert_eq!(vars.get("PATH").map(String::as_str), Some("/usr/bin"));
        for key in APPIMAGE_VARS {
            assert!(!vars.contains_key(key), "{key} must not reach the shell");
        }
        assert_eq!(launch.env.len(), vars.len(), "no duplicate keys");
    }

    #[test]
    fn windows_environment_keeps_term_and_drops_appimage_ones() {
        let launch = ShellLaunch::detect_for(&appimage_env(), TargetOs::Windows);
        let vars = env_map(&launch);
        assert_eq!(vars.get("TERM").map(String::as_str), Some("dumb"));
        assert!(!vars.contains_key("COLORTERM"));
        assert!(!vars.contains_key("APPIMAGE"));
        assert_eq!(vars.get("LANG").map(String::as_str), Some("en_US.UTF-8"));
    }

    #[test]
    fn start_folder_is_home_or_the_process_folder() {
        let env = TestEnv::default()
            .var("HOME", "/home/u")
            .var("USERPROFILE", r"C:\Users\u");
        assert_eq!(
            ShellLaunch::detect_for(&env, TargetOs::Unix).cwd,
            Some(PathBuf::from("/home/u"))
        );
        assert_eq!(
            ShellLaunch::detect_for(&env, TargetOs::Windows).cwd,
            Some(PathBuf::from(r"C:\Users\u"))
        );
        let empty = TestEnv::default().var("HOME", "");
        assert_eq!(ShellLaunch::detect_for(&empty, TargetOs::Unix).cwd, None);
    }

    #[test]
    fn file_name_is_the_last_path_component() {
        assert_eq!(TestEnv::default().unix().file_name(), "sh");
        assert_eq!(TestEnv::default().windows().file_name(), "cmd.exe");
    }
}
