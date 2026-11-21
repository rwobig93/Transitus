//! One way to run an external program: the spawn failure, the exit-status check and the
//! optional install hint read the same for every caller.

use anyhow::{Context, Result, bail};
use std::ffi::OsStr;
use std::path::Path;
use std::process::{Child, Command as Process, Output, Stdio};

/// An external program with its arguments, run through [`Self::stream`], [`Self::capture`]
/// or [`Self::succeeds`].
pub(crate) struct Tool {
    command: Process,
    hint: Option<&'static str>,
    inherit_stderr: bool,
}

impl Tool {
    pub(crate) fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            command: Process::new(program),
            hint: None,
            inherit_stderr: false,
        }
    }

    #[must_use]
    pub(crate) fn arg(mut self, arg: impl AsRef<OsStr>) -> Self {
        self.command.arg(arg);
        self
    }

    #[must_use]
    pub(crate) fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command.args(args);
        self
    }

    /// Runs the program in `dir` instead of this process's working directory.
    #[must_use]
    pub(crate) fn dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.command.current_dir(dir);
        self
    }

    #[must_use]
    pub(crate) fn env(mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.command.env(key, value);
        self
    }

    /// Text appended to the error when the program cannot be started (how to install it).
    #[must_use]
    pub(crate) fn hint(mut self, hint: &'static str) -> Self {
        self.hint = Some(hint);
        self
    }

    /// Lets the program's stderr reach this process's while its stdout is captured.
    #[must_use]
    pub(crate) fn inherit_stderr(mut self) -> Self {
        self.inherit_stderr = true;
        self
    }

    /// The underlying command, for tests that inspect what would run.
    #[cfg(test)]
    pub(crate) fn as_command(&self) -> &Process {
        &self.command
    }

    /// `program args`, as the errors name it.
    fn label(&self) -> String {
        let mut parts = vec![self.command.get_program().to_string_lossy().into_owned()];
        parts.extend(
            self.command
                .get_args()
                .map(|arg| arg.to_string_lossy().into_owned()),
        );
        parts.join(" ")
    }

    fn spawn_context(&self) -> String {
        match self.hint {
            Some(hint) => format!("failed to spawn `{}`; {hint}", self.label()),
            None => format!("failed to spawn `{}`", self.label()),
        }
    }

    /// Runs with stdout and stderr inherited; an error when it cannot start or exits non-zero.
    pub(crate) fn stream(mut self) -> Result<()> {
        let status = self
            .command
            .status()
            .with_context(|| self.spawn_context())?;
        if !status.success() {
            bail!("`{}` exited with {status}", self.label());
        }
        Ok(())
    }

    /// Starts the program with stdio inherited, for callers that wait on it themselves.
    pub(crate) fn spawn(mut self) -> Result<Child> {
        self.command.spawn().with_context(|| self.spawn_context())
    }

    /// Runs to completion and returns stdout; the error of a non-zero exit carries stderr.
    pub(crate) fn capture(self) -> Result<String> {
        let label = self.label();
        let output = self.checked_output()?;
        String::from_utf8(output.stdout).with_context(|| format!("`{label}` output was not UTF-8"))
    }

    /// [`Self::capture`] for programs that report on stderr.
    pub(crate) fn capture_stderr(self) -> Result<String> {
        let label = self.label();
        let output = self.checked_output()?;
        String::from_utf8(output.stderr).with_context(|| format!("`{label}` output was not UTF-8"))
    }

    /// Whether the program starts and exits zero, with its output discarded.
    pub(crate) fn succeeds(mut self) -> bool {
        self.command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn output(&mut self) -> Result<Output> {
        if self.inherit_stderr {
            self.command.stderr(Stdio::inherit());
        }
        self.command.output().with_context(|| self.spawn_context())
    }

    fn checked_output(mut self) -> Result<Output> {
        let output = self.output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr = stderr.trim();
            if stderr.is_empty() {
                bail!("`{}` exited with {}", self.label(), output.status);
            }
            bail!("`{}` exited with {}: {stderr}", self.label(), output.status);
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MISSING: &str = "xtask-no-such-program";

    #[test]
    fn a_program_that_cannot_start_reports_its_hint() {
        let err = Tool::new(MISSING)
            .arg("--flag")
            .hint("is it installed?")
            .stream()
            .unwrap_err();

        assert_eq!(
            err.to_string(),
            format!("failed to spawn `{MISSING} --flag`; is it installed?")
        );
    }

    #[test]
    fn a_non_zero_exit_names_the_command_and_carries_stderr() {
        let err = Tool::new("cargo")
            .arg("xtask-no-such-subcommand")
            .capture()
            .unwrap_err();

        let message = err.to_string();
        assert!(
            message.starts_with("`cargo xtask-no-such-subcommand` exited with "),
            "{message}"
        );
        assert!(message.contains("no such command"), "{message}");
    }

    #[test]
    fn capture_returns_stdout() {
        let version = Tool::new("cargo").arg("--version").capture().unwrap();
        assert!(version.starts_with("cargo "), "{version}");
    }

    #[test]
    fn succeeds_is_false_for_a_missing_program_and_a_failing_one() {
        assert!(Tool::new("cargo").arg("--version").succeeds());
        assert!(
            !Tool::new("cargo")
                .arg("xtask-no-such-subcommand")
                .succeeds()
        );
        assert!(!Tool::new(MISSING).succeeds());
    }
}
