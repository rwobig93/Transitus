use std::fmt;
use std::process::ExitCode;

/// How a command ended, as its process exit code. The codes are stable: schedulers and wrapper
/// scripts branch on them (docs/user/cli-reference.md lists them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Success,
    /// The script failed: an uncaught error, an API error, a memory or step limit.
    ScriptFailed,
    /// Bad arguments, or a script file that cannot be read or has no engine; for `export` and
    /// `import` also an export file that is unreadable, foreign, damaged or invalid, or a wrong
    /// or missing passphrase.
    Usage,
    /// The run exceeded `--timeout` and was stopped.
    TimedOut,
    /// Another process holds the store (after `--lock-wait`).
    StoreBusy,
    /// A running Transitus was found but could not be reached or authenticated, or the
    /// connection was lost during the run.
    Connection,
    /// The local API is turned off by the settings or the administrator policy, and the run
    /// needs it (Python scripts); for `import`, settings asked for while Transitus is running;
    /// for `vault unattended enable`, a run as root; a built-in script while the user turned
    /// built-in script runs off.
    Refused,
    /// The CLI could not set itself up (directories, settings, runtime, background start), or a
    /// store could not be read or written.
    Internal,
    /// The vault cannot be opened: there is none, the master password is wrong, unattended
    /// unlock is off, or this account's keyring is unreachable or holds no key for it.
    VaultUnavailable,
    /// A built-in script ended because the user declined its plan or confirmation; nothing was
    /// changed.
    Declined,
    /// Ctrl-C or a termination signal stopped the run; `vault unattended enable` cancelled.
    Interrupted,
}

impl Exit {
    pub const ALL: [Exit; 11] = [
        Exit::Success,
        Exit::ScriptFailed,
        Exit::Usage,
        Exit::TimedOut,
        Exit::StoreBusy,
        Exit::Connection,
        Exit::Refused,
        Exit::Internal,
        Exit::VaultUnavailable,
        Exit::Declined,
        Exit::Interrupted,
    ];

    pub fn code(self) -> u8 {
        match self {
            Exit::Success => 0,
            Exit::ScriptFailed => 1,
            Exit::Usage => 2,
            Exit::TimedOut => 3,
            Exit::StoreBusy => 4,
            Exit::Connection => 5,
            Exit::Refused => 6,
            Exit::Internal => 7,
            Exit::VaultUnavailable => 8,
            Exit::Declined => 9,
            Exit::Interrupted => 130,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Exit::Success => "success",
            Exit::ScriptFailed => "script failed",
            Exit::Usage => "usage error",
            Exit::TimedOut => "timed out",
            Exit::StoreBusy => "store busy",
            Exit::Connection => "connection failed",
            Exit::Refused => "refused by policy",
            Exit::Internal => "internal error",
            Exit::VaultUnavailable => "vault unavailable",
            Exit::Declined => "declined",
            Exit::Interrupted => "interrupted",
        }
    }
}

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.code(), self.label())
    }
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        ExitCode::from(exit.code())
    }
}

/// A run that ended before or around the script, with the message for the user.
#[derive(Debug)]
pub struct Failure {
    pub exit: Exit,
    pub message: String,
}

impl Failure {
    pub fn new(exit: Exit, message: impl Into<String>) -> Self {
        Self {
            exit,
            message: message.into(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(Exit::Usage, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(Exit::Internal, message)
    }

    pub fn connection(message: impl Into<String>) -> Self {
        Self::new(Exit::Connection, message)
    }

    pub fn vault(message: impl Into<String>) -> Self {
        Self::new(Exit::VaultUnavailable, message)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn every_exit_has_its_own_code_and_success_is_zero() {
        let codes: HashSet<u8> = Exit::ALL.iter().map(|exit| exit.code()).collect();

        assert_eq!(codes.len(), Exit::ALL.len());
        assert_eq!(Exit::Success.code(), 0);
        assert_eq!(Exit::TimedOut.to_string(), "3 (timed out)");
        assert_eq!(Exit::VaultUnavailable.to_string(), "8 (vault unavailable)");
        assert_eq!(Exit::Declined.to_string(), "9 (declined)");
    }
}
