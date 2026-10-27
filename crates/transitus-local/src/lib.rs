//! Local shell sessions: the user's default shell on a pseudo terminal, as a
//! [`transitus_proto::transport::Transport`].
//!
//! - [`shell`] decides what runs: the detected default shell, the home
//!   folder and the inherited environment (no user-supplied program).
//! - [`backend::PtyBackend`] is the OS seam: [`backend::SystemPty`] uses a
//!   Unix pty or a Windows ConPTY, [`fake::FakePty`] is scripted for tests.
//! - [`transport::LocalShellTransport`] drives one shell per connection and
//!   reports its exit.
//!
//! Logging names only the program file, the process id and the exit status;
//! never arguments, environment or terminal content.

pub mod backend;
pub mod fake;
pub mod shell;
pub mod transport;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

pub use backend::{LocalError, PtyBackend, PtyControl, PtyProcess, ShellExit, SystemPty};
pub use shell::{ShellChoice, ShellEnv, ShellLaunch, SystemEnv, TargetOs};
pub use transport::{CLOSE_GRACE, DEFAULT_SIZE, LocalShellTransport, local_policy};
