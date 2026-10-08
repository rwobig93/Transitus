//! Starting a program together with everything it starts, so ending the run ends all of it.
//!
//! Unix: the program leads a new process group that is killed as a whole. Windows: the program
//! joins a Job Object that is terminated, or closed (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), to
//! the same effect. Dropping a [`ProcessTree`] ends whatever is left of it.
//!
//! Limit: a process that deliberately leaves the tree (`setsid` on Unix, a breakaway on Windows)
//! survives; only a cgroup would hold it, and a desktop session does not reliably provide one.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub(crate) use unix::ProcessTree;
#[cfg(windows)]
pub(crate) use windows::ProcessTree;
#[cfg(windows)]
pub(crate) use windows::{adopt, create_job, set_info, terminate};
