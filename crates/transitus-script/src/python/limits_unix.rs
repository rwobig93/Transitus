//! Unix: the interpreter starts in a process group of its own, with rlimits set between fork and
//! exec so they hold before any script code runs and are inherited by everything it starts:
//! private writable memory (`RLIMIT_DATA`, the run's memory limit per process), CPU time
//! (`RLIMIT_CPU`, the CPU time limit - the wall clock unless shorter - as a backstop) and open files (`RLIMIT_NOFILE`). `RLIMIT_DATA`
//! rather than `RLIMIT_AS`: like the Job Object's committed-memory limit on Windows it counts what
//! the process allocates, not reserved address space or mapped libraries and locale archives,
//! which would fail ordinary scripts (a thread alone reserves tens of MiB). Limits only ever go
//! down. Ending the run kills the whole group; on Linux the interpreter is also killed if the
//! thread that started it dies.
//!
//! Limits of this backstop: rlimits apply per process, not to the tree as a whole, and a process
//! that leaves the group (`setsid`) survives the group kill - its inherited CPU limit still ends
//! it eventually. A cgroup would close both gaps but needs a delegated cgroup subtree, which a
//! desktop session does not reliably provide.
//!
//! Unsafe code: the `pre_exec` hook, which only makes async-signal-safe syscalls.
#![allow(unsafe_code)]

use std::io;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus};

use rustix::process::{Pid, Resource, Rlimit, Signal, getrlimit, kill_process_group, setrlimit};

use super::Breach;
use crate::host::Limits;

/// The process group of one run.
pub(super) struct ProcessTree {
    group: Option<Pid>,
}

impl ProcessTree {
    /// Open files per process.
    const MAX_OPEN_FILES: u64 = 256;
    /// Seconds between the CPU limit's `SIGXCPU` and the kernel's `SIGKILL`.
    const CPU_GRACE_SECS: u64 = 5;

    /// Spawns `command` as the leader of a new process group, under `limits`.
    pub(super) fn spawn(command: &mut Command, limits: &Limits) -> io::Result<(Child, Self)> {
        let memory = u64::try_from(limits.memory_bytes).unwrap_or(u64::MAX);
        let cpu = limits.cpu_limit().as_secs().max(1);
        command.process_group(0);
        // SAFETY: the hook runs in the forked child before exec and only makes raw syscalls
        // (getrlimit, setrlimit, prctl), which are async-signal-safe; it allocates nothing.
        unsafe {
            command.pre_exec(move || {
                lower(Resource::Data, memory, memory)?;
                lower(Resource::Cpu, cpu, cpu.saturating_add(Self::CPU_GRACE_SECS))?;
                lower(Resource::Nofile, Self::MAX_OPEN_FILES, Self::MAX_OPEN_FILES)?;
                #[cfg(target_os = "linux")]
                rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
                Ok(())
            });
        }
        let child = command.spawn()?;
        let group = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
        Ok((child, Self { group }))
    }

    /// Nothing to poll: breaches show in the exit status ([`exit_breach`]).
    pub(super) fn breach(&self) -> Option<Breach> {
        None
    }

    /// Ends every process still in the group.
    pub(super) fn kill(&self) {
        if let Some(group) = self.group {
            // ESRCH (the group is gone) is the expected outcome after a normal exit.
            let _ = kill_process_group(group, Signal::KILL);
        }
    }
}

/// Like the Windows job closing: nothing of the run outlives it, whichever way it ends.
impl Drop for ProcessTree {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Lowers `resource` to at most `soft` and `hard`, keeping any limit already lower (an
/// unprivileged process cannot raise its hard limit).
fn lower(resource: Resource, soft: u64, hard: u64) -> io::Result<()> {
    let old = getrlimit(resource);
    let hard = old.maximum.map_or(hard, |old| old.min(hard));
    let soft = old.current.map_or(soft, |old| old.min(soft)).min(hard);
    setrlimit(
        resource,
        Rlimit {
            current: Some(soft),
            maximum: Some(hard),
        },
    )?;
    Ok(())
}

/// The limit an exit status shows was breached: `SIGXCPU` is the CPU limit.
pub(super) fn exit_breach(status: &ExitStatus) -> Option<Breach> {
    (status.signal() == Some(Signal::XCPU.as_raw())).then_some(Breach::CpuTime)
}
