use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

use rustix::process::{Pid, Signal, kill_process_group};

/// The process group of one program.
pub(crate) struct ProcessTree {
    group: Option<Pid>,
}

impl ProcessTree {
    /// Spawns `command` as the leader of a new process group.
    pub(crate) fn spawn(command: &mut Command) -> io::Result<(Child, Self)> {
        command.process_group(0);
        let child = command.spawn()?;
        let group = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
        Ok((child, Self { group }))
    }

    /// Ends every process still in the group.
    pub(crate) fn kill(&self) {
        if let Some(group) = self.group {
            // ESRCH (the group is gone) is the expected outcome after a normal exit.
            let _ = kill_process_group(group, Signal::KILL);
        }
    }
}

impl Drop for ProcessTree {
    fn drop(&mut self) {
        self.kill();
    }
}
