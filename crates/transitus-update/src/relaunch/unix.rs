#![allow(unsafe_code)]

use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child as StdChild, Command, Stdio};
use std::time::Duration;

use super::{ChildExit, LaunchSpec, LaunchedProcess};

pub(super) fn is_elevated() -> io::Result<bool> {
    Ok(rustix::process::geteuid().is_root())
}

struct Child(StdChild);

impl LaunchedProcess for Child {
    fn id(&self) -> u32 {
        self.0.id()
    }

    fn try_exit(&mut self) -> io::Result<Option<ChildExit>> {
        Ok(self.0.try_wait()?.map(|status| {
            if status.success() {
                ChildExit::Success
            } else {
                ChildExit::Failure(status.code().map(i64::from))
            }
        }))
    }
}

pub(super) fn spawn_detached(spec: &LaunchSpec) -> io::Result<Box<dyn LaunchedProcess>> {
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .current_dir(&spec.dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for name in &spec.remove_env {
        command.env_remove(name);
    }
    // SAFETY: the closure runs in the forked child before exec and only calls setsid(2),
    // which is async-signal-safe; it allocates nothing and takes no locks.
    unsafe {
        command.pre_exec(|| rustix::process::setsid().map(drop).map_err(io::Error::from));
    }
    Ok(Box::new(Child(command.spawn()?)))
}

pub(super) fn spawn_through_shell(_spec: &LaunchSpec) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "there is no unprivileged desktop shell to hand the start to",
    ))
}

pub(super) fn wait_for_msiexec(_pid: u32, _timeout: Duration) -> Option<bool> {
    None
}
