use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::args::RunScriptArgs;

/// How this process was started, so `--detach` starts the background copy of the run the same
/// way: `transitus-cli run-script ...` or the GUI binary's `transitus --run-script ...`.
#[derive(Clone, Debug)]
pub struct Invocation {
    prefix: Vec<OsString>,
}

impl Invocation {
    pub fn cli() -> Self {
        Self {
            prefix: vec!["run-script".into()],
        }
    }

    pub fn gui_shim() -> Self {
        Self {
            prefix: vec!["--run-script".into()],
        }
    }

    /// Starts this program again with the run's arguments (without `--detach`) as a background
    /// process with no console and no inherited standard streams, logging to `log`; returns its
    /// process id without waiting for it. Windows: a detached process in its own process
    /// group, so closing the console or Ctrl-C does not reach it. Unix: its own process group,
    /// so the terminal's job control signals do not reach it; it is re-parented when this
    /// process exits.
    pub fn spawn_detached(&self, args: &RunScriptArgs, log: &Path) -> io::Result<u32> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args(&self.prefix)
            .args(args.detached_child(log))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        background(&mut command);
        Ok(command.spawn()?.id())
    }
}

#[cfg(windows)]
fn background(command: &mut Command) {
    use std::os::windows::process::CommandExt;

    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
}

#[cfg(unix)]
fn background(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    command.process_group(0);
}
