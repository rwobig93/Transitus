use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use super::{AFTER_GPU_RESET_FLAG, INSTALLER_HELPER_FLAG};
use crate::health::ROLLBACK_FLAG;

/// A program to start: absolute path, arguments, working directory and variables to drop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// The working directory; the program's own folder by default (as Explorer starts it).
    pub dir: PathBuf,
    /// Environment variables the program must not inherit (Unix only).
    pub remove_env: Vec<String>,
}

impl LaunchSpec {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        let program = program.into();
        let dir = program.parent().map(Path::to_path_buf).unwrap_or_default();
        Self {
            program,
            args: Vec::new(),
            dir,
            remove_env: Vec::new(),
        }
    }

    pub fn with_args(mut self, args: Vec<OsString>) -> Self {
        self.args = args;
        self
    }

    pub fn in_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.dir = dir.into();
        self
    }

    pub fn without_env(mut self, names: &[&str]) -> Self {
        self.remove_env = names.iter().map(|name| name.to_string()).collect();
        self
    }
}

/// The arguments of this process for a relaunch: without the program name and without the
/// internal flags ([`ROLLBACK_FLAG`], [`INSTALLER_HELPER_FLAG`] and its two values,
/// [`AFTER_GPU_RESET_FLAG`] with or without a `=value`).
pub fn original_args() -> Vec<OsString> {
    without_internal_flags(std::env::args_os())
}

/// `args` (a full command line, program name first) for a relaunch; see [`original_args`].
pub fn without_internal_flags(args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    let mut kept = Vec::new();
    let mut args = args.into_iter().skip(1);
    while let Some(arg) = args.next() {
        if arg == ROLLBACK_FLAG {
            continue;
        }
        if arg == INSTALLER_HELPER_FLAG {
            args.next();
            args.next();
            continue;
        }
        if is_after_gpu_reset(&arg) {
            continue;
        }
        kept.push(arg);
    }
    kept
}

fn is_after_gpu_reset(arg: &OsStr) -> bool {
    let Some(arg) = arg.to_str() else {
        return false;
    };
    arg == AFTER_GPU_RESET_FLAG
        || arg
            .strip_prefix(AFTER_GPU_RESET_FLAG)
            .is_some_and(|rest| rest.starts_with('='))
}
