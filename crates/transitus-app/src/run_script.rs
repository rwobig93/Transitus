//! `transitus --run-script <file> [options]`: runs a script with the same code as
//! `transitus-cli run-script` (8-4) instead of opening the GUI, so a script can be started
//! from the GUI's own binary. Options and exit codes are the CLI's (docs/user/cli-reference.md).

use std::ffi::OsString;
use std::process::ExitCode;

/// The flag that selects the shim; it must be the first argument.
const FLAG: &str = "--run-script";

/// Runs the script and returns the exit code when the command line asks for a script run;
/// `None` starts the GUI as usual.
pub fn requested() -> Option<ExitCode> {
    let args = shim_args(std::env::args_os())?;
    Some(transitus_cli::Cli::run_script_shim(args))
}

/// The arguments after `--run-script`, when it is the first argument.
fn shim_args(args: impl IntoIterator<Item = OsString>) -> Option<Vec<OsString>> {
    let mut args = args.into_iter().skip(1);
    (args.next()? == FLAG).then(|| args.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn only_a_leading_run_script_flag_selects_the_shim() {
        assert_eq!(
            shim_args(line(&[
                "transitus",
                "--run-script",
                "job.lua",
                "--headless"
            ])),
            Some(line(&["job.lua", "--headless"]))
        );
        assert_eq!(shim_args(line(&["transitus"])), None);
        assert_eq!(
            shim_args(line(&["transitus", "--other", "--run-script"])),
            None
        );
    }
}
