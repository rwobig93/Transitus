//! The `transitus-cli` binary; everything is in the library (`lib.rs`), which the GUI's
//! `transitus --run-script` shim shares.

use std::process::ExitCode;

fn main() -> ExitCode {
    transitus_cli::Cli::main()
}
