//! `xtask`: the single source of repeatable build/test/package/version/
//! release logic for the Transitus workspace. CI and developers invoke
//! the same code path through this binary rather than ad-hoc commands.

mod cli;
mod commands;

use clap::Parser;
use cli::Cli;
use commands::dispatch;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let command = dispatch(&cli.command);

    if let Err(error) = command.run() {
        eprintln!("error: {error:?}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
