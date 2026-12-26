//! `transitus-cli run-script`: runs Lua, JavaScript and Python scripts from a terminal, cron or
//! Windows Task Scheduler. User guide: `docs/user/cli-reference.md`. `transitus-cli
//! forget-host` clears a server's stored SSH, RDP, FTPS or VNC identity, and `transitus-cli
//! export` and `import` write and read the encrypted export file ([`ExportCommand`],
//! [`ImportCommand`]). `transitus-cli vault unattended enable|disable|status` turns the opt-in
//! unattended vault unlock of headless runs on and off ([`UnattendedUnlock`]).
//!
//! # Where a script runs
//!
//! - A running Transitus (found at the per-user local API endpoint): in-process engines
//!   (Lua, JavaScript) run here, but every API call is forwarded to the GUI's own API over the
//!   local API on connections the GUI gives owner rights to this program ([`remote`]). The GUI's
//!   store, admin policy, events and live tabs serve the run, so its changes show at once and
//!   nothing about the API is re-implemented. Python runs get a scoped token from the GUI.
//! - Headless (no Transitus running, `--headless` or `--data-dir`): the API over the store
//!   with the admin policy's locked fields and no tabs ([`headless`]); the vault only through
//!   unattended unlock, when this account turned it on and the admin policy does not forbid it
//!   ([`UnattendedVault`]); a store lock
//!   serializes headless runs. Python is never run in process: a temporary private local API
//!   serves the run, and only when the settings and the policy allow the local API.
//!
//! A run is attended (its `transitus.ui` questions may be shown) only from a terminal against a
//! running Transitus and without `--non-interactive` or `--detach`; the origin travels with every
//! forwarded call and in the Python token ([`remote`]), so no path reports an unattended run as
//! attended.
//!
//! The `--arg` values are checked against the script's declared parameters before the engine
//! starts ([`parameters`]); `--ask` puts the ones not given to the user as a form in the running
//! Transitus, only from a terminal, never for an unattended run.
//!
//! A run acts only on the tab `--tab` names ([`tab_choice`], resolved once at the start against
//! the running Transitus), or on no tab without it, unless the script declares `tabs:any`; the
//! binding travels with the origin and in the Python token like attendance does.
//!
//! A script named `builtin:<name>` is one of the read-only scripts installed with Transitus
//! (`BuiltinLibrary`, the `builtin-scripts` folder next to the program); it runs like any script
//! file, and a built-in script that acts on a tab needs `--tab` like every other.
//!
//! [`ScriptRun`] does one run and maps its end to a stable [`Exit`] code; [`Cli`] is the entry
//! of both the `transitus-cli` binary and the GUI binary's `transitus --run-script` shim.
//!
//! # Security
//!
//! No secret is accepted on the command line or from the environment: `--arg` refuses names
//! that look like credentials, owner rights are asked of a running Transitus only after it
//! proved it runs as the current user and the CLI never holds the owner token, and Python
//! children get a short-lived scoped token through an owner-only file. The log file holds
//! script output and argument names, never argument values or tokens. The passphrase of an
//! export file is the first line of standard input only, and `import` never imports
//! credentials.
//!
//! Vault credentials never cross the local API: forwarded runs cannot resolve them, and the
//! private local API of a headless Python run has no credential method, so it can list entry ids
//! at most. Script secrets are the exception: `secrets.get` and `secrets.set` reach a script
//! secret for a run whose scope, manifest `secrets` list and identity on the secret's allowed
//! list all agree. A forwarded run sends its script identity and listed names with the owner
//! token ([`remote`]), so the GUI's vault decides; a headless run reads them with unattended
//! unlock and writes each read, write and refusal to `vault-audit.log`. Headless Lua and
//! JavaScript runs and `export --with-credentials` open the vault in process
//! with unattended unlock only, an accepted risk the user opts into: `vault unattended enable`
//! stores a key that opens the whole vault in the OS keyring of the account it runs as, so any
//! program running as that account can then read every credential. Enabling needs a terminal,
//! an exact confirmation phrase after a warning that says so, and the master password read
//! without echo; it is refused for root. A change of the master password turns it off (the
//! vault drops the slot), and every unlock is written to `vault-audit.log` in the log folder,
//! without a secret; an unlock whose audit line cannot be written does not happen.

mod args;
mod audit;
mod builtin;
mod consent;
mod detach;
mod entry_scripts;
mod environment;
mod exit;
mod export;
mod forget;
mod headless;
mod import;
mod output;
mod parameters;
mod remote;
mod run;
mod script_secrets;
mod sources;
mod tab_choice;
mod transfer;
mod vault_cmd;
mod vault_tags;

use std::ffi::OsString;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use transitus_core::build_info::VersionFlag;
use transitus_core::storage::ensure_private_dir;
use transitus_script::api::CancelToken;
use transitus_script::host::{LogSink, LogStream};

pub use args::{
    ApproveArgs, Command, CommandLine, DisableArgs, EnableArgs, ExportArgs, ExportCategory,
    ForgetHostArgs, ImportArgs, OnConflict, Protocol, RevokeArgs, RunScriptArgs, ScriptAction,
    ScriptArg, ScriptArgs, StatusArgs, UnattendedAction, VaultAction, VaultArgs,
};
pub use audit::{AuditEvent, AuditResult, AuditedExternal, AuditedSecret, VaultAudit};
pub use consent::{ConsentPrompt, ConsentScope, ScriptApproval, ScriptRevocation};
pub use detach::Invocation;
pub use entry_scripts::EntryScripts;
pub use environment::{
    Console, Environment, FixedPolicy, KeySources, OsKeySources, Paths, SystemConsole,
    SystemPolicy, UnlockPolicy,
};
pub use exit::{Exit, Failure};
pub use export::{ExportCommand, ScriptExport};
pub use forget::{ForgetHost, Report};
pub use headless::{HeadlessHost, StoreLock, vault_matches};
pub use import::{ImportCommand, SavedLogins, ScriptImport, ScriptImported, StagedImport};
pub use output::Output;
pub use parameters::VaultFieldRead;
pub use run::ScriptRun;
pub use script_secrets::{
    AllowedScriptGrant, ScriptSecretCall, ScriptSecretDenial, ScriptSecretOutcome,
};
pub use sources::{HeadlessSources, InstalledBackends, SourceBackends, SourcePolicy};
pub use tab_choice::TabChoice;
pub use vault_cmd::{CONFIRMATION, EntryReadError, UnattendedUnlock, UnattendedVault, Unavailable};
pub use vault_tags::VaultTagWrite;

/// The default log file of a detached run, in the log folder.
pub const DETACHED_LOG: &str = "transitus-cli.log";

/// The command-line entry points.
pub struct Cli;

impl Cli {
    /// `transitus-cli <args>`.
    pub fn main() -> ExitCode {
        if VersionFlag::handle(std::env::args_os()) {
            return ExitCode::SUCCESS;
        }
        Self::run(Invocation::cli(), std::env::args_os().collect()).into()
    }

    /// `transitus --run-script <args>` in the GUI binary; `args` are what follows
    /// `--run-script`.
    pub fn run_script_shim(args: impl IntoIterator<Item = OsString>) -> ExitCode {
        let line = ["transitus".into(), "run-script".into()]
            .into_iter()
            .chain(args)
            .collect();
        Self::run(Invocation::gui_shim(), line).into()
    }

    fn run(invocation: Invocation, line: Vec<OsString>) -> Exit {
        let command = match CommandLine::try_parse_from(line) {
            Ok(command) => command,
            Err(err) => {
                let _ = err.print();
                return if err.exit_code() == 0 {
                    Exit::Success
                } else {
                    Exit::Usage
                };
            }
        };
        let failed = |failure: Failure| {
            Output::console().note(&failure.message);
            failure.exit
        };
        let args = match command.command {
            Command::RunScript(args) => args,
            Command::ForgetHost(args) => return forget_host(&args).unwrap_or_else(failed),
            Command::Export(args) => return export(&args).unwrap_or_else(failed),
            Command::Import(args) => return import(&args).unwrap_or_else(failed),
            Command::Vault(args) => return vault(&args).unwrap_or_else(failed),
            Command::Script(args) => return script(&args).unwrap_or_else(failed),
        };
        let env = match Environment::system() {
            Ok(env) => env,
            Err(failure) => return failed(failure),
        };
        if args.detach {
            return detach(&invocation, &args, &env).unwrap_or_else(failed);
        }
        let output = match Output::new(args.log.as_deref()) {
            Ok(output) => Arc::new(output),
            Err(failure) => return failed(failure),
        };
        let runtime = match runtime() {
            Ok(runtime) => runtime,
            Err(err) => return failed(Failure::internal(err.to_string())),
        };
        let cancel = CancelToken::new();
        watch_signals(&runtime, cancel.clone());
        ScriptRun::new(&args, &env, output, &runtime, cancel).execute()
    }
}

/// The runtime a run's local API connections and timers use; the script itself runs on the
/// calling thread, outside it.
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("transitus-cli")
        .enable_all()
        .build()
}

/// `forget-host`: prints what matches (and what was removed) and succeeds when there was
/// nothing to remove.
fn forget_host(args: &ForgetHostArgs) -> Result<Exit, Failure> {
    let data = match &args.data_dir {
        Some(dir) => dir.clone(),
        None => Environment::system()?.paths.data,
    };
    for line in ForgetHost::new(args, data).run()?.lines() {
        println!("{line}");
    }
    Ok(Exit::Success)
}

/// `export`: writes the file and prints what it holds.
fn export(args: &ExportArgs) -> Result<Exit, Failure> {
    let env = Environment::system()?;
    let lines = ExportCommand::new(args, &env).run(&mut std::io::stdin().lock())?;
    print_lines(&lines);
    Ok(Exit::Success)
}

/// `import`: prints the preview, or what `--apply` did.
fn import(args: &ImportArgs) -> Result<Exit, Failure> {
    let env = Environment::system()?;
    let lines = ImportCommand::new(args, &env).run(&mut std::io::stdin().lock())?;
    print_lines(&lines);
    Ok(Exit::Success)
}

/// `vault unattended enable|disable|status`: prints as it goes, since `enable` asks.
fn vault(args: &VaultArgs) -> Result<Exit, Failure> {
    let env = Environment::system()?;
    match &args.command {
        VaultAction::Unattended { action } => UnattendedUnlock::new(&env).run(action),
    }
}

/// `script approve` asks on the terminal and records the consent; `script revoke` takes it back.
fn script(args: &ScriptArgs) -> Result<Exit, Failure> {
    let env = Environment::system()?;
    match &args.command {
        ScriptAction::Approve(approve) => ScriptApproval::new(approve, &env).run(),
        ScriptAction::Revoke(revoke) => ScriptRevocation::new(revoke, &env).run(),
    }
}

fn print_lines(lines: &[String]) {
    let output = Output::console();
    for line in lines {
        output.line(LogStream::Output, line);
    }
}

fn detach(
    invocation: &Invocation,
    args: &RunScriptArgs,
    env: &Environment,
) -> Result<Exit, Failure> {
    let log = match &args.log {
        Some(log) => log.clone(),
        None => {
            let logs = env.paths_for(args.data_dir.as_deref()).logs;
            ensure_private_dir(&logs).map_err(|err| {
                Failure::internal(format!("{} cannot be created: {err}", logs.display()))
            })?;
            logs.join(DETACHED_LOG)
        }
    };
    // Fails here, in the foreground, rather than unseen in the background.
    Output::new(Some(&log))?;
    let pid = invocation
        .spawn_detached(args, &log)
        .map_err(|err| Failure::internal(format!("the background run did not start: {err}")))?;
    println!(
        "started the run in the background (process {pid}); its output goes to {}",
        log.display()
    );
    Ok(Exit::Success)
}

/// Ctrl-C (and SIGTERM on Unix) cancels the run, which then ends at its next interrupt check
/// or blocking call and stops a Python child's process tree; a second one exits at once.
fn watch_signals(runtime: &tokio::runtime::Runtime, cancel: CancelToken) {
    runtime.spawn(async move {
        if signal().await.is_err() {
            return;
        }
        cancel.cancel();
        if signal().await.is_ok() {
            std::process::exit(i32::from(Exit::Interrupted.code()));
        }
    });
}

#[cfg(unix)]
async fn signal() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn signal() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}
