use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use transitus_core::build_info::RELEASE_VERSION_TEXT;
use transitus_core::button_bar::HookArg;
use transitus_script::host::BuiltinLibrary;
use transitus_ssh::known_hosts::KnownHostsStore;

use crate::tab_choice::TabChoice;

/// Run Transitus scripts from a terminal, cron or Windows Task Scheduler
#[derive(Debug, Parser)]
#[command(name = "transitus-cli", version = RELEASE_VERSION_TEXT)]
pub struct CommandLine {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run a Lua (.lua, .luau), JavaScript (.js, .mjs) or Python (.py) script
    ///
    /// The script runs against the running Transitus when there is one, so its changes show up
    /// at once; otherwise it runs headless against the saved sessions. See
    /// docs/cli-scheduling.md for the exit codes.
    RunScript(RunScriptArgs),

    /// Forget the stored identity of one server so the next connection asks about it again
    ///
    /// Clears an SSH known_hosts entry, or an RDP, FTPS or VNC certificate pin. Lists what
    /// matches unless --yes is given. See docs/cli-scheduling.md.
    ForgetHost(ForgetHostArgs),
}

#[derive(Clone, Debug, Args)]
pub struct RunScriptArgs {
    /// The script file, or builtin:<name> for a script installed with Transitus (for example
    /// builtin:linux/01-lvm-expand.py); a file really named builtin:x is given as ./builtin:x
    pub script: PathBuf,

    /// A script argument as KEY=VALUE (repeatable). Never pass passwords or tokens here: other
    /// local users can read command lines; reference a vault entry instead
    #[arg(long = "arg", value_name = "KEY=VALUE", value_parser = ScriptArg::parse)]
    pub args: Vec<ScriptArg>,

    /// Run headless against the store even when Transitus is running
    #[arg(long)]
    pub headless: bool,

    /// Use DIR as the data directory, with settings in DIR/config and logs in DIR/logs, like
    /// a portable install. Implies --headless
    #[arg(long, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    /// Stop the run after this many seconds (at most one day)
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 3600,
        value_parser = clap::value_parser!(u64).range(1..=86_400)
    )]
    pub timeout: u64,

    /// Wait up to this many seconds for another headless run to release the store
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 0,
        value_parser = clap::value_parser!(u64).range(0..=3600)
    )]
    pub lock_wait: u64,

    /// Also append the run's output to FILE (the default with --detach is
    /// transitus-cli.log in the Transitus log folder)
    #[arg(long, value_name = "FILE")]
    pub log: Option<PathBuf>,

    /// Start the run in the background and return at once
    #[arg(long)]
    pub detach: bool,

    /// Never ask the user: a script that opens a dialog gets its default answer, or fails when it
    /// has none. Implied by --detach and when standard input is not a terminal
    #[arg(long)]
    pub non_interactive: bool,

    /// Show the script's declared parameters as a form in the running Transitus window and use
    /// the answers for the values --arg did not give. Needs a terminal and a running Transitus
    #[arg(long, conflicts_with_all = ["detach", "headless", "data_dir", "non_interactive"])]
    pub ask: bool,

    /// Bind the run to one open tab of the running Transitus: a tab id, or the exact name of
    /// a saved session with exactly one open tab. Without it the script may act on no tab
    /// unless its manifest declares the tabs:any scope. Needs a running Transitus
    #[arg(
        long,
        value_name = "TAB",
        value_parser = TabChoice::parse,
        conflicts_with_all = ["headless", "data_dir"]
    )]
    pub tab: Option<TabChoice>,
}

impl RunScriptArgs {
    /// Whether the run must not use a running Transitus.
    pub fn is_headless(&self) -> bool {
        self.headless || self.data_dir.is_some()
    }

    /// The script argument when it names a built-in script (`builtin:<name>`, prefix included).
    pub fn builtin_name(&self) -> Option<&str> {
        self.script
            .to_str()
            .filter(|name| BuiltinLibrary::owns(name))
    }

    /// The script as the log and messages name it: the built-in name, else the path.
    pub fn script_label(&self) -> String {
        self.builtin_name()
            .map_or_else(|| self.script.display().to_string(), str::to_owned)
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout)
    }

    pub fn lock_wait(&self) -> Duration {
        Duration::from_secs(self.lock_wait)
    }

    /// Whether a person is there to answer the script's dialogs: not with `--non-interactive`,
    /// not for a run that goes to the background, and only from a terminal (`terminal`: standard
    /// input is one), because a scheduler cannot be told apart from a user any other way. A
    /// run needs a running Transitus (`window`) to show a dialog in; a headless run has none, so
    /// it is unattended however it was started.
    pub fn attended(&self, terminal: bool, window: bool) -> bool {
        !self.non_interactive && !self.detach && terminal && window
    }

    /// The `--arg` values by name; a name given twice keeps the last value.
    pub fn provided(&self) -> BTreeMap<String, String> {
        self.args
            .iter()
            .map(|arg| (arg.key.clone(), arg.value.clone()))
            .collect()
    }

    /// The arguments of the same run without `--detach`, logging to `log`, with paths made
    /// absolute so the background process does not depend on the working directory.
    pub fn detached_child(&self, log: &Path) -> Vec<OsString> {
        // A built-in name is resolved by the child against its own install.
        let script = match self.builtin_name() {
            Some(name) => name.into(),
            None => absolute(&self.script).into(),
        };
        let mut out: Vec<OsString> = vec![script];
        for arg in &self.args {
            out.push("--arg".into());
            out.push(format!("{}={}", arg.key, arg.value).into());
        }
        // The background copy has no terminal and nobody to ask.
        out.push("--non-interactive".into());
        if self.headless {
            out.push("--headless".into());
        }
        if let Some(dir) = &self.data_dir {
            out.push("--data-dir".into());
            out.push(absolute(dir).into());
        }
        if let Some(tab) = &self.tab {
            out.push("--tab".into());
            out.push(match tab {
                TabChoice::Id(id) => id.to_string().into(),
                TabChoice::Session(name) => name.into(),
            });
        }
        out.push("--timeout".into());
        out.push(self.timeout.to_string().into());
        out.push("--lock-wait".into());
        out.push(self.lock_wait.to_string().into());
        out.push("--log".into());
        out.push(absolute(log).into());
        out
    }
}

fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_owned())
}

/// One `--arg KEY=VALUE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptArg {
    pub key: String,
    pub value: String,
}

impl ScriptArg {
    pub fn parse(text: &str) -> Result<Self, String> {
        let (key, value) = text
            .split_once('=')
            .ok_or_else(|| "expected KEY=VALUE".to_owned())?;
        let key = key.trim();
        if key.is_empty() {
            return Err("the argument name is empty".into());
        }
        if HookArg::looks_like_credential(key) {
            return Err(format!(
                "`{key}` looks like a credential; command lines are visible to other local \
                 users, so secrets are never passed as arguments - store it in the vault and \
                 reference the entry instead"
            ));
        }
        Ok(Self {
            key: key.to_owned(),
            value: value.to_owned(),
        })
    }
}

/// The protocols whose stored server identity `forget-host` can clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Protocol {
    /// An entry in Transitus' own known_hosts file
    Ssh,
    /// A pinned RDP server certificate
    Rdp,
    /// A pinned VNC server certificate or RA2 key
    Vnc,
    /// A pinned FTPS server certificate
    Ftps,
}

impl Protocol {
    /// The port a session of this protocol uses unless it names another.
    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Ssh => 22,
            Protocol::Rdp => 3389,
            Protocol::Vnc => 5900,
            Protocol::Ftps => 21,
        }
    }

    /// The file under the data directory that holds the identities, where the protocol's own
    /// store (transitus-ssh known_hosts.rs, transitus-rdp pins.rs, transitus-ftp tls.rs,
    /// transitus-app vnc/pins.rs) keeps it.
    pub fn store_path(self, data: &Path) -> PathBuf {
        match self {
            Protocol::Ssh => KnownHostsStore::default_path(data),
            Protocol::Rdp => data.join("rdp").join("certificates"),
            Protocol::Vnc => data.join("vnc").join("known_servers"),
            Protocol::Ftps => data.join("ftp").join("certificates"),
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct ForgetHostArgs {
    /// The kind of identity to forget
    #[arg(long, value_enum)]
    pub protocol: Protocol,

    /// The server's host name or address as the session spells it (an IPv6 address without
    /// brackets)
    pub host: String,

    /// The server's port (default: 22 for ssh, 3389 for rdp, 5900 for vnc, 21 for ftps). Give
    /// the port the session really connects to when it is not the protocol's own
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub port: Option<u16>,

    /// Use DIR as the data directory instead of the Transitus one, laid out like a portable
    /// install
    #[arg(long, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    /// Remove the entries; without it they are only listed
    #[arg(long)]
    pub yes: bool,

    /// Only list what matches (the default; refuses --yes)
    #[arg(long, conflicts_with = "yes")]
    pub dry_run: bool,

    /// Wait up to this many seconds for another process to finish writing the store
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 5,
        value_parser = clap::value_parser!(u64).range(0..=3600)
    )]
    pub lock_wait: u64,
}

impl ForgetHostArgs {
    pub fn port(&self) -> u16 {
        self.port.unwrap_or_else(|| self.protocol.default_port())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<RunScriptArgs, clap::Error> {
        let line = ["transitus-cli", "run-script"].iter().chain(args);
        CommandLine::try_parse_from(line).map(|cli| match cli.command {
            Command::RunScript(args) => args,
            Command::ForgetHost(_) => unreachable!("run-script was given"),
        })
    }

    fn parse_forget(args: &[&str]) -> Result<ForgetHostArgs, clap::Error> {
        let line = ["transitus-cli", "forget-host"].iter().chain(args);
        CommandLine::try_parse_from(line).map(|cli| match cli.command {
            Command::ForgetHost(args) => args,
            Command::RunScript(_) => unreachable!("forget-host was given"),
        })
    }

    #[test]
    fn forget_host_defaults_to_the_protocols_port_and_a_listing() {
        for (protocol, port) in [("ssh", 22), ("rdp", 3389), ("vnc", 5900), ("ftps", 21)] {
            let args = parse_forget(&["--protocol", protocol, "srv"]).expect(protocol);
            assert_eq!(args.port(), port, "{protocol}");
            assert!(!args.yes);
            assert_eq!(args.lock_wait, 5);
        }
        let args = parse_forget(&["--protocol", "ssh", "srv", "--port", "2222", "--yes"])
            .expect("explicit");
        assert_eq!((args.port(), args.yes), (2222, true));
    }

    #[test]
    fn forget_host_arguments_that_make_no_sense_are_usage_errors() {
        for args in [
            &["--protocol", "telnet", "srv"][..],
            &["--protocol", "ssh"],
            &["srv"],
            &["--protocol", "ssh", "srv", "--port", "0"],
            &["--protocol", "ssh", "srv", "--port", "70000"],
            &["--protocol", "ssh", "srv", "--yes", "--dry-run"],
            &["--protocol", "ssh", "srv", "--lock-wait", "3601"],
        ] {
            let err = parse_forget(args).expect_err(&format!("{args:?}"));
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn script_arguments_and_defaults_parse() {
        let args = parse(&["job.lua", "--arg", "folder=Lab", "--arg", "note=a=b"]).expect("ok");

        assert_eq!(args.script, PathBuf::from("job.lua"));
        assert_eq!(
            args.args,
            [
                ScriptArg {
                    key: "folder".into(),
                    value: "Lab".into()
                },
                ScriptArg {
                    key: "note".into(),
                    value: "a=b".into()
                }
            ]
        );
        assert_eq!(args.timeout(), Duration::from_secs(3600));
        assert!(!args.is_headless());
        assert!(
            parse(&["job.lua", "--data-dir", "d"])
                .expect("ok")
                .is_headless()
        );
    }

    #[test]
    fn credential_looking_arguments_are_refused() {
        for arg in [
            "password=hunter2",
            "DB_PASSWORD=x",
            "api_token=x",
            "client-secret=x",
            "pin=1234",
            "smartcard_pin=1",
            "ApiKey=x",
        ] {
            let err = parse(&["job.lua", "--arg", arg]).expect_err(arg);
            assert_eq!(err.exit_code(), 2, "{arg}");
            assert!(err.to_string().contains("credential"), "{arg}: {err}");
        }
        for arg in ["ping=host", "spinner=on", "keyboard=us", "passes=3"] {
            parse(&["job.lua", "--arg", arg]).expect(arg);
        }
    }

    #[test]
    fn malformed_arguments_and_out_of_range_timeouts_are_usage_errors() {
        for args in [
            &["job.lua", "--arg", "novalue"][..],
            &["job.lua", "--arg", "=x"],
            &["job.lua", "--timeout", "0"],
            &["job.lua", "--timeout", "86401"],
            &[],
        ] {
            assert_eq!(parse(args).expect_err("usage").exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn a_detached_child_repeats_the_run_with_absolute_paths_and_without_detach() {
        let args = parse(&[
            "job.lua",
            "--arg",
            "a=1",
            "--data-dir",
            "data",
            "--timeout",
            "60",
            "--detach",
        ])
        .expect("ok");

        let child = args.detached_child(Path::new("run.log"));
        let reparsed = parse(
            &child
                .iter()
                .map(|arg| arg.to_str().expect("utf-8"))
                .collect::<Vec<_>>(),
        )
        .expect("child args parse");

        assert!(!reparsed.detach);
        assert!(reparsed.script.is_absolute());
        assert!(reparsed.data_dir.as_deref().is_some_and(Path::is_absolute));
        assert!(reparsed.log.as_deref().is_some_and(Path::is_absolute));
        assert_eq!(reparsed.args, args.args);
        assert_eq!(reparsed.timeout, 60);
    }

    #[test]
    fn a_run_is_attended_only_from_a_terminal_against_a_window_without_the_flag() {
        let plain = parse(&["job.lua"]).expect("ok");
        let flagged = parse(&["job.lua", "--non-interactive"]).expect("ok");
        let detached = parse(&["job.lua", "--detach"]).expect("ok");

        assert!(plain.attended(true, true));
        assert!(!plain.attended(false, true), "no terminal: cron or a pipe");
        assert!(
            !plain.attended(true, false),
            "headless: no window to ask in"
        );
        assert!(!flagged.attended(true, true));
        assert!(!detached.attended(true, true));
        assert!(!flagged.is_headless() && flagged.non_interactive);
    }

    #[test]
    fn ask_is_refused_with_every_option_that_leaves_no_window_to_ask_in() {
        assert!(parse(&["job.lua", "--ask"]).expect("ok").ask);
        for flag in [
            &["--detach"][..],
            &["--headless"],
            &["--data-dir", "d"],
            &["--non-interactive"],
        ] {
            let mut line = vec!["job.lua", "--ask"];
            line.extend_from_slice(flag);

            let err = parse(&line).expect_err(&format!("{flag:?}"));

            assert_eq!(err.exit_code(), 2, "{flag:?}");
        }
    }

    #[test]
    fn a_name_given_twice_keeps_its_last_value() {
        let args = parse(&["job.lua", "--arg", "a=1", "--arg", "b=2", "--arg", "a=3"]).expect("ok");

        assert_eq!(
            args.provided(),
            BTreeMap::from([("a".into(), "3".into()), ("b".into(), "2".into())])
        );
    }

    #[test]
    fn a_detached_child_is_always_non_interactive() {
        for line in [
            &["job.lua", "--detach"][..],
            &["job.lua", "--non-interactive", "--detach"],
        ] {
            let child = parse(line)
                .expect("ok")
                .detached_child(Path::new("run.log"));
            let reparsed = parse(
                &child
                    .iter()
                    .map(|arg| arg.to_str().expect("utf-8"))
                    .collect::<Vec<_>>(),
            )
            .expect("child args parse");

            assert!(reparsed.non_interactive, "{line:?}");
            assert!(!reparsed.attended(true, true), "{line:?}");
        }
    }

    #[test]
    fn tab_names_an_id_or_a_session_and_needs_a_running_transitus() {
        assert_eq!(
            parse(&["job.lua", "--tab", "12"]).expect("id").tab,
            Some(TabChoice::Id(12))
        );
        assert_eq!(
            parse(&["job.lua", "--tab", "core sw1"]).expect("name").tab,
            Some(TabChoice::Session("core sw1".into()))
        );
        assert_eq!(parse(&["job.lua"]).expect("none").tab, None);
        for line in [
            &["job.lua", "--tab", ""][..],
            &["job.lua", "--tab", "3", "--headless"],
            &["job.lua", "--tab", "3", "--data-dir", "d"],
        ] {
            assert_eq!(parse(line).expect_err("usage").exit_code(), 2, "{line:?}");
        }
    }

    #[test]
    fn a_builtin_name_is_told_from_a_file_by_its_prefix() {
        let builtin = parse(&["builtin:linux/hello.py"]).expect("builtin");

        assert_eq!(builtin.builtin_name(), Some("builtin:linux/hello.py"));
        assert_eq!(builtin.script_label(), "builtin:linux/hello.py");
        for file in ["./builtin:x", "job.lua", "Builtin:x"] {
            assert_eq!(parse(&[file]).expect(file).builtin_name(), None, "{file}");
        }
    }

    #[test]
    fn a_builtin_name_takes_the_run_options_like_a_file() {
        let args = parse(&[
            "builtin:linux/hello.py",
            "--tab",
            "web01",
            "--non-interactive",
            "--arg",
            "who=x",
        ])
        .expect("ok");

        assert_eq!(args.tab, Some(TabChoice::Session("web01".into())));
        assert!(args.non_interactive);
        assert_eq!(args.provided().get("who").map(String::as_str), Some("x"));
    }

    #[test]
    fn a_detached_child_keeps_a_builtin_name_and_makes_a_file_absolute() {
        let builtin = parse(&["builtin:linux/hello.py", "--detach", "--tab", "web01"])
            .expect("ok")
            .detached_child(Path::new("run.log"));
        let file = parse(&["./builtin:x", "--detach"])
            .expect("ok")
            .detached_child(Path::new("run.log"));

        assert_eq!(builtin[0], "builtin:linux/hello.py");
        assert!(Path::new(&file[0]).is_absolute(), "{file:?}");
        let reparsed = parse(
            &builtin
                .iter()
                .map(|arg| arg.to_str().expect("utf-8"))
                .collect::<Vec<_>>(),
        )
        .expect("child args parse");
        assert_eq!(reparsed.builtin_name(), Some("builtin:linux/hello.py"));
        assert_eq!(reparsed.tab, Some(TabChoice::Session("web01".into())));
    }

    #[test]
    fn a_detached_child_keeps_the_tab() {
        for tab in ["12", "core sw1"] {
            let child = parse(&["job.lua", "--tab", tab, "--detach"])
                .expect("ok")
                .detached_child(Path::new("run.log"));
            let reparsed = parse(
                &child
                    .iter()
                    .map(|arg| arg.to_str().expect("utf-8"))
                    .collect::<Vec<_>>(),
            )
            .expect("child args parse");

            assert_eq!(
                reparsed.tab,
                Some(TabChoice::parse(tab).expect("tab")),
                "{tab}"
            );
        }
    }
}
