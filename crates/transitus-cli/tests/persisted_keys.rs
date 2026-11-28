//! The command line surface scripts and schedulers depend on: the commands, their options and the
//! exit codes. The wording of help text is not part of it.
//!
//! Set `TRANSITUS_WRITE_PERSISTED_KEYS=1` to rewrite the golden file in `tests/persisted_keys/`
//! after a reviewed addition.

use std::collections::BTreeSet;
use std::path::Path;

use clap::CommandFactory;
use transitus_cli::{CommandLine, Exit};

const MESSAGE: &str = "the command line changed. From 1.0 a command, an option or an exit code \
may not be renamed, removed or change its meaning (docs/dev/compatibility.md): keep the old name \
as a clap `alias` and deprecate it across at least one minor release, then update the golden \
file in the same commit. An addition is allowed once the golden file lists it (rewrite it with \
TRANSITUS_WRITE_PERSISTED_KEYS=1)";

/// `command path`, `command path --long`, `command path -s` and `command path <positional>`.
fn surface(command: &clap::Command, path: &str, out: &mut BTreeSet<String>) {
    for arg in command.get_arguments() {
        let id = arg.get_id().as_str();
        if matches!(id, "help" | "version") {
            continue;
        }
        if arg.is_positional() {
            out.insert(format!("{path} <{id}>"));
        }
        for long in arg.get_long_and_visible_aliases().into_iter().flatten() {
            out.insert(format!("{path} --{long}"));
        }
        for short in arg.get_short_and_visible_aliases().into_iter().flatten() {
            out.insert(format!("{path} -{short}"));
        }
        for value in arg.get_possible_values() {
            out.insert(format!("{path} {id}={}", value.get_name()));
        }
    }
    for sub in command.get_subcommands() {
        if sub.get_name() == "help" {
            continue;
        }
        let sub_path = format!("{path} {}", sub.get_name());
        out.insert(sub_path.clone());
        surface(sub, &sub_path, out);
    }
}

#[test]
fn the_commands_options_and_exit_codes_are_frozen() {
    let mut live = BTreeSet::new();
    surface(&CommandLine::command(), "transitus-cli", &mut live);
    for exit in Exit::ALL {
        live.insert(format!("exit {}", exit.code()));
    }

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/persisted_keys/cli.keys");
    let text: String = live.iter().map(|line| format!("{line}\n")).collect();
    if std::env::var_os("TRANSITUS_WRITE_PERSISTED_KEYS").is_some() {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        std::fs::write(&path, &text).expect("write golden");
        return;
    }
    let golden = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("{}: {err}", path.display()))
        .replace("\r\n", "\n");
    let frozen: BTreeSet<String> = golden.lines().map(str::to_owned).collect();
    let removed: Vec<_> = frozen.difference(&live).collect();
    let added: Vec<_> = live.difference(&frozen).collect();
    assert!(
        removed.is_empty() && added.is_empty(),
        "{MESSAGE}\nremoved or renamed: {removed:#?}\nadded: {added:#?}"
    );
}

#[test]
fn the_exit_codes_keep_their_numbers() {
    let codes: Vec<u8> = Exit::ALL.iter().map(|exit| exit.code()).collect();
    assert_eq!(
        codes,
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 130],
        "an exit code changed number; wrappers branch on them (docs/dev/compatibility.md, \
         docs/user/cli-reference.md#exit-codes)"
    );
}
