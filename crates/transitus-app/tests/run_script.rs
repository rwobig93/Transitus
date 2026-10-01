//! `transitus --run-script` runs a script through the CLI's code and exits without opening a
//! window. Headless on a temporary data directory, so no running Transitus is touched.

use std::process::Command;

const GUI: &str = env!("CARGO_BIN_EXE_transitus");

#[test]
fn the_gui_binary_runs_a_script_and_exits_with_the_cli_exit_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("hello.lua");
    std::fs::write(&script, "print('hello ' .. transitus.args.from)").expect("script");
    let data = dir.path().join("data");

    let ok = Command::new(GUI)
        .arg("--run-script")
        .arg(&script)
        .args(["--arg", "from=shim", "--data-dir"])
        .arg(&data)
        .output()
        .expect("transitus runs");
    let usage = Command::new(GUI)
        .args(["--run-script", "--no-such-flag"])
        .output()
        .expect("transitus runs");

    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "hello shim");
    assert_eq!(usage.status.code(), Some(2));
}
