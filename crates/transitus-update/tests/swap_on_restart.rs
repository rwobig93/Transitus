//! Swap-on-restart with the real `self_replace`, against a temporary directory.
//!
//! `self_replace` can only replace the running executable, so the test copies its own binary
//! into a temp directory as `transitus[.exe]` and runs that copy with the ignored child test
//! selected; the copy swaps itself out through `SystemPlatform`. The test binary in `target/`
//! is never touched.

use std::fs;
use std::path::Path;
use std::process::Command;

use transitus_update::install::{SwapOnRestart, SystemPlatform};

const CHILD_NEW: &str = "TRANSITUS_UPDATE_SWAP_CHILD_NEW";
const CHILD_KEEP: &str = "TRANSITUS_UPDATE_SWAP_CHILD_KEEP";
const CHILD_DONE: &str = "swap-child-done";

#[test]
fn swap_on_restart_stages_the_new_binary_and_keeps_the_previous_one() {
    let temp = tempfile::tempdir().expect("tempdir");
    let app = temp.path().join("app");
    fs::create_dir_all(&app).expect("app dir");
    let installed = app.join(format!("transitus{}", std::env::consts::EXE_SUFFIX));
    let this_binary = std::env::current_exe().expect("test binary");
    fs::copy(&this_binary, &installed).expect("copy the test binary");
    let previous_bytes = fs::read(&installed).expect("read copy");
    let new_binary = temp.path().join("staging-new");
    fs::write(&new_binary, b"the new transitus build").expect("staged binary");
    let keep = temp.path().join("rollback-previous");

    let output = Command::new(&installed)
        .args(["swap_child", "--exact", "--ignored", "--nocapture"])
        .args(["--test-threads", "1"])
        .env(CHILD_NEW, &new_binary)
        .env(CHILD_KEEP, &keep)
        .output()
        .expect("run the copied binary");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(CHILD_DONE),
        "child failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(&installed).expect("installed binary"),
        b"the new transitus build",
        "the new binary is staged under the original name"
    );
    assert_eq!(
        fs::read(&keep).expect("kept binary"),
        previous_bytes,
        "the previous binary is retained"
    );
    assert_eq!(
        fs::read(&this_binary).expect("test binary"),
        previous_bytes,
        "the real test binary is untouched"
    );
}

#[test]
#[ignore = "child half of swap_on_restart_stages_the_new_binary_and_keeps_the_previous_one"]
fn swap_child() {
    let (Some(new), Some(keep)) = (std::env::var_os(CHILD_NEW), std::env::var_os(CHILD_KEEP))
    else {
        return;
    };
    let current = std::env::current_exe().expect("current exe");
    // Only ever the temporary copy: cargo names test binaries `swap_on_restart-<hash>`.
    assert_eq!(
        current.file_stem().and_then(|stem| stem.to_str()),
        Some("transitus"),
        "refusing to swap {}",
        current.display()
    );

    SwapOnRestart::new(&SystemPlatform)
        .swap(&current, Path::new(&new), Path::new(&keep))
        .expect("swap");
    println!("{CHILD_DONE}");
}
