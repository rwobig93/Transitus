//! 15-9 release guard on a real `cargo build` output: the `transitus` binary carries the e2e
//! update hook marker exactly when it was built with the `e2e-update-hooks` feature, and the
//! shipped `--check-for-updates` command exists in every build. `xtask package` runs the same
//! marker scan on every package it builds. The same goes for the screenshot hook and its marker.

use std::process::Command;

/// The marker `transitus_update::e2e::MARKER` embeds (spelled out here so a test build without
/// the feature still knows what to look for).
const MARKER: &[u8] = b"TRANSITUS-E2E-UPDATE-HOOKS-ENABLED";

/// The marker `app::dev_screenshots::MARKER` embeds.
const SCREENSHOTS_MARKER: &[u8] = b"TRANSITUS-DEV-SCREENSHOTS-ENABLED";

/// The marker `widgets::gpu_probe::fault::MARKER` embeds.
const GPU_FAULT_MARKER: &[u8] = b"TRANSITUS-DEV-GPU-FAULT-ENABLED";

fn contains_marker(bytes: &[u8], marker: &[u8]) -> bool {
    bytes.windows(marker.len()).any(|window| window == marker)
}

#[test]
fn the_gui_binary_carries_the_hook_marker_only_in_a_hooks_build() {
    let binary = std::fs::read(env!("CARGO_BIN_EXE_transitus")).expect("the built binary");

    assert_eq!(
        contains_marker(&binary, MARKER),
        cfg!(feature = "e2e-update-hooks"),
        "a default build must not contain the e2e hook marker"
    );
}

#[test]
fn the_gui_binary_carries_the_screenshot_marker_only_in_a_screenshots_build() {
    let binary = std::fs::read(env!("CARGO_BIN_EXE_transitus")).expect("the built binary");

    assert_eq!(
        contains_marker(&binary, SCREENSHOTS_MARKER),
        cfg!(feature = "screenshots"),
        "a default build must not contain the screenshot hook"
    );
}

#[test]
fn the_gui_binary_carries_the_gpu_fault_marker_only_in_a_fault_injection_build() {
    let binary = std::fs::read(env!("CARGO_BIN_EXE_transitus")).expect("the built binary");

    assert_eq!(
        contains_marker(&binary, GPU_FAULT_MARKER),
        cfg!(feature = "gpu-fault-injection"),
        "a default build must not contain the GPU fault injection"
    );
}

#[test]
fn check_for_updates_exists_in_every_build_and_rejects_unknown_flags() {
    // A usage error exits before any settings, network or window are touched.
    let output = Command::new(env!("CARGO_BIN_EXE_transitus"))
        .args(["--check-for-updates", "--no-such-flag"])
        .output()
        .expect("run transitus");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty(), "nothing on stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("usage: transitus --check-for-updates [--json]"),
        "{stderr}"
    );
}
