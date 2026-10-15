//! `transitus.exe` embeds exactly one application manifest that declares Windows 10/11 support
//! (Windows 11 only offers Snap Layouts on the custom title bar's maximize button for such apps)
//! and runs as the invoking user, and a version resource that carries the release version. Both
//! are read back from the built exe, so a resource that never made it into the image fails here.

#![cfg(windows)]

#[path = "support/pe_resources.rs"]
mod pe_resources;

use pe_resources::{Resources, VersionResource};

const GUI: &str = env!("CARGO_BIN_EXE_transitus");

/// `supportedOS` id for Windows 10 and Windows 11.
const WINDOWS_10_AND_11: &str = "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}";
const RT_MANIFEST: u32 = 24;

fn embedded_manifest() -> String {
    let image = std::fs::read(GUI).expect("the built binary");
    let mut manifests = Resources::new(&image).data(RT_MANIFEST);
    assert_eq!(
        manifests.len(),
        1,
        "exactly one RT_MANIFEST resource (a second one means the linker also added a manifest)"
    );
    String::from_utf8_lossy(manifests.remove(0)).into_owned()
}

#[test]
fn the_binary_embeds_the_stamped_release_version() {
    let image = std::fs::read(GUI).expect("the built binary");

    VersionResource::of(&Resources::new(&image)).assert_stamped();
}

#[test]
fn the_binary_embeds_one_manifest_declaring_windows_10_and_11_support() {
    let manifest = embedded_manifest();

    assert!(
        manifest.contains(&format!("<supportedOS Id=\"{WINDOWS_10_AND_11}\"/>")),
        "{manifest}"
    );
}

#[test]
fn the_manifest_runs_as_the_invoking_user_and_leaves_dpi_awareness_to_winit() {
    let manifest = embedded_manifest();

    assert!(
        manifest.contains("requestedExecutionLevel level=\"asInvoker\""),
        "{manifest}"
    );
    assert!(!manifest.to_lowercase().contains("dpiaware"), "{manifest}");
}
