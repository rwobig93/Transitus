//! `transitus-cli.exe` embeds a version resource that carries the release version. It is read
//! back from the built exe, so a resource that never made it into the image fails here.

#![cfg(windows)]

#[path = "../../transitus-app/tests/support/pe_resources.rs"]
mod pe_resources;

use pe_resources::{Resources, VersionResource};

#[test]
fn the_binary_embeds_the_stamped_release_version() {
    let image = std::fs::read(env!("CARGO_BIN_EXE_transitus-cli")).expect("the built binary");

    VersionResource::of(&Resources::new(&image)).assert_stamped();
}
