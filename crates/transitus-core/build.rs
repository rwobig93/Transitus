//! Stamps the release version into transitus-core so every binary can report it.
//!
//! `TRANSITUS_RELEASE_VERSION` is set by `cargo xtask package`; unset means `0.0.0-dev`. An
//! invalid value fails the build rather than shipping a binary that reports the wrong version.

#[path = "src/build_info/stamp.rs"]
mod stamp;

fn main() {
    println!("cargo:rerun-if-env-changed={}", stamp::ENV_VAR);
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/build_info/stamp.rs");
    let raw = std::env::var(stamp::ENV_VAR).ok();
    match stamp::ReleaseStamp::resolve(raw.as_deref()) {
        Ok(version) => println!("cargo:rustc-env={}={version}", stamp::ENV_VAR),
        Err(message) => {
            eprintln!("error: {message}");
            std::process::exit(1);
        }
    }
}
