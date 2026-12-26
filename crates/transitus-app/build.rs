//! Embeds the application icon, manifest and version in `transitus.exe` so Explorer, the taskbar
//! and shortcuts show the icon and the release version (see `exe_version`) and Windows 11 treats
//! the app as Windows 10/11 aware.
//!
//! The icon is `packaging/icons/transitus.ico`, produced by `cargo xtask icons`. Only Windows
//! targets embed a resource; the target is read from `CARGO_CFG_TARGET_OS` because `cfg!` here
//! describes the host. The MSVC toolchain compiles the resource with `rc.exe` (Windows SDK, part
//! of the Visual Studio Build Tools); the GNU toolchain needs `windres` and `ar` on `PATH`.
//!
//! For every target it also writes `release-notes.app.md` to `OUT_DIR`, the Markdown changelog
//! the app embeds: a copy of the file `TRANSITUS_RELEASE_NOTES_FILE` names (an absolute path),
//! empty without it.

#[path = "../transitus-core/src/build_info/exe_version.rs"]
mod exe_version;
#[path = "../transitus-core/src/build_info/stamp.rs"]
mod stamp;

use std::path::PathBuf;

use winresource::VersionInfo;

const EXE_VERSION: &str = "../transitus-core/src/build_info/exe_version.rs";
const STAMP: &str = "../transitus-core/src/build_info/stamp.rs";

const ICON: &str = "../../packaging/icons/transitus.ico";

/// Declares Windows 10/11 support (Snap Layouts on the custom title bar needs it) and
/// `asInvoker`; see the comments in the file. rustc's MSVC link passes `/MANIFEST:NO`, so this is
/// the only `RT_MANIFEST` resource (`tests/windows_manifest.rs` pins that).
const MANIFEST: &str = "../../packaging/windows/transitus.exe.manifest";

const NOTES_ENV: &str = "TRANSITUS_RELEASE_NOTES_FILE";
/// The limit of the Markdown notes in a release manifest, which the app keeps too.
const MAX_NOTES_BYTES: usize = 16 * 1024;

fn embed_release_notes() -> Result<(), String> {
    println!("cargo:rerun-if-env-changed={NOTES_ENV}");
    let notes = match std::env::var_os(NOTES_ENV).map(PathBuf::from) {
        Some(file) => {
            println!("cargo:rerun-if-changed={}", file.display());
            let fail = |why: &str| format!("{NOTES_ENV}: `{}` {why}", file.display());
            let notes = std::fs::read_to_string(&file)
                .map_err(|err| fail(&format!("cannot be read: {err}")))?;
            if notes.trim().is_empty() {
                return Err(fail("is blank"));
            }
            if notes.len() > MAX_NOTES_BYTES {
                return Err(fail("is larger than 16 KiB"));
            }
            notes
        }
        None => String::new(),
    };
    let out = PathBuf::from(std::env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?);
    std::fs::write(out.join("release-notes.app.md"), notes)
        .map_err(|err| format!("cannot write the release notes: {err}"))
}

fn main() {
    println!("cargo:rerun-if-env-changed={}", stamp::ENV_VAR);
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={ICON}");
    println!("cargo:rerun-if-changed={MANIFEST}");
    println!("cargo:rerun-if-changed={EXE_VERSION}");
    println!("cargo:rerun-if-changed={STAMP}");

    if let Err(message) = embed_release_notes() {
        eprintln!("error: {message}");
        std::process::exit(1);
    }

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let version = exe_version::ExeVersion::from_env().unwrap_or_else(|message| {
        eprintln!("error: {message}");
        std::process::exit(1);
    });
    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon(ICON)
        .set_manifest_file(MANIFEST)
        .set_version_info(VersionInfo::FILEVERSION, version.packed)
        .set_version_info(VersionInfo::PRODUCTVERSION, version.packed)
        .set("FileVersion", &version.text)
        .set("ProductVersion", &version.text)
        .set("ProductName", "Transitus")
        .set("FileDescription", "Transitus");
    if let Err(error) = resource.compile() {
        panic!("failed to embed the application resources: {error}");
    }
}
