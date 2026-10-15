//! Embeds the application icon, manifest and version in `transitus.exe` so Explorer, the taskbar
//! and shortcuts show the icon and the release version (see `exe_version`) and Windows 11 treats
//! the app as Windows 10/11 aware.
//!
//! The icon is `packaging/icons/transitus.ico`, produced by `cargo xtask icons`. Only Windows
//! targets embed a resource; the target is read from `CARGO_CFG_TARGET_OS` because `cfg!` here
//! describes the host. The MSVC toolchain compiles the resource with `rc.exe` (Windows SDK, part
//! of the Visual Studio Build Tools); the GNU toolchain needs `windres` and `ar` on `PATH`.

#[path = "../transitus-core/src/build_info/exe_version.rs"]
mod exe_version;
#[path = "../transitus-core/src/build_info/stamp.rs"]
mod stamp;

use winresource::VersionInfo;

const EXE_VERSION: &str = "../transitus-core/src/build_info/exe_version.rs";
const STAMP: &str = "../transitus-core/src/build_info/stamp.rs";

const ICON: &str = "../../packaging/icons/transitus.ico";

/// Declares Windows 10/11 support (Snap Layouts on the custom title bar needs it) and
/// `asInvoker`; see the comments in the file. rustc's MSVC link passes `/MANIFEST:NO`, so this is
/// the only `RT_MANIFEST` resource (`tests/windows_manifest.rs` pins that).
const MANIFEST: &str = "../../packaging/windows/transitus.exe.manifest";

fn main() {
    println!("cargo:rerun-if-env-changed={}", stamp::ENV_VAR);
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={ICON}");
    println!("cargo:rerun-if-changed={MANIFEST}");
    println!("cargo:rerun-if-changed={EXE_VERSION}");
    println!("cargo:rerun-if-changed={STAMP}");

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
