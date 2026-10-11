//! Embeds the application icon and manifest in `transitus.exe` so Explorer, the taskbar and
//! shortcuts show the icon and Windows 11 treats the app as Windows 10/11 aware.
//!
//! The icon is `packaging/icons/transitus.ico`, produced by `cargo xtask icons`. Only Windows
//! targets embed a resource; the target is read from `CARGO_CFG_TARGET_OS` because `cfg!` here
//! describes the host. The MSVC toolchain compiles the resource with `rc.exe` (Windows SDK, part
//! of the Visual Studio Build Tools); the GNU toolchain needs `windres` and `ar` on `PATH`.

const ICON: &str = "../../packaging/icons/transitus.ico";

/// Declares Windows 10/11 support (Snap Layouts on the custom title bar needs it) and
/// `asInvoker`; see the comments in the file. rustc's MSVC link passes `/MANIFEST:NO`, so this is
/// the only `RT_MANIFEST` resource (`tests/windows_manifest.rs` pins that).
const MANIFEST: &str = "../../packaging/windows/transitus.exe.manifest";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={ICON}");
    println!("cargo:rerun-if-changed={MANIFEST}");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon(ICON)
        .set_manifest_file(MANIFEST)
        .set("ProductName", "Transitus")
        .set("FileDescription", "Transitus");
    if let Err(error) = resource.compile() {
        panic!("failed to embed the application resources: {error}");
    }
}
