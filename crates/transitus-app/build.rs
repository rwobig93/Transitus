//! Embeds the application icon in `transitus.exe` so Explorer, the taskbar and shortcuts show it.
//!
//! The icon is `packaging/icons/transitus.ico`, produced by `cargo xtask icons`. Only Windows
//! targets embed a resource; the target is read from `CARGO_CFG_TARGET_OS` because `cfg!` here
//! describes the host. The MSVC toolchain compiles the resource with `rc.exe` (Windows SDK, part
//! of the Visual Studio Build Tools); the GNU toolchain needs `windres` and `ar` on `PATH`.

const ICON: &str = "../../packaging/icons/transitus.ico";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={ICON}");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon(ICON)
        .set("ProductName", "Transitus")
        .set("FileDescription", "Transitus");
    if let Err(error) = resource.compile() {
        panic!("failed to embed the application icon: {error}");
    }
}
