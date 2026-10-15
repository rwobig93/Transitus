//! Embeds a version resource in `transitus-cli.exe` so Explorer shows the release version. The
//! version is the one transitus-core stamps; see `exe_version`. Only Windows targets embed a
//! resource; the target is read from `CARGO_CFG_TARGET_OS` because `cfg!` here describes the
//! host. The MSVC toolchain compiles the resource with `rc.exe` (Windows SDK); the GNU toolchain
//! needs `windres` and `ar` on `PATH`.

#[path = "../transitus-core/src/build_info/exe_version.rs"]
mod exe_version;
#[path = "../transitus-core/src/build_info/stamp.rs"]
mod stamp;

use winresource::VersionInfo;

const EXE_VERSION: &str = "../transitus-core/src/build_info/exe_version.rs";
const STAMP: &str = "../transitus-core/src/build_info/stamp.rs";

fn main() {
    println!("cargo:rerun-if-env-changed={}", stamp::ENV_VAR);
    println!("cargo:rerun-if-changed=build.rs");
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
        .set_version_info(VersionInfo::FILEVERSION, version.packed)
        .set_version_info(VersionInfo::PRODUCTVERSION, version.packed)
        .set("FileVersion", &version.text)
        .set("ProductVersion", &version.text)
        .set("ProductName", "Transitus")
        .set("FileDescription", "Transitus command line");
    if let Err(error) = resource.compile() {
        panic!("failed to embed the version resource: {error}");
    }
}
