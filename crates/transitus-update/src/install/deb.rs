//! Debian package installs: notify and download only.
//!
//! Installing a `.deb` needs root, and this crate never escalates privileges (no `sudo`,
//! `pkexec` or `dpkg -i`), so the verified package is left in the download directory for the
//! user to install. apt repository integration is future work.

use std::path::PathBuf;

use crate::verify::VerifiedAsset;

/// Where the deb installs the GUI binary (`crates/transitus-app/Cargo.toml`
/// `[package.metadata.deb]` assets).
pub const DEB_EXECUTABLE: &str = "/usr/bin/transitus";
#[cfg(target_os = "linux")]
const PACKAGE: &str = "transitus";

/// Releases the verified package for the user to install and returns its path.
pub(crate) fn keep_for_manual_install(asset: VerifiedAsset) -> PathBuf {
    asset.path().to_path_buf()
}

/// `dpkg-query`'s `${Status}` for an installed package (the field `dpkg -s` prints).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn status_says_installed(status: &str) -> bool {
    status.trim() == "install ok installed"
}

#[cfg(target_os = "linux")]
pub(crate) fn system_package_installed() -> bool {
    std::process::Command::new("/usr/bin/dpkg-query")
        .args(["--show", "--showformat=${Status}", PACKAGE])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && status_says_installed(&String::from_utf8_lossy(&output.stdout))
        })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn system_package_installed() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_fully_installed_status_counts() {
        assert!(status_says_installed("install ok installed"));
        assert!(status_says_installed("install ok installed\n"));
        for other in [
            "deinstall ok config-files",
            "install ok unpacked",
            "install ok half-configured",
            "",
        ] {
            assert!(!status_says_installed(other), "{other}");
        }
    }
}
