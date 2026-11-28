//! The release version this binary was built as, stamped by `build.rs` from
//! `TRANSITUS_RELEASE_VERSION`. It is the only source of the running version: the update check
//! and the rollback gate compare against it, so it is never derived at run time.

use std::ffi::OsString;
use std::sync::OnceLock;

use semver::Version;

#[cfg(test)]
mod exe_version;
mod stamp;

use stamp::ReleaseStamp;

/// The stamped version as text, usable where a `&'static str` is needed (clap's `version`).
pub const RELEASE_VERSION_TEXT: &str = env!("TRANSITUS_RELEASE_VERSION");

/// The release version of this build, parsed once.
#[expect(
    clippy::expect_used,
    reason = "build.rs only stamps a valid SemVer, and the build_info tests parse the stamp"
)]
pub fn release_version() -> Version {
    static PARSED: OnceLock<Version> = OnceLock::new();
    PARSED
        .get_or_init(|| {
            ReleaseStamp::resolve(Some(RELEASE_VERSION_TEXT))
                .expect("build.rs only stamps a valid SemVer")
        })
        .clone()
}

/// Whether this is a real release build; false for a pre-release such as `0.0.0-dev`.
pub fn is_release_build() -> bool {
    ReleaseStamp::is_release(&release_version())
}

/// The `--version` line of every Transitus binary, for example `transitus 0.42.0`.
pub fn version_line() -> String {
    format!("transitus {RELEASE_VERSION_TEXT}")
}

/// The `--version` request shared by the `transitus` and `transitus-cli` command lines.
pub struct VersionFlag;

impl VersionFlag {
    /// Whether the first argument after the program name asks for the version.
    pub fn requested(args: impl IntoIterator<Item = OsString>) -> bool {
        args.into_iter()
            .nth(1)
            .is_some_and(|arg| arg == "--version" || arg == "-V")
    }

    /// Prints the version line when the command line asks for it; the caller then exits 0
    /// before any directory, logging or GUI setup.
    pub fn handle(args: impl IntoIterator<Item = OsString>) -> bool {
        let requested = Self::requested(args);
        if requested {
            println!("{}", version_line());
        }
        requested
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn only_a_leading_version_flag_asks_for_the_version() {
        assert!(VersionFlag::requested(line(&["transitus", "--version"])));
        assert!(VersionFlag::requested(line(&["transitus", "-V"])));
        assert!(!VersionFlag::requested(line(&["transitus"])));
        assert!(!VersionFlag::requested(line(&[
            "transitus",
            "--run-script",
            "--version"
        ])));
        assert!(!VersionFlag::requested(line(&["--version"])));
        assert!(!VersionFlag::requested(line(&["transitus", "--versions"])));
    }

    #[test]
    fn the_parsed_version_is_the_stamped_text() {
        assert_eq!(release_version().to_string(), RELEASE_VERSION_TEXT);
    }

    #[test]
    fn a_release_build_is_one_without_a_pre_release_part() {
        // The test build is stamped with whatever the environment says, so tie the answer to
        // the stamped text rather than to a fixed value.
        assert_eq!(is_release_build(), !RELEASE_VERSION_TEXT.contains('-'));
    }

    #[test]
    fn the_version_line_names_the_product_and_the_version() {
        assert_eq!(version_line(), format!("transitus {}", release_version()));
    }
}
