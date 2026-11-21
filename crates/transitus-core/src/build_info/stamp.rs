//! Parsing of the stamped release version; shared by `build.rs` (which validates the value at
//! build time) and `build_info` (which reads the stamped value), so both agree on the rules.

use semver::Version;

/// The environment variable the release version is passed in at build time.
pub const ENV_VAR: &str = "TRANSITUS_RELEASE_VERSION";

/// The version of a build that was not given one, never mistakable for a real release.
pub const DEV_VERSION: &str = "0.0.0-dev";

/// How a raw `TRANSITUS_RELEASE_VERSION` value becomes the stamped version.
pub struct ReleaseStamp;

impl ReleaseStamp {
    /// An unset or blank value is the dev version; anything else must be valid SemVer.
    pub fn resolve(raw: Option<&str>) -> Result<Version, String> {
        let text = match raw.map(str::trim) {
            None | Some("") => DEV_VERSION,
            Some(text) => text,
        };
        Version::parse(text)
            .map_err(|err| format!("{ENV_VAR} is `{text}`, which is not a valid SemVer: {err}"))
    }

    /// A release is any version without a pre-release part; `0.0.0-dev` is not one. The build
    /// scripts that include this file by path never call it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_release(version: &Version) -> bool {
        version.pre.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_or_blank_is_the_dev_version() {
        let dev = Version::parse(DEV_VERSION).unwrap();
        assert_eq!(ReleaseStamp::resolve(None).unwrap(), dev);
        assert_eq!(ReleaseStamp::resolve(Some("")).unwrap(), dev);
        assert_eq!(ReleaseStamp::resolve(Some("  ")).unwrap(), dev);
    }

    #[test]
    fn a_release_version_is_taken_as_given() {
        assert_eq!(
            ReleaseStamp::resolve(Some("0.42.0")).unwrap(),
            Version::new(0, 42, 0)
        );
        assert_eq!(
            ReleaseStamp::resolve(Some(" 1.2.3 ")).unwrap(),
            Version::new(1, 2, 3)
        );
        assert_eq!(
            ReleaseStamp::resolve(Some("1.0.0-rc.1"))
                .unwrap()
                .pre
                .as_str(),
            "rc.1"
        );
    }

    #[test]
    fn an_invalid_value_is_an_error_naming_the_variable_and_value() {
        for bad in ["banana", "1.2", "v1.2.3", "1.2.3.4"] {
            let err = ReleaseStamp::resolve(Some(bad)).unwrap_err();
            assert!(err.contains(ENV_VAR), "{err}");
            assert!(err.contains(bad), "{err}");
        }
    }

    #[test]
    fn the_dev_version_and_pre_releases_are_not_release_builds() {
        let release = |text: &str| ReleaseStamp::is_release(&Version::parse(text).unwrap());
        assert!(!release(DEV_VERSION));
        assert!(!release("1.0.0-rc.1"));
        assert!(release("0.42.0"));
        assert!(release("1.0.0+build.5"));
    }
}
