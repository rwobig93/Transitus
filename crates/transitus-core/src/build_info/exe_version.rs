//! The version resource of the Windows executables; shared by the `build.rs` of `transitus-app`
//! and `transitus-cli` (which embed it) and tested through `build_info`, so both stamp the same
//! numbers and text as the version the binary reports.

use semver::Version;

use super::stamp::{ENV_VAR, ReleaseStamp};

/// The release version as a Windows version resource carries it.
pub struct ExeVersion {
    /// `MAJOR << 48 | MINOR << 32 | PATCH << 16 | BUILD`, the layout of `FILEVERSION` and
    /// `PRODUCTVERSION`; the build word is always 0, so `1.2.3-rc.1` shows as `1.2.3.0`.
    pub packed: u64,
    /// The full version including any pre-release part, for the `FileVersion` and
    /// `ProductVersion` strings that Explorer shows.
    pub text: String,
}

impl ExeVersion {
    /// Each numeric part is a 16-bit word, so a larger one cannot be represented.
    pub fn new(version: &Version) -> Result<Self, String> {
        let word = |part: u64| {
            u16::try_from(part)
                .map(u64::from)
                .map_err(|_| format!("version `{version}` has a part above 65535"))
        };
        Ok(Self {
            packed: word(version.major)? << 48
                | word(version.minor)? << 32
                | word(version.patch)? << 16,
            text: version.to_string(),
        })
    }

    /// The version `TRANSITUS_RELEASE_VERSION` names, or the dev version when it is unset. Only
    /// the build scripts call it, so the core test build leaves it unused.
    #[cfg_attr(test, allow(dead_code))]
    pub fn from_env() -> Result<Self, String> {
        let raw = std::env::var(ENV_VAR).ok();
        Self::new(&ReleaseStamp::resolve(raw.as_deref())?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exe_version(text: &str) -> ExeVersion {
        ExeVersion::new(&Version::parse(text).unwrap()).unwrap()
    }

    #[test]
    fn a_release_packs_into_four_words_with_a_zero_build() {
        let version = exe_version("1.2.3");
        assert_eq!(version.packed, 0x0001_0002_0003_0000);
        assert_eq!(version.text, "1.2.3");
    }

    #[test]
    fn the_dev_version_packs_to_zero_and_keeps_its_text() {
        let version = exe_version("0.0.0-dev");
        assert_eq!(version.packed, 0);
        assert_eq!(version.text, "0.0.0-dev");
    }

    #[test]
    fn a_pre_release_packs_its_numeric_core_and_keeps_the_full_text() {
        let version = exe_version("1.2.3-rc.1");
        assert_eq!(version.packed, 0x0001_0002_0003_0000);
        assert_eq!(version.text, "1.2.3-rc.1");
    }

    #[test]
    fn the_largest_words_fill_their_fields_without_spilling() {
        let version = exe_version("65535.65535.65535");
        assert_eq!(version.packed, 0xffff_ffff_ffff_0000);
    }

    #[test]
    fn a_part_above_sixteen_bits_is_an_error_naming_the_version() {
        let err = ExeVersion::new(&Version::new(0, 65536, 0)).err().unwrap();
        assert!(err.contains("0.65536.0"), "{err}");
    }
}
