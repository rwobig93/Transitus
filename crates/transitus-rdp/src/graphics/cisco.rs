//! Cisco's prebuilt OpenH264 binaries the graphics pipeline loads, pinned by the SHA-256 Cisco
//! publishes next to each download (`<file>.signed.sha256.txt` on ciscobinary.openh264.org,
//! read 2026-11-09 for release 2.7.0).
//!
//! Only these exact files load. 2.7.0 is the first release Cisco publishes SHA-256 values for
//! (2.6.0 and earlier have MD5 only), and it carries the decoder hardening of that release; its
//! public API headers (`codec/api/wels/codec_*.h`) are identical to the 2.6.0 headers the
//! `openh264-sys2` bindings were generated from, apart from the version numbers.

/// The OpenH264 release whose binaries are pinned, as `(major, minor, revision)`.
pub const OPENH264_VERSION: (u32, u32, u32) = (2, 7, 0);

/// Where Cisco publishes its binaries; each file is downloaded as `<file name>.bz2`.
pub const CISCO_DOWNLOAD_BASE: &str = "https://ciscobinary.openh264.org/";

/// One of Cisco's OpenH264 binaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CiscoBinary {
    /// `std::env::consts::OS` of the platform it runs on.
    pub os: &'static str,
    /// `std::env::consts::ARCH` of the platform it runs on.
    pub arch: &'static str,
    /// The file name Cisco publishes it under, once unpacked from its `.bz2` download.
    pub file_name: &'static str,
    /// Lowercase hex SHA-256 of the unpacked file, as Cisco publishes it.
    pub sha256: &'static str,
}

impl CiscoBinary {
    /// The `.bz2` download of this binary.
    pub fn download_url(&self) -> String {
        format!("{CISCO_DOWNLOAD_BASE}{}.bz2", self.file_name)
    }
}

/// Cisco's OpenH264 2.7.0 binaries for desktop platforms.
pub const CISCO_BINARIES: [CiscoBinary; 9] = [
    CiscoBinary {
        os: "windows",
        arch: "x86_64",
        file_name: "openh264-2.7.0-win64.dll",
        sha256: "0ef5e7f3b38753b15c13afa0418d4d7805fa228e6adfd3e425bbf758cff1c288",
    },
    CiscoBinary {
        os: "windows",
        arch: "x86",
        file_name: "openh264-2.7.0-win32.dll",
        sha256: "ee34d9606c5cc96cdea694a6bc95ed1b6230b9854689f56c7fa30d211daf48b0",
    },
    CiscoBinary {
        os: "windows",
        arch: "aarch64",
        file_name: "openh264-2.7.0-win-arm64.dll",
        sha256: "2f8f11a40d1450fd5c7afc1c5e38b9f6ba6c95c47582845b16c0bfe154ed75a4",
    },
    CiscoBinary {
        os: "linux",
        arch: "x86_64",
        file_name: "libopenh264-2.7.0-linux64.8.so",
        sha256: "1522f873a482923c5ec018a4415e1866898197528828c50f90fd300c94620df3",
    },
    CiscoBinary {
        os: "linux",
        arch: "x86",
        file_name: "libopenh264-2.7.0-linux32.8.so",
        sha256: "7d095448e75ea49799e48cc11f079091f4c61b127dd71ece27b3496359102ecf",
    },
    CiscoBinary {
        os: "linux",
        arch: "aarch64",
        file_name: "libopenh264-2.7.0-linux-arm64.8.so",
        sha256: "9ac664b0154fd0868491c2a904397b8a05779874c0603b8b1f16ad15de1ffd82",
    },
    CiscoBinary {
        os: "linux",
        arch: "arm",
        file_name: "libopenh264-2.7.0-linux-arm.8.so",
        sha256: "c9702982cad7ae0da05ca1e62834666f56b0290484af463f0887c8c48043e82b",
    },
    CiscoBinary {
        os: "macos",
        arch: "aarch64",
        file_name: "libopenh264-2.7.0-mac-arm64.dylib",
        sha256: "2e1ae3cd10c08328ca03a1f304fd2a1a2a7e5658c6d5a8582101a963f7995ef0",
    },
    CiscoBinary {
        os: "macos",
        arch: "x86_64",
        file_name: "libopenh264-2.7.0-mac-x64.dylib",
        sha256: "31d38bcbe9348e9b44ca38dd08fa1e2af79ffce6521276449ef05e3cd39136f4",
    },
];

/// The binary for `os` and `arch`, when Cisco publishes one.
pub fn binary_for(os: &str, arch: &str) -> Option<&'static CiscoBinary> {
    CISCO_BINARIES
        .iter()
        .find(|binary| binary.os == os && binary.arch == arch)
}

/// The binary for the platform Transitus runs on.
pub fn this_platform() -> Option<&'static CiscoBinary> {
    binary_for(std::env::consts::OS, std::env::consts::ARCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pin_is_a_sha256_of_the_pinned_release_and_unique_per_platform() {
        let version = format!(
            "-{}.{}.{}-",
            OPENH264_VERSION.0, OPENH264_VERSION.1, OPENH264_VERSION.2
        );
        for (index, binary) in CISCO_BINARIES.iter().enumerate() {
            assert_eq!(binary.sha256.len(), 64, "{}", binary.file_name);
            assert!(
                binary
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{}",
                binary.file_name
            );
            assert!(binary.file_name.contains(&version), "{}", binary.file_name);
            assert!(
                CISCO_BINARIES[index + 1..]
                    .iter()
                    .all(|other| (other.os, other.arch) != (binary.os, binary.arch)
                        && other.sha256 != binary.sha256),
                "{}",
                binary.file_name
            );
        }
    }

    #[test]
    fn the_shipped_platforms_have_a_binary_and_a_download_link() {
        let windows = binary_for("windows", "x86_64").expect("Windows x64");
        assert_eq!(windows.file_name, "openh264-2.7.0-win64.dll");
        assert_eq!(
            windows.download_url(),
            "https://ciscobinary.openh264.org/openh264-2.7.0-win64.dll.bz2"
        );
        assert!(binary_for("linux", "x86_64").is_some());
        assert!(binary_for("linux", "aarch64").is_some());
        assert_eq!(binary_for("freebsd", "x86_64"), None);
        assert!(this_platform().is_some(), "every CI platform has one");
    }
}
