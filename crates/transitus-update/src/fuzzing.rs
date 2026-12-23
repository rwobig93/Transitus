//! Entry point of the `update_parsers` fuzz target: the parsers of data an update check or an
//! update package takes from the network or from a downloaded archive.
//!
//! Input: one mode byte (modulo [`Mode::COUNT`]) and the bytes the chosen parser reads. Invariants
//! asserted (a failure is a defect in the parser, never in this harness):
//!
//! - `parse_content_range` returns only `first <= last < size`;
//! - `Manifest::parse` accepts only a manifest with a bounded, non-empty asset list whose tag is
//!   its version;
//! - the release JSON parser never panics;
//! - `safe_relative_path` returns only plain components that do not start with a reserved name,
//!   and `None` only for a path with no plain component;
//! - extracting a zip or tar.gz writes only below the destination folder, whatever the paths
//!   inside the archive say.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Component, Path};

use crate::check::{GitHubRelease, Release, parse_content_range};
use crate::install::{extract_tar_gz, extract_zip, safe_relative_path};
use crate::manifest::Manifest;

/// Archives larger than this are not extracted: a few KiB of deflate already expands to
/// megabytes on disk.
const MAX_ARCHIVE_INPUT: usize = 16 * 1024;

/// What one input exercises, chosen by its first byte.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    ContentRange,
    Manifest,
    Release,
    RelativePath,
    Zip,
    TarGz,
}

impl Mode {
    const ALL: [Self; 6] = [
        Self::ContentRange,
        Self::Manifest,
        Self::Release,
        Self::RelativePath,
        Self::Zip,
        Self::TarGz,
    ];
    const COUNT: usize = Self::ALL.len();

    fn of(byte: u8) -> Self {
        Self::ALL[usize::from(byte) % Self::COUNT]
    }
}

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&mode, bytes)) = data.split_first() else {
        return;
    };
    match Mode::of(mode) {
        Mode::ContentRange => content_range(bytes),
        Mode::Manifest => manifest(bytes),
        Mode::Release => release(bytes),
        Mode::RelativePath => relative_path(bytes),
        Mode::Zip => archive(bytes, extract_zip),
        Mode::TarGz => archive(bytes, extract_tar_gz),
    }
}

fn content_range(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    if let Some((first, last, size)) = parse_content_range(&text) {
        assert!(
            first <= last && last < size,
            "{text:?} gave {first}-{last}/{size}"
        );
    }
}

fn manifest(bytes: &[u8]) {
    if let Ok(manifest) = Manifest::parse(bytes) {
        assert!(!manifest.assets.is_empty() && manifest.assets.len() <= 64);
        assert_eq!(manifest.tag, format!("v{}", manifest.version));
    }
}

fn release(bytes: &[u8]) {
    let _ = serde_json::from_slice::<Release>(bytes);
    let _ = serde_json::from_slice::<GitHubRelease>(bytes);
}

fn relative_path(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    match safe_relative_path(Path::new(text.as_ref())) {
        Ok(Some(path)) => {
            let mut parts = path.components();
            let Some(Component::Normal(first)) = parts.next() else {
                panic!("{text:?} gave {path:?}");
            };
            let first = first.to_string_lossy().to_ascii_lowercase();
            assert!(first != "data" && first != ".transitus-update", "{text:?}");
            assert!(
                parts.all(|part| matches!(part, Component::Normal(_))),
                "{text:?}"
            );
        }
        Ok(None) => assert!(
            Path::new(text.as_ref()).components().all(|part| matches!(
                part,
                Component::CurDir | Component::RootDir | Component::Prefix(_)
            )),
            "{text:?} was dropped as the archive root"
        ),
        Err(_) => {}
    }
}

fn archive(bytes: &[u8], extract: fn(&mut File, &Path) -> Result<(), crate::InstallError>) {
    if bytes.len() > MAX_ARCHIVE_INPUT {
        return;
    }
    let Ok(scratch) = tempfile::tempdir() else {
        return;
    };
    let destination = scratch.path().join("out");
    let Ok(mut file) = tempfile::tempfile() else {
        return;
    };
    if file.write_all(bytes).is_err() || file.seek(SeekFrom::Start(0)).is_err() {
        return;
    }
    if std::fs::create_dir(&destination).is_err() {
        return;
    }
    let _ = extract(&mut file, &destination);
    let outside: Vec<_> = std::fs::read_dir(scratch.path())
        .map(|entries| entries.flatten().map(|entry| entry.file_name()).collect())
        .unwrap_or_default();
    assert_eq!(
        outside,
        [std::ffi::OsString::from("out")],
        "the archive wrote outside its folder"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(mode: Mode, bytes: &[u8]) -> Vec<u8> {
        let index = Mode::ALL
            .iter()
            .position(|candidate| *candidate == mode)
            .expect("a listed mode");
        let mut data = vec![u8::try_from(index).expect("a small index")];
        data.extend_from_slice(bytes);
        data
    }

    #[test]
    fn hostile_content_ranges_are_refused_without_a_panic() {
        for range in [
            "bytes 0-0/*",
            "bytes 0-0/0",
            "bytes -1-5/10",
            "bytes 5-3/10",
            "bytes 0-9/10",
            "bytes 9-9/10",
            "bytes 0-18446744073709551615/18446744073709551615",
            "bytes 0-18446744073709551616/18446744073709551617",
            "bytes 1-99999999999999999999999999/5",
            "bytes +1-2/3",
            "bytes 1- 2/3",
            "bytes  /",
            "bytes ",
            "",
            "\u{0}\u{ffff}",
        ] {
            run(&input(Mode::ContentRange, range.as_bytes()));
        }
        assert_eq!(parse_content_range("bytes 0-9/10"), Some((0, 9, 10)));
        assert_eq!(parse_content_range("bytes 0-0/*"), None);
        assert_eq!(parse_content_range("bytes -1-5/10"), None);
        assert_eq!(parse_content_range("bytes 0-0/0"), None);
        assert_eq!(
            parse_content_range("bytes 0-18446744073709551616/18446744073709551617"),
            None
        );
    }

    #[test]
    fn hostile_paths_are_refused_or_kept_inside_the_folder() {
        for path in [
            "../../etc/passwd",
            "..",
            "/absolute",
            "C:\\Windows\\system32",
            "a/../../b",
            "data/settings.toml",
            "DATA/x",
            ".transitus-update/rollback",
            "./",
            "./ok/file",
            "",
            "a//b",
            "\u{0}",
        ] {
            run(&input(Mode::RelativePath, path.as_bytes()));
        }
        assert!(safe_relative_path(Path::new("../x")).is_err());
        assert!(safe_relative_path(Path::new("Data/x")).is_err());
        assert_eq!(safe_relative_path(Path::new("./")).expect("root"), None);
    }

    #[test]
    fn malformed_manifests_releases_and_archives_do_not_panic() {
        for mode in [Mode::Manifest, Mode::Release, Mode::Zip, Mode::TarGz] {
            for bytes in [
                &b""[..],
                b"{",
                b"null",
                b"{\"tag_name\":1}",
                b"{\"schema_version\":1,\"assets\":[]}",
                b"PK\x03\x04",
                b"\x1f\x8b\x08\x00",
                &[0xff; 64],
            ] {
                run(&input(mode, bytes));
            }
        }
    }
}
