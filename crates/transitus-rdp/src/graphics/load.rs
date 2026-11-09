//! Loading Cisco's OpenH264 library: the file is read and hashed first, and it is loaded only
//! when its SHA-256 is the one pinned for this platform; the version the loaded library reports
//! must then be the pinned release too.
//!
//! The file the hash was taken of is the file that loads: on Windows the handle stays open
//! without write or delete sharing until the library is mapped, and on Linux the library is
//! loaded through `/proc/self/fd` of that same handle. Elsewhere a writer of the file could swap
//! it between the check and the load; the file sits in the user's own data folder or in a
//! folder the administrator chose.

// Loading a native library and calling its version export is FFI.
#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use openh264::OpenH264API;
use openh264_sys2::API as _;
use sha2::{Digest, Sha256};

use super::H264Unavailable;
use super::cisco::{CiscoBinary, OPENH264_VERSION};

/// Larger files are refused unread: Cisco's libraries are about 1 MiB.
const MAX_LIBRARY_BYTES: u64 = 16 * 1024 * 1024;

/// Reads `path`, checks it against `binary` and loads it.
pub(super) fn verified(path: &Path, binary: &CiscoBinary) -> Result<OpenH264API, H264Unavailable> {
    let file = open(path)?;
    let sha256 = digest(&file, path)?;
    if sha256 != binary.sha256 {
        return Err(H264Unavailable::Refused {
            path: path.to_path_buf(),
            sha256,
        });
    }
    let target = load_target(&file, path);
    // SAFETY: the bytes just hashed are Cisco's published OpenH264 2.7.0 build for this
    // platform (the pinned SHA-256), whose exports match the `openh264-sys2` bindings (the
    // public headers equal those of 2.6.0 they were generated from). `target` names that same
    // file: on Windows `file` denies writers and deletion until it is dropped below, on Linux
    // it is the open descriptor itself.
    let api = unsafe { OpenH264API::from_blob_path_unchecked(&target) }.map_err(|err| {
        H264Unavailable::Load {
            path: path.to_path_buf(),
            reason: err.to_string(),
        }
    })?;
    drop(file);
    // SAFETY: `WelsGetCodecVersion` takes no arguments and returns the version by value; the
    // library stays loaded while `api` lives.
    let version = unsafe { api.WelsGetCodecVersion() };
    let reported = (version.uMajor, version.uMinor, version.uRevision);
    if reported != OPENH264_VERSION {
        return Err(H264Unavailable::Load {
            path: path.to_path_buf(),
            reason: format!(
                "it reports version {}.{}.{}",
                reported.0, reported.1, reported.2
            ),
        });
    }
    Ok(api)
}

/// Opens `path` for reading; on Windows other handles may only read it while this one is open.
fn open(path: &Path) -> Result<File, H264Unavailable> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
    }
    let file = options.open(path).map_err(|err| match err.kind() {
        ErrorKind::NotFound => H264Unavailable::Missing {
            path: path.to_path_buf(),
        },
        _ => unreadable(path, &err),
    })?;
    let metadata = file.metadata().map_err(|err| unreadable(path, &err))?;
    if !metadata.is_file() {
        return Err(H264Unavailable::Unreadable {
            path: path.to_path_buf(),
            reason: "not a file".to_owned(),
        });
    }
    Ok(file)
}

/// The lowercase hex SHA-256 of `file`, read through to its end.
fn digest(file: &File, path: &Path) -> Result<String, H264Unavailable> {
    let mut hasher = Sha256::new();
    let mut reader = file.take(MAX_LIBRARY_BYTES + 1);
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(unreadable(path, &err)),
        };
        total += read as u64;
        if total > MAX_LIBRARY_BYTES {
            return Err(H264Unavailable::Unreadable {
                path: path.to_path_buf(),
                reason: "larger than any OpenH264 library".to_owned(),
            });
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// What the loader opens: the open descriptor on Linux, `path` elsewhere.
fn load_target(file: &File, path: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let by_descriptor = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        if by_descriptor.exists() {
            return by_descriptor;
        }
    }
    let _ = file;
    path.to_path_buf()
}

fn unreadable(path: &Path, err: &std::io::Error) -> H264Unavailable {
    H264Unavailable::Unreadable {
        path: path.to_path_buf(),
        reason: err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pinned() -> &'static CiscoBinary {
        super::super::cisco::this_platform().expect("a pinned binary")
    }

    /// A file that is not the pinned build is refused by its hash before anything loads it.
    #[test]
    fn a_file_with_another_hash_is_refused_before_loading() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(pinned().file_name);
        std::fs::write(&path, b"not the OpenH264 library").expect("write");

        let Err(err) = verified(&path, pinned()) else {
            panic!("a file that is not the library loaded");
        };

        let H264Unavailable::Refused { sha256, .. } = &err else {
            panic!("refused by hash, got {err:?}");
        };
        let file = File::open(&path).expect("open");
        assert_eq!(sha256, &digest(&file, &path).expect("digest"));
        assert_ne!(sha256, pinned().sha256);
        assert!(err.to_string().contains("not Cisco's OpenH264"), "{err}");
    }

    #[test]
    fn a_missing_file_a_folder_and_an_oversized_file_are_reported_apart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("absent.dll");
        assert!(matches!(
            verified(&missing, pinned()),
            Err(H264Unavailable::Missing { .. })
        ));
        assert!(matches!(
            verified(dir.path(), pinned()),
            Err(H264Unavailable::Unreadable { .. })
        ));

        let large = dir.path().join("large.dll");
        let file = File::create(&large).expect("create");
        file.set_len(MAX_LIBRARY_BYTES + 1).expect("grow");
        drop(file);
        assert!(matches!(
            verified(&large, pinned()),
            Err(H264Unavailable::Unreadable { reason, .. }) if reason.contains("larger")
        ));
    }

    #[test]
    fn the_digest_is_lowercase_hex_sha256() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("abc");
        std::fs::write(&path, b"abc").expect("write");
        let file = File::open(&path).expect("open");
        assert_eq!(
            digest(&file, &path).expect("digest"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
