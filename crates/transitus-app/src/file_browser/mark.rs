//! The Mark of the Web on files that came from a server.
//!
//! Windows treats a file with a `Zone.Identifier` stream of zone 3 as an internet download:
//! SmartScreen checks it, Office opens documents in Protected View and macros stay blocked. A
//! browser writes the stream itself; a file Transitus downloads over SFTP, SCP or FTP would
//! otherwise carry no mark. The stream exists only on NTFS, so a volume without it leaves the
//! file unmarked. Nothing here has an effect off Windows.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether files downloaded into a folder of the user's choice are marked; the cached copies
/// that open or view a server file are always marked.
static MARK_USER_DOWNLOADS: AtomicBool = AtomicBool::new(true);

/// Writes the Mark of the Web.
pub struct MarkOfTheWeb;

impl MarkOfTheWeb {
    /// The stream content: the zone only, so no host name or address of the server is recorded.
    #[cfg(windows)]
    const CONTENT: &'static str = "[ZoneTransfer]\r\nZoneId=3\r\n";

    /// Applies the user's "mark downloads" choice (on settings load and change).
    pub fn set_user_downloads(on: bool) {
        MARK_USER_DOWNLOADS.store(on, Ordering::Relaxed);
    }

    /// Whether files downloaded into a folder of the user's choice are marked.
    pub fn user_downloads() -> bool {
        MARK_USER_DOWNLOADS.load(Ordering::Relaxed)
    }

    /// Marks `file`. A file that is already read-only refuses the stream, so mark before
    /// protecting it.
    pub fn mark(file: &Path) -> io::Result<()> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;

            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

            // Writing a stream to a missing file creates that file, empty. Held open without
            // delete sharing, the file cannot be removed or renamed until its stream is written.
            let _held = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .open(file)?;
            let mut stream = file.as_os_str().to_owned();
            stream.push(":Zone.Identifier");
            std::fs::write(stream, Self::CONTENT)
        }
        #[cfg(not(windows))]
        {
            let _ = file;
            Ok(())
        }
    }

    /// Marks each of `paths`, or every file below it when it is a folder, on a blocking thread so
    /// a large folder does not hold up the window. A link is never followed and a failure leaves
    /// that file unmarked.
    pub async fn mark_all(paths: Vec<PathBuf>) {
        if cfg!(windows) && !paths.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                paths.iter().for_each(|path| Self::mark_tree(path))
            })
            .await;
        }
    }

    fn mark_tree(path: &Path) {
        let mut pending = vec![path.to_owned()];
        while let Some(next) = pending.pop() {
            let Ok(kind) = std::fs::symlink_metadata(&next).map(|meta| meta.file_type()) else {
                continue;
            };
            if kind.is_file() {
                let _ = Self::mark(&next);
            } else if kind.is_dir()
                && let Ok(entries) = std::fs::read_dir(&next)
            {
                pending.extend(entries.flatten().map(|entry| entry.path()));
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn stream(file: &Path) -> io::Result<String> {
        let mut name = file.as_os_str().to_owned();
        name.push(":Zone.Identifier");
        std::fs::read_to_string(name)
    }

    #[test]
    fn a_marked_file_carries_zone_3_and_no_host() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("report.docm");
        std::fs::write(&file, b"data").expect("file");

        MarkOfTheWeb::mark(&file).expect("NTFS temp folder takes the stream");

        let text = stream(&file).expect("stream");
        assert!(text.contains("ZoneId=3"), "{text:?}");
        assert!(!text.contains("HostUrl"), "{text:?}");
        assert_eq!(std::fs::read(&file).expect("data"), b"data");
    }

    #[test]
    fn a_folder_marks_every_file_below_it() {
        let dir = tempfile::tempdir().expect("dir");
        let nested = dir.path().join("a").join("b");
        std::fs::create_dir_all(&nested).expect("folders");
        let top = dir.path().join("top.txt");
        let deep = nested.join("deep.txt");
        std::fs::write(&top, b"1").expect("file");
        std::fs::write(&deep, b"2").expect("file");

        MarkOfTheWeb::mark_tree(dir.path());

        assert!(stream(&top).expect("top").contains("ZoneId=3"));
        assert!(stream(&deep).expect("deep").contains("ZoneId=3"));
    }

    #[test]
    fn a_failure_to_write_the_stream_is_reported_and_marking_a_tree_ignores_it() {
        let dir = tempfile::tempdir().expect("dir");
        let missing = dir.path().join("missing.txt");

        assert!(MarkOfTheWeb::mark(&missing).is_err());
        MarkOfTheWeb::mark_tree(&missing);
        assert!(!missing.exists(), "a missing file is not created");
    }
}
