//! The typed-path side of the file browser, for a server that offers SCP but neither SFTP nor a
//! POSIX shell to browse it with.
//!
//! SCP cannot list or stat, so the browser has nothing to browse and plans nothing by asking the
//! server. What it knows is a remote path the user typed ([`RemotePath`]) and the local folder
//! and selection; this module turns those into [`TransferRequest`]s:
//!
//! - a download is one request for the typed path into `<local folder>/<sanitized name>`; the
//!   SCP backend learns from the server's first record whether that is a file or a folder;
//! - an upload of a file is one request, and an upload of a folder is one request too (the
//!   backend sends the tree), after a bounded look at the tree ([`TreeScan`]) that refuses one
//!   that is too big or too deep and reports the links it leaves out.
//!
//! The typed path reaches the server inside a shell command line; the SCP backend quotes it for
//! the server's shell, or refuses it when that shell is not POSIX
//! (`scp::wire::RemoteShell::quote`). Here it is only checked to be one plain line of text of
//! sane length, and the name a download is saved under goes through the same sanitizer as every
//! name from a server, so it can never leave the chosen local folder (the backend checks the
//! whole local target again before it writes).

use std::path::{Path, PathBuf};

use transitus_ssh::scp::ShellFsUnavailable;
use transitus_ssh::scp::wire::validate_name;
use transitus_ssh::sftp::PlanSkip;
use transitus_ssh::transfer::paths::{
    display_safe, remote_file_name, remote_join, sanitize_component,
};
use transitus_ssh::transfer::{TransferOptions, TransferProtocol, TransferRequest};

use super::action::{ActionItem, PlanItem};
use super::message::Planned;
use crate::session::status_bar::clean_remote_text;
use crate::strings;

pub use transitus_ssh::scp::wire::MAX_REMOTE_PATH_BYTES;
/// Most files and folders in a folder that is uploaded.
pub const MAX_TREE_ENTRIES: usize = 10_000;
/// Deepest folder nesting in a folder that is uploaded.
pub const MAX_TREE_DEPTH: usize = 32;
/// Longest server text in the reason a server is not browsed over its shell, in characters.
const MAX_REASON_CHARS: usize = 200;

/// Why a server without SFTP is not browsed over its shell, in words for the typed notice.
pub fn shell_unavailable_reason(err: &ShellFsUnavailable) -> String {
    match err {
        ShellFsUnavailable::NotPosix => strings::SCP_BROWSE_NOT_POSIX.to_owned(),
        ShellFsUnavailable::NoLs => strings::SCP_BROWSE_NO_LS.to_owned(),
        ShellFsUnavailable::CheckFailed(detail) | ShellFsUnavailable::LsUnusable(detail) => {
            strings::scp_browse_failed(&clean_remote_text(detail, MAX_REASON_CHARS))
        }
    }
}

/// Why a typed remote path is not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathProblem {
    Empty,
    TooLong,
    /// A control character: newline, NUL, escape.
    Control,
}

/// A remote path the user typed, checked to be one line of text of at most
/// [`MAX_REMOTE_PATH_BYTES`] bytes. Spaces around it are dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemotePath(String);

impl RemotePath {
    pub fn parse(text: &str) -> Result<Self, PathProblem> {
        let path = text.trim_matches(' ');
        if path.is_empty() {
            Err(PathProblem::Empty)
        } else if path.len() > MAX_REMOTE_PATH_BYTES {
            Err(PathProblem::TooLong)
        } else if path.chars().any(char::is_control) {
            Err(PathProblem::Control)
        } else {
            Ok(Self(path.to_owned()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The item that downloads this path into `local_dir`, named by its last component made
    /// safe for this computer. A path without a usable name (the root, `..`, a drive letter) is
    /// refused with the reason. What the server holds there is not known.
    pub fn download_item(&self, local_dir: &Path) -> Result<ActionItem, String> {
        if local_dir.as_os_str().is_empty() {
            return Err(strings::SFTP_TYPED_NO_LOCAL_FOLDER.to_owned());
        }
        let name =
            remote_file_name(&self.0).ok_or_else(|| strings::SFTP_TYPED_NO_NAME.to_owned())?;
        sanitize_component(name).map_err(|err| err.to_string())?;
        Ok(ActionItem::download(name.to_owned(), self.0.clone(), None))
    }

    /// The request that downloads this path into `local_dir`, saved under `target_name` when the
    /// user renamed it and otherwise under its last component made safe for this computer.
    pub fn download(
        &self,
        local_dir: &Path,
        target_name: Option<&str>,
        options: TransferOptions,
    ) -> Result<TransferRequest, String> {
        let name = match target_name {
            Some(name) => name.to_owned(),
            None => {
                let name = remote_file_name(&self.0)
                    .ok_or_else(|| strings::SFTP_TYPED_NO_NAME.to_owned())?;
                sanitize_component(name).map_err(|err| err.to_string())?
            }
        };
        if local_dir.as_os_str().is_empty() {
            return Err(strings::SFTP_TYPED_NO_LOCAL_FOLDER.to_owned());
        }
        Ok(
            TransferRequest::download(TransferProtocol::Scp, self.0.as_str(), local_dir.join(name))
                .with_options(options),
        )
    }

    /// The requests that upload `items` into this folder, each under its own name or the one the
    /// user renamed it to, and what was left out.
    pub async fn upload(&self, items: Vec<PlanItem<PathBuf>>) -> Planned {
        let mut planned = Planned::default();
        for entry in items {
            let options = entry.options();
            let item = entry.source;
            let shown = display_safe(
                &item
                    .file_name()
                    .unwrap_or(item.as_os_str())
                    .to_string_lossy(),
            );
            let inspect = {
                let (item, renamed) = (item.clone(), entry.target_name.clone());
                tokio::task::spawn_blocking(move || {
                    LocalItem::inspect(&item).and_then(|found| {
                        if let Some(name) = &renamed {
                            validate_name(name).map_err(|err| err.to_string())?;
                        }
                        Ok(found)
                    })
                })
                .await
            };
            match inspect {
                Ok(Ok(found)) => {
                    let name = entry.target_name.as_deref().unwrap_or(&found.name);
                    let remote = remote_join(&self.0, name);
                    planned.requests.push(
                        TransferRequest::upload(TransferProtocol::Scp, item, remote)
                            .with_total(found.bytes)
                            .with_options(options),
                    );
                    planned.skipped.extend(found.left_out);
                }
                Ok(Err(reason)) => planned.skipped.push(PlanSkip {
                    name: shown,
                    reason,
                }),
                Err(err) => planned.skipped.push(PlanSkip {
                    name: shown,
                    reason: err.to_string(),
                }),
            }
        }
        planned
    }
}

/// A local file or folder that can be sent, as the bounded look at it found.
#[derive(Debug, PartialEq, Eq)]
struct LocalItem {
    /// What it is called on the server.
    name: String,
    /// Bytes of all files in it.
    bytes: u64,
    /// Links and special files inside a folder that are not sent.
    left_out: Vec<PlanSkip>,
}

impl LocalItem {
    /// Looks at `path` without following links. Blocking.
    fn inspect(path: &Path) -> Result<Self, String> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| strings::SFTP_TYPED_NOT_TEXT.to_owned())?;
        validate_name(name).map_err(|err| err.to_string())?;
        let meta = std::fs::symlink_metadata(path).map_err(|err| display_safe(&err.to_string()))?;
        let kind = meta.file_type();
        if kind.is_symlink() {
            return Err(strings::SFTP_TYPED_LINK.to_owned());
        }
        let mut item = Self {
            name: name.to_owned(),
            bytes: 0,
            left_out: Vec::new(),
        };
        if kind.is_file() {
            item.bytes = meta.len();
        } else if kind.is_dir() {
            TreeScan::run(path, &mut item)?;
        } else {
            return Err(strings::SFTP_TYPED_NOT_REGULAR.to_owned());
        }
        Ok(item)
    }
}

/// The bounded walk of a folder that is about to be uploaded.
struct TreeScan;

impl TreeScan {
    /// Adds the size of every file below `root` to `item` and records what is left out. Fails
    /// when the folder holds more than [`MAX_TREE_ENTRIES`] entries or is nested deeper than
    /// [`MAX_TREE_DEPTH`], and on a name the SCP backend would refuse (it checks every name
    /// before it sends anything, so the whole folder would fail there).
    fn run(root: &Path, item: &mut LocalItem) -> Result<(), String> {
        let mut stack = vec![(root.to_owned(), 1_usize)];
        let mut entries = 0_usize;
        while let Some((dir, depth)) = stack.pop() {
            let read = std::fs::read_dir(&dir).map_err(|err| display_safe(&err.to_string()))?;
            for child in read {
                let child = child.map_err(|err| display_safe(&err.to_string()))?;
                entries += 1;
                if entries > MAX_TREE_ENTRIES {
                    return Err(strings::sftp_typed_too_many(MAX_TREE_ENTRIES));
                }
                let raw = child.file_name();
                let Some(name) = raw.to_str() else {
                    return Err(strings::sftp_typed_bad_name(
                        &display_safe(&raw.to_string_lossy()),
                        strings::SFTP_TYPED_NOT_TEXT,
                    ));
                };
                validate_name(name).map_err(|err| {
                    strings::sftp_typed_bad_name(&display_safe(name), &err.to_string())
                })?;
                let meta = std::fs::symlink_metadata(child.path())
                    .map_err(|err| display_safe(&err.to_string()))?;
                let kind = meta.file_type();
                if kind.is_symlink() {
                    item.left_out.push(PlanSkip {
                        name: display_safe(name),
                        reason: strings::SFTP_TYPED_LINK.to_owned(),
                    });
                } else if kind.is_dir() {
                    if depth >= MAX_TREE_DEPTH {
                        return Err(strings::sftp_typed_too_deep(MAX_TREE_DEPTH));
                    }
                    stack.push((child.path(), depth + 1));
                } else if kind.is_file() {
                    item.bytes = item.bytes.saturating_add(meta.len());
                } else {
                    item.left_out.push(PlanSkip {
                        name: display_safe(name),
                        reason: strings::SFTP_TYPED_NOT_REGULAR.to_owned(),
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use transitus_ssh::transfer::ConflictPolicy;

    use super::super::action::ItemSource;
    use super::*;

    fn path(text: &str) -> RemotePath {
        RemotePath::parse(text).expect("a usable path")
    }

    #[test]
    fn a_path_must_be_one_line_of_bounded_length() {
        for (text, problem) in [
            ("", PathProblem::Empty),
            ("   ", PathProblem::Empty),
            ("a\nb", PathProblem::Control),
            ("a\r", PathProblem::Control),
            ("a\0b", PathProblem::Control),
            ("a\u{1b}[2Jb", PathProblem::Control),
            ("a\tb", PathProblem::Control),
            ("\n/etc", PathProblem::Control),
            (&"a".repeat(MAX_REMOTE_PATH_BYTES + 1), PathProblem::TooLong),
        ] {
            assert_eq!(RemotePath::parse(text), Err(problem), "{text:?}");
        }
        assert!(RemotePath::parse(&"a".repeat(MAX_REMOTE_PATH_BYTES)).is_ok());
        assert_eq!(path("  /srv/data  ").as_str(), "/srv/data");
    }

    #[test]
    fn hostile_but_printable_paths_are_kept_whole_for_the_backend_to_quote() {
        for text in [
            "a b",
            "x; rm -rf /",
            "$(reboot)",
            "`id`",
            "it's",
            "a\"b",
            "-rf",
            "a && b | c > d",
            "~/x",
            "flash:/image.bin",
        ] {
            assert_eq!(path(text).as_str(), text);
        }
    }

    #[test]
    fn a_download_is_saved_under_the_sanitized_last_component() {
        let local = Path::new("downloads");
        let request = path("/srv/dir/report.txt")
            .download(local, None, TransferOptions::default())
            .unwrap();
        assert_eq!(request.protocol, TransferProtocol::Scp);
        assert_eq!(request.remote_path, "/srv/dir/report.txt");
        assert_eq!(request.local_path, local.join("report.txt"));

        let folder = path("/srv/dir/")
            .download(local, None, TransferOptions::default())
            .unwrap();
        assert_eq!(folder.local_path, local.join("dir"));
        assert_eq!(folder.remote_path, "/srv/dir/");

        let odd = path("/srv/ab:c*d")
            .download(local, None, TransferOptions::default())
            .unwrap();
        assert_eq!(odd.local_path, local.join("ab_c_d"));
    }

    #[test]
    fn a_renamed_download_is_saved_under_the_new_name_and_the_item_carries_the_old_one() {
        let local = Path::new("downloads");
        let remote = path("/srv/dir/report.txt");

        let renamed = remote
            .download(local, Some("report (2).txt"), TransferOptions::default())
            .unwrap();
        let item = remote.download_item(local).unwrap();

        assert_eq!(renamed.local_path, local.join("report (2).txt"));
        assert_eq!(renamed.remote_path, "/srv/dir/report.txt");
        assert_eq!(item.name, "report.txt");
        assert_eq!(item.dest_name.as_deref(), Some("report.txt"));
        assert_eq!(
            item.source,
            ItemSource::Remote("/srv/dir/report.txt".to_owned())
        );
        assert_eq!(item.incoming, None, "the server's kind is not known");
        for refused in ["/", "..", "/srv/nul"] {
            assert!(path(refused).download_item(local).is_err(), "{refused}");
        }
        assert!(remote.download_item(Path::new("")).is_err());
    }

    #[test]
    fn a_download_name_can_never_leave_the_local_folder() {
        let local = Path::new("downloads");
        for text in [
            "/",
            "..",
            "/srv/..",
            "/srv/../..",
            ".",
            "/srv/.",
            "C:",
            "/srv/C:evil",
            "..\\..\\evil",
            "/srv/..\\evil",
            "/srv/a\\b",
            "/srv/nul",
            "/srv/COM1.txt",
            "/srv/... ",
            "///",
        ] {
            let outcome = path(text).download(local, None, TransferOptions::default());
            assert!(outcome.is_err(), "{text:?} gave {outcome:?}");
        }
        assert!(
            path("/srv/f")
                .download(Path::new(""), None, TransferOptions::default())
                .is_err(),
            "no local folder"
        );
    }

    fn tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("t/inner")).unwrap();
        std::fs::write(dir.path().join("t/a.txt"), b"12345").unwrap();
        std::fs::write(dir.path().join("t/inner/b.txt"), b"678").unwrap();
        dir
    }

    /// Items that keep their own names and never overwrite.
    fn plain(items: Vec<PathBuf>) -> Vec<PlanItem<PathBuf>> {
        items
            .into_iter()
            .map(|source| PlanItem {
                source,
                target_name: None,
                overwrite: false,
            })
            .collect()
    }

    #[tokio::test]
    async fn a_renamed_or_replaced_upload_keeps_its_source_and_carries_the_answer() {
        let dir = tree();
        let renamed = PlanItem {
            source: dir.path().join("t/a.txt"),
            target_name: Some("a (2).txt".to_owned()),
            overwrite: false,
        };
        let replaced = PlanItem {
            source: dir.path().join("t"),
            target_name: None,
            overwrite: true,
        };

        let planned = path("/up").upload(vec![renamed, replaced]).await;

        let [file, folder] = planned.requests.as_slice() else {
            panic!("two requests: {:?} {:?}", planned.requests, planned.skipped);
        };
        assert_eq!(file.remote_path, "/up/a (2).txt");
        assert_eq!(file.local_path, dir.path().join("t/a.txt"));
        assert_eq!(file.options.conflict, ConflictPolicy::Fail);
        assert_eq!(folder.remote_path, "/up/t");
        assert_eq!(folder.options.conflict, ConflictPolicy::Overwrite);
    }

    #[tokio::test]
    async fn a_rename_the_backend_would_refuse_is_left_out() {
        let dir = tree();
        let item = PlanItem {
            source: dir.path().join("t/a.txt"),
            target_name: Some("bad\nname".to_owned()),
            overwrite: false,
        };

        let planned = path("/up").upload(vec![item]).await;

        assert!(planned.requests.is_empty());
        assert_eq!(planned.skipped.len(), 1);
    }

    #[tokio::test]
    async fn a_file_and_a_folder_each_become_one_upload_request() {
        let dir = tree();
        let target = path("/up load");

        let planned = target
            .upload(plain(vec![
                dir.path().join("t/a.txt"),
                dir.path().join("t"),
            ]))
            .await;

        assert!(planned.skipped.is_empty(), "{:?}", planned.skipped);
        let [file, folder] = planned.requests.as_slice() else {
            panic!("two requests: {:?}", planned.requests);
        };
        assert_eq!(file.remote_path, "/up load/a.txt");
        assert_eq!(file.bytes_total, Some(5));
        assert_eq!(folder.remote_path, "/up load/t");
        assert_eq!(folder.bytes_total, Some(8));
        assert_eq!(folder.local_path, dir.path().join("t"));
        assert!(
            planned
                .requests
                .iter()
                .all(|r| r.protocol == TransferProtocol::Scp)
        );
    }

    #[tokio::test]
    async fn a_folder_of_exactly_the_entry_limit_is_sent_and_one_more_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let wide = dir.path().join("wide");
        // Folders count as entries too: one folder plus its files make up the limit.
        std::fs::create_dir_all(wide.join("sub")).unwrap();
        for n in 1..MAX_TREE_ENTRIES {
            let parent = if n % 2 == 0 {
                wide.join("sub")
            } else {
                wide.clone()
            };
            std::fs::write(parent.join(format!("f{n}")), b"x").unwrap();
        }

        let planned = path("/up").upload(plain(vec![wide.clone()])).await;
        let [request] = planned.requests.as_slice() else {
            panic!("sent whole: {:?}", planned.skipped);
        };
        assert_eq!(request.bytes_total, Some(MAX_TREE_ENTRIES as u64 - 1));

        std::fs::write(wide.join("one-more"), b"").unwrap();
        let planned = path("/up").upload(plain(vec![wide])).await;
        assert!(planned.requests.is_empty(), "{:?}", planned.requests);
        assert!(planned.skipped[0].reason.contains("10000"));
    }

    #[tokio::test]
    async fn a_folder_that_is_too_deep_is_refused_whole() {
        let dir = tempfile::tempdir().unwrap();
        let mut deep = dir.path().join("deep");
        for _ in 0..=MAX_TREE_DEPTH {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();

        let planned = path("/up")
            .upload(plain(vec![dir.path().join("deep")]))
            .await;

        assert!(planned.requests.is_empty(), "{:?}", planned.requests);
        let [deep] = planned.skipped.as_slice() else {
            panic!("left out: {:?}", planned.skipped);
        };
        assert!(deep.reason.contains("32"), "{}", deep.reason);
    }

    #[tokio::test]
    async fn a_folder_at_the_depth_limit_is_still_sent() {
        let dir = tempfile::tempdir().unwrap();
        let mut deep = dir.path().join("deep");
        for _ in 1..MAX_TREE_DEPTH {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();

        let planned = path("/up")
            .upload(plain(vec![dir.path().join("deep")]))
            .await;

        assert_eq!(planned.requests.len(), 1, "{:?}", planned.skipped);
    }

    #[tokio::test]
    async fn names_the_backend_would_refuse_are_left_out_before_anything_is_queued() {
        let dir = tempfile::tempdir().unwrap();
        let named = dir.path().join("t");
        std::fs::create_dir(&named).unwrap();
        // A bidirectional override is a legal file name on every platform and not a wire name.
        std::fs::write(named.join("a\u{202e}b"), b"").unwrap();

        let planned = path("/up").upload(plain(vec![named])).await;

        assert!(planned.requests.is_empty());
        assert_eq!(planned.skipped.len(), 1);
        assert!(
            planned.skipped[0].reason.contains("control character"),
            "{}",
            planned.skipped[0].reason
        );
    }

    #[tokio::test]
    async fn a_missing_item_is_reported_not_queued() {
        let dir = tempfile::tempdir().unwrap();

        let planned = path("/up")
            .upload(plain(vec![dir.path().join("gone.txt")]))
            .await;

        assert!(planned.requests.is_empty());
        assert_eq!(planned.skipped.len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn links_are_never_followed_and_are_reported() {
        let dir = tree();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("t/escape")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), dir.path().join("t/s")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("top")).unwrap();

        let planned = path("/up")
            .upload(plain(vec![dir.path().join("t"), dir.path().join("top")]))
            .await;

        let [request] = planned.requests.as_slice() else {
            panic!("only the real folder: {:?}", planned.requests);
        };
        assert_eq!(request.bytes_total, Some(8), "nothing outside was counted");
        let mut left_out: Vec<_> = planned.skipped.iter().map(|s| s.name.clone()).collect();
        left_out.sort();
        assert_eq!(left_out, ["escape", "s", "top"]);
    }
}
