//! Looking at the destinations of a transfer action before anything is planned: what is already
//! there, on this computer or on the server, and the kind of what is being sent.
//!
//! Every look is a single `stat`; a look that fails is reported as an error for that item, and
//! the caller treats it as nothing being there (the job itself still refuses to overwrite).

use std::path::PathBuf;
use std::sync::Arc;

use transitus_ssh::sftp::{EntryKind, RemoteFs};
use transitus_ssh::transfer::DestinationProbe;
use transitus_ssh::transfer::paths::display_safe;

use super::action::{Folder, free_name};
use super::browser::local_kind;
use crate::strings;

/// A path a transfer would write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DestinationRef {
    Local(PathBuf),
    Remote(String),
}

/// One item to look at: where it lands (`None` for a name that cannot be used there) and, for an
/// upload, the local item itself, whose kind is learned too.
#[derive(Clone, Debug)]
pub struct CheckTarget {
    pub destination: Option<DestinationRef>,
    pub source: Option<PathBuf>,
}

/// What the look found for one item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// What is at the destination: `Ok(None)` for nothing.
    pub existing: Result<Option<EntryKind>, String>,
    /// What is being sent, when the look had to learn it.
    pub incoming: Option<EntryKind>,
}

/// What the looks can reach: the server's file system, or for a server without SFTP only the
/// probe of its SCP backend.
#[derive(Clone)]
pub struct Lookup {
    remote: Option<Arc<dyn RemoteFs>>,
    probe: Option<Arc<dyn DestinationProbe>>,
}

impl std::fmt::Debug for Lookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lookup")
            .field("remote", &self.remote.is_some())
            .field("probe", &self.probe.is_some())
            .finish()
    }
}

impl Lookup {
    pub fn new(
        remote: Option<Arc<dyn RemoteFs>>,
        probe: Option<Arc<dyn DestinationProbe>>,
    ) -> Self {
        Self { remote, probe }
    }

    /// Looks at every target, in order.
    pub async fn check(&self, targets: Vec<CheckTarget>) -> Vec<Found> {
        let mut found = Vec::with_capacity(targets.len());
        for target in targets {
            let existing = match &target.destination {
                Some(destination) => self.kind(destination).await,
                None => Ok(None),
            };
            let incoming = match target.source {
                Some(source) => local_item_kind(source).await,
                None => None,
            };
            found.push(Found { existing, incoming });
        }
        found
    }

    /// For each `(item, name)` of `wanted`, the next free `name (n)` in `folder` that none of the
    /// `claimed` names (nor an earlier item of `wanted`) takes; `None` when all numbers are used.
    pub async fn free_names(
        &self,
        folder: &Folder,
        wanted: Vec<(usize, String)>,
        mut claimed: Vec<String>,
    ) -> Vec<(usize, Option<String>)> {
        let mut names = Vec::with_capacity(wanted.len());
        for (index, name) in wanted {
            let found = free_name(&name, &claimed, |candidate| async move {
                // A look that fails counts as taken, so a rename never lands on what it did not see.
                !matches!(self.kind(&folder.child(&candidate)).await, Ok(None))
            })
            .await;
            claimed.extend(found.clone());
            names.push((index, found));
        }
        names
    }

    async fn kind(&self, destination: &DestinationRef) -> Result<Option<EntryKind>, String> {
        match destination {
            DestinationRef::Local(path) => local_destination_kind(path.clone()).await,
            DestinationRef::Remote(path) => match (&self.remote, &self.probe) {
                (Some(remote), _) => remote
                    .stat(path)
                    .await
                    .map(|entry| entry.map(|entry| entry.kind))
                    .map_err(|err| display_safe(&err.to_string())),
                (None, Some(probe)) => probe
                    .probe_destination(path)
                    .await
                    .map_err(|err| display_safe(&err.to_string())),
                (None, None) => Err(strings::SFTP_TYPED_DISABLED.to_owned()),
            },
        }
    }
}

/// What is at a local path, links not followed.
async fn local_destination_kind(path: PathBuf) -> Result<Option<EntryKind>, String> {
    let look = move || match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(local_kind(meta.file_type()))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(display_safe(&err.to_string())),
    };
    tokio::task::spawn_blocking(look)
        .await
        .unwrap_or_else(|err| Err(err.to_string()))
}

/// The kind of a local item about to be sent, links followed as the planner does. `None` when it
/// cannot be told.
async fn local_item_kind(path: PathBuf) -> Option<EntryKind> {
    tokio::task::spawn_blocking(move || std::fs::metadata(path).ok())
        .await
        .ok()
        .flatten()
        .map(|meta| local_kind(meta.file_type()))
}

/// A probe that answers from a table instead of asking a server, and remembers what it was asked.
#[cfg(test)]
#[derive(Default)]
pub struct FakeProbe {
    answers: std::sync::Mutex<std::collections::HashMap<String, Result<Option<EntryKind>, String>>>,
    asked: std::sync::Mutex<Vec<String>>,
}

#[cfg(test)]
impl FakeProbe {
    /// What the probe answers for `path`; anything not set is absent.
    pub fn set(&self, path: &str, answer: Result<Option<EntryKind>, &str>) {
        self.answers
            .lock()
            .unwrap()
            .insert(path.to_owned(), answer.map_err(str::to_owned));
    }

    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[cfg(test)]
impl DestinationProbe for FakeProbe {
    fn probe_destination<'a>(
        &'a self,
        remote_path: &'a str,
    ) -> transitus_ssh::BoxFuture<
        'a,
        Result<Option<EntryKind>, transitus_ssh::transfer::TransferError>,
    > {
        self.asked.lock().unwrap().push(remote_path.to_owned());
        let answer = self.answers.lock().unwrap().get(remote_path).cloned();
        Box::pin(async move {
            match answer {
                None => Ok(None),
                Some(Ok(kind)) => Ok(kind),
                Some(Err(reason)) => Err(transitus_ssh::transfer::TransferError::Remote(reason)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use transitus_ssh::sftp::MemoryFs;

    use super::*;

    #[tokio::test]
    async fn without_a_file_system_the_probe_answers_and_its_failure_is_an_error() {
        let probe = Arc::new(FakeProbe::default());
        probe.set("/up/file", Ok(Some(EntryKind::File)));
        probe.set("/up/dir", Ok(Some(EntryKind::Dir)));
        probe.set("/up/denied", Err("Permission denied"));
        let lookup = Lookup::new(None, Some(probe.clone()));
        let at = |path: &str| target(DestinationRef::Remote(path.to_owned()), None);

        let found = lookup
            .check(vec![
                at("/up/file"),
                at("/up/dir"),
                at("/up/denied"),
                at("/up/free"),
            ])
            .await;

        assert_eq!(found[0].existing, Ok(Some(EntryKind::File)));
        assert_eq!(found[1].existing, Ok(Some(EntryKind::Dir)));
        assert!(
            found[2]
                .existing
                .as_ref()
                .is_err_and(|reason| reason.contains("Permission denied")),
            "{:?}",
            found[2]
        );
        assert_eq!(found[3].existing, Ok(None));
        assert_eq!(
            probe.asked(),
            ["/up/file", "/up/dir", "/up/denied", "/up/free"],
            "one look per item"
        );
    }

    fn target(destination: DestinationRef, source: Option<PathBuf>) -> CheckTarget {
        CheckTarget {
            destination: Some(destination),
            source,
        }
    }

    #[tokio::test]
    async fn the_look_reports_what_is_at_each_local_and_remote_destination() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"f").unwrap();
        std::fs::create_dir(dir.path().join("folder")).unwrap();
        let fs = MemoryFs::new();
        fs.add_file("/srv/there", b"x");
        fs.add_dir("/srv/dir");
        let lookup = Lookup::new(Some(Arc::new(fs)), None);

        let found = lookup
            .check(vec![
                target(DestinationRef::Local(dir.path().join("file")), None),
                target(DestinationRef::Local(dir.path().join("folder")), None),
                target(DestinationRef::Local(dir.path().join("missing")), None),
                target(DestinationRef::Remote("/srv/there".to_owned()), None),
                target(DestinationRef::Remote("/srv/dir".to_owned()), None),
                target(DestinationRef::Remote("/srv/gone".to_owned()), None),
                CheckTarget {
                    destination: None,
                    source: None,
                },
            ])
            .await;

        let existing: Vec<_> = found.into_iter().map(|found| found.existing).collect();
        assert_eq!(
            existing,
            [
                Ok(Some(EntryKind::File)),
                Ok(Some(EntryKind::Dir)),
                Ok(None),
                Ok(Some(EntryKind::File)),
                Ok(Some(EntryKind::Dir)),
                Ok(None),
                Ok(None),
            ]
        );
    }

    #[tokio::test]
    async fn the_look_learns_the_kind_of_a_local_item_to_upload() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"f").unwrap();
        std::fs::create_dir(dir.path().join("folder")).unwrap();
        let lookup = Lookup::new(None, None);
        let at = |name: &str| {
            target(
                DestinationRef::Local(dir.path().join("none")),
                Some(dir.path().join(name)),
            )
        };

        let found = lookup
            .check(vec![at("file"), at("folder"), at("gone")])
            .await;

        let incoming: Vec<_> = found.into_iter().map(|found| found.incoming).collect();
        assert_eq!(
            incoming,
            [Some(EntryKind::File), Some(EntryKind::Dir), None]
        );
    }

    #[tokio::test]
    async fn a_remote_destination_with_no_server_file_system_is_an_error_not_a_conflict() {
        let lookup = Lookup::new(None, None);

        let found = lookup
            .check(vec![target(DestinationRef::Remote("/x".to_owned()), None)])
            .await;

        assert!(found[0].existing.is_err());
    }

    #[tokio::test]
    async fn free_names_skip_what_exists_and_what_earlier_items_took() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a (2).txt"), b"x").unwrap();
        let lookup = Lookup::new(None, None);
        let folder = Folder::Local(dir.path().to_owned());

        let names = lookup
            .free_names(
                &folder,
                vec![(0, "a.txt".to_owned()), (3, "a.txt".to_owned())],
                vec!["a (4).txt".to_owned()],
            )
            .await;

        assert_eq!(
            names,
            [
                (0, Some("a (3).txt".to_owned())),
                (3, Some("a (5).txt".to_owned()))
            ]
        );
    }
}
