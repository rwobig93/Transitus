//! Looking at the destinations of a transfer action before anything is planned: what is already
//! there, on this computer or on the server, and the kind of what is being sent.
//!
//! A look at the server is one `stat` per item, a few at a time; the local looks of one action are one batched
//! call to [`LocalFs`] per kind of look. A look that fails is reported as an error for that item,
//! and the caller treats it as nothing being there (the job itself still refuses to overwrite).

use std::path::PathBuf;
use std::sync::Arc;

use iced::futures::StreamExt;
use iced::futures::stream;
use transitus_ssh::sftp::{EntryKind, RemoteFs};
use transitus_ssh::transfer::DestinationProbe;
use transitus_ssh::transfer::paths::display_safe;

use super::action::{Folder, free_name};
use super::local_fs::{LocalFs, io_message};
use crate::strings;

/// How many server looks of one check are in flight at once. Each can open a channel of its own,
/// and sshd allows 10 sessions per connection by default (`MaxSessions`), shared with the shell
/// and the transfers.
const REMOTE_LOOKS: usize = 4;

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

/// What the looks can reach: this computer's file system, the server's file system, or for a
/// server without SFTP only the probe of its SCP backend.
#[derive(Clone)]
pub struct Lookup {
    local: Arc<dyn LocalFs>,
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
        local: Arc<dyn LocalFs>,
        remote: Option<Arc<dyn RemoteFs>>,
        probe: Option<Arc<dyn DestinationProbe>>,
    ) -> Self {
        Self {
            local,
            remote,
            probe,
        }
    }

    /// Looks at every target, in order.
    pub async fn check(&self, targets: Vec<CheckTarget>) -> Vec<Found> {
        let destinations = targets
            .iter()
            .filter_map(|target| match &target.destination {
                Some(DestinationRef::Local(path)) => Some(path.clone()),
                _ => None,
            })
            .collect();
        let sources = targets
            .iter()
            .filter_map(|target| target.source.clone())
            .collect();
        let remote_paths: Vec<String> = targets
            .iter()
            .filter_map(|target| match &target.destination {
                Some(DestinationRef::Remote(path)) => Some(path.clone()),
                _ => None,
            })
            .collect();
        let mut remote = stream::iter(remote_paths)
            .map(|path| async move { self.remote_kind(&path).await })
            .buffered(REMOTE_LOOKS)
            .collect::<Vec<_>>()
            .await
            .into_iter();
        let mut local = self.local_kinds(destinations).await.into_iter();
        let mut incoming = self.followed_kinds(sources).await.into_iter();
        let mut found = Vec::with_capacity(targets.len());
        for target in targets {
            let existing = match &target.destination {
                Some(DestinationRef::Local(_)) => local.next().unwrap_or(Ok(None)),
                Some(DestinationRef::Remote(_)) => remote.next().unwrap_or(Ok(None)),
                None => Ok(None),
            };
            let incoming = match target.source {
                Some(_) => incoming.next().flatten(),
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
            DestinationRef::Local(path) => self
                .local_kinds(vec![path.clone()])
                .await
                .pop()
                .unwrap_or(Ok(None)),
            DestinationRef::Remote(path) => self.remote_kind(path).await,
        }
    }

    /// What is at each local path, links not followed; one call however many paths.
    async fn local_kinds(&self, paths: Vec<PathBuf>) -> Vec<Result<Option<EntryKind>, String>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let kinds = self.local.kinds(paths).await;
        kinds
            .into_iter()
            .map(|kind| kind.map_err(|err| io_message(&err)))
            .collect()
    }

    /// The kind of each local item about to be sent, links followed as the planner does.
    async fn followed_kinds(&self, paths: Vec<PathBuf>) -> Vec<Option<EntryKind>> {
        if paths.is_empty() {
            return Vec::new();
        }
        self.local.followed_kinds(paths).await
    }

    async fn remote_kind(&self, path: &str) -> Result<Option<EntryKind>, String> {
        match (&self.remote, &self.probe) {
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
        }
    }
}

/// A probe that answers from a table instead of asking a server, and remembers what it was asked.
#[cfg(test)]
#[derive(Default)]
pub struct FakeProbe {
    answers: std::sync::Mutex<std::collections::HashMap<String, Result<Option<EntryKind>, String>>>,
    asked: std::sync::Mutex<Vec<String>>,
    /// How long each answer takes, so looks can overlap.
    latency: std::sync::Mutex<std::time::Duration>,
    in_flight: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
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

    pub fn set_latency(&self, latency: std::time::Duration) {
        *self.latency.lock().unwrap() = latency;
    }

    /// The most answers that were being waited for at the same time.
    pub fn peak_in_flight(&self) -> usize {
        self.peak.load(std::sync::atomic::Ordering::SeqCst)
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
        let latency = *self.latency.lock().unwrap();
        Box::pin(async move {
            use std::sync::atomic::Ordering::SeqCst;
            let now = self.in_flight.fetch_add(1, SeqCst) + 1;
            self.peak.fetch_max(now, SeqCst);
            tokio::time::sleep(latency).await;
            self.in_flight.fetch_sub(1, SeqCst);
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
    use std::io;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use transitus_ssh::BoxFuture;
    use transitus_ssh::sftp::MemoryFs;

    use super::super::browser::Listing;
    use super::super::local_fs::{MemoryLocalFs, OsFs};
    use super::*;

    fn os() -> Arc<dyn LocalFs> {
        Arc::new(OsFs)
    }

    /// A memory file system that counts how many batched calls reach it.
    #[derive(Clone, Default)]
    struct CountingFs {
        inner: MemoryLocalFs,
        kinds: Arc<AtomicUsize>,
        followed: Arc<AtomicUsize>,
    }

    impl LocalFs for CountingFs {
        fn home(&self) -> Option<PathBuf> {
            self.inner.home()
        }

        fn canonicalize<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<PathBuf>> {
            self.inner.canonicalize(path)
        }

        fn list<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<Listing>> {
            self.inner.list(path)
        }

        fn folders<'a>(
            &'a self,
            path: &'a Path,
            limit: usize,
        ) -> BoxFuture<'a, io::Result<Vec<String>>> {
            self.inner.folders(path, limit)
        }

        fn kind<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<Option<EntryKind>>> {
            self.inner.kind(path)
        }

        fn kinds(&self, paths: Vec<PathBuf>) -> BoxFuture<'_, Vec<io::Result<Option<EntryKind>>>> {
            self.kinds.fetch_add(1, Ordering::SeqCst);
            self.inner.kinds(paths)
        }

        fn followed_kinds(&self, paths: Vec<PathBuf>) -> BoxFuture<'_, Vec<Option<EntryKind>>> {
            self.followed.fetch_add(1, Ordering::SeqCst);
            self.inner.followed_kinds(paths)
        }

        fn create_dir<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
            self.inner.create_dir(path)
        }

        fn rename<'a>(&'a self, from: &'a Path, to: &'a Path) -> BoxFuture<'a, io::Result<()>> {
            self.inner.rename(from, to)
        }

        fn remove_file<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
            self.inner.remove_file(path)
        }

        fn remove_dir<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, io::Result<()>> {
            self.inner.remove_dir(path)
        }
    }

    #[tokio::test]
    async fn the_local_looks_of_an_action_are_one_call_of_each_kind() {
        let fs = CountingFs::default();
        let mut targets = Vec::new();
        for i in 0..6 {
            let up = PathBuf::from(format!("/src/f{i}"));
            let dest = PathBuf::from(format!("/dest/f{i}"));
            match i % 3 {
                0 => fs.inner.add_file(&dest),
                1 => fs.inner.add_dir(&dest),
                _ => {}
            }
            match i % 2 {
                0 => fs.inner.add_file(&up),
                _ => fs.inner.add_dir(&up),
            }
            targets.push(target(DestinationRef::Local(dest), Some(up)));
        }
        fs.inner.add_link("/src/f5");
        let remote = MemoryFs::new();
        remote.add_file("/srv/there", b"x");
        targets.push(target(
            DestinationRef::Remote("/srv/there".to_owned()),
            None,
        ));
        let lookup = Lookup::new(Arc::new(fs.clone()), Some(Arc::new(remote)), None);

        let found = lookup.check(targets).await;

        assert_eq!(fs.kinds.load(Ordering::SeqCst), 1, "destinations");
        assert_eq!(fs.followed.load(Ordering::SeqCst), 1, "sources");
        let kind = |kind| Some(kind);
        let expected = [
            (Ok(kind(EntryKind::File)), kind(EntryKind::File)),
            (Ok(kind(EntryKind::Dir)), kind(EntryKind::Dir)),
            (Ok(None), kind(EntryKind::File)),
            (Ok(kind(EntryKind::File)), kind(EntryKind::Dir)),
            (Ok(kind(EntryKind::Dir)), kind(EntryKind::File)),
            (Ok(None), None),
            (Ok(kind(EntryKind::File)), None),
        ];
        let found: Vec<_> = found
            .into_iter()
            .map(|found| (found.existing, found.incoming))
            .collect();
        assert_eq!(found, expected);
    }

    #[tokio::test]
    async fn server_looks_overlap_up_to_the_cap_and_answer_in_target_order() {
        let probe = Arc::new(FakeProbe::default());
        probe.set_latency(std::time::Duration::from_millis(20));
        let mut targets = Vec::new();
        for i in 0..20 {
            let path = format!("/up/{i}");
            match i % 3 {
                0 => probe.set(&path, Ok(Some(EntryKind::File))),
                1 => probe.set(&path, Err(&format!("denied {i}"))),
                _ => {}
            }
            targets.push(target(DestinationRef::Remote(path), None));
        }
        let lookup = Lookup::new(os(), None, Some(probe.clone()));

        let found = lookup.check(targets).await;

        assert_eq!(probe.peak_in_flight(), REMOTE_LOOKS);
        assert_eq!(found.len(), 20);
        for (i, found) in found.iter().enumerate() {
            match i % 3 {
                0 => assert_eq!(found.existing, Ok(Some(EntryKind::File)), "{i}"),
                1 => assert!(
                    found
                        .existing
                        .as_ref()
                        .is_err_and(|e| e.ends_with(&format!("denied {i}"))),
                    "{i}: {:?}",
                    found.existing
                ),
                _ => assert_eq!(found.existing, Ok(None), "{i}"),
            }
        }
    }

    #[tokio::test]
    async fn a_check_with_nothing_local_makes_no_local_call() {
        let fs = CountingFs::default();
        let lookup = Lookup::new(Arc::new(fs.clone()), None, None);

        lookup
            .check(vec![target(DestinationRef::Remote("/x".to_owned()), None)])
            .await;

        assert_eq!(fs.kinds.load(Ordering::SeqCst), 0);
        assert_eq!(fs.followed.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn free_names_on_a_memory_file_system_skip_what_exists_and_what_was_claimed() {
        let fs = MemoryLocalFs::new();
        fs.add_file("/dl/a (2).txt");
        let lookup = Lookup::new(Arc::new(fs), None, None);
        let folder = Folder::Local(PathBuf::from("/dl"));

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

    #[tokio::test]
    async fn without_a_file_system_the_probe_answers_and_its_failure_is_an_error() {
        let probe = Arc::new(FakeProbe::default());
        probe.set("/up/file", Ok(Some(EntryKind::File)));
        probe.set("/up/dir", Ok(Some(EntryKind::Dir)));
        probe.set("/up/denied", Err("Permission denied"));
        let lookup = Lookup::new(os(), None, Some(probe.clone()));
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
        let lookup = Lookup::new(os(), Some(Arc::new(fs)), None);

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
        let lookup = Lookup::new(os(), None, None);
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
        let lookup = Lookup::new(os(), None, None);

        let found = lookup
            .check(vec![target(DestinationRef::Remote("/x".to_owned()), None)])
            .await;

        assert!(found[0].existing.is_err());
    }

    #[tokio::test]
    async fn free_names_skip_what_exists_and_what_earlier_items_took() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a (2).txt"), b"x").unwrap();
        let lookup = Lookup::new(os(), None, None);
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
