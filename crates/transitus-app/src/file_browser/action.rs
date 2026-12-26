//! One transfer action: what a single user gesture (a menu choice, a key, a drag release, a
//! drop from the file manager) sends, as N items going to one destination folder, in either
//! direction.
//!
//! The action holds no secrets and does no I/O. The browser looks at every item's destination
//! before anything is planned ([`TransferAction::targets`], [`TransferAction::record_found`]);
//! the ones that exist go through the [`ConflictQueue`](super::conflict::ConflictQueue); the
//! answers come back as [`TransferAction::apply`], and what is left is handed to the planners as
//! [`PlanItem`]s, each with its own target name and overwrite flag, so one action can mix plain,
//! renamed and replaced items.

use std::future::Future;
use std::path::PathBuf;

use transitus_ssh::sftp::EntryKind;
use transitus_ssh::transfer::paths::{numbered_name, remote_join, sanitize_component};
use transitus_ssh::transfer::{TransferDirection, TransferOptions};

use super::browser::Side;
use super::conflict::{Conflict, Verdict};
use super::lookup::{CheckTarget, DestinationRef, Found};

/// Highest number tried when a renamed item looks for a free `name (n)`.
const LAST_NUMBER: u32 = 999;

/// Where an item comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemSource {
    /// A path on the server, for a download.
    Remote(String),
    /// A path on this computer, for an upload.
    Local(PathBuf),
}

/// The folder the items of an action land in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Folder {
    Local(PathBuf),
    Remote(String),
}

impl Folder {
    /// The path of the item called `name` in the folder.
    pub fn child(&self, name: &str) -> DestinationRef {
        match self {
            Self::Local(dir) => DestinationRef::Local(dir.join(name)),
            Self::Remote(dir) => DestinationRef::Remote(remote_join(dir, name)),
        }
    }
}

/// One thing the action sends.
#[derive(Clone, Debug)]
pub struct ActionItem {
    /// The name it has where it comes from (untrusted for a server entry).
    pub name: String,
    pub source: ItemSource,
    /// The name it gets at the destination before any rename, `None` when it cannot be used
    /// there (the planner then reports it as it always did).
    pub dest_name: Option<String>,
    /// What is being sent, when known.
    pub incoming: Option<EntryKind>,
    /// What is already at the destination, once looked at.
    pub existing: Option<EntryKind>,
    /// The server could not say whether the destination exists, and the user is to decide.
    pub unanswered: bool,
    /// The name Rename chose.
    pub target_name: Option<String>,
    /// Replace was chosen: the job overwrites.
    pub overwrite: bool,
    /// Cancel was chosen for it.
    pub skipped: bool,
    /// Rename found no free name for it.
    pub unnamed: bool,
}

impl ActionItem {
    fn new(name: String, source: ItemSource, dest_name: Option<String>) -> Self {
        Self {
            name,
            source,
            dest_name,
            incoming: None,
            existing: None,
            unanswered: false,
            target_name: None,
            overwrite: false,
            skipped: false,
            unnamed: false,
        }
    }

    /// A remote item to download, named for the local folder through the shared sanitizer.
    pub fn download(name: String, source: String, incoming: Option<EntryKind>) -> Self {
        let dest_name = sanitize_component(&name).ok();
        Self {
            incoming,
            ..Self::new(name, ItemSource::Remote(source), dest_name)
        }
    }

    /// A local item to upload, under its own name. A name that is not valid text cannot be
    /// looked for on the server and is left to the planner to report.
    pub fn upload(path: PathBuf) -> Self {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let dest_name = path.file_name().and_then(|n| n.to_str()).map(str::to_owned);
        Self::new(name, ItemSource::Local(path), dest_name)
    }
}

/// What the planners take for one item that goes ahead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanItem<S> {
    pub source: S,
    /// Save it under this name instead of its own.
    pub target_name: Option<String>,
    pub overwrite: bool,
}

impl<S> PlanItem<S> {
    /// A job fails when its destination exists, unless the user chose Replace for it: the
    /// answer to the question is the only way a transfer overwrites. A failed job keeps its
    /// temporary file so it can be resumed.
    pub fn options(&self) -> TransferOptions {
        let options = TransferOptions::default().keeping_partial_on_failure();
        if self.overwrite {
            options.agreed_to_replace()
        } else {
            options
        }
    }
}

/// One user gesture, going to one folder.
#[derive(Clone, Debug)]
pub struct TransferAction {
    /// Tells the answers of this action from those of an earlier, dropped one.
    pub ticket: u64,
    pub direction: TransferDirection,
    /// The pane the gesture came from, which gets the keyboard back when the question closes.
    pub from: Side,
    pub dest: Folder,
    pub items: Vec<ActionItem>,
}

impl TransferAction {
    /// What to look at for each item: where it lands, and for an upload the item itself.
    pub fn targets(&self) -> Vec<CheckTarget> {
        self.items
            .iter()
            .map(|item| CheckTarget {
                destination: item.dest_name.as_deref().map(|name| self.dest.child(name)),
                source: match &item.source {
                    ItemSource::Local(path) => Some(path.clone()),
                    ItemSource::Remote(_) => None,
                },
            })
            .collect()
    }

    /// Notes what the look at the destinations found, in item order. A failed look counts as
    /// nothing there (the job still fails on its own if something is), or with `ask_unanswered`
    /// as a question for the user.
    pub fn record_found(&mut self, found: Vec<Found>, ask_unanswered: bool) {
        for (item, found) in self.items.iter_mut().zip(found) {
            item.unanswered = ask_unanswered && found.existing.is_err();
            item.existing = found.existing.ok().flatten();
            if found.incoming.is_some() {
                item.incoming = found.incoming;
            }
        }
    }

    /// The items whose destination exists or has to be asked about.
    pub fn conflicts(&self) -> Vec<Conflict> {
        self.items
            .iter()
            .enumerate()
            .filter(|(_, item)| item.existing.is_some() || item.unanswered)
            .map(|(index, item)| Conflict {
                index,
                existing: item.existing,
                incoming: item.incoming,
            })
            .collect()
    }

    /// Records the verdicts. Returns the items that asked for a new name, as `(index, name)`.
    pub fn apply(&mut self, verdicts: &[(usize, Verdict)]) -> Vec<(usize, String)> {
        let mut renames = Vec::new();
        for &(index, verdict) in verdicts {
            let Some(item) = self.items.get_mut(index) else {
                continue;
            };
            match verdict {
                Verdict::Replace => item.overwrite = true,
                Verdict::Skip => item.skipped = true,
                Verdict::Rename => match &item.dest_name {
                    Some(name) => renames.push((index, name.clone())),
                    None => item.skipped = true,
                },
            }
        }
        renames
    }

    /// The destination names no renamed item may take: those of every item that keeps its own.
    pub fn claimed(&self, renaming: &[(usize, String)]) -> Vec<String> {
        self.items
            .iter()
            .enumerate()
            .filter(|(index, _)| !renaming.iter().any(|(r, _)| r == index))
            .filter_map(|(_, item)| item.dest_name.clone())
            .collect()
    }

    /// Stores the names the search found. An item that got none is left out.
    pub fn set_names(&mut self, names: Vec<(usize, Option<String>)>) {
        for (index, name) in names {
            if let Some(item) = self.items.get_mut(index) {
                item.unnamed = name.is_none();
                item.target_name = name;
            }
        }
    }

    /// How many items a Cancel left out.
    pub fn declined(&self) -> usize {
        self.items.iter().filter(|item| item.skipped).count()
    }

    /// The names of the items Rename found no free name for, which are left out.
    pub fn unnamed(&self) -> Vec<String> {
        self.items
            .iter()
            .filter(|item| item.unnamed)
            .map(|item| item.dest_name.clone().unwrap_or_else(|| item.name.clone()))
            .collect()
    }

    /// The items to download that go ahead.
    pub fn download_items(&self) -> Vec<PlanItem<String>> {
        self.going_ahead(|source| match source {
            ItemSource::Remote(path) => Some(path.clone()),
            ItemSource::Local(_) => None,
        })
    }

    /// The items to upload that go ahead.
    pub fn upload_items(&self) -> Vec<PlanItem<PathBuf>> {
        self.going_ahead(|source| match source {
            ItemSource::Local(path) => Some(path.clone()),
            ItemSource::Remote(_) => None,
        })
    }

    /// Whether anything is left to transfer.
    pub fn has_items(&self) -> bool {
        self.items.iter().any(|item| !item.skipped && !item.unnamed)
    }

    fn going_ahead<S>(&self, source: impl Fn(&ItemSource) -> Option<S>) -> Vec<PlanItem<S>> {
        self.items
            .iter()
            .filter(|item| !item.skipped && !item.unnamed)
            .filter_map(|item| {
                Some(PlanItem {
                    source: source(&item.source)?,
                    target_name: item.target_name.clone(),
                    overwrite: item.overwrite,
                })
            })
            .collect()
    }
}

/// The first `name (n)`, from `(2)` up, that no item of the action keeps (`claimed`, compared
/// ignoring case) and that `exists` says is free. A name whose look failed counts as taken, so a rename never lands on
/// something it did not see. `None` when all the numbers up to the limit are taken.
pub async fn free_name<F, Fut>(name: &str, claimed: &[String], mut exists: F) -> Option<String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = bool>,
{
    let claimed: Vec<String> = claimed.iter().map(|taken| taken.to_lowercase()).collect();
    for n in 2..=LAST_NUMBER {
        let candidate = numbered_name(name, n);
        if !claimed.contains(&candidate.to_lowercase()) && !exists(candidate.clone()).await {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use transitus_ssh::transfer::ConflictPolicy;

    use super::*;

    fn action(names: &[&str]) -> TransferAction {
        TransferAction {
            ticket: 1,
            direction: TransferDirection::Download,
            from: Side::Remote,
            dest: Folder::Local(PathBuf::from("dl")),
            items: names
                .iter()
                .map(|name| {
                    ActionItem::download(
                        (*name).to_owned(),
                        format!("/srv/{name}"),
                        Some(EntryKind::File),
                    )
                })
                .collect(),
        }
    }

    fn seen(existing: Result<Option<EntryKind>, String>) -> Found {
        Found {
            existing,
            incoming: None,
        }
    }

    fn destinations(action: &TransferAction) -> Vec<Option<DestinationRef>> {
        action
            .targets()
            .into_iter()
            .map(|target| target.destination)
            .collect()
    }

    #[test]
    fn download_targets_are_the_sanitized_names_in_the_local_folder() {
        let action = action(&["a.txt", "bad:name", ".."]);

        assert_eq!(
            destinations(&action),
            [
                Some(DestinationRef::Local(PathBuf::from("dl").join("a.txt"))),
                Some(DestinationRef::Local(PathBuf::from("dl").join("bad_name"))),
                None
            ]
        );
        assert!(action.targets().iter().all(|t| t.source.is_none()));
    }

    #[test]
    fn upload_targets_are_the_names_in_the_server_folder_and_carry_the_local_item() {
        let action = TransferAction {
            ticket: 1,
            direction: TransferDirection::Upload,
            from: Side::Local,
            dest: Folder::Remote("/srv/".to_owned()),
            items: vec![
                ActionItem::upload(PathBuf::from("here").join("a.txt")),
                ActionItem::upload(PathBuf::from("here").join("sub")),
            ],
        };

        let targets = action.targets();

        assert_eq!(
            targets[0].destination,
            Some(DestinationRef::Remote("/srv/a.txt".to_owned()))
        );
        assert_eq!(
            targets[1].destination,
            Some(DestinationRef::Remote("/srv/sub".to_owned()))
        );
        assert_eq!(targets[0].source, Some(PathBuf::from("here").join("a.txt")));
        assert_eq!(action.items[1].name, "sub");
    }

    #[test]
    fn only_items_that_were_found_are_conflicts_and_a_failed_look_is_none() {
        let mut action = action(&["a", "b", "c"]);

        let found = vec![
            seen(Ok(Some(EntryKind::File))),
            seen(Err("denied".to_owned())),
            seen(Ok(None)),
        ];
        action.record_found(found.clone(), false);

        let conflicts = action.conflicts();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].index, 0);
        assert_eq!(conflicts[0].existing, Some(EntryKind::File));
        assert_eq!(conflicts[0].incoming, Some(EntryKind::File));

        action.record_found(found, true);
        let asked: Vec<_> = action
            .conflicts()
            .iter()
            .map(|conflict| (conflict.index, conflict.existing))
            .collect();
        assert_eq!(asked, [(0, Some(EntryKind::File)), (1, None)]);
    }

    #[test]
    fn the_kind_a_look_learned_about_an_upload_is_recorded() {
        let mut action = action(&["a"]);
        action.items[0].incoming = None;

        let found = Found {
            existing: Ok(Some(EntryKind::Dir)),
            incoming: Some(EntryKind::Dir),
        };
        action.record_found(vec![found], false);

        assert_eq!(action.conflicts()[0].incoming, Some(EntryKind::Dir));
    }

    #[test]
    fn verdicts_become_per_item_overwrite_skip_and_rename_requests() {
        let mut action = action(&["a", "b", "c", "d"]);

        let renames = action.apply(&[
            (0, Verdict::Replace),
            (1, Verdict::Skip),
            (2, Verdict::Rename),
        ]);

        assert_eq!(renames, [(2, "c".to_owned())]);
        assert_eq!(
            action.download_items(),
            [
                PlanItem {
                    source: "/srv/a".to_owned(),
                    target_name: None,
                    overwrite: true
                },
                PlanItem {
                    source: "/srv/c".to_owned(),
                    target_name: None,
                    overwrite: false
                },
                PlanItem {
                    source: "/srv/d".to_owned(),
                    target_name: None,
                    overwrite: false
                },
            ]
        );
        assert!(action.upload_items().is_empty());
        assert_eq!(action.declined(), 1);
    }

    #[test]
    fn only_a_replaced_item_overwrites() {
        let plain = PlanItem {
            source: (),
            target_name: None,
            overwrite: false,
        };
        let replaced = PlanItem {
            overwrite: true,
            ..plain.clone()
        };

        assert_eq!(plain.options().conflict, ConflictPolicy::Fail);
        assert!(!plain.options().replace_agreed);
        assert_eq!(replaced.options().conflict, ConflictPolicy::Overwrite);
        assert!(replaced.options().replace_agreed);
        assert!(plain.options().keep_partial_on_failure);
        assert!(replaced.options().keep_partial_on_failure);
    }

    #[test]
    fn a_rename_without_a_free_name_skips_the_item_and_names_it() {
        let mut action = action(&["a.txt", "b.txt"]);

        action.set_names(vec![(0, Some("a (2).txt".to_owned())), (1, None)]);

        assert_eq!(action.unnamed(), ["b.txt"]);
        assert_eq!(action.declined(), 0, "it was not a Cancel");
        let items = action.download_items();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].target_name.as_deref(), Some("a (2).txt"));
        assert!(action.has_items());
        action.apply(&[(0, Verdict::Skip)]);
        assert!(!action.has_items());
    }

    #[test]
    fn the_names_the_other_items_keep_are_claimed() {
        let action = action(&["a.txt", "a (2).txt", "b.txt"]);

        let claimed = action.claimed(&[(0, "a.txt".to_owned())]);

        assert_eq!(claimed, ["a (2).txt", "b.txt"]);
    }

    #[tokio::test]
    async fn the_free_name_search_skips_claimed_and_existing_names() {
        let existing = ["a (2).txt", "a (4).txt"];
        let claimed = vec!["a (3).txt".to_owned()];

        let found = free_name("a.txt", &claimed, |name| {
            let taken = existing.contains(&name.as_str());
            async move { taken }
        })
        .await;

        assert_eq!(found.as_deref(), Some("a (5).txt"));
    }

    #[tokio::test]
    async fn the_free_name_search_compares_claimed_names_ignoring_case() {
        let claimed = vec!["a (2).txt".to_owned()];
        let found = free_name("A.txt", &claimed, |_| async { false }).await;
        assert_eq!(found.as_deref(), Some("A (3).txt"));

        let claimed = vec!["ä (2).txt".to_owned()];
        let found = free_name("Ä.txt", &claimed, |_| async { false }).await;
        assert_eq!(found.as_deref(), Some("Ä (3).txt"));
    }

    #[tokio::test]
    async fn the_free_name_search_gives_up_after_the_last_number() {
        let found = free_name("a.txt", &[], |_| async { true }).await;

        assert_eq!(found, None);
        let last = free_name("a.txt", &[], |name| async move { name != "a (999).txt" }).await;
        assert_eq!(last.as_deref(), Some("a (999).txt"));
    }
}
