//! One transfer action: what a single user gesture (a menu choice, a key, a drag release)
//! sends, as N items going to one destination folder.
//!
//! The action holds no secrets and no I/O. The panel looks at every item's destination before
//! anything is planned ([`TransferAction::targets`], [`TransferAction::record_found`]); the ones
//! that exist go through the [`ConflictQueue`](super::conflict::ConflictQueue); the answers come
//! back as [`TransferAction::apply`], and what is left is handed to the planners as
//! [`PlanItem`]s, each with its own target name and overwrite flag, so one action can mix plain,
//! renamed and replaced items.

use std::future::Future;
use std::path::PathBuf;

use transitus_ssh::sftp::EntryKind;
use transitus_ssh::transfer::paths::{numbered_name, sanitize_component};
use transitus_ssh::transfer::{ConflictPolicy, TransferDirection, TransferOptions};

use super::browser::Side;
use super::conflict::{Conflict, Verdict};

/// Highest number tried when a renamed item looks for a free `name (n)`.
const LAST_NUMBER: u32 = 999;

/// One thing the action sends.
#[derive(Clone, Debug)]
pub struct ActionItem {
    /// The name it has where it comes from (untrusted for a server entry).
    pub name: String,
    /// Where it comes from: a remote path for a download.
    pub source: String,
    /// The name it gets at the destination before any rename, `None` when it cannot be used
    /// there (the planner then reports it as it always did).
    pub dest_name: Option<String>,
    /// What is being sent, when known.
    pub incoming: Option<EntryKind>,
    /// What is already at the destination, once looked at.
    pub existing: Option<EntryKind>,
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
    /// A remote item to download, named for the local folder through the shared sanitizer.
    pub fn download(name: String, source: String, incoming: Option<EntryKind>) -> Self {
        let dest_name = sanitize_component(&name).ok();
        Self {
            name,
            source,
            dest_name,
            incoming,
            existing: None,
            target_name: None,
            overwrite: false,
            skipped: false,
            unnamed: false,
        }
    }
}

/// What the planners take for one item that goes ahead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanItem {
    pub source: String,
    /// Save it under this name instead of its own.
    pub target_name: Option<String>,
    pub overwrite: bool,
}

impl PlanItem {
    /// A job fails when its destination exists, unless the user chose Replace for it: the
    /// answer to the question is the only way a transfer overwrites.
    pub fn options(&self) -> TransferOptions {
        let conflict = if self.overwrite {
            ConflictPolicy::Overwrite
        } else {
            ConflictPolicy::Fail
        };
        TransferOptions::default().with_conflict(conflict)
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
    /// The local folder a download saves into.
    pub local_dir: PathBuf,
    pub items: Vec<ActionItem>,
}

impl TransferAction {
    /// The local path each item lands at (`None` for an item whose name cannot be used).
    pub fn targets(&self) -> Vec<Option<PathBuf>> {
        self.items
            .iter()
            .map(|item| {
                item.dest_name
                    .as_ref()
                    .map(|name| self.local_dir.join(name))
            })
            .collect()
    }

    /// Notes what the look at the destinations found, in item order. A failed look counts as
    /// nothing there: the job still fails on its own if something is.
    pub fn record_found(&mut self, found: Vec<Result<Option<EntryKind>, String>>) {
        for (item, found) in self.items.iter_mut().zip(found) {
            item.existing = found.ok().flatten();
        }
    }

    /// The items whose destination exists.
    pub fn conflicts(&self) -> Vec<Conflict> {
        self.items
            .iter()
            .enumerate()
            .filter_map(|(index, item)| {
                Some(Conflict {
                    index,
                    existing: item.existing?,
                    incoming: item.incoming,
                })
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

    /// The items that go ahead.
    pub fn plan_items(&self) -> Vec<PlanItem> {
        self.items
            .iter()
            .filter(|item| !item.skipped && !item.unnamed)
            .map(|item| PlanItem {
                source: item.source.clone(),
                target_name: item.target_name.clone(),
                overwrite: item.overwrite,
            })
            .collect()
    }
}

/// The first `name (n)`, from `(2)` up, that no item of the action keeps (`claimed`) and that
/// `exists` says is free. A name whose look failed counts as taken, so a rename never lands on
/// something it did not see. `None` when all the numbers up to the limit are taken.
pub async fn free_name<F, Fut>(name: &str, claimed: &[String], mut exists: F) -> Option<String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = bool>,
{
    for n in 2..=LAST_NUMBER {
        let candidate = numbered_name(name, n);
        if !claimed.contains(&candidate) && !exists(candidate.clone()).await {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(names: &[&str]) -> TransferAction {
        TransferAction {
            ticket: 1,
            direction: TransferDirection::Download,
            from: Side::Remote,
            local_dir: PathBuf::from("dl"),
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

    #[test]
    fn targets_are_the_sanitized_names_in_the_local_folder_and_unusable_names_have_none() {
        let action = action(&["a.txt", "bad:name", ".."]);

        assert_eq!(
            action.targets(),
            [
                Some(PathBuf::from("dl").join("a.txt")),
                Some(PathBuf::from("dl").join("bad_name")),
                None
            ]
        );
    }

    #[test]
    fn only_items_that_were_found_are_conflicts_and_a_failed_look_is_none() {
        let mut action = action(&["a", "b", "c"]);

        action.record_found(vec![
            Ok(Some(EntryKind::File)),
            Err("denied".to_owned()),
            Ok(None),
        ]);

        let conflicts = action.conflicts();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].index, 0);
        assert_eq!(conflicts[0].existing, EntryKind::File);
        assert_eq!(conflicts[0].incoming, Some(EntryKind::File));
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
            action.plan_items(),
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
        assert_eq!(action.declined(), 1);
    }

    #[test]
    fn only_a_replaced_item_overwrites() {
        let plain = PlanItem {
            source: String::new(),
            target_name: None,
            overwrite: false,
        };
        let replaced = PlanItem {
            overwrite: true,
            ..plain.clone()
        };

        assert_eq!(plain.options().conflict, ConflictPolicy::Fail);
        assert_eq!(replaced.options().conflict, ConflictPolicy::Overwrite);
    }

    #[test]
    fn a_rename_without_a_free_name_skips_the_item_and_names_it() {
        let mut action = action(&["a.txt", "b.txt"]);

        action.set_names(vec![(0, Some("a (2).txt".to_owned())), (1, None)]);

        assert_eq!(action.unnamed(), ["b.txt"]);
        assert_eq!(action.declined(), 0, "it was not a Cancel");
        let items = action.plan_items();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].target_name.as_deref(), Some("a (2).txt"));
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
    async fn the_free_name_search_gives_up_after_the_last_number() {
        let found = free_name("a.txt", &[], |_| async { true }).await;

        assert_eq!(found, None);
        let last = free_name("a.txt", &[], |name| async move { name != "a (999).txt" }).await;
        assert_eq!(last.as_deref(), Some("a (999).txt"));
    }
}
