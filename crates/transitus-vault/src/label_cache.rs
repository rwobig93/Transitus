//! The in-memory map from entry id to label that answers [`crate::Vault::find_labels`]
//! without the data key. It is filled at unlock, kept current by this process's writes and
//! dropped with the vault; nothing of it is ever written to disk.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use transitus_core::model::CredentialRef;

use crate::entry::{LabelMatch, LabelOutcome};

type Labels = HashMap<CredentialRef, String>;

/// `None` until the vault was first unlocked, so a vault that never was unlocked answers
/// `Unavailable` instead of `Missing`. Behind a mutex so lookups work on a shared `&Vault`.
#[derive(Default)]
pub(crate) struct LabelCache {
    labels: Mutex<Option<Labels>>,
}

impl LabelCache {
    fn labels(&self) -> MutexGuard<'_, Option<Labels>> {
        self.labels.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces the whole map with `listing`, as read at unlock.
    pub(crate) fn replace(&self, listing: Vec<(CredentialRef, Option<String>)>) {
        *self.labels() = Some(Self::readable(listing).collect());
    }

    /// Takes over every label of `listing` that could be read. An entry whose label cannot be
    /// read now (another process rotated the key) keeps the label it had.
    pub(crate) fn refresh(&self, listing: Vec<(CredentialRef, Option<String>)>) {
        if let Some(labels) = self.labels().as_mut() {
            labels.extend(Self::readable(listing));
        }
    }

    fn readable(
        listing: Vec<(CredentialRef, Option<String>)>,
    ) -> impl Iterator<Item = (CredentialRef, String)> {
        listing
            .into_iter()
            .filter_map(|(id, label)| Some((id, label?)))
    }

    /// Records the label an entry write stored (`None` when it has none).
    pub(crate) fn set(&self, id: CredentialRef, label: Option<String>) {
        if let Some(labels) = self.labels().as_mut() {
            match label {
                Some(label) => labels.insert(id, label),
                None => labels.remove(&id),
            };
        }
    }

    pub(crate) fn remove(&self, id: CredentialRef) {
        self.set(id, None);
    }

    /// One answer per entry of `wanted`, in order. Ids outside `listed` (deleted by another
    /// process) are dropped first, so a deleted entry is never returned.
    pub(crate) fn matches(
        &self,
        wanted: &[String],
        listed: &HashSet<CredentialRef>,
    ) -> Vec<LabelMatch> {
        let mut guard = self.labels();
        let Some(labels) = guard.as_mut() else {
            return Self::answer(wanted, |_| LabelOutcome::Unavailable);
        };
        labels.retain(|id, _| listed.contains(id));
        Self::answer(wanted, |wanted| {
            let mut found = labels
                .iter()
                .filter(|(_, label)| label.as_str() == wanted)
                .map(|(id, _)| *id);
            match (found.next(), found.next()) {
                (None, _) => LabelOutcome::Missing,
                (Some(id), None) => LabelOutcome::Found(id),
                (Some(_), Some(_)) => LabelOutcome::Ambiguous,
            }
        })
    }

    fn answer(wanted: &[String], outcome: impl Fn(&str) -> LabelOutcome) -> Vec<LabelMatch> {
        wanted
            .iter()
            .map(|label| LabelMatch {
                label: label.clone(),
                outcome: outcome(label.trim()),
            })
            .collect()
    }
}

impl fmt::Debug for LabelCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LabelCache")
            .field("entries", &self.labels().as_ref().map(HashMap::len))
            .finish()
    }
}
