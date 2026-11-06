//! The in-memory map from entry id to label and tags that answers [`crate::Vault::find_labels`]
//! and [`crate::Vault::tag_credentials`] without the data key. It is filled at unlock, kept
//! current by this process's writes and dropped with the vault; nothing of it is ever written to
//! disk. Tags are kept exactly as labels are: as plain text in this process's memory only.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use transitus_core::model::CredentialRef;
use transitus_core::profiles::protocol::TaggedCredential;

use crate::entry::{LabelMatch, LabelOutcome};

/// One entry of a listing read at unlock: `None` for a blob that could not be read.
pub(crate) struct Listed {
    pub(crate) id: CredentialRef,
    pub(crate) label: Option<String>,
    pub(crate) tags: Option<Vec<String>>,
}

#[derive(Default)]
struct Known {
    labels: HashMap<CredentialRef, String>,
    tags: HashMap<CredentialRef, Vec<String>>,
}

impl Known {
    fn take(&mut self, listing: Vec<Listed>) {
        for listed in listing {
            if let Some(label) = listed.label {
                self.labels.insert(listed.id, label);
            }
            if let Some(tags) = listed.tags {
                self.set_tags(listed.id, tags);
            }
        }
    }

    fn set_tags(&mut self, id: CredentialRef, tags: Vec<String>) {
        if tags.is_empty() {
            self.tags.remove(&id);
        } else {
            self.tags.insert(id, tags);
        }
    }

    fn retain(&mut self, listed: &HashSet<CredentialRef>) {
        self.labels.retain(|id, _| listed.contains(id));
        self.tags.retain(|id, _| listed.contains(id));
    }
}

/// `None` until the vault was first unlocked, so a vault that never was unlocked answers
/// `Unavailable` instead of `Missing`. Behind a mutex so lookups work on a shared `&Vault`.
#[derive(Default)]
pub(crate) struct LabelCache {
    known: Mutex<Option<Known>>,
}

impl LabelCache {
    fn known(&self) -> MutexGuard<'_, Option<Known>> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces the whole map with `listing`, as read at unlock.
    pub(crate) fn replace(&self, listing: Vec<Listed>) {
        let mut known = Known::default();
        known.take(listing);
        *self.known() = Some(known);
    }

    /// Takes over every label and tag list of `listing` that could be read. An entry whose
    /// blobs cannot be read now (another process rotated the key) keeps what it had.
    pub(crate) fn refresh(&self, listing: Vec<Listed>) {
        if let Some(known) = self.known().as_mut() {
            known.take(listing);
        }
    }

    /// Records the label and tags an entry write stored (`None` and empty when it has none).
    pub(crate) fn set(&self, id: CredentialRef, label: Option<String>, tags: Vec<String>) {
        if let Some(known) = self.known().as_mut() {
            match label {
                Some(label) => known.labels.insert(id, label),
                None => known.labels.remove(&id),
            };
            known.set_tags(id, tags);
        }
    }

    pub(crate) fn remove(&self, id: CredentialRef) {
        self.set(id, None, Vec::new());
    }

    /// One answer per entry of `wanted`, in order. Ids outside `listed` (deleted by another
    /// process) are dropped first, so a deleted entry is never returned.
    pub(crate) fn matches(
        &self,
        wanted: &[String],
        listed: &HashSet<CredentialRef>,
    ) -> Vec<LabelMatch> {
        let mut guard = self.known();
        let Some(known) = guard.as_mut() else {
            return Self::answer(wanted, |_| LabelOutcome::Unavailable);
        };
        known.retain(listed);
        Self::answer(wanted, |wanted| {
            let mut found = known
                .labels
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

    /// Every entry of `listed` that carries tags, with its label; `None` until the vault was
    /// first unlocked.
    pub(crate) fn tagged(&self, listed: &HashSet<CredentialRef>) -> Option<Vec<TaggedCredential>> {
        let mut guard = self.known();
        let known = guard.as_mut()?;
        known.retain(listed);
        Some(
            known
                .tags
                .iter()
                .map(|(id, tags)| TaggedCredential {
                    id: *id,
                    label: known.labels.get(id).cloned(),
                    tags: tags.clone(),
                })
                .collect(),
        )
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
        let known = self.known();
        f.debug_struct("LabelCache")
            .field("entries", &known.as_ref().map(|known| known.labels.len()))
            .field("tagged", &known.as_ref().map(|known| known.tags.len()))
            .finish()
    }
}
