//! Which tagged protocol profile or vault credential a session's tags pick.
//!
//! A tag matches only when it is exactly one of the session's tags (case-sensitive, as
//! [`Tags`](crate::model::Tags) keeps them). When several items match, the first by name wins
//! ([`Tags::order`](crate::model::Tags::order), unnamed items last, then by id so the pick is
//! stable) and the others are named so the editor can say that several matched.

use std::cmp::Ordering;

use uuid::Uuid;

use crate::model::{CredentialRef, Tags};

/// One item a session's tags may pick.
pub struct TagCandidate<'a, T> {
    /// The name the items are ordered by; `None` sorts after every named item.
    pub name: Option<&'a str>,
    /// Breaks a tie between equal names, so the pick never depends on load order.
    pub id: Uuid,
    pub tags: &'a [String],
    pub item: T,
}

/// The item a session's tags picked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagPick<T> {
    pub item: T,
    /// The session tag the picked item carries, the first in the session's order.
    pub tag: String,
    /// The other items that matched, in name order.
    pub passed_over: Vec<T>,
}

/// The tags of one session, matched against tagged items.
#[derive(Clone, Copy, Debug)]
pub struct TagMatcher<'s> {
    session_tags: &'s [String],
}

impl<'s> TagMatcher<'s> {
    pub fn new(session_tags: &'s [String]) -> Self {
        Self { session_tags }
    }

    /// The first of `candidates` by name that carries one of the session's tags.
    pub fn pick<'a, T>(
        &self,
        candidates: impl IntoIterator<Item = TagCandidate<'a, T>>,
    ) -> Option<TagPick<T>> {
        if self.session_tags.is_empty() {
            return None;
        }
        let mut matched: Vec<(String, TagCandidate<'a, T>)> = candidates
            .into_iter()
            .filter_map(|candidate| Some((self.first_shared(candidate.tags)?, candidate)))
            .collect();
        matched.sort_by(|(_, a), (_, b)| Self::order(a, b));
        let mut matched = matched.into_iter();
        let (tag, chosen) = matched.next()?;
        Some(TagPick {
            item: chosen.item,
            tag,
            passed_over: matched.map(|(_, other)| other.item).collect(),
        })
    }

    fn first_shared(&self, tags: &[String]) -> Option<String> {
        self.session_tags
            .iter()
            .find(|tag| tags.contains(tag))
            .cloned()
    }

    fn order<T>(a: &TagCandidate<'_, T>, b: &TagCandidate<'_, T>) -> Ordering {
        match (a.name, b.name) {
            (Some(x), Some(y)) => Tags::order(x, y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
        .then_with(|| a.id.cmp(&b.id))
    }
}

/// A vault credential that carries tags, as the resolver reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedCredential {
    pub id: CredentialRef,
    pub label: Option<String>,
    pub tags: Vec<String>,
}

/// The tagged vault credentials a session's unset credential may resolve to. The vault seals
/// tags like labels, so the app reads them from the vault's memory of its last unlock; until
/// the vault was unlocked once they are [`unknown`](Self::unknown) and no tag credential
/// applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagCredentials {
    known: Option<Vec<TaggedCredential>>,
}

impl Default for TagCredentials {
    fn default() -> Self {
        Self::none()
    }
}

impl TagCredentials {
    /// No tagged credential: no vault, or one whose credentials carry no tags.
    pub fn none() -> Self {
        Self::known(Vec::new())
    }

    /// The vault's tags cannot be read yet.
    pub fn unknown() -> Self {
        Self { known: None }
    }

    /// Every credential of `credentials` that carries a tag.
    pub fn known(credentials: Vec<TaggedCredential>) -> Self {
        Self {
            known: Some(
                credentials
                    .into_iter()
                    .filter(|credential| !credential.tags.is_empty())
                    .collect(),
            ),
        }
    }

    /// These with the tags of `entry` as given; nothing changes while they are unknown.
    #[must_use]
    pub(super) fn with_entry(&self, entry: &TaggedCredential) -> Self {
        let Some(known) = &self.known else {
            return Self::unknown();
        };
        let others = known.iter().filter(|other| other.id != entry.id);
        Self::known(others.chain([entry]).cloned().collect())
    }

    pub fn is_known(&self) -> bool {
        self.known.is_some()
    }

    /// The tagged credentials; empty while they are unknown.
    pub fn iter(&self) -> impl Iterator<Item = &TaggedCredential> {
        self.known.iter().flatten()
    }

    /// The credential `session_tags` pick, if any.
    pub fn pick(&self, session_tags: &[String]) -> Option<TagPick<&TaggedCredential>> {
        TagMatcher::new(session_tags).pick(self.iter().map(|credential| TagCandidate {
            name: credential.label.as_deref(),
            id: credential.id.0,
            tags: &credential.tags,
            item: credential,
        }))
    }
}

/// The vault credential a session signs in with because of tag `tag`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagCredentialPick {
    pub id: CredentialRef,
    pub label: Option<String>,
    pub tag: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_tag_credentials_pick_nothing_and_untagged_ones_are_dropped() {
        let session = tags(&["lab"]);
        assert!(TagCredentials::unknown().pick(&session).is_none());
        assert!(!TagCredentials::unknown().is_known());
        let credentials = TagCredentials::known(vec![
            TaggedCredential {
                id: CredentialRef(Uuid::from_u128(1)),
                label: Some("untagged".to_owned()),
                tags: Vec::new(),
            },
            TaggedCredential {
                id: CredentialRef(Uuid::from_u128(2)),
                label: Some("lab key".to_owned()),
                tags: tags(&["lab"]),
            },
        ]);
        assert_eq!(credentials.iter().count(), 1);
        let pick = credentials.pick(&session).expect("a match");
        assert_eq!(pick.item.label.as_deref(), Some("lab key"));
    }

    fn tags(list: &[&str]) -> Vec<String> {
        list.iter().map(|tag| (*tag).to_owned()).collect()
    }

    fn candidate<'a>(
        name: Option<&'a str>,
        id: u128,
        tags: &'a [String],
    ) -> TagCandidate<'a, u128> {
        TagCandidate {
            name,
            id: Uuid::from_u128(id),
            tags,
            item: id,
        }
    }

    #[test]
    fn a_tag_matches_only_by_its_exact_text() {
        let session = tags(&["Core"]);
        let lower = tags(&["core"]);
        let exact = tags(&["Core"]);
        let matcher = TagMatcher::new(&session);
        assert_eq!(matcher.pick([candidate(Some("a"), 1, &lower)]), None);
        assert_eq!(
            matcher.pick([
                candidate(Some("a"), 1, &lower),
                candidate(Some("b"), 2, &exact)
            ]),
            Some(TagPick {
                item: 2,
                tag: "Core".to_owned(),
                passed_over: Vec::new(),
            })
        );
    }

    #[test]
    fn several_matches_pick_the_first_by_name_and_list_the_others() {
        let session = tags(&["lab", "prod"]);
        let lab = tags(&["lab"]);
        let prod = tags(&["prod"]);
        let pick = TagMatcher::new(&session)
            .pick([
                candidate(None, 1, &lab),
                candidate(Some("Zulu"), 2, &lab),
                candidate(Some("alpha"), 3, &prod),
            ])
            .expect("a match");
        assert_eq!(pick.item, 3);
        assert_eq!(pick.tag, "prod");
        assert_eq!(
            pick.passed_over,
            vec![2, 1],
            "named first, the unnamed one last"
        );
    }

    #[test]
    fn a_session_without_tags_picks_nothing() {
        let any = tags(&["lab"]);
        assert_eq!(
            TagMatcher::new(&[]).pick([candidate(Some("a"), 1, &any)]),
            None
        );
    }
}
