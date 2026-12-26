//! Which items of an import sign in with a login saved in the vault here.

use std::collections::HashSet;

use transitus_core::model::{CredentialRef, Session};
use transitus_core::profiles::protocol::{
    CredentialHolder, CredentialReach, ProfileLayer, ProtocolProfileSet, SessionSnapshot,
};

use crate::apply::ImportTarget;
use crate::bundle::{Entity, ItemKind, ItemRef};
use crate::importer::{ImportPreview, PreviewItem};
use crate::protocol::protocol_kinds;

impl ImportPreview {
    /// The items `written` picks that use an entry `counts` picks once they are written: by
    /// naming it, by the tags of a session, or by a protocol profile here or in the source. Also
    /// the ones that make a session here use another entry or send its login elsewhere, and the
    /// sessions that may use one because the vault's tags are not known. `profiles` are the
    /// protocol profiles here with those tags.
    pub fn credential_items(
        &self,
        written: impl Fn(&PreviewItem) -> bool,
        target: &ImportTarget<'_>,
        profiles: &ProtocolProfileSet,
        counts: impl Fn(CredentialRef) -> bool,
    ) -> HashSet<ItemRef> {
        let entities = &self.bundle.entities;
        let written: HashSet<ItemRef> = self
            .items()
            .iter()
            .filter(|item| written(item))
            .map(|item| item.item)
            .collect();
        let sessions: Vec<&Session> = entities
            .sessions
            .iter()
            .filter(|session| written.contains(&session.item()))
            .collect();
        let mut layers: Vec<ProfileLayer> = Vec::new();
        macro_rules! collect_layers {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {
                $(layers.extend(
                    entities
                        .$field
                        .iter()
                        .filter(|profile| written.contains(&profile.item()))
                        .map(ProfileLayer::from),
                );)*
            };
        }
        protocol_kinds!(collect_layers);

        let stored = SessionSnapshot::read(&target.stores().sessions);
        let reached = CredentialReach::in_batch(&sessions, &layers, &stored, profiles, &counts);
        let mut items = entities.naming_credentials(counts);
        items.retain(|item| written.contains(item));
        items.extend(reached.into_iter().map(|holder| match holder {
            CredentialHolder::Session(id) => ItemRef {
                kind: ItemKind::Session,
                id: id.0,
            },
            CredentialHolder::Profile(id) => ItemRef {
                kind: ItemKind::ProtocolProfile,
                id: id.0,
            },
        }));
        items
    }
}
