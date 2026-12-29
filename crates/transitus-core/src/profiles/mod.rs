//! Profiles without a window: the stores of the five profile types (color, highlight, keepalive,
//! SSH algorithm and button bar), the delete guard, and the default of each type.
//!
//! - [`kind`] is [`ProfileKind`], what a profile type has to say about itself.
//! - [`usage`] is who uses a profile ([`Usage`]), which the delete guard follows.
//! - [`store`] is [`ProfileStore`] (list, load, save, delete) and the name rules.
//! - [`defaults`] is which profile of a type is the default: for button bars the one in the bar
//!   assignments ([`BarDefaults`]), for the protocol profile kinds the protocol default pointers;
//!   the color, highlight, keepalive and SSH algorithm profiles have none of their own, the
//!   protocol default profiles name theirs ([`InProtocolProfiles`]).
//! - [`validate`] is the check of what a keepalive profile holds ([`KeepaliveValidator`]).
//! - [`protocol`] is the nine protocol profile kinds, the resolver of a session's effective
//!   settings ([`ProtocolProfileSet`]) and the save-time connect-through loop check.
//! - [`Profiles`] is the store of one type together with its default, the unit the profile
//!   editors dialog and the automation API both work on.

pub mod builtin;
pub mod builtin_keepalive;
pub mod builtin_key_mapping;
pub mod defaults;
pub mod kind;
pub mod protocol;
pub mod store;
pub mod usage;
pub mod validate;

#[cfg(test)]
mod tests;

use std::io;
use std::path::Path;

pub use defaults::{BarDefaults, DefaultFor, DefaultsError, InProtocolProfiles};
pub use kind::{AppendReport, ProfileKind};
pub use protocol::{
    ConnectChange, ConnectLoop, Effective, PolicyBaseline, ProfileLayer, ProtocolProfileSet,
    SessionSnapshot, SessionSnapshotCache, check_connect_through, check_connect_through_in,
};
pub use store::{
    AcceptAll, DefaultChange, DeleteError, DeleteOutcome, MAX_NAME_CHARS, NameProblem,
    ProfileEntry, ProfileStore, ProfileValidator, ReadOnly, SaveError, check_name,
};
pub use usage::{BarUsage, ProtocolReferences, ReferencedUsage, Referrer, SessionUsage, Usage};
pub use validate::{
    KeepaliveValidator, KeyMappingValidator, MAX_BINDINGS, MAX_INTERVAL, MAX_KEY_CHARS, MAX_KEYS,
    MAX_PAYLOAD_BYTES, MAX_PROBES, MAX_SEND_BYTES, MIN_INTERVAL, valid_key,
};

/// Rotating backups kept per profile, the same as the other stores.
pub(crate) const MAX_BACKUPS: usize = 5;

/// The store of one profile type and the default of that type.
pub struct Profiles<P: ProfileKind> {
    pub store: ProfileStore<P>,
    pub defaults: P::Defaults,
}

impl<P: ProfileKind> Profiles<P> {
    /// Whether this type has a default of its own ([`DefaultFor::KEPT`]).
    pub const KEEPS_DEFAULT: bool = <P::Defaults as DefaultFor<P>>::KEPT;

    /// Opens (creating if needed) the stores under `data_root`. The default source is the
    /// kind's own ([`ProfileKind::Defaults`]).
    pub fn open(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            store: ProfileStore::open(data_root)?,
            defaults: <P::Defaults as DefaultFor<P>>::open_for(data_root)?,
        })
    }

    /// These stores with the profiles of the type among `provided` instead of the installed ones
    /// ([`ProfileStore::with_provided`]).
    #[must_use]
    pub fn with_provided(self, provided: &crate::settings::ProvidedProfiles) -> Self {
        Self {
            store: self.store.with_provided(provided),
            ..self
        }
    }

    /// The default profile of this type, if one is set.
    pub fn default_id(&self) -> Option<P::Id> {
        self.defaults.get()
    }

    /// Makes `id` the default of this type; `None` leaves no default.
    pub fn set_default(&mut self, id: Option<P::Id>) -> Result<(), DefaultsError> {
        self.defaults.set(id)
    }

    /// Deletes profile `id` as [`ProfileStore::delete`] does and, when it was the default,
    /// clears the default too. The profile is gone even when clearing the default fails; that
    /// is reported in the outcome.
    pub fn delete(
        &mut self,
        id: P::Id,
        reassign: Option<Option<P::Id>>,
    ) -> Result<DeleteOutcome, DeleteError> {
        let mut outcome = self.store.delete(id, reassign)?;
        if self.defaults.get() == Some(id) {
            outcome.default = match self.defaults.set(None) {
                Ok(()) => DefaultChange::Cleared,
                Err(err) => DefaultChange::Failed(err),
            };
        }
        Ok(outcome)
    }
}
