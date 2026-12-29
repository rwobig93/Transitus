//! The nine protocol profile kinds (SSH, SFTP, SCP, Telnet, Serial, RDP, VNC, FTP/FTPS, Local
//! shell) as
//! [`ProfileKind`](super::ProfileKind)s.
//!
//! - [`kinds`] implements `ProfileKind` for the nine structs of `model::protocol_profile`.
//! - [`migrate`] is [`MigrationRunner`], the one-time steps that move an install to protocol
//!   profiles.
//! - [`defaults`] keeps the default of each protocol in `profiles/protocol/defaults.toml`.
//! - [`validate`] is the check made before a profile is saved.
//! - [`references`] lists the vault entries the stored profiles hold ([`ProtocolProfileUses`]).
//! - [`resolve`] is [`ProtocolProfileSet`], the one resolver of a session's effective settings.
//! - [`tag_match`] picks the tagged profile or vault credential a session's tags apply
//!   ([`TagMatcher`], [`TagCredentials`]).
//! - [`chain`] is [`check_connect_through`], the save-time check for connect-through loops.
//! - [`credential_reach`] is [`CredentialReach`], which vault entries a write newly uses and
//!   where they would be sent.
//! - [`ProtocolStores`] reads and rewrites the stored profiles of every kind, which the delete
//!   guard of the profiles they point at needs, and edits one profile of any kind.

pub mod chain;
pub mod credential_reach;
pub mod defaults;
pub mod kinds;
pub mod migrate;
pub mod references;
pub mod resolve;
pub mod tag_match;
pub mod validate;

#[cfg(test)]
mod tests;

use std::io;
use std::path::Path;

pub use chain::{
    ChainStep, ConnectChange, ConnectLoop, MAX_CHAIN_HOPS, SessionSnapshot, SessionSnapshotCache,
    check_connect_through, check_connect_through_in,
};
pub use credential_reach::{
    Added, CredentialHolder, CredentialReach, CredentialUse, Destination, Protection, ReachChange,
    Service,
};
pub use defaults::{ProtocolDefaults, ProtocolDefaultsStore};
pub use kinds::ProtocolKind;
pub use migrate::{MigrationOutcome, MigrationRunner, StepError, StepFailure};
pub use references::{ProfileHolder, ProtocolProfileUses};
pub use resolve::{
    Effective, FieldSource, Parent, PolicyBaseline, ProfileLayer, ProtocolProfileSet,
    ResolveNotice, Resolved,
};
pub use tag_match::{
    TagCandidate, TagCredentialPick, TagCredentials, TagMatcher, TagPick, TaggedCredential,
};
pub use validate::ProtocolProfileValidator;

use super::MAX_BACKUPS;
use super::store::DeleteError;
use crate::model::{
    FtpProtocolProfile, LocalShellProtocolProfile, ProfileProtocol, ProtocolProfile,
    ProtocolProfileId, RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile,
    SftpProtocolProfile, SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
};
use crate::storage::TypedStore;

/// Why [`ProtocolStores::edit`] refuses a built-in profile.
const BUILTIN_READ_ONLY: &str = "built-in profiles are read-only";

macro_rules! protocol_stores {
    ($($field:ident: $ty:ty => $protocol:ident),* $(,)?) => {
        /// The stored profiles of all nine kinds.
        pub struct ProtocolStores {
            $($field: TypedStore<$ty>,)*
        }

        impl ProtocolStores {
            pub fn open(data_root: &Path) -> io::Result<Self> {
                Ok(Self {
                    $($field: TypedStore::open(data_root, MAX_BACKUPS)?,)*
                })
            }

            /// Calls `visit` with every stored profile and saves the ones it returns `true` for;
            /// returns how many were saved. A profile file that cannot be read stops the visit,
            /// since it might be the one that points at what the caller is about to remove.
            pub fn visit(
                &self,
                visit: &mut dyn FnMut(&mut dyn ProtocolProfile) -> bool,
            ) -> Result<usize, DeleteError> {
                let mut changed = 0;
                $(
                    for id in self.$field.list()? {
                        let Ok(loaded) = self.$field.load(id) else {
                            return Err(DeleteError::Failed(
                                "a protocol profile file could not be read".to_owned(),
                            ));
                        };
                        let mut profile = loaded.into_value();
                        if visit(&mut profile) {
                            self.$field.save(&profile)?;
                            changed += 1;
                        }
                    }
                )*
                Ok(changed)
            }

            /// Calls `edit` with the stored profile `id` of `protocol` and saves it when `edit`
            /// returns `true`; returns whether it saved. A built-in profile has no file to edit
            /// and is refused.
            pub fn edit(
                &self,
                protocol: ProfileProtocol,
                id: ProtocolProfileId,
                edit: &mut dyn FnMut(&mut dyn ProtocolProfile) -> bool,
            ) -> Result<bool, String> {
                if ProfileProtocol::of_builtin(id).is_some() {
                    return Err(BUILTIN_READ_ONLY.to_owned());
                }
                match protocol {
                    $(ProfileProtocol::$protocol => {
                        let mut profile = self
                            .$field
                            .load(id)
                            .map_err(|err| format!("the profile could not be read: {err}"))?
                            .into_value();
                        if !edit(&mut profile) {
                            return Ok(false);
                        }
                        self.$field
                            .save(&profile)
                            .map_err(|err| format!("the profile could not be saved: {err}"))?;
                        Ok(true)
                    })*
                }
            }
        }
    };
}

protocol_stores! {
    ssh: SshProtocolProfile => Ssh,
    sftp: SftpProtocolProfile => Sftp,
    scp: ScpProtocolProfile => Scp,
    telnet: TelnetProtocolProfile => Telnet,
    serial: SerialProtocolProfile => Serial,
    rdp: RdpProtocolProfile => Rdp,
    vnc: VncProtocolProfile => Vnc,
    ftp: FtpProtocolProfile => Ftp,
    local_shell: LocalShellProtocolProfile => LocalShell,
}
