//! The eight protocol profile kinds (SSH, SFTP, SCP, Telnet, Serial, RDP, VNC, FTP/FTPS) as
//! [`ProfileKind`](super::ProfileKind)s.
//!
//! - [`kinds`] implements `ProfileKind` for the eight structs of `model::protocol_profile`.
//! - [`migrate`] is [`MigrationRunner`], the one-time steps that move an install to protocol
//!   profiles.
//! - [`defaults`] keeps the default of each protocol in `profiles/protocol/defaults.toml`.
//! - [`validate`] is the check made before a profile is saved.
//! - [`references`] lists the vault entries the stored profiles hold ([`ProtocolProfileUses`]).
//! - [`resolve`] is [`ProtocolProfileSet`], the one resolver of a session's effective settings.
//! - [`chain`] is [`check_connect_through`], the save-time check for connect-through loops.
//! - [`ProtocolStores`] reads and rewrites the stored profiles of every kind, which the delete
//!   guard of the profiles they point at needs.

pub mod chain;
pub mod defaults;
pub mod kinds;
pub mod migrate;
pub mod references;
pub mod resolve;
pub mod validate;

#[cfg(test)]
mod tests;

use std::io;
use std::path::Path;

pub use chain::{
    ChainStep, ConnectChange, ConnectLoop, MAX_CHAIN_HOPS, SessionSnapshot, check_connect_through,
    check_connect_through_in,
};
pub use defaults::{ProtocolDefaults, ProtocolDefaultsStore};
pub use kinds::ProtocolKind;
pub use migrate::{MigrationOutcome, MigrationRunner, StepFailure};
pub use references::{ProfileHolder, ProtocolProfileUses};
pub use resolve::{
    Effective, FieldSource, LegacyTier, Parent, PolicyBaseline, ProfileLayer, ProtocolProfileSet,
    ResolveNotice, Resolved,
};
pub use validate::ProtocolProfileValidator;

use super::MAX_BACKUPS;
use super::store::DeleteError;
use crate::model::{
    FtpProtocolProfile, ProtocolProfile, RdpProtocolProfile, ScpProtocolProfile,
    SerialProtocolProfile, SftpProtocolProfile, SshProtocolProfile, TelnetProtocolProfile,
    VncProtocolProfile,
};
use crate::storage::TypedStore;

macro_rules! protocol_stores {
    ($($field:ident: $ty:ty),* $(,)?) => {
        /// The stored profiles of all eight kinds.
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
        }
    };
}

protocol_stores! {
    ssh: SshProtocolProfile,
    sftp: SftpProtocolProfile,
    scp: ScpProtocolProfile,
    telnet: TelnetProtocolProfile,
    serial: SerialProtocolProfile,
    rdp: RdpProtocolProfile,
    vnc: VncProtocolProfile,
    ftp: FtpProtocolProfile,
}
