//! Which profile of each protocol is its default, kept in `profiles/protocol/defaults.toml`.
//!
//! A file of its own, not a table of `profiles/defaults.toml`: older builds rewrite that whole
//! file, so a build that does not know the table would drop it.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::kinds::ProtocolKind;
use crate::model::{ProfileProtocol, ProtocolProfileId};
use crate::profiles::MAX_BACKUPS;
use crate::profiles::defaults::{DefaultFor, DefaultsError};
use crate::storage::{LoadError, Loaded, SingletonStore, Versioned};

const FILE_NAME: &str = "defaults.toml";

/// The saved defaults, one optional profile id per protocol.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtocolDefaults {
    pub ssh: Option<ProtocolProfileId>,
    pub sftp: Option<ProtocolProfileId>,
    pub scp: Option<ProtocolProfileId>,
    pub telnet: Option<ProtocolProfileId>,
    pub serial: Option<ProtocolProfileId>,
    pub rdp: Option<ProtocolProfileId>,
    pub vnc: Option<ProtocolProfileId>,
    pub ftp: Option<ProtocolProfileId>,
    /// Absent in files written before local shells; an older build drops it on its next save, so
    /// the Local shell default falls back to the built-in profile there.
    pub local_shell: Option<ProtocolProfileId>,
    pub schema_version: u32,
}

impl ProtocolDefaults {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn get(&self, protocol: ProfileProtocol) -> Option<ProtocolProfileId> {
        match protocol {
            ProfileProtocol::Ssh => self.ssh,
            ProfileProtocol::Sftp => self.sftp,
            ProfileProtocol::Scp => self.scp,
            ProfileProtocol::Telnet => self.telnet,
            ProfileProtocol::Serial => self.serial,
            ProfileProtocol::Rdp => self.rdp,
            ProfileProtocol::Vnc => self.vnc,
            ProfileProtocol::Ftp => self.ftp,
            ProfileProtocol::LocalShell => self.local_shell,
        }
    }

    pub fn set(&mut self, protocol: ProfileProtocol, id: Option<ProtocolProfileId>) {
        let slot = match protocol {
            ProfileProtocol::Ssh => &mut self.ssh,
            ProfileProtocol::Sftp => &mut self.sftp,
            ProfileProtocol::Scp => &mut self.scp,
            ProfileProtocol::Telnet => &mut self.telnet,
            ProfileProtocol::Serial => &mut self.serial,
            ProfileProtocol::Rdp => &mut self.rdp,
            ProfileProtocol::Vnc => &mut self.vnc,
            ProfileProtocol::Ftp => &mut self.ftp,
            ProfileProtocol::LocalShell => &mut self.local_shell,
        };
        *slot = id;
    }
}

impl Default for ProtocolDefaults {
    fn default() -> Self {
        Self {
            ssh: None,
            sftp: None,
            scp: None,
            telnet: None,
            serial: None,
            rdp: None,
            vnc: None,
            ftp: None,
            local_shell: None,
            schema_version: Self::SCHEMA_VERSION,
        }
    }
}

impl Versioned for ProtocolDefaults {
    const SCHEMA_VERSION: u32 = ProtocolDefaults::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// [`DefaultFor`] every protocol kind, over `<data dir>/profiles/protocol/defaults.toml`.
pub struct ProtocolDefaultsStore {
    store: SingletonStore<ProtocolDefaults>,
}

impl ProtocolDefaultsStore {
    fn open(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            store: SingletonStore::open(
                &data_root.join("profiles").join("protocol"),
                FILE_NAME,
                MAX_BACKUPS,
            )?,
        })
    }

    /// The default of every protocol under `data_root`, from one read of the file; none when it
    /// cannot be read. The text says so when that is because a newer version wrote it.
    pub(crate) fn read_all(data_root: &Path) -> (ProtocolDefaults, Option<String>) {
        match Self::open(data_root) {
            Ok(store) => store.read(),
            Err(err) => {
                tracing::warn!(error = %err, "the protocol default profiles could not be read");
                (ProtocolDefaults::default(), None)
            }
        }
    }

    fn read(&self) -> (ProtocolDefaults, Option<String>) {
        // Read each time: another handle or process may have changed it since this one opened.
        match self.store.load() {
            Ok(loaded) => (loaded.into_value(), None),
            Err(LoadError::NotFound(_)) => (ProtocolDefaults::default(), None),
            Err(err) => {
                tracing::warn!(error = %err, "the protocol default profiles could not be read");
                let newer = matches!(err, LoadError::NewerVersion { .. }).then(|| err.to_string());
                (ProtocolDefaults::default(), newer)
            }
        }
    }
}

impl<P: ProtocolKind> DefaultFor<P> for ProtocolDefaultsStore {
    fn open_for(data_root: &Path) -> io::Result<Self> {
        Self::open(data_root)
    }

    fn get(&self) -> Option<ProtocolProfileId> {
        self.read().0.get(P::PROTOCOL)
    }

    fn set(&mut self, id: Option<ProtocolProfileId>) -> Result<(), DefaultsError> {
        // Re-read under the store's lock, so a change to another protocol made meanwhile is kept.
        let updated = self.store.update(|stored| {
            let mut next = stored.map(Loaded::into_value).unwrap_or_default();
            next.set(P::PROTOCOL, id);
            Ok::<_, DefaultsError>((next, ()))
        });
        if let Err(err) = updated {
            // A file of a newer version is not damaged.
            if matches!(self.store.load(), Err(LoadError::NewerVersion { .. })) {
                return Err(err);
            }
            // A damaged file with no backup cannot be merged with; write over it.
            let mut next = ProtocolDefaults::default();
            next.set(P::PROTOCOL, id);
            self.store.save(&next)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SshProtocolProfile;

    #[test]
    fn setting_a_default_does_not_replace_a_newer_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store =
            <ProtocolDefaultsStore as DefaultFor<SshProtocolProfile>>::open_for(dir.path())
                .expect("open");
        let path = store.store.path().to_owned();
        let newer = "schema_version = 2\n";
        std::fs::write(&path, newer).expect("write");

        let set = DefaultFor::<SshProtocolProfile>::set(&mut store, None);

        assert!(set.is_err());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), newer);
    }
}
