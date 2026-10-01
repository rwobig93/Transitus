use std::collections::{HashMap, HashSet};
use std::io;

use transitus_core::button_bar::{ButtonAction, Segment};
use transitus_core::model::{
    ButtonBar, ButtonBarId, ColorProfileId, CredentialRef, Folder, FolderId, HighlightProfileId,
    KeepaliveProfileId, ProtocolConfig, ProxyRef, Session, SessionId, SshConfigProfile,
    SshConfigProfileId,
};
use transitus_core::storage::{LoadError, StoredEntity, TypedStore};
use transitus_core::variables::Variable;
use transitus_vault::{KdfParams, Vault, VaultEntry, VaultError};

use crate::bundle::{Entities, ImportBundle};
use crate::error::{ImportError, Result};
use crate::format::{Envelope, Passphrase};
use crate::stores::Stores;

/// Which items to export. A folder brings its whole subtree; every exported folder and
/// session brings its ancestor folders, and every session its jump-host sessions and SSH
/// config profile, so the set imports into an empty store intact. References to items that
/// no longer exist are exported as they are.
#[derive(Clone, Debug, Default)]
pub struct Selection {
    pub folders: Vec<FolderId>,
    pub sessions: Vec<SessionId>,
    pub color_profiles: Vec<ColorProfileId>,
    pub highlight_profiles: Vec<HighlightProfileId>,
    pub keepalive_profiles: Vec<KeepaliveProfileId>,
    pub ssh_config_profiles: Vec<SshConfigProfileId>,
    pub button_bars: Vec<ButtonBarId>,
    /// Off unless explicitly requested: then every credential the exported sessions,
    /// proxies and button strings refer to is included, still only inside the encrypted file.
    pub include_credentials: bool,
}

impl Selection {
    /// Every stored item, without credentials: a full backup.
    pub fn everything(stores: &Stores) -> io::Result<Self> {
        Ok(Self {
            folders: stores.folders.list()?,
            sessions: stores.sessions.list()?,
            color_profiles: stores.color_profiles.list()?,
            highlight_profiles: stores.highlight_profiles.list()?,
            keepalive_profiles: stores.keepalive_profiles.list()?,
            ssh_config_profiles: stores.ssh_config_profiles.list()?,
            button_bars: stores.button_bars.list()?,
            include_credentials: false,
        })
    }
}

/// Builds native export files. There is no plaintext output: [`Exporter::export`] always
/// encrypts, and [`Exporter::bundle`] only returns in-memory data.
pub struct Exporter<'a> {
    stores: &'a Stores,
    vault: Option<&'a Vault>,
    pub(crate) kdf: KdfParams,
}

impl<'a> Exporter<'a> {
    pub fn new(stores: &'a Stores) -> Self {
        Self {
            stores,
            vault: None,
            kdf: KdfParams::RECOMMENDED,
        }
    }

    /// The unlocked vault credentials are read from; needed only with
    /// [`Selection::include_credentials`].
    #[must_use]
    pub fn with_vault(mut self, vault: &'a Vault) -> Self {
        self.vault = Some(vault);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_kdf(mut self, kdf: KdfParams) -> Self {
        self.kdf = kdf;
        self
    }

    /// Encrypts the selection under `passphrase` into a complete export file.
    pub fn export(&self, selection: &Selection, passphrase: &Passphrase) -> Result<Vec<u8>> {
        let payload = self.bundle(selection)?.to_payload()?;
        Envelope::seal(&payload, passphrase, self.kdf)
    }

    /// Resolves the selection (see [`Selection`]) into the items an export holds.
    pub fn bundle(&self, selection: &Selection) -> Result<ImportBundle> {
        let stores = self.stores;
        let tree = Tree::load(stores)?;
        let subtree = tree.subtree(&selection.folders)?;
        let sessions = tree.sessions(&subtree, &selection.sessions)?;
        let folders = tree.folders(subtree, &sessions);
        let ssh_config_profiles = self.ssh_config_profiles(selection, &sessions)?;
        let button_bars = load(&stores.button_bars, &selection.button_bars)?;
        let credentials = if selection.include_credentials {
            self.credentials(&sessions, &button_bars)?
        } else {
            Vec::new()
        };
        Ok(ImportBundle {
            entities: Entities {
                folders,
                sessions,
                color_profiles: load(&stores.color_profiles, &selection.color_profiles)?,
                highlight_profiles: load(
                    &stores.highlight_profiles,
                    &selection.highlight_profiles,
                )?,
                keepalive_profiles: load(
                    &stores.keepalive_profiles,
                    &selection.keepalive_profiles,
                )?,
                ssh_config_profiles,
                button_bars,
            },
            credentials,
            unmapped: Vec::new(),
        })
    }

    /// The selected profiles plus those the exported sessions use and that still exist.
    fn ssh_config_profiles(
        &self,
        selection: &Selection,
        sessions: &[Session],
    ) -> Result<Vec<SshConfigProfile>> {
        let store = &self.stores.ssh_config_profiles;
        let mut profiles = load(store, &selection.ssh_config_profiles)?;
        let selected: HashSet<SshConfigProfileId> = profiles.iter().map(|p| p.id).collect();
        let used: HashSet<SshConfigProfileId> = sessions
            .iter()
            .filter_map(|session| match &session.protocol {
                ProtocolConfig::Ssh(ssh) => ssh.algorithm_profile,
                _ => None,
            })
            .filter(|id| !selected.contains(id))
            .collect();
        for id in used {
            match store.load(id) {
                Ok(profile) => profiles.push(profile.into_value()),
                Err(LoadError::NotFound(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }
        profiles.sort_by_key(|profile| profile.id.0);
        Ok(profiles)
    }

    fn credentials(&self, sessions: &[Session], bars: &[ButtonBar]) -> Result<Vec<VaultEntry>> {
        let vault = self
            .vault
            .filter(|vault| vault.is_unlocked())
            .ok_or(ImportError::VaultRequired)?;
        let mut refs: Vec<CredentialRef> = Vec::new();
        for session in sessions {
            refs.extend(session.protocol.credential());
            if let Some(ProxyRef::Http { credential, .. } | ProxyRef::Socks { credential, .. }) =
                session.protocol.proxy()
            {
                refs.extend(*credential);
            }
        }
        for button in bars.iter().flat_map(|bar| &bar.buttons) {
            if let ButtonAction::SendString(text) = &button.action {
                refs.extend(text.segments().iter().filter_map(|segment| match segment {
                    Segment::Variable(Variable::Vault(credential)) => Some(*credential),
                    _ => None,
                }));
            }
        }
        refs.sort_by_key(|credential| credential.0);
        refs.dedup();
        let mut entries = Vec::with_capacity(refs.len());
        for credential in refs {
            match vault.get_entry(credential) {
                Ok(entry) => entries.push(entry.into_value()),
                // A dangling reference has no secret to export.
                Err(VaultError::EntryNotFound(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(entries)
    }
}

/// Loads exactly `ids`, sorted by id; a missing id is an error.
fn load<T: StoredEntity>(store: &TypedStore<T>, ids: &[T::Id]) -> Result<Vec<T>> {
    let unique: HashSet<T::Id> = ids.iter().copied().collect();
    let mut items = unique
        .into_iter()
        .map(|id| Ok(store.load(id)?.into_value()))
        .collect::<Result<Vec<T>>>()?;
    items.sort_by_key(|item| T::id_uuid(item.id()));
    Ok(items)
}

/// Every stored folder and session, for subtree and ancestor resolution.
struct Tree {
    folders: HashMap<FolderId, Folder>,
    sessions: HashMap<SessionId, Session>,
}

impl Tree {
    fn load(stores: &Stores) -> Result<Self> {
        let folders = load(&stores.folders, &stores.folders.list()?)?;
        let sessions = load(&stores.sessions, &stores.sessions.list()?)?;
        Ok(Self {
            folders: folders.into_iter().map(|f| (f.id, f)).collect(),
            sessions: sessions.into_iter().map(|s| (s.id, s)).collect(),
        })
    }

    /// The selected folders and all their descendants.
    fn subtree(&self, selected: &[FolderId]) -> Result<HashSet<FolderId>> {
        let mut children: HashMap<FolderId, Vec<FolderId>> = HashMap::new();
        for folder in self.folders.values() {
            if let Some(parent) = folder.parent {
                children.entry(parent).or_default().push(folder.id);
            }
        }
        let mut subtree = HashSet::new();
        let mut stack = Vec::new();
        for &id in selected {
            if !self.folders.contains_key(&id) {
                return Err(LoadError::NotFound(id.0.to_string()).into());
            }
            stack.push(id);
        }
        while let Some(id) = stack.pop() {
            if subtree.insert(id) {
                stack.extend(children.get(&id).into_iter().flatten().copied());
            }
        }
        Ok(subtree)
    }

    /// Selected sessions, sessions in `subtree`, and their jump hosts, transitively.
    fn sessions(
        &self,
        subtree: &HashSet<FolderId>,
        selected: &[SessionId],
    ) -> Result<Vec<Session>> {
        let mut stack: Vec<SessionId> = self
            .sessions
            .values()
            .filter(|session| subtree.contains(&session.folder))
            .map(|session| session.id)
            .collect();
        for &id in selected {
            if !self.sessions.contains_key(&id) {
                return Err(LoadError::NotFound(id.0.to_string()).into());
            }
            stack.push(id);
        }
        let mut picked = HashSet::new();
        while let Some(id) = stack.pop() {
            let Some(session) = self.sessions.get(&id) else {
                continue;
            };
            if picked.insert(id)
                && let Some(ProxyRef::Session(jump)) = session.protocol.proxy()
            {
                stack.push(*jump);
            }
        }
        let mut sessions: Vec<Session> =
            picked.iter().map(|id| self.sessions[id].clone()).collect();
        sessions.sort_by_key(|session| session.id.0);
        Ok(sessions)
    }

    /// `subtree` plus the ancestor chain of every exported folder and session.
    fn folders(&self, subtree: HashSet<FolderId>, sessions: &[Session]) -> Vec<Folder> {
        let starts: Vec<FolderId> = subtree
            .iter()
            .copied()
            .chain(sessions.iter().map(|session| session.folder))
            .collect();
        let mut picked = subtree;
        for start in starts {
            let mut seen = HashSet::new();
            let mut current = Some(start);
            while let Some(id) = current {
                let Some(folder) = self.folders.get(&id) else {
                    break;
                };
                if !seen.insert(id) {
                    break;
                }
                picked.insert(id);
                current = folder.parent;
            }
        }
        let mut folders: Vec<Folder> = picked.iter().map(|id| self.folders[id].clone()).collect();
        folders.sort_by_key(|folder| folder.id.0);
        folders
    }
}
