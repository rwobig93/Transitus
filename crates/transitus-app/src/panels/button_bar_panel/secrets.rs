//! The vault-backed secret source of a send, its linked-credential reads and the unlock ask.

use super::*;

/// The credential source a vault reference last found locked; the panel's unlock ask unlocks
/// it before the click resumes.
pub(super) type LockedSource = Arc<Mutex<Option<SourceId>>>;

/// Reads passwords and usernames from the app's vault, one credential at a time, at the moment
/// of writing. A credential that links to an external source is read from it with the vault
/// released; a locked source reads as a locked vault and is remembered for [`BarUnlock`].
#[derive(Default)]
pub struct VaultSecrets {
    pub(super) vault: VaultSlot,
    pub(super) locked: LockedSource,
}

impl VaultSecrets {
    pub fn new(vault: VaultSlot) -> Self {
        Self {
            vault,
            locked: LockedSource::default(),
        }
    }

    pub(super) fn read_error(&self, err: &VaultError) -> SecretError {
        match err {
            VaultError::Locked => SecretError::Locked,
            VaultError::EntryNotFound(_) => SecretError::NotFound,
            VaultError::Source {
                source,
                error: SourceError::Locked,
            } => {
                *self.locked.lock_recover() = Some(*source);
                SecretError::Locked
            }
            _ => {
                tracing::warn!(error = %err, "a button's credential could not be read");
                SecretError::Unavailable
            }
        }
    }
}

impl SecretSource for VaultSecrets {
    /// A local entry's password. A link's is fetched off the UI thread before the chunk that
    /// uses it is written ([`LinkReader`]); one that was not reads as unavailable.
    fn password(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        let vault = self.vault.get().ok_or(SecretError::Unavailable)?;
        let opened = self
            .vault
            .sources()
            .open(&vault, credential)
            .map_err(|err| self.read_error(&err))?;
        let entry = match opened {
            Opened::Local(loaded) => loaded.into_value(),
            Opened::External(_) => {
                tracing::warn!("a button's linked credential was not fetched before the write");
                return Err(SecretError::Unavailable);
            }
        };
        match &entry.kind {
            EntryKind::Password(password) => Ok(Secret::new(password.expose_secret().clone())),
            EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => Err(SecretError::NoPassword),
        }
    }

    fn username(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        let vault = self.vault.get().ok_or(SecretError::Unavailable)?;
        let vault = vault.lock_recover();
        vault
            .username(credential)
            .map_err(|err| self.read_error(&err))?
            .map(Secret::new)
            .ok_or(SecretError::NoUsername)
    }

    fn exists(&self, credential: CredentialRef) -> Option<bool> {
        let vault = self.vault.get()?;
        let vault = vault.lock_recover();
        vault
            .list_entries()
            .ok()
            .map(|entries| entries.contains(&credential))
    }
}

/// What fetching one linked credential gave the chunk that uses it.
pub(super) enum LinkRead {
    Password(Secret<String>),
    Failed(SecretError),
    /// The link's source is locked: the panel's unlock ask offers to unlock it.
    Locked(SourceId),
    /// The administrator policy blocks the link's source.
    Blocked,
}

impl LinkRead {
    pub(super) fn of(read: transitus_vault::Result<Loaded<VaultEntry>>) -> Self {
        match read {
            Ok(loaded) => match loaded.into_value().kind {
                EntryKind::Password(password) => Self::Password(password),
                EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => {
                    Self::Failed(SecretError::NoPassword)
                }
            },
            Err(VaultError::Source {
                source,
                error: SourceError::Locked,
            }) => Self::Locked(source),
            Err(err) if is_source_blocked(&err) => Self::Blocked,
            Err(VaultError::Locked) => Self::Failed(SecretError::Locked),
            Err(VaultError::EntryNotFound(_)) => Self::Failed(SecretError::NotFound),
            Err(err) => {
                tracing::warn!(error = %err, "a button's credential could not be read");
                Self::Failed(SecretError::Unavailable)
            }
        }
    }
}

/// The linked credentials one chunk of a plan reads the password of, fetched off the UI thread
/// before the chunk is written, or found blocked. The passwords are wiped when it drops.
pub(super) struct ChunkLinks {
    /// The chunk of the plan they were read for.
    pub(super) chunk: usize,
    pub(super) reads: Vec<(CredentialRef, LinkRead)>,
}

impl ChunkLinks {
    pub(super) fn get(&self, credential: CredentialRef) -> Option<&LinkRead> {
        self.reads
            .iter()
            .find(|(id, _)| *id == credential)
            .map(|(_, read)| read)
    }
}

/// What a chunk's linked credentials need before it is written.
pub(super) enum LinkOpening {
    /// Nothing to fetch; `Some` when a link's source is blocked.
    Ready(Option<ChunkLinks>),
    /// Their sources are read off the UI thread first.
    Fetch(BoxFuture<'static, ChunkLinks>),
}

/// Opens the vault credentials a chunk reads the password of, so the links among them are read
/// from their sources off the UI thread (a source may take seconds) before the chunk is
/// written. Local entries are left to [`VaultSecrets`].
pub(super) struct LinkReader {
    pub(super) vault: VaultSlot,
    /// Shared with [`VaultSecrets`] and [`BarUnlock`].
    pub(super) locked: LockedSource,
}

impl LinkReader {
    pub(super) fn open(&self, chunk: usize, segments: &[Segment], reader: Reader) -> LinkOpening {
        let Some(vault) = self.vault.get() else {
            return LinkOpening::Ready(None);
        };
        let sources = self.vault.sources();
        let mut pending = Vec::new();
        let mut blocked = Vec::new();
        let mut seen = HashSet::new();
        for segment in segments {
            let Segment::Variable(Variable::Vault(id)) = segment else {
                continue;
            };
            if !seen.insert(*id) {
                continue;
            }
            match sources.open(&vault, *id) {
                Ok(Opened::External(fetch)) => pending.push((*id, fetch)),
                Err(err) if is_source_blocked(&err) => blocked.push((*id, LinkRead::Blocked)),
                Ok(Opened::Local(_)) | Err(_) => {}
            }
        }
        // A blocked link fails the chunk whatever the others give.
        if !blocked.is_empty() {
            return LinkOpening::Ready(Some(ChunkLinks {
                chunk,
                reads: blocked,
            }));
        }
        if pending.is_empty() {
            return LinkOpening::Ready(None);
        }
        let sources = sources.clone();
        LinkOpening::Fetch(Box::pin(async move {
            let mut reads = Vec::with_capacity(pending.len());
            for (id, fetch) in pending {
                let read = sources
                    .fetch_off_thread(Arc::clone(&vault), fetch, reader)
                    .await;
                reads.push((id, LinkRead::of(read)));
            }
            ChunkLinks { chunk, reads }
        }))
    }
}

/// The secrets one chunk resolves with: the links read for it, then the vault.
pub(super) struct ChunkSecrets<'a> {
    pub(super) vault: &'a dyn SecretSource,
    pub(super) links: Option<&'a ChunkLinks>,
    pub(super) locked: Option<&'a LockedSource>,
    /// Set when a password was refused because its source is blocked.
    pub(super) blocked: Cell<bool>,
}

impl SecretSource for ChunkSecrets<'_> {
    fn password(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        match self.links.and_then(|links| links.get(credential)) {
            None => self.vault.password(credential),
            Some(LinkRead::Password(password)) => Ok(Secret::new(password.expose_secret().clone())),
            Some(LinkRead::Failed(err)) => Err(*err),
            Some(LinkRead::Locked(source)) => {
                if let Some(locked) = self.locked {
                    *locked.lock_recover() = Some(*source);
                }
                Err(SecretError::Locked)
            }
            Some(LinkRead::Blocked) => {
                self.blocked.set(true);
                Err(SecretError::Unavailable)
            }
        }
    }

    fn username(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        self.vault.username(credential)
    }

    fn exists(&self, credential: CredentialRef) -> Option<bool> {
        self.vault.exists(credential)
    }
}

/// Asks the user to unlock the vault and waits for the answer: the seam that lets a click on a
/// button that needs a locked vault unlock it, and lets tests answer without a dialog.
pub trait UnlockAsk: Send + Sync {
    /// `true` once the vault is unlocked, `false` when the user skipped or nobody can answer.
    fn ask(&self) -> BoxFuture<'static, bool>;
}

impl UnlockAsk for UnlockHub {
    fn ask(&self) -> BoxFuture<'static, bool> {
        let hub = self.clone();
        Box::pin(async move { hub.ask().await })
    }
}

/// The panel's unlock ask: the credential source a reference found locked when there is one,
/// else the vault.
pub(super) struct BarUnlock {
    pub(super) vault: UnlockHub,
    pub(super) sources: ExternalSources,
    pub(super) locked: LockedSource,
}

impl UnlockAsk for BarUnlock {
    fn ask(&self) -> BoxFuture<'static, bool> {
        let locked = self.locked.lock_recover().take();
        match locked {
            Some(source) => {
                let hub = self.sources.hub().clone();
                Box::pin(async move { hub.ask(source).await })
            }
            None => UnlockAsk::ask(&self.vault),
        }
    }
}

/// Reads the scripts a vault entry allows to use its secret, for the buttons a script invokes.
pub trait EntryScriptLists {
    /// The entry's allowed scripts; empty when it names none.
    fn allowed(&self, credential: CredentialRef) -> Result<Vec<ScriptIdentity>, VaultError>;
}

impl EntryScriptLists for VaultSlot {
    fn allowed(&self, credential: CredentialRef) -> Result<Vec<ScriptIdentity>, VaultError> {
        let vault = self.get().ok_or(VaultError::NotInitialized)?;
        vault.lock_recover().allowed_scripts(credential)
    }
}
