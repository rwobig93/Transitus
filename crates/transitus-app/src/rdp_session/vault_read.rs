//! The vault credentials an RDP connect signs in with, read once per connect: the server's
//! password and the RD Gateway's vault entry. A local entry is read at once on the calling
//! thread (it is only decrypted); a credential that links to an external source is fetched off
//! the UI thread, since a source such as the Bitwarden CLI takes seconds, and the connect goes on
//! when the passwords come back ([`super::Message::VaultRead`]). A locked source that unlocks
//! by asking is asked about through the source unlock hub (a saved session's connect asked
//! before it got here, `SessionLock::defer_sources`, so a skip a moment ago is not asked again).

use std::fmt;
use std::sync::{Arc, Mutex};

use iced::futures::future::BoxFuture;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_core::storage::Loaded;
use transitus_vault::{
    EntryKind, Opened, PendingFetch, SourceError, Vault, VaultEntry, VaultError,
};

use super::account::AccountPrint;
use crate::session_lock::{ExternalSources, Reader, VaultSlot, is_source_blocked};

/// What one credential gave: its password and user name, either of them missing when it has
/// none or could not be read.
#[derive(Clone, Default)]
struct Read {
    /// Shared, not copied, while the connect is in flight; wiped when the last holder drops.
    password: Option<Arc<Secret<String>>>,
    username: Option<String>,
    /// The credential links to a source the administrator policy blocks.
    blocked: bool,
    /// The credential is not a password (a key).
    not_a_password: bool,
}

impl Read {
    fn of(result: transitus_vault::Result<Loaded<VaultEntry>>) -> Self {
        let err = match result {
            Ok(loaded) => {
                let VaultEntry { kind, username, .. } = loaded.into_value();
                return Self {
                    not_a_password: !matches!(kind, EntryKind::Password(_)),
                    password: match kind {
                        EntryKind::Password(password) => Some(Arc::new(password)),
                        EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => None,
                    },
                    username: username
                        .map(|name| name.expose_secret().clone())
                        .filter(|name| !name.trim().is_empty()),
                    blocked: false,
                };
            }
            Err(err) => err,
        };
        if is_source_blocked(&err) {
            return Self {
                blocked: true,
                ..Self::default()
            };
        }
        // A locked vault or source, or a deleted entry, leaves the dialog to ask.
        let quiet = matches!(
            err,
            VaultError::Locked
                | VaultError::EntryNotFound(_)
                | VaultError::Source {
                    error: SourceError::Locked,
                    ..
                }
        );
        if !quiet {
            tracing::warn!(error = %err, "the RDP credential could not be read from the vault");
        }
        Self::default()
    }
}

/// How far reading one credential got on the calling thread.
enum Step {
    Done(Read),
    /// A link whose source is fetched off the UI thread.
    Fetch(PendingFetch),
    /// The same credential as the server's.
    Same,
}

/// The vault passwords of one connect. `Debug` names no secret.
#[derive(Clone, Default)]
pub struct VaultPasswords {
    server: Read,
    gateway: Read,
}

impl fmt::Debug for VaultPasswords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPasswords")
            .field("server", &self.server.password.is_some())
            .field("gateway", &self.gateway.password.is_some())
            .field("blocked", &self.blocked())
            .finish()
    }
}

/// Reading the passwords of a connect: done, or waiting for a source off the UI thread.
pub enum Reading {
    Ready(VaultPasswords),
    Fetching(BoxFuture<'static, VaultPasswords>),
}

impl VaultPasswords {
    /// Starts reading the server credential `server` and the RD Gateway credential `gateway`
    /// (either left out when the connect does not read it) from `slot`'s vault. Only the
    /// links among them wait for [`Reading::Fetching`].
    pub fn start(
        slot: &VaultSlot,
        server: Option<CredentialRef>,
        gateway: Option<CredentialRef>,
    ) -> Reading {
        let Some(vault) = slot.get() else {
            return Reading::Ready(Self::default());
        };
        let sources = slot.sources();
        let open = |id| match sources.open(&vault, id) {
            Ok(Opened::Local(loaded)) => Step::Done(Read::of(Ok(loaded))),
            Ok(Opened::External(pending)) => Step::Fetch(pending),
            Err(err) => Step::Done(Read::of(Err(err))),
        };
        let server_step = server.map_or(Step::Done(Read::default()), open);
        let gateway_step = match gateway {
            Some(id) if Some(id) == server => Step::Same,
            Some(id) => open(id),
            None => Step::Done(Read::default()),
        };
        let fetches = |step: &Step| matches!(step, Step::Fetch(_));
        if !fetches(&server_step) && !fetches(&gateway_step) {
            let server = Self::done(server_step);
            let gateway = match gateway_step {
                Step::Same => server.clone(),
                step => Self::done(step),
            };
            return Reading::Ready(Self { server, gateway });
        }
        let sources = sources.clone();
        Reading::Fetching(Box::pin(async move {
            let server = Self::finish(&sources, &vault, server_step).await;
            let gateway = match gateway_step {
                Step::Same => server.clone(),
                step => Self::finish(&sources, &vault, step).await,
            };
            Self { server, gateway }
        }))
    }

    fn done(step: Step) -> Read {
        match step {
            Step::Done(read) => read,
            Step::Fetch(_) | Step::Same => Read::default(),
        }
    }

    async fn finish(sources: &ExternalSources, vault: &Arc<Mutex<Vault>>, step: Step) -> Read {
        match step {
            Step::Fetch(pending) => Read::of(
                sources
                    .fetch_asking(Arc::clone(vault), pending, Reader::Attended)
                    .await,
            ),
            step => Self::done(step),
        }
    }

    pub fn has_server_password(&self) -> bool {
        self.server.password.is_some()
    }

    /// Whether the server credential was read and is not a password.
    pub fn server_not_a_password(&self) -> bool {
        self.server.not_a_password
    }

    /// A copy of the server password, for the session to own.
    pub fn server_password(&self) -> Option<Secret<String>> {
        copy(self.server.password.as_ref())
    }

    /// The digest of the account the server password signs in with as `username`.
    pub(super) fn server_print(&self, username: &str) -> Option<AccountPrint> {
        let password = self.server.password.as_ref()?;
        Some(AccountPrint::of(username, password))
    }

    /// The server credential's user name: the entry's own, else the linked item's.
    pub fn server_username(&self) -> Option<String> {
        self.server.username.clone()
    }

    /// A copy of the RD Gateway credential's password.
    pub fn gateway_password(&self) -> Option<Secret<String>> {
        copy(self.gateway.password.as_ref())
    }

    pub fn gateway_username(&self) -> Option<String> {
        self.gateway.username.clone()
    }

    /// Whether a credential of the connect links to a source the policy blocks.
    pub fn blocked(&self) -> bool {
        self.server.blocked || self.gateway.blocked
    }
}

fn copy(password: Option<&Arc<Secret<String>>>) -> Option<Secret<String>> {
    password.map(|password| Secret::new(password.expose_secret().clone()))
}
