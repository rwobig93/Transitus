use super::*;
use transitus_core::logging::Secret;
use transitus_ssh::prompt::{
    KeyFileAnswer, PromptKind, PromptRequest, PromptResponse, TrustedX11Request,
};

use crate::session::prompt::EnteredCredential;

/// Which credential sources a registry may use. Everything is on in the app; tests switch off
/// what depends on the machine (agent, `~/.ssh`, Kerberos, cards, security keys).
#[derive(Clone, Debug)]
pub struct AuthSources {
    pub agent: bool,
    /// Directory holding the default identity files (`~/.ssh`); `None` for none.
    pub key_dir: Option<PathBuf>,
    pub kerberos: bool,
    pub smart_card: bool,
    pub security_keys: bool,
}

impl AuthSources {
    /// Every source this machine offers.
    pub fn system() -> Self {
        Self {
            agent: true,
            key_dir: home_dir().map(|home| home.join(".ssh")),
            kerberos: true,
            smart_card: true,
            security_keys: true,
        }
    }

    /// Only prompts (password, keyboard-interactive, passphrases) and stored credentials.
    pub fn prompts_only() -> Self {
        Self {
            agent: false,
            key_dir: None,
            kerberos: false,
            smart_card: false,
            security_keys: false,
        }
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
}

/// OpenSSH's default identity files, in its order.
pub(super) const DEFAULT_KEYS: [&str; 3] = ["id_ed25519", "id_ecdsa", "id_rsa"];
/// OpenSSH's default security key files.
const DEFAULT_SK_KEYS: [&str; 2] = ["id_ed25519_sk", "id_ecdsa_sk"];

/// Test-only record, per thread, of the delegation flag of each Kerberos backend a registry
/// built: a registry does not expose the backend's configuration.
#[cfg(test)]
pub(super) struct DelegationLog;

#[cfg(test)]
thread_local! {
    static DELEGATIONS: std::cell::RefCell<Vec<bool>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
impl DelegationLog {
    pub(super) fn record(backend: &KerberosBackend) {
        DELEGATIONS.with_borrow_mut(|log| log.push(backend.config().delegate_credentials));
    }

    /// The flags recorded since the last call.
    pub(super) fn take() -> Vec<bool> {
        DELEGATIONS.with_borrow_mut(std::mem::take)
    }
}

/// Builds a session's (or a jump hop's) [`AuthRegistry`] from its configuration.
#[derive(Clone)]
pub struct AuthFactory {
    pub sources: AuthSources,
    /// The app's vault, read each time a registry is built: empty without one.
    pub vault: VaultSlot,
    /// Where a stored credential read while the vault is locked asks the user to unlock it.
    pub unlock: Option<UnlockHub>,
    /// Shared by every session so FIDO counter checks span connections.
    pub counters: Arc<dyn CounterStore>,
    /// The effective `pkcs11_module_path` setting, read each time a registry is built.
    pub pkcs11_module: Shared<Option<PathBuf>>,
}

/// Reads stored credentials from the vault; when it is locked, asks the user to unlock it (at
/// most once for the registry it belongs to) and reads again. Skipping leaves the read failing
/// as locked, so authentication goes on to the password prompt.
///
/// A credential that links to an external source is read with the vault released
/// ([`ExternalSources`]); a locked source unlocks from its vault entry when it has one, else
/// the user is asked through the source's hub (also at most once per registry) and the read
/// runs once more. Without a hub (an unattended connect) nobody is asked.
pub struct UnlockingCredentials {
    vault: Arc<Mutex<Vault>>,
    sources: ExternalSources,
    unlock: Option<UnlockHub>,
    asked: AtomicBool,
    asked_source: AtomicBool,
    /// Held while an unlock waits, so the authentication timeout leaves it out.
    pause: Option<AuthPause>,
}

impl UnlockingCredentials {
    pub fn new(vault: Arc<Mutex<Vault>>, unlock: UnlockHub) -> Self {
        Self {
            unlock: Some(unlock),
            ..Self::unattended(vault)
        }
    }

    /// Credentials for a connect nobody watches: nothing is ever asked.
    pub fn unattended(vault: Arc<Mutex<Vault>>) -> Self {
        Self {
            vault,
            sources: ExternalSources::default(),
            unlock: None,
            asked: AtomicBool::new(false),
            asked_source: AtomicBool::new(false),
            pause: None,
        }
    }

    /// Reads link entries by the app's `sources` rules.
    pub fn with_sources(mut self, sources: ExternalSources) -> Self {
        self.sources = sources;
        self
    }

    /// Holds `pause` while an unlock waits on the user.
    pub fn with_pause(mut self, pause: AuthPause) -> Self {
        self.pause = Some(pause);
        self
    }

    fn reader(&self) -> Reader {
        if self.unlock.is_some() {
            Reader::Attended
        } else {
            Reader::Unattended
        }
    }

    /// One read; a locked source is asked about once, while the user can answer.
    async fn read(&self, credential: CredentialRef) -> Result<EntryKind, CredentialError> {
        let reader = self.reader();
        let mut read = self
            .sources
            .read_off_thread(Arc::clone(&self.vault), credential, reader)
            .await;
        if let Some(source) = locked_source(&read)
            && reader == Reader::Attended
            && !self.asked_source.swap(true, Ordering::SeqCst)
        {
            let held = self.pause.as_ref().map(AuthPause::hold);
            let unlocked = self.sources.hub().ask(source).await;
            drop(held);
            if unlocked {
                read = self
                    .sources
                    .read_off_thread(Arc::clone(&self.vault), credential, reader)
                    .await;
            }
        }
        let loaded = read.map_err(CredentialError::from)?;
        if loaded.used_backup() {
            tracing::warn!("ssh credential was read from a vault backup and may be stale");
        }
        Ok(loaded.into_value().kind)
    }
}

impl CredentialProvider for UnlockingCredentials {
    fn resolve(
        &self,
        credential: CredentialRef,
    ) -> BoxFuture<'_, Result<EntryKind, CredentialError>> {
        Box::pin(async move {
            let first = self.read(credential).await;
            let Some(unlock) = &self.unlock else {
                return first;
            };
            if !matches!(first, Err(CredentialError::Locked))
                || self.asked.swap(true, Ordering::SeqCst)
            {
                return first;
            }
            let held = self.pause.as_ref().map(AuthPause::hold);
            let unlocked = unlock.ask().await;
            drop(held);
            if unlocked {
                self.read(credential).await
            } else {
                first
            }
        })
    }
}

/// Lets the credential assigned to a session (or a jump hop) decide its method: read once when
/// each authentication starts, a key puts `publickey` first and a password puts `password`
/// then `keyboard-interactive` first. A credential that cannot be read (deleted, or the vault
/// unlock skipped) leaves the session's own order.
struct CredentialOrder {
    provider: Arc<dyn CredentialProvider>,
    credential: CredentialRef,
}

impl CredentialOrder {
    fn for_kind(kind: &EntryKind) -> AuthOrder {
        match kind {
            EntryKind::Password(_) => AuthFactory::preferring(&[
                AuthMethodKind::Password,
                AuthMethodKind::KeyboardInteractive,
            ]),
            EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => {
                AuthFactory::preferring(&[AuthMethodKind::PublicKey])
            }
        }
    }
}

impl OrderDecider for CredentialOrder {
    fn decide(&self) -> BoxFuture<'_, Option<AuthOrder>> {
        Box::pin(async move {
            match self.provider.resolve(self.credential).await {
                Ok(kind) => Some(Self::for_kind(&kind)),
                Err(err) => {
                    tracing::info!(
                        error = %err,
                        "the session's credential cannot be read; its authentication setting applies"
                    );
                    None
                }
            }
        })
    }
}

impl AuthFactory {
    /// The same factory for a connection nobody is watching: a locked vault reads as locked
    /// and never asks for an unlock.
    pub(super) fn unattended(&self) -> Self {
        Self {
            unlock: None,
            ..self.clone()
        }
    }

    /// The attempt order: `none` first (it discovers the server's methods), then the
    /// session's method, then the rest in the default order.
    pub fn order(method: &SshAuthMethod) -> AuthOrder {
        let preferred = match method {
            SshAuthMethod::Password => AuthMethodKind::Password,
            SshAuthMethod::KeyboardInteractive => AuthMethodKind::KeyboardInteractive,
            SshAuthMethod::PublicKey | SshAuthMethod::Agent => AuthMethodKind::PublicKey,
        };
        Self::preferring(&[preferred])
    }

    /// `none`, then `preferred`, then the rest in the default order.
    fn preferring(preferred: &[AuthMethodKind]) -> AuthOrder {
        AuthOrder::new(
            [AuthMethodKind::None]
                .into_iter()
                .chain(preferred.iter().copied())
                .chain(AuthOrder::DEFAULT),
        )
    }

    /// Reads the vault; an unlock it asks for holds `pause` (an authentication's) meanwhile.
    pub(super) fn credentials(
        &self,
        pause: Option<&AuthPause>,
    ) -> Option<Arc<dyn CredentialProvider>> {
        let vault = self.vault.get()?;
        let sources = self.vault.sources().clone();
        Some(match &self.unlock {
            Some(unlock) => {
                let provider =
                    UnlockingCredentials::new(vault, unlock.clone()).with_sources(sources);
                Arc::new(match pause {
                    Some(pause) => provider.with_pause(pause.clone()),
                    None => provider,
                })
            }
            None => Arc::new(UnlockingCredentials::unattended(vault).with_sources(sources)),
        })
    }

    /// The Kerberos backend a registry gets when the sources include Kerberos; it delegates
    /// the ticket only when the session asks for it.
    pub fn kerberos(&self, delegate_credentials: bool) -> Option<KerberosBackend> {
        self.sources.kerberos.then(|| {
            let backend = KerberosBackend::system(KerberosConfig {
                delegate_credentials,
                ..KerberosConfig::default()
            });
            #[cfg(test)]
            DelegationLog::record(&backend);
            backend
        })
    }

    /// The registry of a session with a credential: the credential's key first, then agent
    /// keys and the default key files, security keys, smart cards, Kerberos (delegating the
    /// ticket when `delegate_credentials`), the stored password and finally a password prompt.
    /// While the vault is locked a stored credential first asks for the vault to be unlocked;
    /// without a vault, or when that is skipped, the password is asked for instead. A
    /// `smartcard_key` restricts the smart card signers to that key.
    ///
    /// A stored credential decides which method goes first ([`CredentialOrder`]); `method`
    /// applies only without one, or when it cannot be read. A stored password also answers
    /// the server's keyboard-interactive password question.
    ///
    /// Without a credential nothing of this is registered: the user is asked how to sign in
    /// first (`prompted_registry`).
    pub fn registry(
        &self,
        method: &SshAuthMethod,
        credential: Option<CredentialRef>,
        delegate_credentials: bool,
        smartcard_key: Option<&SmartCardKeyChoice>,
    ) -> AuthRegistry {
        if credential.is_none() {
            return self.prompted_registry(method, smartcard_key);
        }
        let mut registry = AuthRegistry::standard(Self::order(method));
        let credentials = self.credentials(Some(registry.pause()));
        let stored = credential.zip(credentials.clone());
        if let Some((credential, provider)) = &stored {
            registry
                .set_decider(Arc::new(CredentialOrder {
                    provider: provider.clone(),
                    credential: *credential,
                }))
                .register_keyboard_interactive_password(provider.clone(), *credential);
        }
        // The credential's key goes before the agent's keys, which could otherwise use up the
        // server's authentication attempts first.
        if let Some((credential, _)) = &stored {
            registry.register_signer(Arc::new(LocalKeySigner::new(
                vec![KeySpec::new(KeySource::Vault(*credential))],
                credentials.clone(),
            )));
        }
        if self.sources.agent {
            registry.register_signer(Arc::new(AgentSigner::new(Arc::new(SystemAgent::detect()))));
        }
        let key_dir = self.sources.key_dir.as_deref();
        let keys: Vec<KeySpec> = existing_files(key_dir, &DEFAULT_KEYS)
            .map(|path| KeySpec::new(KeySource::File(path)))
            .collect();
        if !keys.is_empty() {
            registry.register_signer(Arc::new(LocalKeySigner::new(keys, credentials.clone())));
        }
        if self.sources.security_keys {
            let specs: Vec<FidoKeySpec> = existing_files(key_dir, &DEFAULT_SK_KEYS)
                .map(|path| FidoKeySpec::new(FidoKeySource::File(path)))
                .collect();
            if !specs.is_empty() {
                match FidoSigner::platform(specs, self.counters.clone()) {
                    Ok(signer) => {
                        let signer = match &credentials {
                            Some(provider) => signer.with_credentials(provider.clone()),
                            None => signer,
                        };
                        registry.register_signer(Arc::new(signer));
                    }
                    Err(err) => tracing::info!(error = %err, "security keys unavailable"),
                }
            }
        }
        if self.sources.smart_card {
            let filter = smartcard_key.map(KeyFilter::from).unwrap_or_default();
            self.register_smart_card(&mut registry, &filter);
        }
        if let Some(kerberos) = self.kerberos(delegate_credentials) {
            registry.register_gssapi(Arc::new(kerberos));
        }
        if let (Some(credential), Some(provider)) = (credential, credentials) {
            registry.register_password(PasswordSource::Credential {
                provider,
                credential,
            });
        }
        registry.register_password(PasswordSource::Prompt);
        registry
    }

    /// The registry of a session (or jump hop) without a credential: nothing is tried before
    /// the user says at the sign-in prompt how to sign in, a password, a key file or a saved
    /// credential, and only
    /// that is tried. What the session itself names still goes first: the agent's keys when
    /// its authentication is Agent, and its chosen smart card key. Default key files, other
    /// smart card keys, security keys and Kerberos are never tried.
    fn prompted_registry(
        &self,
        method: &SshAuthMethod,
        smartcard_key: Option<&SmartCardKeyChoice>,
    ) -> AuthRegistry {
        // A chosen password goes to `password` unless the session asks for
        // keyboard-interactive; the server's own questions still reach the user either way.
        let order = match method {
            SshAuthMethod::KeyboardInteractive | SshAuthMethod::Password => Self::order(method),
            SshAuthMethod::PublicKey | SshAuthMethod::Agent => {
                Self::preferring(&[AuthMethodKind::PublicKey, AuthMethodKind::Password])
            }
        };
        let mut registry = AuthRegistry::new(order);
        registry.register(Arc::new(transitus_ssh::auth::NoneMethod));
        if matches!(method, SshAuthMethod::Agent) && self.sources.agent {
            registry.register_signer(Arc::new(AgentSigner::new(Arc::new(SystemAgent::detect()))));
        }
        if let Some(key) = smartcard_key
            && self.sources.smart_card
        {
            self.register_smart_card(&mut registry, &KeyFilter::from(key));
        }
        // A saved credential picked at the prompt is read like an assigned one.
        if let Some(credentials) = self.credentials(Some(registry.pause())) {
            registry.sign_in_credentials(credentials);
        }
        registry.prompt_sign_in();
        registry
    }

    /// The PKCS#11 signer, only when a module is configured: loading a discovered module for
    /// every connection would slow down everyone without a card.
    pub(super) fn pkcs11_signer(&self, filter: &KeyFilter) -> Option<SmartCardSigner> {
        let module = self.pkcs11_module.get()?;
        match SmartCardSigner::pkcs11(Some(&module)) {
            Ok(signer) => Some(signer.with_filter(filter.clone())),
            Err(err) => {
                tracing::info!(error = %err, "PKCS#11 smart card signer unavailable");
                None
            }
        }
    }

    fn register_smart_card(&self, registry: &mut AuthRegistry, filter: &KeyFilter) {
        if let Some(signer) = self.pkcs11_signer(filter) {
            registry.register_signer(Arc::new(signer));
        }
        #[cfg(windows)]
        registry.register_signer(Arc::new(
            SmartCardSigner::windows_cng().with_filter(filter.clone()),
        ));
    }
}

pub(super) fn existing_files<'a>(
    dir: Option<&'a Path>,
    names: &'a [&'a str],
) -> impl Iterator<Item = PathBuf> + 'a {
    names
        .iter()
        .filter_map(move |name| dir.map(|dir| dir.join(name)))
        .filter(|path| path.is_file())
}

/// Answers the destination's sign-in question with the password or key file typed for a
/// one-time connect, so it signs in that way without asking; the questions of jump hosts (another
/// host) and every other question go to `inner`. Only the destination's connection is given this
/// prompter: a jump host may have the destination's name. Each authentication of the connect, a retry or
/// a reconnect included, is answered the same way.
pub(super) struct EnteredSignIn {
    inner: Arc<dyn AuthPrompter>,
    host: String,
    credential: EnteredCredential,
}

impl EnteredSignIn {
    /// `inner` answering `host`'s sign-in question with `credential`; `inner` alone when the
    /// credential was not typed.
    pub(super) fn wrap(
        inner: Arc<dyn AuthPrompter>,
        host: &str,
        credential: Option<&EnteredCredential>,
    ) -> Arc<dyn AuthPrompter> {
        match credential {
            Some(
                credential @ (EnteredCredential::Password { .. }
                | EnteredCredential::KeyFile { .. }),
            ) => Arc::new(Self {
                inner,
                host: host.to_owned(),
                credential: credential.clone(),
            }),
            Some(EnteredCredential::Saved(_)) | None => inner,
        }
    }

    fn answer(&self) -> Option<PromptResponse> {
        match &self.credential {
            EnteredCredential::Password { password, .. } => {
                Some(PromptResponse::Answers(vec![Secret::new(
                    password.as_str().to_owned(),
                )]))
            }
            EnteredCredential::KeyFile {
                path, passphrase, ..
            } => Some(PromptResponse::KeyFile(KeyFileAnswer {
                path: path.clone(),
                passphrase: (!passphrase.is_empty())
                    .then(|| Secret::new(passphrase.as_str().to_owned())),
            })),
            EnteredCredential::Saved(_) => None,
        }
    }
}

impl AuthPrompter for EnteredSignIn {
    fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        if matches!(request.kind, PromptKind::SignIn { .. })
            && request.host == self.host
            && let Some(answer) = self.answer()
        {
            return Box::pin(async move { answer });
        }
        self.inner.prompt(request)
    }

    fn confirm_trusted_x11<'a>(&'a self, request: &'a TrustedX11Request) -> BoxFuture<'a, bool> {
        self.inner.confirm_trusted_x11(request)
    }
}
