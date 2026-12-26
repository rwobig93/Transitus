//! Who may call the local API: the owner token of the serving process and the processes it hands
//! owner rights to (the owner, every scope), short-lived scoped tokens issued for script runners
//! such as the Python runner, and the per-connection rate limit.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use transitus_core::logging::Secret;
use transitus_core::model::{ScriptIdentity, ScriptSecretName};

use crate::api::{
    CallOrigin, CredentialAccess, LocalShellAccess, Request, RunKey, TabAccess, TabId,
};
use crate::host::RunSecrets;

use super::process_image;

/// Random bytes in the bearer token and in a scoped token's secret part.
const SECRET_BYTES: usize = 32;

/// Random bytes in a scoped token's public id.
const ID_BYTES: usize = 16;

/// The longest a scoped token may live.
pub const MAX_SCOPED_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Scoped tokens alive at once; issuing beyond this fails instead of growing without bound.
const MAX_SCOPED_TOKENS: usize = 64;

/// The longest label a token or an owner connection may carry for its run, in characters.
pub const MAX_LABEL_CHARS: usize = 120;

/// The keyring entry earlier versions stored the owner token under.
const KEYRING_SERVICE: &str = "transitus-local-api";
const KEYRING_ACCOUNT: &str = "bearer-token";

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("the operating system's random number generator failed")]
    Random,
    #[error("the OS keyring failed: {0}")]
    Keyring(String),
    #[error("a scoped token needs at least one scope and a lifetime of up to 24 hours")]
    InvalidGrant,
    #[error("too many scoped tokens are active")]
    TooManyTokens,
}

/// What a scoped token allows. Owners (the bearer token) hold every scope; `api.version` needs
/// none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Scope {
    /// Read saved sessions, folders, profiles and button bars.
    #[serde(rename = "sessions:read")]
    SessionsRead,
    /// Create, change, move and delete saved sessions and folders.
    #[serde(rename = "sessions:write")]
    SessionsWrite,
    /// Create, change and delete profiles and set their defaults. Reading profiles needs
    /// `sessions:read`.
    #[serde(rename = "profiles:write")]
    ProfilesWrite,
    /// List tabs and read or wait for their text.
    #[serde(rename = "tabs:read")]
    TabsRead,
    /// Open, disconnect and type into tabs, broadcast and run buttons.
    #[serde(rename = "tabs:write")]
    TabsWrite,
    /// Run commands on terminal tabs and read what they print (`tabs.run_command`). The
    /// strongest tab scope and not part of `tabs:write`: in exec mode a command runs on an
    /// existing connection without anything appearing in the tab.
    #[serde(rename = "tabs:exec")]
    TabsExec,
    /// List vault entry ids (never secrets).
    #[serde(rename = "vault:list")]
    VaultList,
    /// Set and clear the tags of vault entries (`vault.set_tags`, `vault.clear_tags`). Tags pick
    /// the credential of a session that names none, so this decides which entry such a session
    /// signs in with; it never reads or writes a secret, a label or a user name.
    #[serde(rename = "credentials:write")]
    CredentialsWrite,
    /// Use any vault entry as the login of the sessions and profiles the caller saves, in the
    /// button texts it saves, for the tags it sets and as the login of a forward it starts. A
    /// modifier like `tabs:any`: no method needs it, it widens what `sessions:write`,
    /// `profiles:write`, `credentials:write` and `tabs:forward` may do (see
    /// [`crate::api::CredentialAccess`]). It never reads a secret, and an entry's allowed scripts
    /// still apply.
    #[serde(rename = "credentials:assign")]
    CredentialsAssign,
    /// Read script secrets (`secrets.get`): only those the run's manifest lists under `secrets`
    /// and whose allowed scripts name the run's script.
    #[serde(rename = "secrets:read")]
    SecretsRead,
    /// Create or replace script secrets (`secrets.set`) under the same conditions; a secret it
    /// creates allows only the writing script.
    #[serde(rename = "secrets:write")]
    SecretsWrite,
    /// Write an encrypted export file of the saved configuration (`export.write`), without
    /// credentials. `import:write` reads one back.
    #[serde(rename = "export:write")]
    ExportWrite,
    /// Read an encrypted export file and import it (`import.apply`), for a preview too, since it
    /// reads a file of the user's. An import is applied only after the user confirms it in
    /// Transitus, or in a headless run started with `--allow-import`; credentials in the file are
    /// never imported and settings an administrator manages never change.
    #[serde(rename = "import:write")]
    ImportWrite,
    /// List, start and stop the port forwards of a connected SSH tab (`tabs.forwards`,
    /// `tabs.add_forward`, `tabs.remove_forward`). A forward opens a listener, so it has a scope
    /// of its own; the administrator's forwarding policy still applies.
    #[serde(rename = "tabs:forward")]
    TabsForward,
    /// Ask the user questions in dialogs (`ui.*`); reaches nothing else.
    #[serde(rename = "ui:prompt")]
    UiPrompt,
    /// Act on any tab, not only the one the run was started from. A modifier: no method needs
    /// it, it widens what the tab scopes reach (see [`crate::api::TabAccess`]).
    #[serde(rename = "tabs:any")]
    TabsAny,
    /// Open, type into and run commands in local shell tabs. A modifier like `tabs:any`: without
    /// it the tab scopes never reach a local shell, and `sessions:write` cannot save one (see
    /// [`crate::api::LocalShellAccess`]). Reading a local shell tab needs only `tabs:read`.
    #[serde(rename = "tabs:local")]
    TabsLocal,
}

impl Scope {
    pub const ALL: [Scope; 17] = [
        Scope::SessionsRead,
        Scope::SessionsWrite,
        Scope::ProfilesWrite,
        Scope::TabsRead,
        Scope::TabsWrite,
        Scope::TabsExec,
        Scope::VaultList,
        Scope::CredentialsWrite,
        Scope::CredentialsAssign,
        Scope::SecretsRead,
        Scope::SecretsWrite,
        Scope::ExportWrite,
        Scope::ImportWrite,
        Scope::TabsForward,
        Scope::UiPrompt,
        Scope::TabsAny,
        Scope::TabsLocal,
    ];

    /// The scope a request needs. Exhaustive on purpose: a new API method does not compile until
    /// it is given a scope here. The modifiers [`Scope::TabsAny`], [`Scope::TabsLocal`] and
    /// [`Scope::CredentialsAssign`] are never the answer: the tab binding, the local shell check
    /// and the credential check apply them instead.
    pub fn required_for(request: &Request) -> Option<Scope> {
        use Request as R;
        match request {
            R::Version(_) | R::RunInfo(_) | R::SetProgress(_) | R::SetResult(_) => None,
            R::ListSessions(_)
            | R::GetSession(_)
            | R::GetEffectiveSession(_)
            | R::ListFolders(_)
            | R::ListProfiles(_)
            | R::GetDefaultProfile(_)
            | R::GetProfile(_)
            | R::ListButtonBars(_) => Some(Scope::SessionsRead),
            R::CreateProfile(_)
            | R::UpdateProfile(_)
            | R::DeleteProfile(_)
            | R::SetDefaultProfile(_) => Some(Scope::ProfilesWrite),
            R::CreateSession(_)
            | R::UpdateSession(_)
            | R::MoveSession(_)
            | R::DeleteSession(_)
            | R::CreateFolder(_)
            | R::RenameFolder(_)
            | R::MoveFolder(_)
            | R::DeleteFolder(_) => Some(Scope::SessionsWrite),
            R::ListTabs(_)
            | R::ReadScreen(_)
            | R::ReadScrollback(_)
            | R::ReadText(_)
            | R::WaitFor(_) => Some(Scope::TabsRead),
            R::Connect(_)
            | R::Disconnect(_)
            | R::SendText(_)
            | R::SendKeys(_)
            | R::Broadcast(_)
            | R::InvokeButton(_) => Some(Scope::TabsWrite),
            R::RunCommand(_) => Some(Scope::TabsExec),
            R::ListVault(_) | R::FindVault(_) => Some(Scope::VaultList),
            R::SetVaultTags(_) | R::ClearVaultTags(_) => Some(Scope::CredentialsWrite),
            R::GetScriptSecret(_) => Some(Scope::SecretsRead),
            R::SetScriptSecret(_) => Some(Scope::SecretsWrite),
            R::WriteExport(_) => Some(Scope::ExportWrite),
            R::ImportApply(_) => Some(Scope::ImportWrite),
            R::Forwards(_) | R::AddForward(_) | R::RemoveForward(_) => Some(Scope::TabsForward),
            R::Confirm(_)
            | R::Select(_)
            | R::Choose(_)
            | R::Checklist(_)
            | R::Input(_)
            | R::Form(_)
            | R::Secret(_) => Some(Scope::UiPrompt),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::SessionsRead => "sessions:read",
            Scope::SessionsWrite => "sessions:write",
            Scope::ProfilesWrite => "profiles:write",
            Scope::TabsRead => "tabs:read",
            Scope::TabsWrite => "tabs:write",
            Scope::TabsExec => "tabs:exec",
            Scope::VaultList => "vault:list",
            Scope::CredentialsWrite => "credentials:write",
            Scope::CredentialsAssign => "credentials:assign",
            Scope::SecretsRead => "secrets:read",
            Scope::SecretsWrite => "secrets:write",
            Scope::ExportWrite => "export:write",
            Scope::ImportWrite => "import:write",
            Scope::TabsForward => "tabs:forward",
            Scope::UiPrompt => "ui:prompt",
            Scope::TabsAny => "tabs:any",
            Scope::TabsLocal => "tabs:local",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The owner token of one serving process: whoever presents it is the owner. It is made fresh
/// when the process starts serving and lives only in its memory, never in the keyring or a
/// file. It never appears in `Debug` output or logs.
#[derive(Debug)]
pub struct BearerToken(Secret<String>);

impl BearerToken {
    /// A fresh random token.
    pub fn generate() -> Result<Self, AuthError> {
        Ok(Self(Secret::new(random_hex(SECRET_BYTES)?)))
    }

    /// A fresh token for this process, after removing the one earlier versions kept in
    /// `legacy`. A removal that fails is logged and does not stop the start.
    pub fn for_this_process(legacy: &dyn LegacyTokenStore) -> Result<Self, AuthError> {
        match legacy.remove() {
            Ok(true) => {
                tracing::info!("local API: removed the old stored owner token")
            }
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(%err, "local API: the old stored owner token could not be removed");
            }
        }
        Self::generate()
    }

    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

/// Where earlier versions kept the owner token between runs; it is only removed now.
pub trait LegacyTokenStore {
    /// Removes the stored token; `false` when there was none.
    fn remove(&self) -> Result<bool, AuthError>;
}

/// The OS keyring entry (Windows Credential Manager, the Secret Service on Linux) earlier
/// versions kept the owner token in, where any program of the user could read it.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeyringTokenStore;

impl LegacyTokenStore for KeyringTokenStore {
    fn remove(&self) -> Result<bool, AuthError> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT).map_err(keyring_error)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(err) => Err(keyring_error(err)),
        }
    }
}

/// Keeps only the error text; some keyring errors carry the raw bytes that failed to decode.
fn keyring_error(err: keyring::Error) -> AuthError {
    AuthError::Keyring(err.to_string())
}

/// Which connecting processes `rpc.owner_handoff` makes owners without the owner token. The
/// operating system already limits connections to the user (and to high integrity for an
/// elevated server); this narrows owner rights to one program. It is no boundary against code
/// of the same user, which can run that program or read the memory of either process, and the
/// process is identified by its id, which a process that exits frees for reuse.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum OwnerHandoff {
    /// Nobody: only the owner token makes an owner.
    #[default]
    Nobody,
    /// Processes running this executable file, `transitus-cli` installed with the server.
    Executable(PathBuf),
    /// One process (tests, and clients in the serving process).
    Process(u32),
}

impl OwnerHandoff {
    /// Whether the process `peer` (`None` when the platform did not say) may take owner rights.
    pub(crate) fn admits(&self, peer: Option<u32>) -> bool {
        let Some(peer) = peer else {
            return false;
        };
        match self {
            Self::Nobody => false,
            Self::Process(pid) => *pid == peer,
            Self::Executable(exe) => match process_image(peer) {
                Ok(image) => same_file(&image, exe),
                Err(err) => {
                    tracing::warn!(%err, peer, "local API: the executable of a client is unknown");
                    false
                }
            },
        }
    }
}

/// Whether both paths name the same existing file, compared after resolving links and, on
/// Windows, case and short names.
fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// The public half of a scoped token, used to revoke it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TokenId(String);

impl fmt::Display for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who a scoped token's run is, as its issuer states it: the script's name, whether anyone
/// attends it, its key, the tab it was started from, the script's identity and the script
/// secrets its manifest lists. Every call the token makes carries them as its [`CallOrigin`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunClaims {
    /// At most [`MAX_LABEL_CHARS`] characters of plain text.
    pub label: String,
    pub attended: bool,
    pub run: RunKey,
    /// The tab the run is bound to; `None` binds it to no tab. A token holding
    /// [`Scope::TabsAny`] may act on every tab whatever this says.
    pub tab: Option<TabId>,
    /// The identity of the script the run is for, as the host derived it from the file it runs;
    /// `None` reaches no script secret.
    pub script: Option<ScriptIdentity>,
    /// The script secret names the script's manifest lists; empty reaches none.
    pub secrets: Vec<ScriptSecretName>,
}

impl RunClaims {
    /// Claims for the run `run` of `label`, bound to no tab, without a script identity or
    /// script secrets; a label that is too long is cut and its control characters become
    /// spaces.
    pub fn new(label: &str, attended: bool, run: RunKey) -> Self {
        Self {
            label: Self::clean_label(label),
            attended,
            run,
            tab: None,
            script: None,
            secrets: Vec::new(),
        }
    }

    /// The same claims for a run bound to `tab` (to none for `None`).
    #[must_use]
    pub fn with_tab(mut self, tab: Option<TabId>) -> Self {
        self.tab = tab;
        self
    }

    /// The same claims for a run of the script `script` (of no known script for `None`).
    #[must_use]
    pub fn with_script(mut self, script: Option<ScriptIdentity>) -> Self {
        self.script = script;
        self
    }

    /// The same claims listing `secrets`, the script secret names of the script's manifest.
    #[must_use]
    pub fn with_secrets(mut self, secrets: Vec<ScriptSecretName>) -> Self {
        self.secrets = secrets;
        self
    }

    /// `label` cut to [`MAX_LABEL_CHARS`] characters with its control characters replaced by
    /// spaces, so [`RunClaims::label_is_valid`] accepts it.
    pub fn clean_label(label: &str) -> String {
        label
            .chars()
            .take(MAX_LABEL_CHARS)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    }

    /// The claims of a token whose issuer names no run: nameless, attended, a key of its own.
    pub fn anonymous() -> Self {
        Self::new("", true, RunKey::generate())
    }

    /// Whether `label` is plain text of at most [`MAX_LABEL_CHARS`] characters.
    pub fn label_is_valid(label: &str) -> bool {
        label.chars().count() <= MAX_LABEL_CHARS && !label.chars().any(char::is_control)
    }

    /// The origin of a call made with a token holding `scopes`.
    fn origin(&self, scopes: &[Scope]) -> CallOrigin {
        let access = TabAccess::for_run(scopes.contains(&Scope::TabsAny), self.tab);
        CallOrigin::new(self.label.clone(), self.attended)
            .with_run(self.run.clone())
            .with_tab_access(access)
            .with_local_shells(LocalShellAccess::for_run(
                scopes.contains(&Scope::TabsLocal),
            ))
            .with_credential_access(CredentialAccess::Scoped {
                assign: scopes.contains(&Scope::CredentialsAssign),
            })
            .with_script(self.script.clone())
            .with_script_secrets(self.secrets.iter().cloned())
    }
}

/// A short-lived token limited to some scopes, for a script runner to hand to its child
/// process instead of the bearer token. The token text is `<id>.<secret>`.
#[derive(Debug)]
pub struct ScopedToken {
    id: TokenId,
    token: Secret<String>,
    expires_in: Duration,
}

impl ScopedToken {
    pub fn id(&self) -> &TokenId {
        &self.id
    }

    /// The text a client authenticates with.
    pub fn expose(&self) -> &str {
        self.token.expose_secret()
    }

    pub fn expires_in(&self) -> Duration {
        self.expires_in
    }
}

/// An authenticated connection's identity, re-checked before every request so revoking or
/// expiring a scoped token takes effect at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Principal {
    Owner,
    Scoped(TokenId),
}

/// Why an authenticated principal may not run a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Denial {
    /// The scoped token expired or was revoked.
    Expired,
    MissingScope(Scope),
}

struct Grant {
    secret: Secret<String>,
    scopes: Vec<Scope>,
    claims: RunClaims,
    expires_at: Instant,
}

/// Checks presented tokens (in constant time) and issues and revokes scoped tokens. Shared by
/// the server and whoever issues tokens in process (the runner). A scoped token stands for
/// one run: when it is revoked, or found expired, the run's typed secrets are forgotten.
pub struct Authenticator {
    owner: BearerToken,
    scoped: Mutex<HashMap<TokenId, Grant>>,
    secrets: Mutex<Option<Arc<RunSecrets>>>,
    owner_script_claims: AtomicBool,
}

impl Authenticator {
    pub fn new(owner: BearerToken) -> Self {
        Self {
            owner,
            scoped: Mutex::new(HashMap::new()),
            secrets: Mutex::new(None),
            owner_script_claims: AtomicBool::new(false),
        }
    }

    /// Lets owner connections name a script identity (`rpc.set_origin`, `rpc.issue_token`), or
    /// stops them; off until allowed. With an identity an owner connection reads every script
    /// secret that script lists and may read, and any program of the user can get one (by
    /// running `transitus-cli`), so only the user's choice turns it on. Issuing in process is
    /// not affected.
    pub fn allow_owner_script_claims(&self, allowed: bool) {
        self.owner_script_claims.store(allowed, Ordering::SeqCst);
    }

    /// Whether owner connections may name a script identity, see
    /// [`Self::allow_owner_script_claims`].
    pub fn owner_script_claims_allowed(&self) -> bool {
        self.owner_script_claims.load(Ordering::SeqCst)
    }

    /// The store whose runs end with their tokens; [`crate::rpc::RpcServer::new`] sets the
    /// store of the API it serves.
    pub fn forget_runs_in(&self, secrets: Arc<RunSecrets>) {
        *self.secrets.lock().unwrap_or_else(PoisonError::into_inner) = Some(secrets);
    }

    /// Forgets the secrets of the run of `grant`, whose token just ended.
    fn ended(&self, grant: &Grant) {
        if let Some(secrets) = &*self.secrets.lock().unwrap_or_else(PoisonError::into_inner) {
            secrets.forget_run(&grant.claims.run);
        }
    }

    /// Issues a token allowing only `scopes` for `ttl` (at most [`MAX_SCOPED_TTL`]) for a
    /// nameless, attended caller with a key of its own, as [`RunClaims::anonymous`] says.
    pub fn issue_scoped(&self, scopes: &[Scope], ttl: Duration) -> Result<ScopedToken, AuthError> {
        self.issue_scoped_for(scopes, ttl, RunClaims::anonymous())
    }

    /// Issues a token allowing only `scopes` for `ttl` (at most [`MAX_SCOPED_TTL`]) whose calls
    /// are made as the run `claims` name.
    pub fn issue_scoped_for(
        &self,
        scopes: &[Scope],
        ttl: Duration,
        claims: RunClaims,
    ) -> Result<ScopedToken, AuthError> {
        if scopes.is_empty() || ttl.is_zero() || ttl > MAX_SCOPED_TTL {
            return Err(AuthError::InvalidGrant);
        }
        let now = Instant::now();
        let mut grants = self.grants();
        if grants.len() >= MAX_SCOPED_TOKENS {
            return Err(AuthError::TooManyTokens);
        }
        let id = TokenId(random_hex(ID_BYTES)?);
        let secret = random_hex(SECRET_BYTES)?;
        let token = Secret::new(format!("{id}.{secret}"));
        grants.insert(
            id.clone(),
            Grant {
                secret: Secret::new(secret),
                scopes: scopes.to_vec(),
                claims,
                expires_at: now + ttl,
            },
        );
        Ok(ScopedToken {
            id,
            token,
            expires_in: ttl,
        })
    }

    /// Ends a scoped token at once, and with it the secrets of its run; unknown ids are
    /// ignored.
    pub fn revoke(&self, id: &TokenId) {
        if let Some(grant) = self.grants().remove(id) {
            self.ended(&grant);
        }
    }

    pub(crate) fn authenticate(&self, presented: &str) -> Option<Principal> {
        let presented = presented.as_bytes();
        if bool::from(presented.ct_eq(self.owner.expose().as_bytes())) {
            return Some(Principal::Owner);
        }
        let dot = presented.iter().position(|&b| b == b'.')?;
        let id = TokenId(String::from_utf8(presented[..dot].to_vec()).ok()?);
        let grants = self.grants();
        let grant = grants.get(&id)?;
        let matches = presented[dot + 1..].ct_eq(grant.secret.expose_secret().as_bytes());
        (bool::from(matches) && grant.expires_at > Instant::now()).then_some(Principal::Scoped(id))
    }

    pub(crate) fn authorize(
        &self,
        principal: &Principal,
        needed: Option<Scope>,
    ) -> Result<(), Denial> {
        let Principal::Scoped(id) = principal else {
            return Ok(());
        };
        let grants = self.grants();
        let grant = grants
            .get(id)
            .filter(|grant| grant.expires_at > Instant::now())
            .ok_or(Denial::Expired)?;
        match needed {
            Some(scope) if !grant.scopes.contains(&scope) => Err(Denial::MissingScope(scope)),
            _ => Ok(()),
        }
    }

    /// The caller a principal's calls are made as: the claims of a live scoped token, nameless
    /// and attended for the owner (its connection may say otherwise). `None` for a scoped token
    /// that expired or was revoked, whose calls must not run.
    pub(crate) fn origin_of(&self, principal: &Principal) -> Option<CallOrigin> {
        match principal {
            Principal::Owner => Some(CallOrigin::anonymous()),
            Principal::Scoped(id) => self
                .grants()
                .get(id)
                .filter(|grant| grant.expires_at > Instant::now())
                .map(|grant| grant.claims.origin(&grant.scopes)),
        }
    }

    pub(crate) fn scopes(&self, principal: &Principal) -> Vec<Scope> {
        match principal {
            Principal::Owner => Scope::ALL.to_vec(),
            Principal::Scoped(id) => self
                .grants()
                .get(id)
                .map(|grant| grant.scopes.clone())
                .unwrap_or_default(),
        }
    }

    /// The live scoped tokens. Expired ones are dropped first and their runs end, so a run's
    /// secrets go at the latest when its token is next looked at after it expired.
    fn grants(&self) -> MutexGuard<'_, HashMap<TokenId, Grant>> {
        let mut grants = self.scoped.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        grants.retain(|_, grant| {
            let live = grant.expires_at > now;
            if !live {
                self.ended(grant);
            }
            live
        });
        grants
    }
}

/// Requests a connection may make: `per_second` sustained, up to `burst` at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimit {
    pub per_second: u32,
    pub burst: u32,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            per_second: 50,
            burst: 100,
        }
    }
}

/// The time source of the rate limit; the system clock unless a test supplies its own.
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> Instant + Send + Sync>);

impl Clock {
    pub fn system() -> Self {
        Self::from_fn(Instant::now)
    }

    pub fn from_fn(now: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
        Self(Arc::new(now))
    }

    pub(crate) fn now(&self) -> Instant {
        (self.0)()
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::system()
    }
}

impl fmt::Debug for Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Clock")
    }
}

/// A token bucket over [`RateLimit`], starting full.
#[derive(Debug)]
pub(crate) struct TokenBucket {
    limit: RateLimit,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub(crate) fn new(limit: RateLimit, now: Instant) -> Self {
        Self {
            limit,
            tokens: f64::from(limit.burst),
            last: now,
        }
    }

    pub(crate) fn try_take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * f64::from(self.limit.per_second))
            .min(f64::from(self.limit.burst));
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn random_hex(bytes: usize) -> Result<String, AuthError> {
    let mut raw = vec![0u8; bytes];
    getrandom::fill(&mut raw).map_err(|_| AuthError::Random)?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests;
