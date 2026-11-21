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

use crate::api::{CallOrigin, LocalShellAccess, Request, RunKey, TabAccess, TabId};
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
    pub const ALL: [Scope; 16] = [
        Scope::SessionsRead,
        Scope::SessionsWrite,
        Scope::ProfilesWrite,
        Scope::TabsRead,
        Scope::TabsWrite,
        Scope::TabsExec,
        Scope::VaultList,
        Scope::CredentialsWrite,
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
    /// it is given a scope here. The modifiers [`Scope::TabsAny`] and [`Scope::TabsLocal`] are
    /// never the answer: the tab binding and the local shell check apply them instead.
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
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::api::{
        NoParams, ProfileKind, ProfileRequest, SessionRequest, SetDefaultProfileRequest,
    };

    /// The keyring entry of an earlier version: present or not, or failing.
    struct Legacy(RefCell<Result<bool, ()>>);

    impl LegacyTokenStore for Legacy {
        fn remove(&self) -> Result<bool, AuthError> {
            let stored = self.0.replace(Ok(false));
            stored.map_err(|()| AuthError::Keyring("locked".into()))
        }
    }

    fn authenticator() -> Authenticator {
        Authenticator::new(BearerToken::generate().expect("token"))
    }

    #[test]
    fn each_process_gets_a_fresh_token_and_the_stored_one_of_an_earlier_version_goes() {
        let stored = Legacy(RefCell::new(Ok(true)));

        let first = BearerToken::for_this_process(&stored).expect("first start");
        let second = BearerToken::for_this_process(&stored).expect("second start");
        let keyring_down =
            BearerToken::for_this_process(&Legacy(RefCell::new(Err(())))).expect("still starts");

        assert_eq!(*stored.0.borrow(), Ok(false), "removed at the first start");
        assert_ne!(first.expose(), second.expose());
        assert_ne!(keyring_down.expose(), second.expose());
        assert_eq!(first.expose().len(), SECRET_BYTES * 2);
    }

    #[test]
    fn the_handoff_admits_only_the_named_process_or_executable() {
        let me = std::process::id();
        let exe = process_image(me).expect("own executable");
        let elsewhere = exe.with_file_name("not-this-program.exe");

        assert!(OwnerHandoff::Process(me).admits(Some(me)));
        assert!(!OwnerHandoff::Process(me).admits(Some(me + 1)));
        assert!(!OwnerHandoff::Process(me).admits(None));
        assert!(OwnerHandoff::Executable(exe.clone()).admits(Some(me)));
        assert!(!OwnerHandoff::Executable(exe).admits(None));
        assert!(!OwnerHandoff::Executable(elsewhere).admits(Some(me)));
        assert!(!OwnerHandoff::Nobody.admits(Some(me)));
    }

    #[test]
    fn tokens_never_show_in_debug_output() {
        let owner = BearerToken::generate().expect("token");
        let auth = Authenticator::new(BearerToken::generate().expect("token"));
        let scoped = auth
            .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(60))
            .expect("issue");

        assert!(!format!("{owner:?}").contains(owner.expose()));
        assert!(!format!("{scoped:?}").contains(scoped.expose()));
    }

    #[test]
    fn only_the_exact_bearer_token_authenticates_as_owner() {
        let owner = BearerToken::generate().expect("token");
        let text = owner.expose().to_owned();
        let auth = Authenticator::new(owner);
        let mut wrong = text.clone().into_bytes();
        wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };

        assert_eq!(auth.authenticate(&text), Some(Principal::Owner));
        assert_eq!(
            auth.authenticate(&String::from_utf8(wrong).expect("utf8")),
            None
        );
        assert_eq!(auth.authenticate(&text[..10]), None);
        assert_eq!(auth.authenticate(""), None);
    }

    #[test]
    fn a_scoped_token_allows_only_its_scopes() {
        let auth = authenticator();
        let token = auth
            .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(60))
            .expect("issue");

        let principal = auth.authenticate(token.expose()).expect("valid");

        assert_eq!(
            auth.authorize(&principal, Some(Scope::SessionsRead)),
            Ok(())
        );
        assert_eq!(
            auth.authorize(&principal, Some(Scope::SessionsWrite)),
            Err(Denial::MissingScope(Scope::SessionsWrite))
        );
        assert_eq!(auth.authorize(&principal, None), Ok(()));
        assert_eq!(auth.scopes(&principal), vec![Scope::SessionsRead]);
    }

    #[test]
    fn a_scoped_token_with_a_wrong_secret_or_unknown_id_is_rejected() {
        let auth = authenticator();
        let token = auth
            .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(60))
            .expect("issue");
        let (id, _) = token.expose().split_once('.').expect("format");

        assert_eq!(auth.authenticate(&format!("{id}.{}", "0".repeat(64))), None);
        assert_eq!(auth.authenticate(&format!("{}.x", "f".repeat(32))), None);
    }

    #[test]
    fn revoked_and_expired_scoped_tokens_stop_working_for_an_open_connection() {
        let auth = authenticator();
        let revoked = auth
            .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(60))
            .expect("issue");
        let short = auth
            .issue_scoped(&[Scope::SessionsRead], Duration::from_millis(1))
            .expect("issue");
        let revoked_principal = auth.authenticate(revoked.expose()).expect("valid");

        auth.revoke(revoked.id());
        std::thread::sleep(Duration::from_millis(5));

        assert_eq!(
            auth.authorize(&revoked_principal, None),
            Err(Denial::Expired)
        );
        assert_eq!(auth.authenticate(revoked.expose()), None);
        assert_eq!(auth.authenticate(short.expose()), None);
    }

    #[test]
    fn a_run_forgets_its_typed_secrets_when_its_token_is_revoked_or_expires() {
        let auth = authenticator();
        let secrets = Arc::new(RunSecrets::new());
        auth.forget_runs_in(secrets.clone());
        let (revoked, expired, live) = (RunKey::generate(), RunKey::generate(), RunKey::generate());
        let issue = |run: &RunKey, ttl| {
            auth.issue_scoped_for(
                &[Scope::UiPrompt],
                ttl,
                RunClaims::new("sudo.py", true, run.clone()),
            )
            .expect("issue")
        };
        // The secrets are kept before any token is issued: the 1 ms token can expire and be
        // dropped by the next issue, and a secret kept after that would never be forgotten.
        for run in [&revoked, &expired, &live] {
            let typed = crate::api::SecretValue::new(Secret::new("hunter2".to_owned()));
            secrets.keep(run, vec![typed]).expect("kept");
        }
        let token = issue(&revoked, Duration::from_secs(60));
        issue(&expired, Duration::from_millis(1));
        issue(&live, Duration::from_secs(60));

        auth.revoke(token.id());
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(auth.authenticate("unknown.token"), None);

        assert_eq!(secrets.held(&revoked), 0, "revoked");
        assert_eq!(
            secrets.held(&expired),
            0,
            "expired, noticed at the next lookup"
        );
        assert_eq!(secrets.held(&live), 1, "a live run keeps its own");
    }

    #[test]
    fn scoped_tokens_need_a_scope_a_bounded_lifetime_and_a_free_slot() {
        let auth = authenticator();
        let hour = Duration::from_secs(3600);

        assert!(matches!(
            auth.issue_scoped(&[], hour),
            Err(AuthError::InvalidGrant)
        ));
        assert!(matches!(
            auth.issue_scoped(&[Scope::TabsRead], Duration::ZERO),
            Err(AuthError::InvalidGrant)
        ));
        assert!(matches!(
            auth.issue_scoped(&[Scope::TabsRead], MAX_SCOPED_TTL + hour),
            Err(AuthError::InvalidGrant)
        ));
        for _ in 0..MAX_SCOPED_TOKENS {
            auth.issue_scoped(&[Scope::TabsRead], hour).expect("issue");
        }
        assert!(matches!(
            auth.issue_scoped(&[Scope::TabsRead], hour),
            Err(AuthError::TooManyTokens)
        ));
    }

    #[test]
    fn reads_and_writes_need_different_scopes() {
        let id = transitus_core::model::SessionId::random();
        let get = Request::GetSession(SessionRequest { id });
        let delete = Request::DeleteSession(SessionRequest { id });

        assert_eq!(Scope::required_for(&get), Some(Scope::SessionsRead));
        assert_eq!(
            Scope::required_for(&Request::GetEffectiveSession(SessionRequest { id })),
            Some(Scope::SessionsRead)
        );
        assert_eq!(Scope::required_for(&delete), Some(Scope::SessionsWrite));
        assert_eq!(Scope::required_for(&Request::Version(NoParams {})), None);
        let read = Request::GetProfile(ProfileRequest {
            kind: ProfileKind::Color,
            id: uuid::Uuid::nil(),
        });
        let write = Request::SetDefaultProfile(SetDefaultProfileRequest {
            kind: ProfileKind::Color,
            id: None,
        });
        assert_eq!(Scope::required_for(&read), Some(Scope::SessionsRead));
        assert_eq!(Scope::required_for(&write), Some(Scope::ProfilesWrite));
        assert_eq!(
            serde_json::to_value(Scope::ALL).expect("json"),
            serde_json::json!([
                "sessions:read",
                "sessions:write",
                "profiles:write",
                "tabs:read",
                "tabs:write",
                "tabs:exec",
                "vault:list",
                "credentials:write",
                "secrets:read",
                "secrets:write",
                "export:write",
                "import:write",
                "tabs:forward",
                "ui:prompt",
                "tabs:any",
                "tabs:local"
            ])
        );
    }

    #[test]
    fn each_forward_call_needs_the_forward_scope_and_no_other() {
        for (method, params) in [
            ("tabs.forwards", serde_json::json!({ "tab": 1 })),
            (
                "tabs.add_forward",
                serde_json::json!({
                    "tab": 1,
                    "forward": { "kind": "local", "remote_host": "db", "remote_port": 5432 },
                }),
            ),
            (
                "tabs.remove_forward",
                serde_json::json!({ "tab": 1, "id": 2 }),
            ),
        ] {
            let request = Request::from_json(method, params).expect("request");

            assert_eq!(
                Scope::required_for(&request),
                Some(Scope::TabsForward),
                "{method}"
            );
        }
        assert_eq!(Scope::TabsForward.as_str(), "tabs:forward");
    }

    #[test]
    fn writing_an_export_needs_the_export_scope() {
        let request = Request::from_json(
            "export.write",
            serde_json::json!({ "path": "/x", "passphrase": "sec_00000000000000000000000000000000" }),
        )
        .expect("request");

        assert_eq!(Scope::required_for(&request), Some(Scope::ExportWrite));
    }

    #[test]
    fn importing_a_file_needs_the_import_scope_even_for_a_preview() {
        for mode in ["preview", "apply"] {
            let request = Request::from_json(
                "import.apply",
                serde_json::json!({ "path": "/x", "mode": mode,
                                    "passphrase": "sec_00000000000000000000000000000000" }),
            )
            .expect("request");

            assert_eq!(
                Scope::required_for(&request),
                Some(Scope::ImportWrite),
                "{mode}"
            );
        }
        assert_eq!(Scope::ImportWrite.as_str(), "import:write");
    }

    #[test]
    fn finding_vault_entries_by_label_needs_vault_list() {
        let request = Request::from_json("vault.find", serde_json::json!({ "labels": ["a"] }))
            .expect("request");

        assert_eq!(Scope::required_for(&request), Some(Scope::VaultList));
    }

    #[test]
    fn changing_vault_entry_tags_needs_credentials_write_which_no_other_scope_includes() {
        let id = transitus_core::model::CredentialRef::random().0.to_string();
        let set = Request::from_json(
            "vault.set_tags",
            serde_json::json!({ "id": id, "tags": ["core"] }),
        )
        .expect("set");
        let clear =
            Request::from_json("vault.clear_tags", serde_json::json!({ "id": id })).expect("clear");
        let auth = authenticator();
        let others: Vec<Scope> = Scope::ALL
            .into_iter()
            .filter(|scope| *scope != Scope::CredentialsWrite)
            .collect();
        let without = auth
            .issue_scoped(&others, Duration::from_secs(60))
            .expect("token");
        let with = auth
            .issue_scoped(&[Scope::CredentialsWrite], Duration::from_secs(60))
            .expect("token");
        let (without, with) = (principal_of(&auth, &without), principal_of(&auth, &with));

        for request in [&set, &clear] {
            let needed = Scope::required_for(request);
            assert_eq!(
                needed,
                Some(Scope::CredentialsWrite),
                "{}",
                request.method()
            );
            assert_eq!(
                auth.authorize(&without, needed),
                Err(Denial::MissingScope(Scope::CredentialsWrite))
            );
            assert_eq!(auth.authorize(&with, needed), Ok(()));
        }
        assert_eq!(Scope::CredentialsWrite.as_str(), "credentials:write");
    }

    #[test]
    fn reading_and_writing_script_secrets_need_their_own_scopes() {
        let get = Request::from_json("secrets.get", serde_json::json!({ "name": "netbox" }))
            .expect("get");
        let set = Request::from_json(
            "secrets.set",
            serde_json::json!({ "name": "netbox", "value": "v" }),
        )
        .expect("set");

        assert_eq!(Scope::required_for(&get), Some(Scope::SecretsRead));
        assert_eq!(Scope::required_for(&set), Some(Scope::SecretsWrite));
        let auth = authenticator();
        let reader = auth
            .issue_scoped(&[Scope::SecretsRead], Duration::from_secs(60))
            .expect("token");
        let principal = principal_of(&auth, &reader);
        assert_eq!(
            auth.authorize(&principal, Scope::required_for(&get)),
            Ok(())
        );
        assert_eq!(
            auth.authorize(&principal, Scope::required_for(&set)),
            Err(Denial::MissingScope(Scope::SecretsWrite))
        );
    }

    #[test]
    fn claims_without_a_script_or_secrets_reach_none_and_claims_with_them_carry_both() {
        let auth = authenticator();
        let ttl = Duration::from_secs(60);
        let script = ScriptIdentity::parse("network/netbox_sync.py").expect("identity");
        let names = ["nautobot", "netbox", "netbox"]
            .map(|name| ScriptSecretName::parse(name).expect("name"))
            .to_vec();
        let bare = auth
            .issue_scoped_for(
                &[Scope::SecretsRead],
                ttl,
                RunClaims::new("job.py", true, RunKey::generate()),
            )
            .expect("bare");
        let full = auth
            .issue_scoped_for(
                &[Scope::SecretsRead],
                ttl,
                RunClaims::new("job.py", true, RunKey::generate())
                    .with_script(Some(script.clone()))
                    .with_secrets(names),
            )
            .expect("full");

        let bare = auth.origin_of(&principal_of(&auth, &bare)).expect("origin");
        let full = auth.origin_of(&principal_of(&auth, &full)).expect("origin");

        assert_eq!(bare.script(), None);
        assert!(bare.script_secrets().is_empty());
        assert_eq!(full.script(), Some(&script));
        let listed: Vec<&str> = full
            .script_secrets()
            .iter()
            .map(ScriptSecretName::as_str)
            .collect();
        assert_eq!(listed, ["nautobot", "netbox"]);
    }

    #[test]
    fn running_a_command_needs_tabs_exec_not_tabs_write() {
        let request = Request::from_json(
            "tabs.run_command",
            serde_json::json!({ "tab": 1, "command": "uptime", "timeout_ms": 1000 }),
        )
        .expect("request");

        assert_eq!(Scope::required_for(&request), Some(Scope::TabsExec));
        assert_eq!(Scope::TabsExec.as_str(), "tabs:exec");
    }

    #[test]
    fn every_ui_method_needs_ui_prompt() {
        let mut ui_methods = 0;
        for info in Request::METHODS
            .iter()
            .filter(|info| info.namespace() == "ui")
        {
            let params = match info.function() {
                "select" | "checklist" => serde_json::json!({ "options": [{ "value": "a" }] }),
                "choose" => serde_json::json!({ "buttons": [{ "value": "a" }, { "value": "b" }] }),
                "form" => serde_json::json!({ "fields": [{ "name": "a", "type": "string" }] }),
                _ => serde_json::Value::Null,
            };
            let request = Request::from_json(info.name, params).expect(info.name);
            assert_eq!(
                Scope::required_for(&request),
                Some(Scope::UiPrompt),
                "{}",
                info.name
            );
            ui_methods += 1;
        }
        assert_eq!(ui_methods, 7);
    }

    #[test]
    fn every_scope_round_trips_through_its_wire_name() {
        assert_eq!(Scope::ALL.len(), 16);
        assert_eq!(
            serde_json::from_value::<Scope>(serde_json::json!("tabs:local")).expect("parse"),
            Scope::TabsLocal
        );
        for scope in Scope::ALL {
            let json = serde_json::to_value(scope).expect("json");
            assert_eq!(json, scope.as_str());
            assert_eq!(serde_json::from_value::<Scope>(json).expect("parse"), scope);
        }
    }

    #[test]
    fn the_bucket_allows_a_burst_then_refills_at_the_sustained_rate() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(
            RateLimit {
                per_second: 2,
                burst: 3,
            },
            start,
        );

        assert!((0..3).all(|_| bucket.try_take(start)));
        assert!(!bucket.try_take(start));
        assert!(bucket.try_take(start + Duration::from_millis(500)));
        assert!(!bucket.try_take(start + Duration::from_millis(500)));
        assert!(bucket.try_take(start + Duration::from_secs(60)));
    }

    fn principal_of(auth: &Authenticator, token: &ScopedToken) -> Principal {
        auth.authenticate(token.expose()).expect("authenticates")
    }

    #[test]
    fn a_scoped_token_yields_the_origin_it_was_issued_for_until_it_is_revoked() {
        let auth = Authenticator::new(BearerToken::generate().expect("token"));
        let run = RunKey::generate();
        let claims = RunClaims::new("job.py", false, run.clone());

        let token = auth
            .issue_scoped_for(&[Scope::UiPrompt], Duration::from_secs(60), claims)
            .expect("issue");
        let principal = principal_of(&auth, &token);

        assert_eq!(
            auth.origin_of(&principal),
            Some(
                CallOrigin::new("job.py", false)
                    .with_run(run)
                    .with_tab_access(TabAccess::Unbound)
                    .with_local_shells(LocalShellAccess::Refused)
            )
        );
        auth.revoke(token.id());
        assert_eq!(auth.origin_of(&principal), None);
    }

    #[test]
    fn tokens_issued_without_claims_are_nameless_attended_and_never_share_a_run() {
        let auth = Authenticator::new(BearerToken::generate().expect("token"));
        let issue = || {
            auth.issue_scoped(&[Scope::UiPrompt], Duration::from_secs(60))
                .expect("issue")
        };
        let (first, second) = (issue(), issue());

        let first = auth.origin_of(&principal_of(&auth, &first)).expect("live");
        let second = auth.origin_of(&principal_of(&auth, &second)).expect("live");

        assert_eq!((first.label(), first.attended()), ("", true));
        assert!(first.run().is_some() && second.run().is_some());
        assert_ne!(first.run(), second.run());
        assert_eq!(first.tab_access(), TabAccess::Unbound);
    }

    #[test]
    fn a_tokens_tab_binding_lives_on_the_server_side_grant() {
        let auth = Authenticator::new(BearerToken::generate().expect("token"));
        let bound = |tab: u64, scopes: &[Scope]| {
            let claims =
                RunClaims::new("job.py", false, RunKey::generate()).with_tab(Some(TabId(tab)));
            auth.issue_scoped_for(scopes, Duration::from_secs(60), claims)
                .expect("issue")
        };
        let (a, b) = (bound(1, &[Scope::TabsWrite]), bound(2, &[Scope::TabsWrite]));
        let any = bound(1, &[Scope::TabsWrite, Scope::TabsAny]);
        let (pa, pb, pany) = (
            principal_of(&auth, &a),
            principal_of(&auth, &b),
            principal_of(&auth, &any),
        );
        let access =
            |principal: &Principal| auth.origin_of(principal).map(|origin| origin.tab_access());

        assert_eq!(access(&pa), Some(TabAccess::Bound(TabId(1))));
        assert_eq!(access(&pb), Some(TabAccess::Bound(TabId(2))));
        assert_eq!(access(&pany), Some(TabAccess::Any));
        auth.revoke(a.id());
        assert_eq!(access(&pa), None, "a revoked token has no origin");
        assert_eq!(access(&pb), Some(TabAccess::Bound(TabId(2))));
    }

    #[test]
    fn only_a_token_holding_tabs_local_reaches_local_shells() {
        let auth = Authenticator::new(BearerToken::generate().expect("token"));
        let reach = |scopes: &[Scope]| {
            let token = auth
                .issue_scoped(scopes, Duration::from_secs(60))
                .expect("issue");
            auth.origin_of(&principal_of(&auth, &token))
                .map(|origin| origin.local_shells())
        };

        assert_eq!(reach(&[Scope::TabsWrite]), Some(LocalShellAccess::Refused));
        assert_eq!(
            reach(&[Scope::TabsWrite, Scope::TabsLocal]),
            Some(LocalShellAccess::Allowed)
        );
        assert_eq!(
            auth.origin_of(&Principal::Owner)
                .map(|origin| origin.local_shells()),
            Some(LocalShellAccess::Allowed)
        );
    }

    #[test]
    fn the_owner_holds_tabs_any_and_no_method_needs_it() {
        let auth = Authenticator::new(BearerToken::generate().expect("token"));

        assert!(auth.scopes(&Principal::Owner).contains(&Scope::TabsAny));
        assert_eq!(
            auth.origin_of(&Principal::Owner).map(|o| o.tab_access()),
            Some(TabAccess::Any)
        );
        for info in Request::METHODS {
            let Ok(request) = Request::from_json(info.name, serde_json::Value::Null) else {
                continue;
            };
            let needed = Scope::required_for(&request);
            assert_ne!(needed, Some(Scope::TabsAny), "{}", info.name);
            assert_ne!(needed, Some(Scope::TabsLocal), "{}", info.name);
        }
    }

    #[test]
    fn an_owner_without_a_say_is_anonymous_and_attended() {
        let auth = Authenticator::new(BearerToken::generate().expect("token"));

        assert_eq!(
            auth.origin_of(&Principal::Owner),
            Some(CallOrigin::anonymous())
        );
    }

    #[test]
    fn claim_labels_are_cut_and_cleaned_but_only_plain_labels_are_valid() {
        let long = "x".repeat(MAX_LABEL_CHARS + 5);

        let claims = RunClaims::new(&format!("a\nb{long}"), true, RunKey::generate());

        assert_eq!(claims.label.chars().count(), MAX_LABEL_CHARS);
        assert!(claims.label.starts_with("a b"));
        assert!(RunClaims::label_is_valid("deploy.py"));
        assert!(RunClaims::label_is_valid(&"x".repeat(MAX_LABEL_CHARS)));
        assert!(!RunClaims::label_is_valid(&long));
        assert!(!RunClaims::label_is_valid("a\tb"));
    }
}
