use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};

use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{
    ButtonBarId, CredentialRef, PortForwardSpec, ScriptIdentity, ScriptSecretName, SessionId,
};
use transitus_core::profiles::protocol::TagCredentials;

use super::error::{ApiError, ErrorKind};
use super::export::{ExportJob, ExportWritten};
use super::forwards::ForwardInfo;
use super::import::{ImportJob, ImportReport};
use super::model::{
    CommandOutput, RunInfo, ScreenText, SendResult, TabId, TabInfo, VaultMatch, WaitMatch,
};
use super::prompt::{UiAnswer, UiPrompt};
use super::report::RunUpdate;
use super::request::{ButtonAnswers, RunCommandSpec, TabTargets, WaitPattern};
use super::text::{ReadTextSpec, TextPage};
use super::validators::ProfileValidators;

/// The future a [`Host`] operation returns.
pub type HostFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + Send + 'a>>;

/// Names one script run, so a dialog or a later claim can tell this run from another. It is a
/// label, not a secret: it is printed in logs and travels in the clear over the local API.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RunKey(String);

impl RunKey {
    const BYTES: usize = 16;

    /// A new random key (128 bits as hex). Without an OS random source it is still unique in
    /// this process.
    pub fn generate() -> Self {
        let mut raw = [0u8; Self::BYTES];
        if getrandom::fill(&mut raw).is_err() {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let count = u128::from(COUNTER.fetch_add(1, Ordering::Relaxed));
            raw = (nanos ^ (count << 64) ^ u128::from(std::process::id())).to_be_bytes();
        }
        Self(raw.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    /// The key a client sent: exactly 32 hex digits, normalized to lowercase.
    pub fn parse(text: &str) -> Option<Self> {
        (text.len() == Self::BYTES * 2 && text.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| Self(text.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RunKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Which tabs a caller may act on. A script run is bound to the tab it was started from
/// unless its manifest holds the `tabs:any` scope; [`super::Api::call_as`] refuses every call
/// that targets another tab ([`super::TabTargets`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabAccess {
    /// Every tab: the owner, anonymous callers and runs holding `tabs:any`.
    Any,
    /// Only this tab.
    Bound(TabId),
    /// No tab: a run started without one (a CLI run without `--tab`).
    Unbound,
}

impl TabAccess {
    /// The access of a script run: [`TabAccess::Any`] when its scopes include `tabs:any`,
    /// otherwise bound to `tab`, or to none.
    pub fn for_run(any_tab: bool, tab: Option<TabId>) -> Self {
        match (any_tab, tab) {
            (true, _) => Self::Any,
            (false, Some(tab)) => Self::Bound(tab),
            (false, None) => Self::Unbound,
        }
    }

    /// The tab a bound caller is bound to.
    pub fn bound_tab(self) -> Option<TabId> {
        match self {
            Self::Bound(tab) => Some(tab),
            Self::Any | Self::Unbound => None,
        }
    }

    /// Fails unless a call of `method` that targets `targets` stays within this access.
    pub fn admit(self, method: &str, targets: &TabTargets) -> Result<(), ApiError> {
        let bound = match (self, targets) {
            (_, TabTargets::None) | (Self::Any, _) => return Ok(()),
            (Self::Unbound, _) => {
                return Err(ApiError::new(
                    ErrorKind::TabNotBound,
                    format!(
                        "`{method}` acts on a tab, but this run is not bound to one; start it \
                         from a tab, pass --tab to transitus-cli, or declare the `tabs:any` API \
                         scope"
                    ),
                ));
            }
            (Self::Bound(bound), _) => bound,
        };
        let tabs: &[TabId] = match targets {
            TabTargets::One(tab) => std::slice::from_ref(tab),
            TabTargets::Many(tabs) => tabs,
            TabTargets::None => &[],
            TabTargets::Dynamic => {
                return Err(ApiError::new(
                    ErrorKind::TabOutOfScope,
                    format!(
                        "this run is bound to tab {} and `{method}` with this target may reach \
                         other tabs; name tab {} instead, or declare the `tabs:any` API scope",
                        bound.0, bound.0
                    ),
                ));
            }
        };
        let others: Vec<String> = tabs
            .iter()
            .filter(|tab| **tab != bound)
            .map(|tab| tab.0.to_string())
            .collect();
        if others.is_empty() {
            return Ok(());
        }
        Err(ApiError::new(
            ErrorKind::TabOutOfScope,
            format!(
                "this run is bound to tab {} and may not act on tab {}; declare the `tabs:any` \
                 API scope to act on other tabs",
                bound.0,
                others.join(", ")
            ),
        ))
    }
}

/// Whether a caller may reach local shells: a local shell runs commands on this computer as the
/// user, outside any script sandbox, so opening one (`sessions.connect`), saving one
/// (`sessions.create`, `sessions.update`) and typing or running commands in one (`tabs.send_*`,
/// `tabs.run_command`, `broadcast.send`, `button_bars.invoke`) need the `tabs:local` scope.
/// Reading a local shell tab does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalShellAccess {
    /// The owner, anonymous callers and runs holding `tabs:local`.
    Allowed,
    /// A run without `tabs:local`.
    Refused,
}

impl LocalShellAccess {
    /// The access of a script run, by whether its scopes include `tabs:local`.
    pub fn for_run(holds_scope: bool) -> Self {
        if holds_scope {
            Self::Allowed
        } else {
            Self::Refused
        }
    }

    pub fn allowed(self) -> bool {
        self == Self::Allowed
    }

    /// Fails a refused call of `method` that reaches the local shell tabs `local` (none passes).
    pub fn admit_tabs(self, method: &str, local: &[TabId]) -> Result<(), ApiError> {
        if self.allowed() || local.is_empty() {
            return Ok(());
        }
        let tabs: Vec<String> = local.iter().map(|tab| tab.0.to_string()).collect();
        Err(ApiError::new(
            ErrorKind::TabOutOfScope,
            format!(
                "`{method}` reaches local shell tab {}; acting on a local shell needs the \
                 `tabs:local` API scope",
                tabs.join(", ")
            ),
        ))
    }

    /// Fails a refused call of `method` that opens or saves a local shell session.
    pub fn admit_session(self, method: &str) -> Result<(), ApiError> {
        if self.allowed() {
            return Ok(());
        }
        Err(ApiError::denied(format!(
            "`{method}` acts on a local shell session, which needs the `tabs:local` API scope"
        )))
    }
}

/// The vault entries the host may type for a caller, such as the `{vault:...}` and
/// `{vault-user:...}` tokens of a button it invokes: those the `vault` list of its script's
/// manifest names. Every other caller, the local API's owner and scoped tokens included, gets
/// none, since vault secrets never leave Transitus through the API.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultAccess {
    /// Each entry once.
    entries: Vec<CredentialRef>,
    /// The script the grant is for, which an entry's allowed scripts are checked against.
    script: Option<ScriptIdentity>,
}

impl VaultAccess {
    /// No vault entry.
    pub fn none() -> Self {
        Self::default()
    }

    /// The entries `entries` names.
    pub fn only(entries: impl IntoIterator<Item = CredentialRef>) -> Self {
        let mut unique = Vec::new();
        for entry in entries {
            if !unique.contains(&entry) {
                unique.push(entry);
            }
        }
        Self {
            entries: unique,
            script: None,
        }
    }

    /// The same grant for the script `script`, which an entry that lists its allowed scripts
    /// checks.
    #[must_use]
    pub fn for_script(mut self, script: Option<ScriptIdentity>) -> Self {
        self.script = script;
        self
    }
}

impl SecretGrant for VaultAccess {
    fn allows(&self, credential: CredentialRef) -> bool {
        self.entries.contains(&credential)
    }

    fn script(&self) -> Option<&ScriptIdentity> {
        self.script.as_ref()
    }
}

/// The vault entries a caller may make the login of a session or profile it saves, name in a
/// button text, tag, or make the login of a forward. Apart from
/// [`VaultAccess`], so a caller that may assign an entry does not gain having it typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialAccess {
    /// Every entry, without a check: the owner and anonymous callers.
    Any,
    /// The caller of a scoped token: a Python run or another program, which has no `vault` list.
    Scoped {
        /// The token holds `credentials:assign`, which covers every entry.
        assign: bool,
    },
    /// A run whose manifest can list entries.
    Limited {
        /// The entries the script's manifest lists under `vault`, each once.
        entries: Vec<CredentialRef>,
        /// The run holds `credentials:assign`, which covers every entry.
        assign: bool,
    },
}

impl CredentialAccess {
    /// The access of a run with the `vault` list `entries`, and with `credentials:assign` when
    /// `assign`.
    pub fn limited(entries: impl IntoIterator<Item = CredentialRef>, assign: bool) -> Self {
        Self::Limited {
            entries: VaultAccess::only(entries).entries,
            assign,
        }
    }
}

/// Who makes an API call, as the caller's trusted side knows it (the script host, a token's
/// claims), never as a request says: a label that names the caller to the user, whether
/// anyone is there to answer a dialog, the run it belongs to, the tabs it may act on, whether
/// it may reach local shells, the vault entries the host may type for it and the ones it may
/// assign, and the script's identity and the script secrets its manifest lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallOrigin {
    label: String,
    attended: bool,
    run: Option<RunKey>,
    tab: TabAccess,
    local_shells: LocalShellAccess,
    vault: VaultAccess,
    credentials: CredentialAccess,
    script: Option<ScriptIdentity>,
    /// Sorted, each name once.
    script_secrets: Vec<ScriptSecretName>,
}

impl CallOrigin {
    /// The most script secret names one caller may list, as many as a vault holds.
    pub const MAX_SCRIPT_SECRETS: usize = 256;

    /// The most vault entries an owner connection may name as assignable for its run.
    pub const MAX_CREDENTIALS: usize = 256;

    /// A caller that may act on every tab, local shells included, and assign every vault entry,
    /// until [`CallOrigin::with_tab_access`], [`CallOrigin::with_local_shells`] and
    /// [`CallOrigin::with_credential_access`] say otherwise. It is no script, lists no script
    /// secret and has no vault entry typed for it.
    pub fn new(label: impl Into<String>, attended: bool) -> Self {
        Self {
            label: label.into(),
            attended,
            run: None,
            tab: TabAccess::Any,
            local_shells: LocalShellAccess::Allowed,
            vault: VaultAccess::none(),
            credentials: CredentialAccess::Any,
            script: None,
            script_secrets: Vec::new(),
        }
    }

    /// A caller without a name or run that someone attends: every call until its caller says
    /// otherwise.
    pub fn anonymous() -> Self {
        Self::new(String::new(), true)
    }

    /// The same caller as part of run `run`.
    #[must_use]
    pub fn with_run(mut self, run: RunKey) -> Self {
        self.run = Some(run);
        self
    }

    /// The caller's name, such as the script's file name; empty when unknown.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Whether a user can answer a dialog; an unattended call never reaches [`Host::ui`].
    pub fn attended(&self) -> bool {
        self.attended
    }

    /// The run the call belongs to; `None` for a caller that is not a script run.
    pub fn run(&self) -> Option<&RunKey> {
        self.run.as_ref()
    }

    /// The same caller limited to the tabs `access` allows.
    #[must_use]
    pub fn with_tab_access(mut self, access: TabAccess) -> Self {
        self.tab = access;
        self
    }

    /// The tabs the caller may act on.
    pub fn tab_access(&self) -> TabAccess {
        self.tab
    }

    /// The same caller with local shells as `access` allows.
    #[must_use]
    pub fn with_local_shells(mut self, access: LocalShellAccess) -> Self {
        self.local_shells = access;
        self
    }

    /// Whether the caller may reach local shells.
    pub fn local_shells(&self) -> LocalShellAccess {
        self.local_shells
    }

    /// The same caller with the vault entries `access` names typed for it.
    #[must_use]
    pub fn with_vault(mut self, access: VaultAccess) -> Self {
        self.vault = access;
        self
    }

    /// The vault entries the host may type for the caller.
    pub fn vault(&self) -> &VaultAccess {
        &self.vault
    }

    /// The same caller allowed to assign the vault entries `access` says.
    #[must_use]
    pub fn with_credential_access(mut self, access: CredentialAccess) -> Self {
        self.credentials = access;
        self
    }

    /// The vault entries the caller may make the login of what it saves.
    pub fn credential_access(&self) -> &CredentialAccess {
        &self.credentials
    }

    /// The same caller as a run of the script `script`, as the host derived it from the file
    /// it runs (of no known script for `None`).
    #[must_use]
    pub fn with_script(mut self, script: Option<ScriptIdentity>) -> Self {
        self.script = script;
        self
    }

    /// The identity of the script the caller runs; `None` for a caller that is not a script
    /// run, which reaches no script secret.
    pub fn script(&self) -> Option<&ScriptIdentity> {
        self.script.as_ref()
    }

    /// The same caller listing `names`, the script secret names of the script's manifest.
    #[must_use]
    pub fn with_script_secrets(
        mut self,
        names: impl IntoIterator<Item = ScriptSecretName>,
    ) -> Self {
        let mut names: Vec<_> = names.into_iter().collect();
        names.sort_unstable();
        names.dedup();
        self.script_secrets = names;
        self
    }

    /// The script secret names the caller's manifest lists, sorted.
    pub fn script_secrets(&self) -> &[ScriptSecretName] {
        &self.script_secrets
    }

    /// Whether the caller's manifest lists the script secret `name`.
    pub fn lists_script_secret(&self, name: &ScriptSecretName) -> bool {
        self.script_secrets.binary_search(name).is_ok()
    }

    /// What `run.info` tells the caller about itself.
    pub fn info(&self) -> RunInfo {
        RunInfo {
            tab: self.tab.bound_tab(),
            any_tab: self.tab == TabAccess::Any,
            attended: self.attended,
            label: (!self.label.is_empty()).then(|| self.label.clone()),
        }
    }
}

/// The script run that holds a tab: only it may write to the tab until the run ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabHolder {
    pub run: RunKey,
    /// The run's name, such as the script's file name, for the message of a refused call.
    pub label: String,
}

/// Who asks a host to broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastCaller {
    pub local_shells: LocalShellAccess,
    /// The run the call belongs to; `None` for a caller that is not a script run.
    pub run: Option<RunKey>,
}

/// The live side of the API, implemented by the GUI over its existing session machinery
/// (the `Sessions`, the send, the button execution, the unlocked vault), so a scripted
/// action is the same action a user takes. [`super::Api`] adds the timeout and cancellation
/// around every call; a host future must stop its work when dropped.
///
/// Every operation on a tab that does not exist fails with `NotFound`, and text operations on
/// an RDP or file-manager tab (and any read or wait on a VNC tab) fail with `InvalidRequest`.
pub trait Host: Send + Sync {
    /// The checks a profile write makes beyond what `transitus-core` can check, the same ones
    /// the profile editors make. A host that has none keeps the default (core checks only).
    fn profile_validators(&self) -> ProfileValidators {
        ProfileValidators::default()
    }

    /// Every open tab. A local shell tab must say so in [`TabInfo::local_shell`]: the check of
    /// `tabs:local` on calls naming a tab reads it there.
    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>>;

    /// Opens a tab for a saved session and starts connecting; resolves once the tab is open.
    fn connect(&self, session: SessionId) -> HostFuture<'_, TabInfo>;

    fn disconnect(&self, tab: TabId) -> HostFuture<'_, ()>;

    // Port forwards of a connected SSH tab. [`super::Api`] has checked the scope, the tab
    // binding, any hold on the tab and that the forward is well formed; the host checks the
    // rest as the UI does (an SSH tab that is connected, the administrator policy, the SOCKS
    // login, the limit of 32), applies a change to the current connection only and never saves
    // it to the session. A host without live forwards keeps these defaults.

    /// The forwards running on `tab`, oldest first.
    fn forwards(&self, _tab: TabId) -> HostFuture<'_, Vec<ForwardInfo>> {
        Box::pin(async { Err(no_live_forwards()) })
    }

    /// Starts `spec` on `tab`'s current connection and resolves with it and its resolved port.
    fn add_forward(&self, _tab: TabId, _spec: PortForwardSpec) -> HostFuture<'_, ForwardInfo> {
        Box::pin(async { Err(no_live_forwards()) })
    }

    /// Stops forward `id` of `tab`'s current connection.
    fn remove_forward(&self, _tab: TabId, _id: u64) -> HostFuture<'_, ()> {
        Box::pin(async { Err(no_live_forwards()) })
    }

    /// Writes bytes to the tab's terminal input path, the same one typing uses; a VNC tab is typed
    /// into with the text and keys the bytes stand for, and reports how many characters it has
    /// no key for (a terminal tab reports none).
    fn send(&self, tab: TabId, bytes: Vec<u8>) -> HostFuture<'_, SendResult>;

    fn read_screen(&self, tab: TabId) -> HostFuture<'_, ScreenText>;

    /// The newest `lines` scrollback lines, oldest first.
    fn read_scrollback(&self, tab: TabId, lines: u32) -> HostFuture<'_, Vec<String>>;

    /// One page of the tab's text as `spec` describes: `ReadTextSpec::page` over the terminal's rows.
    /// Remote display and file-manager tabs are `InvalidRequest`. The text is never logged. A host
    /// that cannot read text keeps this default.
    fn read_text(&self, _tab: TabId, _spec: ReadTextSpec) -> HostFuture<'_, TextPage> {
        Box::pin(async {
            Err(ApiError::new(
                ErrorKind::Unavailable,
                "this host cannot read tab text",
            ))
        })
    }

    /// Resolves at the first match of `pattern` in the tab's screen or scrollback text,
    /// checking what is already shown first. Reads only: a match triggers nothing.
    fn wait_for(&self, tab: TabId, pattern: WaitPattern) -> HostFuture<'_, WaitMatch>;

    /// Resolves `target` against what is open, as the command panel does, writes `bytes` to
    /// each tab and returns the tabs written to. When the caller's `local_shells` is refused and
    /// the target resolves to a local shell tab, nothing is written and the call fails as
    /// [`LocalShellAccess::admit_tabs`] says. A tab held by a run other than the caller's
    /// (see [`Self::tab_holder`]) is left out of the result and written nothing.
    fn broadcast(
        &self,
        target: SendTarget<TabId>,
        bytes: Vec<u8>,
        caller: BroadcastCaller,
    ) -> HostFuture<'_, Vec<TabId>>;

    /// Runs button `index` of `bar` against `tab` through the button execution.
    fn invoke_button(&self, tab: TabId, bar: ButtonBarId, index: u32) -> HostFuture<'_, ()>;

    /// [`Self::invoke_button`] with answers to the button's `{prompt:...}` questions, which the
    /// host checks against the button: a label it does not ask is `InvalidRequest`, and so is a
    /// prompt left unanswered unless `answers` says to use defaults. A button whose text types a
    /// vault entry `vault` does not allow (`{vault:...}`, `{vault-user:...}`) is
    /// `PermissionDenied` before anything is sent or read from the vault; a host that types vault
    /// entries must override this to check it. [`super::Api`] always calls this one, with the
    /// caller's [`CallOrigin::vault`]; the default runs a call without answers as
    /// [`Self::invoke_button`] and refuses the rest.
    fn invoke_button_with(
        &self,
        tab: TabId,
        bar: ButtonBarId,
        index: u32,
        answers: ButtonAnswers,
        _vault: VaultAccess,
    ) -> HostFuture<'_, ()> {
        if answers.is_empty() && !answers.use_defaults() {
            return self.invoke_button(tab, bar, index);
        }
        Box::pin(async {
            Err(ApiError::new(
                ErrorKind::Unavailable,
                "this host cannot answer button prompts",
            ))
        })
    }

    /// Ids of the vault's entries; nothing is decrypted.
    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>>;

    /// The stored user name of each of `ids` that has one. Called only with ids a grant allowed;
    /// a locked vault or a missing entry gives no name and no error.
    fn vault_usernames(
        &self,
        ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, HashMap<CredentialRef, String>>;

    /// The vault entry each of `labels` (validated and trimmed) names, one match per label in
    /// order, without any key or secret: a locked or never unlocked vault answers from the
    /// labels it knows, and a label it cannot know is `unavailable`, not an error. A host
    /// without a vault keeps this default.
    fn vault_find(&self, labels: Vec<String>) -> HostFuture<'_, Vec<VaultMatch>> {
        Box::pin(async move { Ok(labels.into_iter().map(VaultMatch::unavailable).collect()) })
    }

    /// The vault entries that carry tags, for `sessions.get_effective` to resolve a session's
    /// unset credential by its tags, read without any key or secret like
    /// [`Self::vault_find`]. A host without a vault keeps this default, which knows no tags.
    fn vault_tag_credentials(&self) -> HostFuture<'_, TagCredentials> {
        Box::pin(async { Ok(TagCredentials::unknown()) })
    }

    /// Replaces the tags of vault entry `id` with `tags`, which [`super::Api`] has checked
    /// against the session tag rules; an empty list removes them. Only the entry's tags change.
    /// Needs the unlocked vault: a host that can ask the user to unlock does so for an attended
    /// `origin`, otherwise a locked vault fails `Unavailable`; an id no entry has is `NotFound`.
    /// The tags are never logged. A host without a vault keeps this default.
    fn set_vault_tags(
        &self,
        _origin: CallOrigin,
        _id: CredentialRef,
        _tags: Vec<String>,
    ) -> HostFuture<'_, ()> {
        Box::pin(async {
            Err(ApiError::new(
                ErrorKind::Unavailable,
                "no vault: this host cannot change vault entry tags",
            ))
        })
    }

    /// Fails unless each vault entry of `ids` exists (`NotFound`) and lets the script of `origin`
    /// use it (`PermissionDenied`), read from the entry's allowed scripts. [`super::Api`] calls it
    /// before it saves one of them as a login, and with no `ids` to have the vault unlocked for its
    /// tags. Needs the unlocked vault: a host that can ask the user to unlock does so for an
    /// attended `origin`, otherwise a locked vault fails `Unavailable`. Reads no secret. A host
    /// without a vault keeps this default.
    fn check_vault_entries(
        &self,
        _origin: CallOrigin,
        _ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, ()> {
        Box::pin(async {
            Err(ApiError::new(
                ErrorKind::Unavailable,
                "no vault: this host cannot check vault entries",
            ))
        })
    }

    /// The password of a vault entry. Only [`super::Api::resolve_secret`] calls this, after
    /// the caller's [`SecretGrant`] allowed it. `origin` is the caller: an attended one may be
    /// asked to unlock the source of a linked entry, an unattended one never is.
    fn resolve_password(
        &self,
        origin: CallOrigin,
        id: CredentialRef,
    ) -> HostFuture<'_, Secret<String>>;

    /// The value of the script secret `name` for the run of `script`, read through the vault's
    /// own check of the secret's allowed scripts. Only [`super::Api`] calls this, once the
    /// caller's scope, the admin policy and its manifest's `secrets` list allowed it, and with
    /// `origin`'s own identity. Fails `Unavailable` while the vault is locked or missing (a host
    /// that can ask the user to unlock does so for an attended `origin`), `NotFound` when no
    /// script secret has the name and `PermissionDenied` when `script` is not on its allowed
    /// list; [`super::Api`] words those two itself. Never logs the value. A host without a vault
    /// keeps this default.
    fn script_secret(
        &self,
        _origin: CallOrigin,
        _script: ScriptIdentity,
        _name: ScriptSecretName,
    ) -> HostFuture<'_, Secret<String>> {
        Box::pin(async { Err(no_script_secrets()) })
    }

    /// Creates the script secret `name` with `value`, allowing only `script`, or replaces the
    /// value of an existing one that allows `script`; resolves with whether it was created. The
    /// allowed list never changes. Called and failing as [`Self::script_secret`] is. A host
    /// without a vault keeps this default.
    fn set_script_secret(
        &self,
        _origin: CallOrigin,
        _script: ScriptIdentity,
        _name: ScriptSecretName,
        _value: Secret<String>,
    ) -> HostFuture<'_, bool> {
        Box::pin(async { Err(no_script_secrets()) })
    }

    /// Writes the encrypted export file `job` describes, without credentials, and resolves with
    /// what it holds. [`super::Api`] has checked the scope, that the path is absolute and the
    /// passphrase is not empty; the host checks the folder exists and that an existing file is
    /// replaced only with `force`, writes atomically and never logs, keeps or echoes the
    /// passphrase. A host without stores keeps this default.
    fn export_write(&self, _origin: CallOrigin, _job: ExportJob) -> HostFuture<'_, ExportWritten> {
        Box::pin(async {
            Err(ApiError::new(
                ErrorKind::Unavailable,
                "this host cannot write exports",
            ))
        })
    }

    /// Reads the export file `job` names, without its credentials, and resolves with what
    /// importing it does. [`super::Api`] has checked the scope, that the path is absolute and the
    /// passphrase is not empty. A preview writes nothing; an `apply` writes only after the host's
    /// own consent (the user's confirmation in the GUI, the run's explicit allowance headless),
    /// all or nothing, and never changes a setting an administrator manages. The host never logs,
    /// keeps or echoes the passphrase. A host without stores keeps this default.
    fn import_apply(&self, _origin: CallOrigin, _job: ImportJob) -> HostFuture<'_, ImportReport> {
        Box::pin(async {
            Err(ApiError::new(
                ErrorKind::Unavailable,
                "this host cannot import files",
            ))
        })
    }

    /// Tells a host that audits script secret refusals that [`super::Api`] refused the run of
    /// `script` an `access` of `name` because its manifest does not list the name, a refusal the
    /// vault never sees. The other refusals before the vault (scope, policy, no script) involve no
    /// particular secret and are not reported. Must not block or fail; the default does nothing.
    fn script_secret_unlisted(
        &self,
        _origin: &CallOrigin,
        _script: &ScriptIdentity,
        _name: &ScriptSecretName,
        _access: ScriptSecretAccess,
    ) {
    }

    /// Shows `prompt` to the user for an attended `origin` and resolves with the answer.
    /// [`super::Api`] has validated the prompt and checks the answer against it; dropping the
    /// future (cancel, `timeout_ms`) must withdraw the dialog. A host without a window keeps
    /// this default.
    fn ui(&self, _origin: CallOrigin, _prompt: UiPrompt) -> HostFuture<'_, UiAnswer> {
        Box::pin(async { Err(ApiError::new(ErrorKind::Unavailable, "no window to ask in")) })
    }

    /// Runs `spec` on its terminal tab for `origin` and resolves with what the command printed.
    /// The host resolves an `auto` mode (exec on SSH tabs, shell on the others) and calls
    /// [`RunCommandSpec::check_resolved`] with the mode it picked before running anything.
    /// Remote display and file manager tabs are `InvalidRequest`, and so is exec on a tab
    /// without SSH (it can never run there). [`super::Api`] adds the timeout; dropping the future must stop the command
    /// or stop watching it. The command and its output are never logged. A spec with
    /// [`RunCommandSpec::secret_input`] carries the secret the run asked to type: type it only
    /// when the last output line matches its prompt, and never log, echo or keep it. A host that
    /// cannot run commands keeps this default.
    fn run_command(
        &self,
        _origin: CallOrigin,
        _spec: RunCommandSpec,
    ) -> HostFuture<'_, CommandOutput> {
        Box::pin(async {
            Err(ApiError::new(
                ErrorKind::Unavailable,
                "this host cannot run commands on tabs",
            ))
        })
    }

    /// Shows what `run` reported through `run.set_progress` or `run.set_result` where the host
    /// shows that run. [`super::Api`] has validated the update and masked secrets in it, and
    /// calls this only for a caller that is a run. A host without such a view keeps this default;
    /// it must not fail for a run it does not know.
    fn run_update(&self, _run: RunKey, _update: RunUpdate) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    /// The run that holds `tab`, if one does. [`super::Api`] refuses a write to a held tab from
    /// any caller but the holder with `tab_busy`. The answer comes from shared state, never from
    /// the UI thread. A host whose tabs no run holds keeps this default.
    fn tab_holder(&self, _tab: TabId) -> Option<TabHolder> {
        None
    }

    /// Makes `run`, a run with `tabs:any`, the holder of `tab` before [`super::Api`] lets its
    /// write to the tab through, so the run holds the tabs it writes to until it ends.
    /// [`super::Api`] has checked that no other run holds the tab. A tab that cannot be held is
    /// left alone, and so is a run the host does not know. A host whose runs hold no tabs keeps
    /// this default.
    fn tab_acquire(&self, _run: &RunKey, _tab: TabId) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Whether a script secret call reads (`secrets.get`) or writes (`secrets.set`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptSecretAccess {
    Read,
    Write,
}

impl ScriptSecretAccess {
    pub fn verb(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

fn no_live_forwards() -> ApiError {
    ApiError::new(
        ErrorKind::Unavailable,
        "this host cannot change port forwards",
    )
}

fn no_script_secrets() -> ApiError {
    ApiError::new(
        ErrorKind::Unavailable,
        "no vault: this host has no script secrets",
    )
}

/// The capability-check hook for secrets. scripting implements it from a script's capability
/// manifest and the local API from an RPC token's scope; the API itself never grants anything.
pub trait SecretGrant {
    fn allows(&self, credential: CredentialRef) -> bool;

    /// The script the grant is for, when the caller is one; an entry that lists its allowed
    /// scripts refuses a caller without it.
    fn script(&self) -> Option<&ScriptIdentity> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_keys_are_128_bit_hex_and_never_repeat() {
        let first = RunKey::generate();
        let second = RunKey::generate();

        assert_eq!(first.as_str().len(), 32);
        assert!(first.as_str().bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(first, second);
        assert_eq!(first.to_string(), first.as_str());
    }

    #[test]
    fn a_run_key_from_a_client_is_32_hex_digits_in_lowercase() {
        let key = RunKey::parse("0123456789ABCDEF0123456789abcdef").expect("key");

        assert_eq!(key.as_str(), "0123456789abcdef0123456789abcdef");
        for bad in ["", "abc", &"g".repeat(32), &"a".repeat(33)] {
            assert_eq!(RunKey::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn an_anonymous_origin_is_attended_and_has_no_run() {
        let origin = CallOrigin::anonymous();

        assert!(origin.attended() && origin.label().is_empty() && origin.run().is_none());
        let run = RunKey::generate();
        assert_eq!(
            CallOrigin::new("a.lua", false).with_run(run.clone()).run(),
            Some(&run)
        );
    }
}
