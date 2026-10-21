use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{ButtonBarId, CredentialRef, SessionId};

use super::error::{ApiError, ErrorKind};
use super::model::{ScreenText, TabId, TabInfo, WaitMatch};
use super::prompt::{UiAnswer, UiPrompt};
use super::request::WaitPattern;
use super::validators::ProfileValidators;

/// The future a [`Host`] operation returns.
pub type HostFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + Send + 'a>>;

/// Who makes an API call, as the caller's trusted side knows it (the script host, a token's
/// claims), never as a request says: a label that names the caller to the user, and whether
/// anyone is there to answer a dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallOrigin {
    label: String,
    attended: bool,
}

impl CallOrigin {
    pub fn new(label: impl Into<String>, attended: bool) -> Self {
        Self {
            label: label.into(),
            attended,
        }
    }

    /// A caller without a name that someone attends: every call until its caller says
    /// otherwise.
    pub fn anonymous() -> Self {
        Self::new(String::new(), true)
    }

    /// The caller's name, such as the script's file name; empty when unknown.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Whether a user can answer a dialog; an unattended call never reaches [`Host::ui`].
    pub fn attended(&self) -> bool {
        self.attended
    }
}

/// The live side of the API, implemented by the GUI over its existing session machinery
/// (5-11's `Sessions`, 6-1's send, 6-2's button execution, the unlocked vault), so a scripted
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

    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>>;

    /// Opens a tab for a saved session and starts connecting; resolves once the tab is open.
    fn connect(&self, session: SessionId) -> HostFuture<'_, TabInfo>;

    fn disconnect(&self, tab: TabId) -> HostFuture<'_, ()>;

    /// Writes bytes to the tab's terminal input path, the same one typing uses; a VNC tab is typed
    /// into with the text and keys the bytes stand for.
    fn send(&self, tab: TabId, bytes: Vec<u8>) -> HostFuture<'_, ()>;

    fn read_screen(&self, tab: TabId) -> HostFuture<'_, ScreenText>;

    /// The newest `lines` scrollback lines, oldest first.
    fn read_scrollback(&self, tab: TabId, lines: u32) -> HostFuture<'_, Vec<String>>;

    /// Resolves at the first match of `pattern` in the tab's screen or scrollback text,
    /// checking what is already shown first. Reads only: a match triggers nothing.
    fn wait_for(&self, tab: TabId, pattern: WaitPattern) -> HostFuture<'_, WaitMatch>;

    /// Resolves `target` against what is open, as 6-1's command panel does, writes `bytes` to
    /// each tab and returns the tabs written to.
    fn broadcast(&self, target: SendTarget<TabId>, bytes: Vec<u8>) -> HostFuture<'_, Vec<TabId>>;

    /// Runs button `index` of `bar` against `tab` through 6-2's button execution.
    fn invoke_button(&self, tab: TabId, bar: ButtonBarId, index: u32) -> HostFuture<'_, ()>;

    /// Ids of the vault's entries; nothing is decrypted.
    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>>;

    /// The stored user name of each of `ids` that has one. Called only with ids a grant allowed;
    /// a locked vault or a missing entry gives no name and no error.
    fn vault_usernames(
        &self,
        ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, HashMap<CredentialRef, String>>;

    /// The password of a vault entry. Only [`super::Api::resolve_secret`] calls this, after
    /// the caller's [`SecretGrant`] allowed it.
    fn resolve_password(&self, id: CredentialRef) -> HostFuture<'_, Secret<String>>;

    /// Shows `prompt` to the user for an attended `origin` and resolves with the answer.
    /// [`super::Api`] has validated the prompt and checks the answer against it; dropping the
    /// future (cancel, `timeout_ms`) must withdraw the dialog. A host without a window keeps
    /// this default.
    fn ui(&self, _origin: CallOrigin, _prompt: UiPrompt) -> HostFuture<'_, UiAnswer> {
        Box::pin(async { Err(ApiError::new(ErrorKind::Unavailable, "no window to ask in")) })
    }
}

/// The capability-check hook for secrets. 8-2 implements it from a script's capability
/// manifest and 8-3 from an RPC token's scope; the API itself never grants anything.
pub trait SecretGrant {
    fn allows(&self, credential: CredentialRef) -> bool;
}
