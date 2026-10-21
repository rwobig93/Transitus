use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};

use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{ButtonBarId, CredentialRef, SessionId};

use super::error::{ApiError, ErrorKind};
use super::model::{CommandOutput, ScreenText, TabId, TabInfo, WaitMatch};
use super::prompt::{UiAnswer, UiPrompt};
use super::request::{ButtonAnswers, RunCommandSpec, WaitPattern};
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

/// Who makes an API call, as the caller's trusted side knows it (the script host, a token's
/// claims), never as a request says: a label that names the caller to the user, whether
/// anyone is there to answer a dialog, and the run it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallOrigin {
    label: String,
    attended: bool,
    run: Option<RunKey>,
}

impl CallOrigin {
    pub fn new(label: impl Into<String>, attended: bool) -> Self {
        Self {
            label: label.into(),
            attended,
            run: None,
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

    /// [`Self::invoke_button`] with answers to the button's `{prompt:...}` questions, which the
    /// host checks against the button: a label it does not ask is `InvalidRequest`, and so is a
    /// prompt left unanswered unless `answers` says to use defaults. [`super::Api`] always calls
    /// this one; the default runs a call without answers as [`Self::invoke_button`] and refuses
    /// the rest.
    fn invoke_button_with(
        &self,
        tab: TabId,
        bar: ButtonBarId,
        index: u32,
        answers: ButtonAnswers,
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

    /// Runs `spec` on its terminal tab for `origin` and resolves with what the command printed.
    /// The host resolves an `auto` mode (exec on SSH tabs, shell on the others) and calls
    /// [`RunCommandSpec::check_resolved`] with the mode it picked before running anything.
    /// Remote display and file manager tabs are `InvalidRequest`, exec on a tab without SSH is
    /// `Unavailable`. [`super::Api`] adds the timeout; dropping the future must stop the command
    /// or stop watching it. The command and its output are never logged. A host that cannot run
    /// commands keeps this default.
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
}

/// The capability-check hook for secrets. 8-2 implements it from a script's capability
/// manifest and 8-3 from an RPC token's scope; the API itself never grants anything.
pub trait SecretGrant {
    fn allows(&self, credential: CredentialRef) -> bool;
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
