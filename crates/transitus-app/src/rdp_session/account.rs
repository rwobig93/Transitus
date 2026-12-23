//! The account dialog of an RDP connect: the vault credentials of the server and of its RD
//! Gateway are read first (a linked one off the UI thread); the connect goes on without the
//! dialog when they, or the tab's auto-reconnect cookie, answer everything, else the dialog asks
//! for what is missing. A tab's connect also asks for an account the server or the gateway
//! refused since the tab last connected ([`SignInGuard`]), so a refused password is never sent
//! again without the user.

use std::fmt;
use std::sync::LazyLock;

use iced::Task;
use sha2::{Digest, Sha256};
use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, GatewayCredential};
use transitus_core::sync::MutexExt;

use super::gateway::GatewayAccount;
use super::monitor_picker::MonitorPicker;
use super::prompt::{AccountRequest, GatewayAsk};
use super::vault_read::{Reading, VaultPasswords};
use super::{
    DirectConnect, Effects, Entry, Message, RdpSessions, RdpTarget, Retype, VaultRead, display,
    focus_input,
};
use crate::keyboard_layout::KeyboardLayoutChoice;
use crate::session::prompt::SavedCredentials;
use crate::session::spec::CredentialUsername;
use crate::strings;
use crate::window_modes::WindowModes;
use crate::workspace::{LiveTracker, TabId};

/// A salted SHA-256 digest of an account (user name and password), which tells whether a
/// credential is one that was refused without keeping its password. The salt is random per run,
/// the bytes are wiped on drop and `Debug` shows none of them.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct AccountPrint(pub(super) [u8; 32]);

impl AccountPrint {
    pub(super) fn of(account: &str, password: &Secret<String>) -> Self {
        static SALT: LazyLock<[u8; 16]> = LazyLock::new(|| uuid::Uuid::new_v4().into_bytes());
        // Windows compares account names without case, so a case change is the same account.
        let account = account.trim().to_lowercase();
        let mut hasher = Sha256::new();
        hasher.update(*SALT);
        hasher.update(account.len().to_le_bytes());
        hasher.update(account.as_bytes());
        hasher.update(password.expose_secret().as_bytes());
        Self(hasher.finalize().into())
    }
}

impl Drop for AccountPrint {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl fmt::Debug for AccountPrint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountPrint(..)")
    }
}

/// The lockout guard of one side of a tab's sign-in (the server's or the RD Gateway's): the
/// account the tab's session signs in with, and the accounts refused since the tab last
/// connected. A connect of the tab asks for an account it would send again.
#[derive(Debug, Default)]
pub(super) struct SignInGuard {
    pub(super) current: Option<AccountPrint>,
    pub(super) refused: Vec<AccountPrint>,
}

impl SignInGuard {
    /// The tab's next session signs in with `account` (`None`: no password is sent).
    pub(super) fn signing_in(&mut self, account: Option<AccountPrint>) {
        self.current = account;
    }

    /// The current account was refused.
    pub(super) fn refuse(&mut self) {
        if let Some(account) = &self.current
            && !self.refused.contains(account)
        {
            self.refused.push(account.clone());
        }
    }

    /// The tab connected: what was refused before no longer stops a connect.
    pub(super) fn connected(&mut self) {
        self.refused.clear();
    }

    /// Whether a connect that would sign in with `candidate` (the vault's account; `None` when
    /// it has none to send) asks for the account instead; `refused` says the latest attempt was
    /// refused. A refused account always asks, and so does any account after a refusal whose
    /// account is unknown.
    pub(super) fn asks_again(&self, refused: bool, candidate: Option<&AccountPrint>) -> bool {
        match candidate {
            Some(account) => self.refused.contains(account) || (refused && self.refused.is_empty()),
            None => refused,
        }
    }
}

impl RdpSessions {
    /// Opens the account dialog for `target` (into `tab`, a restored or disconnected tab). With
    /// `force_password` it asks for the password even when the vault has one; the typed one is
    /// used for this connect only.
    pub(super) fn ask_account(
        &mut self,
        target: Result<RdpTarget, String>,
        tab: Option<TabId>,
        force_password: bool,
    ) -> Effects {
        let retype = Retype {
            password: force_password,
            gateway: false,
        };
        self.ask_account_retyping(target, tab, retype)
    }

    /// [`Self::ask_account`], asking for what `retype` names even when the vault has it. The
    /// vault credentials are read first; a linked one is fetched off the UI thread and the connect
    /// goes on at [`Message::VaultRead`].
    pub(super) fn ask_account_retyping(
        &mut self,
        target: Result<RdpTarget, String>,
        tab: Option<TabId>,
        retype: Retype,
    ) -> Effects {
        let force_password = retype.password;
        let target = match target {
            Ok(target) => target,
            Err(notice) => {
                self.prompts.notice(notice);
                return Effects::task(focus_input());
            }
        };
        if !self.gate.permits(target.security) {
            self.prompts
                .notice(strings::RDP_TLS_ONLY_FORBIDDEN.to_owned());
            return Effects::task(focus_input());
        }
        let target = match target.under(&self.gate) {
            Ok(target) => target,
            Err(notice) => {
                self.prompts.notice(notice.to_owned());
                return Effects::task(focus_input());
            }
        };
        // A session signing in with its smart card sends no password.
        let card_sign_in = self
            .gate
            .signs_in_with_card(&self.channel_settings(&target.key));
        if target
            .gateway
            .as_ref()
            .is_some_and(|gateway| gateway.refuses_card_sign_in(card_sign_in))
        {
            self.prompts
                .notice(strings::RDP_GATEWAY_RPCH_SMART_CARD.to_owned());
            return Effects::task(focus_input());
        }
        // Read once for the whole connect: what is asked for again is not read.
        let server = target
            .credential
            .filter(|_| !card_sign_in && !force_password);
        let gateway = target
            .gateway
            .as_ref()
            .and_then(|gateway| gateway.credential.id())
            .filter(|_| !retype.gateway);
        match VaultPasswords::start(&self.vault, server, gateway) {
            Reading::Ready(passwords) => {
                self.ask_with(target, tab, retype, card_sign_in, passwords)
            }
            Reading::Fetching(read) => {
                let waiting = VaultRead {
                    target,
                    tab,
                    retype,
                    card_sign_in,
                    passwords: VaultPasswords::default(),
                };
                Effects::task(Task::perform(read, move |passwords| {
                    Message::VaultRead(Box::new(VaultRead {
                        passwords,
                        ..waiting
                    }))
                }))
            }
        }
    }

    /// The rest of [`Self::ask_account_retyping`] once the vault credentials are read: connect
    /// at once when they answer everything, else open the account dialog.
    pub(super) fn ask_with(
        &mut self,
        target: RdpTarget,
        tab: Option<TabId>,
        retype: Retype,
        card_sign_in: bool,
        passwords: VaultPasswords,
    ) -> Effects {
        let key = target.key.to_string();
        let typed = target.typed_account();
        let credential_username = typed
            .and_then(|(username, _)| username)
            .map(str::to_owned)
            .or_else(|| passwords.server_username())
            .or_else(|| {
                CredentialUsername::read(self.vault.get().as_deref(), target.credential).found()
            });
        let retype = self.with_refusals(
            tab,
            retype,
            &target,
            credential_username.as_deref(),
            &passwords,
        );
        let force_password = retype.password;
        // A one-time connect's typed password answers like the vault's would.
        let has_password = passwords.has_server_password() || typed.is_some();
        let needs_password = !card_sign_in && (force_password || !has_password);
        let monitors =
            MonitorPicker::new((self.monitor_source)(), &self.monitor_choice(&target.key));
        let gateway = self.gateway_ask(&target, card_sign_in, retype.gateway, &passwords);
        let request = AccountRequest {
            target,
            tab,
            needs_password,
            card_sign_in,
            gateway,
            passwords,
        };
        // The credentials answer everything the dialog would ask: connect without it.
        if !force_password
            && !needs_password
            && request.gateway.is_none()
            && let Some(username) = credential_username.clone()
        {
            let direct = DirectConnect {
                request,
                username,
                monitors: monitors.setup(),
                resume: false,
            };
            return Effects::task(Task::done(Message::Connect(Box::new(direct))));
        }
        if let Some(username) = self.resume_username(&request, retype) {
            let direct = DirectConnect {
                request,
                username,
                monitors: monitors.setup(),
                resume: true,
            };
            return Effects::task(Task::done(Message::Connect(Box::new(direct))));
        }
        let username = credential_username
            .or_else(|| self.usernames.get(&key).cloned())
            .or_else(|| request.target.key.quick_username().map(str::to_owned))
            .unwrap_or_default();
        let saved = SavedCredentials::of(self.vault.get().as_deref());
        self.prompts.ask_account(request, username, monitors, saved);
        Effects::task(focus_input())
    }

    /// `retype` plus what `tab`'s refused sign-ins ask for again: the server's password when the
    /// vault's account for it (`username`, `passwords`) was refused, and the RD Gateway's account
    /// likewise. An account edited since the refusal connects without asking.
    fn with_refusals(
        &self,
        tab: Option<TabId>,
        retype: Retype,
        target: &RdpTarget,
        username: Option<&str>,
        passwords: &VaultPasswords,
    ) -> Retype {
        let Some(entry) = tab.and_then(|tab| self.entries.get(&tab)) else {
            return retype;
        };
        let server = username.and_then(|username| passwords.server_print(username));
        let password = retype.password
            || entry
                .server_sign_in
                .asks_again(entry.auth_failed, server.as_ref());
        let gateway = match target.gateway.as_ref().map(|gateway| gateway.credential) {
            Some(GatewayCredential::Use(id)) => self
                .vault_account(id, passwords)
                .map(|account| account.print()),
            // Signs in to the gateway with what signs in to the server, typed or not.
            Some(GatewayCredential::SameAsSession) if !password => server,
            _ => None,
        };
        let gateway = retype.gateway
            || entry
                .gateway_sign_in
                .asks_again(entry.gateway_refused, gateway.as_ref());
        Retype { password, gateway }
    }

    /// The user name a reconnect of `request`'s tab resumes the server's session with, instead
    /// of asking: the tab holds the server's auto-reconnect cookie and the account that signed
    /// in, and neither server nor RD Gateway refused a sign-in and nothing is to be typed again.
    fn resume_username(&self, request: &AccountRequest, retype: Retype) -> Option<String> {
        let entry = self.entries.get(&request.tab?)?;
        let refused = entry.auth_failed || entry.gateway_refused;
        if refused || retype.password || retype.gateway || request.gateway.is_some() {
            return None;
        }
        entry
            .resume
            .username_for(&entry.target, &request.target)
            .map(str::to_owned)
    }

    /// Whether the vault is there and unlocked: what was read from it before the account
    /// dialog serves the connect only then.
    pub(super) fn vault_unlocked(&self) -> bool {
        self.vault
            .get()
            .is_some_and(|vault| vault.lock_recover().is_unlocked())
    }

    /// The RD Gateway account vault entry `id` gave this connect (`passwords`), when it has a
    /// user name and a password.
    fn vault_account(
        &self,
        id: CredentialRef,
        passwords: &VaultPasswords,
    ) -> Option<GatewayAccount> {
        let password = passwords.gateway_password()?;
        let username = passwords
            .gateway_username()
            .or_else(|| CredentialUsername::read(self.vault.get().as_deref(), Some(id)).found())?;
        Some(GatewayAccount::new(&username, password))
    }

    /// The RD Gateway part of the account dialog for `target`; `None` without a gateway or when
    /// nothing about it needs asking. It is asked each time for "Ask", when the gateway's vault
    /// entry lacks a user name or a readable password, when the session's own account cannot
    /// serve (a smart card sign-in has no password), and with `retype` (the gateway refused).
    fn gateway_ask(
        &self,
        target: &RdpTarget,
        card_sign_in: bool,
        retype: bool,
        passwords: &VaultPasswords,
    ) -> Option<GatewayAsk> {
        let gateway = target.gateway.as_ref()?;
        let ask = retype
            || match gateway.credential {
                GatewayCredential::SameAsSession => card_sign_in,
                GatewayCredential::Ask => true,
                GatewayCredential::Use(id) => self.vault_account(id, passwords).is_none(),
            };
        if !ask {
            return None;
        }
        let username = passwords
            .gateway_username()
            .or_else(|| {
                CredentialUsername::read(self.vault.get().as_deref(), gateway.credential.id())
                    .found()
            })
            .or_else(|| self.gateway_usernames.get(&target.key.to_string()).cloned())
            .unwrap_or_default();
        Some(GatewayAsk {
            endpoint: gateway.endpoint.authority(),
            username,
        })
    }

    /// The account that signs in to `target`'s RD Gateway: the one the dialog asked for
    /// (`typed`), else the session's account (`signed_in`: user name, password) for "Same as the
    /// session", else the gateway's vault entry as `passwords` read it. `Ok(None)` without a
    /// gateway; `Err` when it is not at hand (the vault locked after the dialog) and has to be
    /// asked for.
    pub(super) fn gateway_account(
        &self,
        target: &RdpTarget,
        typed: Option<GatewayAccount>,
        signed_in: (&str, &Secret<String>),
        card_sign_in: bool,
        passwords: &VaultPasswords,
    ) -> Result<Option<GatewayAccount>, ()> {
        let (username, password) = signed_in;
        let Some(gateway) = &target.gateway else {
            return Ok(None);
        };
        if let Some(typed) = typed {
            return Ok(Some(typed));
        }
        match gateway.credential {
            GatewayCredential::SameAsSession if !card_sign_in => Ok(Some(GatewayAccount::new(
                username,
                Secret::new(password.expose_secret().clone()),
            ))),
            GatewayCredential::Use(id) => self.vault_account(id, passwords).map(Some).ok_or(()),
            GatewayCredential::SameAsSession | GatewayCredential::Ask => Err(()),
        }
    }

    /// The account dialog of a tab was cancelled: a tab without an entry gets the failure body
    /// (Retry, Edit credentials) instead of a bare display. A tab that has an entry keeps it.
    pub(super) fn show_cancelled(&mut self, request: AccountRequest, windows: &mut WindowModes) {
        let Some(tab) = request.tab else {
            return;
        };
        if self.entries.contains_key(&tab) || display(windows, tab).is_none() {
            return;
        }
        let chrome = self.chrome(windows, tab, &request.target);
        let mut entry = Entry::new(
            request.target,
            chrome,
            KeyboardLayoutChoice::detect().klid,
            self.tracker.as_ref().map(LiveTracker::guard),
        );
        entry.connection.disconnect_by_user();
        entry.sync_chrome(tab);
        self.entries.insert(tab, entry);
    }
}
