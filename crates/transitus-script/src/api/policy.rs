use transitus_core::model::{ProtocolConfig, Session};
use transitus_core::profiles::protocol::credential_reach::{CredentialReach, ReachChange};
use transitus_core::profiles::{ProfileLayer, ProtocolProfileSet};
use transitus_core::settings::{
    LockedFields, LockedSessionField, changed_locked_effective, changed_locked_overrides,
};

use super::error::ApiError;
use super::store::Stored;

/// The session fields an admin policy locks, enforced on API writes the way the session editor
/// enforces them (`FieldPolicy` in transitus-app): a locked field keeps its stored value, or its
/// default for a new session. The API rejects a write that changes one instead of silently
/// dropping the change, so a script learns why its edit did not apply.
///
/// A session is judged on the values it resolves to (its own, else its protocol profile's, else
/// the built-in), so resetting a unit to inherited or switching profile cannot turn a locked
/// feature on either.
#[derive(Clone, Copy, Debug, Default)]
pub struct SessionPolicy {
    locked: LockedFields,
    /// The administrator's cap on terminal history lines: writes above it are stored, reads of
    /// the effective value report the cap.
    scrollback_cap: Option<u32>,
}

impl SessionPolicy {
    pub fn new(locked: LockedFields) -> Self {
        Self {
            locked,
            scrollback_cap: None,
        }
    }

    /// This policy with the administrator's cap on terminal history lines.
    #[must_use]
    pub fn with_scrollback_cap(mut self, cap: Option<u32>) -> Self {
        self.scrollback_cap = cap;
        self
    }

    pub fn scrollback_cap(&self) -> Option<u32> {
        self.scrollback_cap
    }

    /// Checks `next` against `previous` (`None` when creating), both resolved with `profiles`.
    pub fn check(
        &self,
        profiles: &ProtocolProfileSet,
        previous: Option<&Session>,
        next: &Session,
    ) -> Result<(), ApiError> {
        let previous = previous.map(|session| profiles.resolve(session));
        match changed_locked_effective(&self.locked, previous.as_ref(), &profiles.resolve(next))
            .first()
        {
            Some(field) => Err(locked(*field)),
            None => Ok(()),
        }
    }

    /// Refuses saving or opening a session of `protocol` the administrator turned off, for
    /// every caller: local shell sessions while the policy forbids them.
    pub fn admit_protocol(&self, protocol: &ProtocolConfig) -> Result<(), ApiError> {
        if self.locked.local_shell_sessions && matches!(protocol, ProtocolConfig::LocalShell(_)) {
            return Err(ApiError::denied(
                "local shell sessions are turned off by the administrator policy",
            ));
        }
        Ok(())
    }

    /// The same locks, applied to protocol profile writes.
    pub fn profiles(&self) -> ProfilePolicy {
        ProfilePolicy {
            locked: self.locked,
        }
    }
}

/// The locks applied to a protocol profile write: a unit the profile sets to a locked-on value
/// is refused, an unset unit counts as the built-in baseline.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProfilePolicy {
    locked: LockedFields,
}

impl ProfilePolicy {
    pub fn new(locked: LockedFields) -> Self {
        Self { locked }
    }

    /// Checks `next` against `previous` (`None` when creating).
    pub fn check(
        &self,
        previous: Option<&ProfileLayer>,
        next: &ProfileLayer,
    ) -> Result<(), ApiError> {
        match changed_locked_overrides(&self.locked, previous, next).first() {
            Some(field) => Err(locked(*field)),
            None => Ok(()),
        }
    }
}

/// The rule on `allow_cleartext_credential`, which lets a credential inherited from a profile
/// cross a connection that does not encrypt it: a script may clear it (set it to false or remove
/// the override) but not turn it on, because the editor is where the risk is confirmed. A value
/// a write leaves as stored is not a change, so other edits of such a session or profile pass.
/// The opt-in of a session was given for one server, so a script cannot take the session to another
/// one either; the opt-in of a profile covers every session that inherits it, wherever it connects.
#[derive(Clone, Copy, Debug, Default)]
pub struct CleartextGuard;

impl CleartextGuard {
    /// Checks the session's own opt-in, `previous` being the stored one (`None` when creating).
    pub fn check_session(self, previous: Option<&Session>, next: &Session) -> Result<(), ApiError> {
        let own = |session: &Session| {
            session
                .protocol
                .cleartext_overrides()
                .and_then(|unit| unit.allow_cleartext_credential)
        };
        self.check(previous.and_then(own), own(next))
    }

    /// Checks the profile's own opt-in, `previous` being the stored profile if it exists.
    pub fn check_profile(
        self,
        previous: Option<&ProfileLayer>,
        next: &ProfileLayer,
    ) -> Result<(), ApiError> {
        let own = |profile: &ProfileLayer| profile.cleartext().allow_cleartext_credential;
        self.check(previous.and_then(own), own(next))
    }

    /// Checks that `change` leaves every session with the opt-in where it connects now.
    pub(super) fn check_move(
        self,
        change: &ReachChange<'_>,
        stored: &Stored,
    ) -> Result<(), ApiError> {
        match CredentialReach::moved_cleartext(change, &stored.sessions, &stored.profiles) {
            Some(session) => Err(ApiError::denied(format!(
                "the session `{}` may send its credential without encryption, so a script cannot \
                 change its host, port, protocol or connect-through: change it in the session \
                 editor",
                session.name
            ))),
            None => Ok(()),
        }
    }

    fn check(self, previous: Option<bool>, next: Option<bool>) -> Result<(), ApiError> {
        if next == Some(true) && previous != Some(true) {
            return Err(ApiError::denied(
                "allow_cleartext_credential cannot be turned on from a script: enable it in \
                 the session or profile editor, where the risk is confirmed (setting it to false \
                 or removing it is allowed)",
            ));
        }
        Ok(())
    }
}

fn locked(field: LockedSessionField) -> ApiError {
    let name = match field {
        LockedSessionField::Proxy => "the jump host or proxy",
        LockedSessionField::RdpClipboard => "RDP clipboard sharing",
        LockedSessionField::RdpDrive => "RDP drive redirection",
        LockedSessionField::RdpSmartCard => "RDP smart card redirection",
        LockedSessionField::RdpSmartCardSignIn => "RDP smart card sign-in without NLA",
        LockedSessionField::RdpWebAuthn => "RDP WebAuthn redirection",
        LockedSessionField::RdpWebAuthnPrompt => "RDP WebAuthn request prompt",
        LockedSessionField::RdpAudioOutput => "RDP audio output",
        LockedSessionField::RdpH264 => "RDP H.264 graphics",
        LockedSessionField::RdpGatewayHost => "RDP gateway host",
        LockedSessionField::RdpTlsOnly => "RDP without NLA",
        LockedSessionField::SshPortForwarding => "SSH port forwarding",
        LockedSessionField::SshNonLoopbackBinds => "SSH forwards beyond loopback",
        LockedSessionField::SshAgentForwarding => "SSH agent forwarding",
        LockedSessionField::SshX11Forwarding => "SSH X11 forwarding",
        LockedSessionField::SshPortKnocking => "SSH port knocking",
    };
    ApiError::denied(format!("{name} is locked by the administrator policy"))
}

#[cfg(test)]
mod tests;
