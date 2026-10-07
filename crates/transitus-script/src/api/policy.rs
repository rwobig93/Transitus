use transitus_core::model::{ProtocolConfig, RdpChannelSettings, Session};
use transitus_core::settings::LockedFields;

use super::error::ApiError;

/// The session fields an admin policy locks, enforced on API writes the way the session editor
/// enforces them (`FieldPolicy` in transitus-app): a locked field keeps its stored value, or its
/// default for a new session. The API rejects a write that changes one instead of silently
/// dropping the change, so a script learns why its edit did not apply.
#[derive(Clone, Copy, Debug, Default)]
pub struct SessionPolicy {
    locked: LockedFields,
}

impl SessionPolicy {
    pub fn new(locked: LockedFields) -> Self {
        Self { locked }
    }

    /// Checks `next` against `previous` (`None` when creating).
    pub fn check(&self, previous: Option<&Session>, next: &Session) -> Result<(), ApiError> {
        let before = previous.map(|session| &session.protocol);
        let after = &next.protocol;
        if self.locked.proxy && before.and_then(ProtocolConfig::proxy) != after.proxy() {
            return Err(locked("the jump host or proxy"));
        }
        let (old, new) = (channels(before), channels(Some(after)));
        if self.locked.rdp_clipboard && old.clipboard != new.clipboard {
            return Err(locked("RDP clipboard sharing"));
        }
        if self.locked.rdp_drive_redirection && old.drive != new.drive {
            return Err(locked("RDP drive redirection"));
        }
        let reader = |c: &RdpChannelSettings| c.smartcard.as_ref().map(|s| s.reader.clone());
        if self.locked.rdp_smartcard_redirection && reader(&old) != reader(&new) {
            return Err(locked("RDP smart card redirection"));
        }
        let sign_in =
            |c: &RdpChannelSettings| c.smartcard.as_ref().is_some_and(|s| s.sign_in_without_nla);
        if self.locked.rdp_smartcard_nla_fallback && sign_in(&old) != sign_in(&new) {
            return Err(locked("RDP smart card sign-in without NLA"));
        }
        Ok(())
    }
}

fn channels(protocol: Option<&ProtocolConfig>) -> RdpChannelSettings {
    match protocol {
        Some(ProtocolConfig::Rdp(rdp)) => rdp.channels.clone(),
        _ => RdpChannelSettings::default(),
    }
}

fn locked(field: &str) -> ApiError {
    ApiError::denied(format!("{field} is locked by the administrator policy"))
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        ClipboardSharing, FolderId, ProxyRef, RdpDisplaySettings, RdpSecurity, RdpSessionConfig,
        SessionId, TerminalSettings,
    };

    use super::*;
    use crate::api::error::ErrorKind;

    fn rdp(channels: RdpChannelSettings, proxy: Option<ProxyRef>) -> Session {
        Session {
            id: SessionId::random(),
            name: "desk".into(),
            folder: FolderId::random(),
            tags: Vec::new(),
            protocol: ProtocolConfig::Rdp(RdpSessionConfig {
                host: "desk.example".into(),
                port: 3389,
                display: RdpDisplaySettings::default(),
                credential: None,
                proxy,
                security: RdpSecurity::Nla,
                reconnect_attempts: 5,
                channels,
            }),
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn clipboard_on() -> RdpChannelSettings {
        RdpChannelSettings {
            clipboard: ClipboardSharing::Both,
            ..RdpChannelSettings::default()
        }
    }

    #[test]
    fn without_locks_anything_may_change() {
        let policy = SessionPolicy::default();

        let created = policy.check(
            None,
            &rdp(clipboard_on(), Some(ProxyRef::Session(SessionId::random()))),
        );

        assert!(created.is_ok());
    }

    #[test]
    fn a_locked_field_cannot_be_set_on_create_or_changed_on_update() {
        let policy = SessionPolicy::new(LockedFields {
            rdp_clipboard: true,
            proxy: true,
            ..LockedFields::default()
        });
        let stored = rdp(RdpChannelSettings::default(), None);

        let create = policy
            .check(None, &rdp(clipboard_on(), None))
            .expect_err("locked");
        let jump = rdp(
            RdpChannelSettings::default(),
            Some(ProxyRef::Session(SessionId::random())),
        );
        let update = policy.check(Some(&stored), &jump).expect_err("locked");

        assert_eq!(create.kind, ErrorKind::PermissionDenied);
        assert_eq!(update.kind, ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_locked_field_left_as_stored_does_not_block_other_edits() {
        let policy = SessionPolicy::new(LockedFields {
            rdp_clipboard: true,
            ..LockedFields::default()
        });
        let stored = rdp(clipboard_on(), None);
        let mut renamed = stored.clone();
        renamed.name = "renamed".into();

        assert!(policy.check(Some(&stored), &renamed).is_ok());
    }
}
