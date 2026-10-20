use transitus_core::model::Session;
use transitus_core::settings::{LockedFields, LockedSessionField, changed_locked_fields};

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
        match changed_locked_fields(&self.locked, previous, next).first() {
            Some(field) => Err(locked(*field)),
            None => Ok(()),
        }
    }
}

fn locked(field: LockedSessionField) -> ApiError {
    let name = match field {
        LockedSessionField::Proxy => "the jump host or proxy",
        LockedSessionField::RdpClipboard => "RDP clipboard sharing",
        LockedSessionField::RdpDrive => "RDP drive redirection",
        LockedSessionField::RdpSmartCard => "RDP smart card redirection",
        LockedSessionField::RdpSmartCardSignIn => "RDP smart card sign-in without NLA",
        LockedSessionField::RdpTlsOnly => "RDP without NLA",
        LockedSessionField::SshPortForwarding => "SSH port forwarding",
        LockedSessionField::SshNonLoopbackBinds => "SSH forwards beyond loopback",
        LockedSessionField::SshAgentForwarding => "SSH agent forwarding",
        LockedSessionField::SshX11Forwarding => "SSH X11 forwarding",
    };
    ApiError::denied(format!("{name} is locked by the administrator policy"))
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        ClipboardSharing, FolderId, PortForwardSpec, ProtocolConfig, ProxyRef, RdpChannelSettings,
        RdpDisplayOverrides, RdpSecurity, RdpSessionConfig, SessionId, SshSessionConfig,
        SshSessionOptions, TerminalSettings, X11Mode, X11Settings,
    };

    use super::*;
    use crate::api::error::ErrorKind;

    fn rdp(channels: RdpChannelSettings, proxy: Option<ProxyRef>) -> Session {
        Session {
            id: SessionId::random(),
            name: "desk".into(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol: ProtocolConfig::Rdp(RdpSessionConfig {
                host: "desk.example".into(),
                port: Some(3389),
                display: RdpDisplayOverrides::default(),
                credential: None,
                proxy: proxy.map(Into::into),
                security: Some(RdpSecurity::Nla),
                reconnect_attempts: Some(5),
                channels: channels.into(),
                action_bar: None,
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn clipboard_on() -> RdpChannelSettings {
        RdpChannelSettings {
            clipboard: ClipboardSharing::ToRemote,
            ..RdpChannelSettings::default()
        }
    }

    fn tls_only_session() -> Session {
        let mut session = rdp(RdpChannelSettings::default(), None);
        let ProtocolConfig::Rdp(config) = &mut session.protocol else {
            unreachable!("rdp session");
        };
        config.security = Some(RdpSecurity::TlsOnly);
        session
    }

    #[test]
    fn forbidding_tls_only_rejects_saving_a_session_without_nla_but_not_with_it() {
        let policy = SessionPolicy::new(LockedFields {
            rdp_allow_tls_only: true,
            ..LockedFields::default()
        });
        let nla = rdp(RdpChannelSettings::default(), None);

        let created = policy.check(None, &tls_only_session()).expect_err("locked");
        let updated = policy
            .check(Some(&nla), &tls_only_session())
            .expect_err("locked");

        assert_eq!(created.kind, ErrorKind::PermissionDenied);
        assert_eq!(
            updated.message,
            "RDP without NLA is locked by the administrator policy"
        );
        assert!(policy.check(None, &nla).is_ok());
        assert!(
            policy.check(Some(&tls_only_session()), &nla).is_ok(),
            "switching a stored TLS-only session to NLA is always allowed"
        );
    }

    fn ssh_session(options: SshSessionOptions) -> Session {
        Session {
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                options,
                ..SshSessionConfig::default()
            }),
            ..rdp(RdpChannelSettings::default(), None)
        }
    }

    #[test]
    fn each_ssh_forwarding_lock_rejects_turning_that_feature_on_with_its_own_message() {
        let forward = |bind_addr: &str| PortForwardSpec::Local {
            bind_addr: bind_addr.into(),
            bind_port: 8080,
            remote_host: "db".into(),
            remote_port: 5432,
            allow_non_loopback_bind: true,
        };
        let cases = [
            (
                LockedFields {
                    ssh_port_forwarding: true,
                    ..LockedFields::default()
                },
                SshSessionOptions {
                    forwards: Some(vec![forward("127.0.0.1")]),
                    ..SshSessionOptions::default()
                },
                "SSH port forwarding",
            ),
            (
                LockedFields {
                    ssh_non_loopback_binds: true,
                    ..LockedFields::default()
                },
                SshSessionOptions {
                    forwards: Some(vec![forward("0.0.0.0")]),
                    ..SshSessionOptions::default()
                },
                "SSH forwards beyond loopback",
            ),
            (
                LockedFields {
                    ssh_agent_forwarding: true,
                    ..LockedFields::default()
                },
                SshSessionOptions {
                    agent_forwarding: Some(true),
                    ..SshSessionOptions::default()
                },
                "SSH agent forwarding",
            ),
            (
                LockedFields {
                    ssh_x11_forwarding: true,
                    ..LockedFields::default()
                },
                SshSessionOptions {
                    x11: Some(X11Settings {
                        mode: X11Mode::Untrusted,
                        ..X11Settings::default()
                    }),
                    ..SshSessionOptions::default()
                },
                "SSH X11 forwarding",
            ),
        ];
        for (locked, on, name) in cases {
            let policy = SessionPolicy::new(locked);
            let off = ssh_session(SshSessionOptions::default());
            let on = ssh_session(on);

            let created = policy.check(None, &on).expect_err(name);
            let updated = policy.check(Some(&off), &on).expect_err(name);

            assert_eq!(created.kind, ErrorKind::PermissionDenied);
            assert_eq!(
                updated.message,
                format!("{name} is locked by the administrator policy")
            );
            assert!(policy.check(None, &off).is_ok(), "{name}: off is allowed");
            assert!(
                policy.check(Some(&on), &off).is_ok(),
                "{name}: turning it off is always allowed"
            );
            assert!(SessionPolicy::default().check(Some(&off), &on).is_ok());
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
    fn the_denial_names_the_locked_field() {
        let policy = SessionPolicy::new(LockedFields {
            rdp_drive_redirection: true,
            ..LockedFields::default()
        });
        let drive = RdpChannelSettings {
            drive: Some(transitus_core::model::RdpDriveShare::new("/share")),
            ..RdpChannelSettings::default()
        };

        let denied = policy.check(None, &rdp(drive, None)).expect_err("locked");

        assert_eq!(
            denied.message,
            "RDP drive redirection is locked by the administrator policy"
        );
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
