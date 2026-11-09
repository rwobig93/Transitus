use transitus_core::model::{ProtocolConfig, Session};
use transitus_core::profiles::{ProfileLayer, ProtocolProfileSet};
use transitus_core::settings::{
    LockedFields, LockedSessionField, changed_locked_effective, changed_locked_overrides,
};

use super::error::ApiError;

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
mod tests {
    use transitus_core::model::{
        ClipboardSharing, FolderId, KnockProtocol, KnockSequence, KnockStep, PortForwardSpec,
        ProtocolConfig, ProxyRef, RdpChannelSettings, RdpDisplayOverrides, RdpSecurity,
        RdpSessionConfig, SessionId, SshSessionConfig, SshSessionOptions, TerminalSettings,
        X11Mode, X11Settings,
    };

    use transitus_core::model::SshProtocolProfile;
    use transitus_core::profiles::PolicyBaseline;

    use super::*;
    use crate::api::error::ErrorKind;

    fn no_profiles() -> ProtocolProfileSet {
        ProtocolProfileSet::new(&PolicyBaseline::default())
    }

    fn agent_profile(on: bool) -> ProfileLayer {
        let mut profile = SshProtocolProfile::empty("agent".into());
        profile.ssh_extras.agent_forwarding = on.then_some(true);
        ProfileLayer::from(&profile)
    }

    #[test]
    fn a_profile_turning_a_locked_feature_on_is_denied_and_the_same_profile_unset_passes() {
        let policy = SessionPolicy::new(LockedFields {
            ssh_agent_forwarding: true,
            ..LockedFields::default()
        })
        .profiles();

        let denied = policy
            .check(None, &agent_profile(true))
            .expect_err("locked");

        assert_eq!(denied.kind, ErrorKind::PermissionDenied);
        assert_eq!(
            denied.message,
            "SSH agent forwarding is locked by the administrator policy"
        );
        assert!(policy.check(None, &agent_profile(false)).is_ok());
        assert!(
            ProfilePolicy::default()
                .check(None, &agent_profile(true))
                .is_ok()
        );
    }

    fn rdp(channels: RdpChannelSettings, proxy: Option<ProxyRef>) -> Session {
        Session {
            accent: None,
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
                connect_timeout_secs: None,
                connect_attempts: Some(5),
                channels: channels.into(),
                action_bar: None,
                action_bar_position: None,
                gateway: None,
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

        let created = policy
            .check(&no_profiles(), None, &tls_only_session())
            .expect_err("locked");
        let updated = policy
            .check(&no_profiles(), Some(&nla), &tls_only_session())
            .expect_err("locked");

        assert_eq!(created.kind, ErrorKind::PermissionDenied);
        assert_eq!(
            updated.message,
            "RDP without NLA is locked by the administrator policy"
        );
        assert!(policy.check(&no_profiles(), None, &nla).is_ok());
        assert!(
            policy
                .check(&no_profiles(), Some(&tls_only_session()), &nla)
                .is_ok(),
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

            let created = policy.check(&no_profiles(), None, &on).expect_err(name);
            let updated = policy
                .check(&no_profiles(), Some(&off), &on)
                .expect_err(name);

            assert_eq!(created.kind, ErrorKind::PermissionDenied);
            assert_eq!(
                updated.message,
                format!("{name} is locked by the administrator policy")
            );
            assert!(
                policy.check(&no_profiles(), None, &off).is_ok(),
                "{name}: off is allowed"
            );
            assert!(
                policy.check(&no_profiles(), Some(&on), &off).is_ok(),
                "{name}: turning it off is always allowed"
            );
            assert!(
                SessionPolicy::default()
                    .check(&no_profiles(), Some(&off), &on)
                    .is_ok()
            );
        }
    }

    fn knock(port: u16) -> KnockSequence {
        KnockSequence(vec![KnockStep {
            port,
            protocol: KnockProtocol::Tcp,
            delay_ms: 0,
        }])
    }

    fn knocking(sequence: Option<KnockSequence>) -> Session {
        ssh_session(SshSessionOptions {
            knock: sequence,
            ..SshSessionOptions::default()
        })
    }

    #[test]
    fn the_knock_lock_rejects_a_session_or_profile_that_adds_or_changes_a_sequence() {
        let message = "SSH port knocking is locked by the administrator policy";
        let policy = SessionPolicy::new(LockedFields {
            ssh_port_knocking: true,
            ..LockedFields::default()
        });
        let (none, one, other) = (
            knocking(None),
            knocking(Some(knock(7000))),
            knocking(Some(knock(7001))),
        );

        for (previous, next) in [(None, &one), (Some(&none), &one), (Some(&one), &other)] {
            let denied = policy
                .check(&no_profiles(), previous, next)
                .expect_err("locked");
            assert_eq!(denied.kind, ErrorKind::PermissionDenied);
            assert_eq!(denied.message, message);
        }
        assert!(policy.check(&no_profiles(), None, &none).is_ok());
        assert!(policy.check(&no_profiles(), Some(&one), &one).is_ok());
        assert!(
            policy
                .check(
                    &no_profiles(),
                    Some(&one),
                    &knocking(Some(KnockSequence::default()))
                )
                .is_ok(),
            "clearing a sequence is always allowed"
        );
        assert!(policy.check(&no_profiles(), Some(&one), &none).is_ok());
        assert!(
            SessionPolicy::default()
                .check(&no_profiles(), Some(&none), &one)
                .is_ok(),
            "unlocked"
        );

        let profile = |sequence: Option<KnockSequence>| {
            let mut profile = SshProtocolProfile::empty("gate".into());
            profile.ssh.knock = sequence;
            ProfileLayer::from(&profile)
        };
        let profiles = policy.profiles();
        let denied = profiles
            .check(None, &profile(Some(knock(7000))))
            .expect_err("locked");
        assert_eq!(denied.message, message);
        assert!(
            profiles
                .check(Some(&profile(Some(knock(7000)))), &profile(None))
                .is_ok(),
            "removing it from a profile is allowed"
        );
        assert!(
            ProfilePolicy::default()
                .check(None, &profile(Some(knock(7000))))
                .is_ok()
        );
    }

    #[test]
    fn without_locks_anything_may_change() {
        let policy = SessionPolicy::default();

        let created = policy.check(
            &no_profiles(),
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
            .check(&no_profiles(), None, &rdp(clipboard_on(), None))
            .expect_err("locked");
        let jump = rdp(
            RdpChannelSettings::default(),
            Some(ProxyRef::Session(SessionId::random())),
        );
        let update = policy
            .check(&no_profiles(), Some(&stored), &jump)
            .expect_err("locked");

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

        let denied = policy
            .check(&no_profiles(), None, &rdp(drive, None))
            .expect_err("locked");

        assert_eq!(
            denied.message,
            "RDP drive redirection is locked by the administrator policy"
        );
    }

    #[test]
    fn locked_audio_output_refuses_turning_it_on_by_name() {
        let policy = SessionPolicy::new(LockedFields {
            rdp_audio_output: true,
            ..LockedFields::default()
        });
        let stored = rdp(RdpChannelSettings::default(), None);
        let playing = RdpChannelSettings {
            audio_output: true,
            ..RdpChannelSettings::default()
        };
        let denied = policy
            .check(&no_profiles(), Some(&stored), &rdp(playing, None))
            .expect_err("audio output is locked");
        assert_eq!(
            denied.message,
            "RDP audio output is locked by the administrator policy"
        );
    }

    #[test]
    fn locked_h264_refuses_turning_it_on_by_name() {
        let policy = SessionPolicy::new(LockedFields {
            rdp_h264: true,
            ..LockedFields::default()
        });
        let stored = rdp(RdpChannelSettings::default(), None);
        let drawing = RdpChannelSettings {
            h264: true,
            ..RdpChannelSettings::default()
        };
        let denied = policy
            .check(&no_profiles(), Some(&stored), &rdp(drawing, None))
            .expect_err("H.264 is locked");
        assert_eq!(
            denied.message,
            "RDP H.264 graphics is locked by the administrator policy"
        );
    }

    #[test]
    fn a_locked_gateway_host_refuses_naming_one_by_name() {
        use transitus_core::model::{GatewayCredential, RdpGateway, RdpGatewayChoice};

        let policy = SessionPolicy::new(LockedFields {
            rdp_gateway_host: true,
            ..LockedFields::default()
        });
        let stored = rdp(RdpChannelSettings::default(), None);
        let mut next = stored.clone();
        if let ProtocolConfig::Rdp(config) = &mut next.protocol {
            config.gateway = Some(RdpGatewayChoice::Via(RdpGateway {
                host: "gw.example".into(),
                port: None,
                credential: GatewayCredential::SameAsSession,
                usage: Default::default(),
                transport: Default::default(),
            }));
        }
        let denied = policy
            .check(&no_profiles(), Some(&stored), &next)
            .expect_err("the gateway host is locked");
        assert_eq!(
            denied.message,
            "RDP gateway host is locked by the administrator policy"
        );
    }

    #[test]
    fn a_locked_webauthn_redirection_and_prompt_refuse_their_changes_by_name() {
        let policy = SessionPolicy::new(LockedFields {
            rdp_webauthn_redirection: true,
            rdp_webauthn_prompt: true,
            ..LockedFields::default()
        });
        let stored = rdp(RdpChannelSettings::default(), None);
        let redirecting = RdpChannelSettings {
            webauthn: true,
            ..RdpChannelSettings::default()
        };
        let silent = RdpChannelSettings {
            webauthn_prompt: false,
            ..RdpChannelSettings::default()
        };

        let redirect = policy
            .check(&no_profiles(), Some(&stored), &rdp(redirecting, None))
            .expect_err("redirection is locked");
        let prompt = policy
            .check(&no_profiles(), Some(&stored), &rdp(silent, None))
            .expect_err("the prompt is locked");

        assert_eq!(
            redirect.message,
            "RDP WebAuthn redirection is locked by the administrator policy"
        );
        assert_eq!(
            prompt.message,
            "RDP WebAuthn request prompt is locked by the administrator policy"
        );
        assert!(
            policy
                .check(&no_profiles(), Some(&stored), &stored.clone())
                .is_ok()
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

        assert!(
            policy
                .check(&no_profiles(), Some(&stored), &renamed)
                .is_ok()
        );
    }
}
