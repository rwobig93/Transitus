use std::collections::HashMap;

use transitus_rfb::RfbError;
use transitus_rfb::security::{
    Fingerprint, IdentityKind, NegotiatedSecurity, PresentedIdentity, UntrustedReason,
    UntrustedServer,
};

use transitus_core::model::{
    FolderId, ProxyRef, SessionId, SshAuthMethod, SshSessionConfig, TerminalSettings,
    VncSessionConfig,
};
use transitus_display::Framebuffer;

use super::*;

fn vnc(proxy: Option<ProxyRef>, security: VncSecurityPreference) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: "kvm".into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "10.0.0.5".into(),
            port: Some(5901),
            display: VncDisplaySettings {
                security,
                ..VncDisplaySettings::default()
            }
            .into(),
            credential: None,
            proxy: proxy.map(Into::into),
            action_bar: None,
            allow_cleartext_credential: None,
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

/// The reason every kind of `RfbError` maps to; a new kind fails to compile here until it
/// is classified.
fn expected(error: &RfbError) -> FailureReason {
    match error {
        RfbError::Io(_) => FailureReason::ConnectFailed,
        RfbError::TimedOut(_) => FailureReason::TimedOut,
        RfbError::UntrustedServer(_) | RfbError::DowngradeRefused | RfbError::PasswordWithheld => {
            FailureReason::Untrusted
        }
        RfbError::SecurityHandshakeFailed(_)
        | RfbError::CredentialsRequired
        | RfbError::Authentication(_) => FailureReason::SignInFailed,
        RfbError::MalformedVersion(_)
        | RfbError::UnsupportedVersion { .. }
        | RfbError::InvalidTransition(_)
        | RfbError::NoCommonSecurityType { .. }
        | RfbError::UnregisteredEncoding(_)
        | RfbError::Protocol(_) => FailureReason::Protocol,
    }
}

#[test]
fn every_kind_of_vnc_error_maps_to_its_failure_reason_and_keeps_the_whole_text() {
    let untrusted = UntrustedServer {
        identity: PresentedIdentity {
            host: "kvm".into(),
            port: 5901,
            kind: IdentityKind::TlsCertificate,
            fingerprint: Fingerprint::of(b"cert"),
            display_fingerprint: "ab:cd".into(),
            chain_error: None,
        },
        reason: UntrustedReason::PromptTimedOut,
    };
    let errors = [
        RfbError::Io(io::ErrorKind::ConnectionRefused.into()),
        RfbError::TimedOut(Duration::from_secs(30)),
        RfbError::UntrustedServer(Box::new(untrusted)),
        RfbError::DowngradeRefused,
        RfbError::PasswordWithheld,
        RfbError::SecurityHandshakeFailed("too many attempts".into()),
        RfbError::CredentialsRequired,
        RfbError::Authentication("bad password".into()),
        RfbError::MalformedVersion([0; 12]),
        RfbError::UnsupportedVersion { major: 4, minor: 0 },
        RfbError::InvalidTransition("init"),
        RfbError::NoCommonSecurityType {
            offered: vec![99],
            left_out: Vec::new(),
        },
        RfbError::UnregisteredEncoding(42),
        RfbError::Protocol("short rectangle".into()),
    ];
    for error in &errors {
        let text = error.to_string();
        let failure = RfbFailure::of(error, false);
        let report = failure_report(&failure, false, None, None);
        assert_eq!(report.reason, expected(error), "{text}");
        assert_eq!(report.detail, text);
        assert_eq!(report.short, failure.summary, "the panel says the summary");
        assert!(!report.short.contains("os error"), "{}", report.short);
        assert!(!report.short.contains('['), "{}", report.short);
    }

    let gave_up = RfbFailure::of(&RfbError::Io(io::ErrorKind::ConnectionReset.into()), true)
        .with_detail("gave up after 5 reconnect attempts".into());
    let report = failure_report(&gave_up, true, None, None);
    assert_eq!(report.reason, FailureReason::ConnectionLost);
    assert_eq!(report.short, "Connection lost");
    assert_eq!(report.detail, "gave up after 5 reconnect attempts");
}

#[test]
fn a_cause_sentence_leads_the_panel_ahead_of_the_summary() {
    let failure = RfbFailure::of(
        &RfbError::Io(io::ErrorKind::ConnectionRefused.into()),
        false,
    );
    let report = failure_report(
        &failure,
        false,
        None,
        Some("kvm:5901 refused the connection"),
    );
    assert_eq!(report.short, "kvm:5901 refused the connection");
    assert!(report.detail.contains("transport I/O error"));
}

#[test]
fn every_reason_a_saved_tab_stops_reconnecting_reports_a_lost_connection() {
    use crate::session::spec::SavedStop;

    let reasons = [
        strings::saved_stop(&SavedStop::Gone),
        strings::saved_stop(&SavedStop::ProtocolChanged("SSH")),
        strings::saved_stop(&SavedStop::Unreadable("the read timed out".into())),
        strings::saved_stop(&SavedStop::Invalid("it has no host")),
        strings::VNC_RETRY_STOP_CREDENTIAL.to_owned(),
        strings::VNC_RETRY_STOP_VAULT.to_owned(),
        strings::VNC_RETRY_STOP_TYPED.to_owned(),
        strings::VNC_RETRY_STOP_JUMP_LOGIN.to_owned(),
        strings::VNC_RETRY_STOP_ENDPOINT.to_owned(),
        strings::vnc_retry_stop_route("the jump host timed out"),
    ];
    for reason in reasons {
        let failure = RfbFailure::message(FailureKind::Stopped, reason.clone());
        let report = failure_report(&failure, true, None, None);
        assert_eq!(report.reason, FailureReason::ConnectionLost, "{reason}");
        assert_eq!(report.detail, reason);
    }
}

#[test]
fn a_saved_session_resolves_its_jump_chain_and_security_preference() {
    let jump = Session {
        accent: None,
        id: SessionId::random(),
        name: "bastion".into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "bastion.lan".into(),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Password),
            algorithm_profile: None,
            credential: None,
            proxy: None,
            transfer_mode: Default::default(),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    let target = vnc(
        Some(ProxyRef::Session(jump.id)),
        VncSecurityPreference::VncAuth,
    );
    let store: HashMap<SessionId, Session> =
        [(jump.id, jump.clone()), (target.id, target.clone())].into();

    let resolved = VncTarget::from_session(&target, &store, &ProxyMode::System, false)
        .expect("a VNC session")
        .expect("resolves");
    assert_eq!(resolved.route(), "bastion -> kvm");
    assert!(resolved.chain.is_some());
    let registry = resolved.registry();
    assert!(registry.contains(2) && !registry.contains(1) && !registry.contains(19));

    let direct = VncTarget::from_session(
        &vnc(None, VncSecurityPreference::Auto),
        &store,
        &ProxyMode::System,
        false,
    )
    .unwrap()
    .unwrap();
    assert!(direct.chain.is_none());
    assert!(direct.registry().contains(19));
    assert!(VncTarget::from_session(&jump, &store, &ProxyMode::System, false).is_none());

    let locked = VncTarget::from_session(&target, &store, &ProxyMode::System, true)
        .expect("a VNC session")
        .expect("resolves");
    assert!(locked.chain.is_none());
    assert_eq!(locked.route(), "10.0.0.5:5901");
}

#[test]
fn the_sink_resizes_draws_and_copies_and_refuses_out_of_bounds_updates() {
    let shared = SharedFramebuffer::new(Framebuffer::new(1, 1).unwrap());
    let mut sink = DisplaySink(shared.clone());
    sink.apply(&[
        DrawOp::Resize {
            width: 4,
            height: 2,
        },
        DrawOp::Pixels {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
            encoding: 0,
            rgba: vec![9, 8, 7, 255],
        },
        DrawOp::Copy {
            src_x: 0,
            src_y: 0,
            x: 3,
            y: 1,
            width: 1,
            height: 1,
        },
    ])
    .unwrap();
    {
        let framebuffer = shared.lock();
        assert_eq!((framebuffer.width(), framebuffer.height()), (4, 2));
        let last = &framebuffer.pixels()[(4 + 3) * 4..];
        assert_eq!(last, &[9, 8, 7, 255]);
    }
    assert!(
        sink.apply(&[DrawOp::Pixels {
            x: 4,
            y: 0,
            width: 1,
            height: 1,
            encoding: 0,
            rgba: vec![0; 4],
        }])
        .is_err()
    );
}

/// A quick-connect recipe whose credential `alice-pw` (username `alice`) sits in an
/// unlocked vault; `saved` is the session's own username.
fn recipe_with_credential(saved: Option<&str>) -> (Recipe, tempfile::TempDir) {
    use transitus_core::logging::Secret;
    use transitus_rfb::security::MemoryPinStore;
    use transitus_vault::{MasterPasswordKek, VaultEntry};

    let dir = tempfile::tempdir().expect("tempdir");
    let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("alice-pw".to_owned())))
        .with_username("alice")
        .expect("a valid username");
    vault.put_entry(&entry).expect("store the credential");
    let recipe = Recipe {
        target: VncTarget {
            key: VncKey::Quick {
                host: "kvm.lan".into(),
                port: 5900,
                username: None,
            },
            title: "kvm".into(),
            host: "kvm.lan".into(),
            port: 5900,
            settings: VncDisplaySettings {
                username: saved.map(str::to_owned),
                ..VncDisplaySettings::default()
            },
            credential: Some(entry.id),
            chain: None,
            tab_title: TabTitle::default(),
            folder: None,
            action_bar: true,
            connect: ConnectAttemptsSettings::VNC,
            inherited_login: None,
            one_time: None,
        },
        vault: Some(Arc::new(Mutex::new(vault))),
        sources: crate::session_lock::ExternalSources::default(),
        pins: Arc::new(MemoryPinStore::new()),
        forbid_changed_identity_update: false,
        chains: None,
        policy: ReconnectPolicy::default(),
        follow: None,
    };
    (recipe, dir)
}

#[test]
fn a_reconnect_does_not_unlock_a_source_from_a_vault_entry_when_the_policy_forbids_it() {
    use transitus_core::logging::Secret;
    use transitus_core::model::{
        SourceConfig, SourceKind as ConfigKind, SourceUnlock as ConfigUnlock,
    };
    use transitus_vault::{CredentialSource, ExternalKind, ExternalLink, FakeSource, LinkEntry};

    let (mut recipe, _dir) = recipe_with_credential(None);
    let vault = recipe.vault.clone().expect("vault");
    let fake = FakeSource::new("kdbx pass");
    let item = fake.add_item("host", Some("dba"), "from the source");
    let link = LinkEntry::new(ExternalLink {
        source: fake.id(),
        item,
        expects: ExternalKind::Password,
    });
    let unlock = VaultEntry::new(EntryKind::Password(Secret::new("kdbx pass".to_owned())));
    {
        let mut vault = vault.lock().expect("vault");
        vault.attach_source(fake.clone());
        vault.put_link(&link).expect("link");
        vault.put_entry(&unlock).expect("unlock entry");
    }
    recipe.target.credential = Some(link.id);
    recipe.sources.set_rule_for_tests(
        SourceConfig {
            id: fake.id().0,
            name: "Team KeePass".to_owned(),
            kind: ConfigKind::KeePass {
                database: std::env::temp_dir().join("team.kdbx"),
                key_file: None,
            },
            unlock: ConfigUnlock::VaultEntry(unlock.id),
        },
        true,
    );

    assert!(recipe.stored_password().is_none());
    assert!(!fake.is_unlocked());
}

#[test]
fn the_connection_takes_its_timeout_and_attempts_from_the_target() {
    let (mut recipe, _dir) = recipe_with_credential(None);
    recipe.target.connect = ConnectAttemptsSettings {
        timeout_secs: 12,
        attempts: 4,
    };

    let (options, policy) = recipe.connect_limits();

    assert_eq!(
        options.connect,
        ConnectAttempts::limited(4, std::time::Duration::from_secs(12))
    );
    assert_eq!(policy.max_attempts, 4, "reconnects make as many tries");
}

#[test]
fn the_session_username_comes_before_the_credential_username_and_a_locked_vault_gives_none() {
    let hop = |recipe: &Recipe| recipe.target.hop_username(recipe.stored_username());
    let login = |recipe: &Recipe| recipe.credentials(None).username().map(str::to_owned);

    let (recipe, _dir) = recipe_with_credential(None);
    assert_eq!(login(&recipe).as_deref(), Some("alice"));
    assert_eq!(hop(&recipe), "alice");

    let (recipe, _dir) = recipe_with_credential(Some("operator"));
    assert_eq!(login(&recipe).as_deref(), Some("operator"));
    assert_eq!(hop(&recipe), "operator");

    let (recipe, _dir) = recipe_with_credential(Some("  "));
    assert_eq!(
        login(&recipe).as_deref(),
        Some("alice"),
        "a blank one is none"
    );

    let (recipe, _dir) = recipe_with_credential(None);
    recipe
        .vault
        .as_deref()
        .expect("vault")
        .lock()
        .expect("vault")
        .lock();
    assert_eq!(login(&recipe), None);
    assert!(!recipe.has_stored_password());
    assert_eq!(hop(&recipe), local_username());
}

/// A login the default profile "Lab" gives (its credential and user name), sent unencrypted
/// when `allowed_by` opted in.
fn lab_login(
    allowed_by: Option<transitus_core::profiles::protocol::FieldSource>,
) -> InheritedLogin {
    InheritedLogin {
        from: transitus_core::profiles::protocol::FieldSource::DefaultProfile {
            id: transitus_core::model::ProtocolProfileId::random(),
            name: "Lab".into(),
        },
        credential: true,
        user_name: true,
        cleartext_allowed_by: allowed_by,
    }
}

#[test]
fn a_pinned_ms_logon_ii_registers_only_that_type() {
    use transitus_rfb::security::MS_LOGON_II_ID;
    let settings = VncDisplaySettings {
        security: VncSecurityPreference::MsLogonIi,
        ..VncDisplaySettings::default()
    };
    let registry = SecurityChoice(&settings).registry();
    assert!(registry.contains(MS_LOGON_II_ID));
    assert_eq!((0..=u8::MAX).filter(|id| registry.contains(*id)).count(), 1);
}

#[test]
fn every_vnc_security_preference_checks_the_server_as_its_registry_does() {
    use transitus_rfb::security::VENCRYPT_ID;

    for security in VncSecurityPreference::ALL {
        for allow_plaintext_credentials in [false, true] {
            let settings = VncDisplaySettings {
                security,
                allow_plaintext_credentials,
                ..VncDisplaySettings::default()
            };
            let choice = SecurityChoice(&settings);
            let registry = choice.registry();
            let every_type_checks =
                (0..=u8::MAX)
                    .filter(|id| registry.contains(*id))
                    .all(|id| match id {
                        VENCRYPT_ID => !allow_plaintext_credentials,
                        id => Ra2Variant::from_id(id).is_some(),
                    });

            assert_eq!(
                choice.authenticates_server(),
                every_type_checks,
                "{security:?}, plaintext {allow_plaintext_credentials}"
            );
        }
    }
}

#[test]
fn an_inherited_password_reaches_the_negotiator_only_where_every_type_checks_the_server() {
    use crate::credential_origin::Verdict;
    use VncSecurityPreference as Preference;
    use transitus_core::profiles::protocol::FieldSource;

    let password = |recipe: &Recipe| recipe.credentials(None).password().map(<[u8]>::to_vec);
    let stored = Some(b"alice-pw".to_vec());
    for (security, plaintext, checks) in [
        (Preference::Auto, false, false),
        (Preference::None, false, false),
        (Preference::VncAuth, false, false),
        (Preference::Tight, false, false),
        (Preference::Ard, false, false),
        (Preference::VeNCrypt, false, true),
        (Preference::VeNCrypt, true, false),
        (Preference::Ra2, false, true),
    ] {
        let case = format!("{security:?}, plaintext {plaintext}");
        let (recipe, _dir) = recipe_with_credential(None);
        let mut target = recipe.target.clone();
        target.settings.security = security;
        target.settings.allow_plaintext_credentials = plaintext;
        assert_eq!(target.authenticates_server(), checks, "{case}");

        let own = recipe.with_target(target.clone().inheriting(None));
        assert_eq!(
            password(&own),
            stored,
            "{case}: a session-set credential as before"
        );
        assert_eq!(own.target.inherited_login, None);

        let inherited = recipe.with_target(target.clone().inheriting(Some(lab_login(None))));
        let verdict = &inherited
            .target
            .inherited_login
            .as_ref()
            .expect("inherited")
            .verdict;
        if checks {
            assert_eq!(password(&inherited), stored, "{case}");
            assert_eq!(*verdict, Verdict::Use, "{case}");
        } else {
            assert_eq!(
                password(&inherited),
                None,
                "{case}: the negotiator gets no password"
            );
            assert_eq!(inherited.credentials(None).username(), None, "{case}");
            assert!(
                !inherited.has_stored_password(),
                "{case}: the password question asks"
            );
            assert_eq!(*verdict, Verdict::Withhold, "{case}");
        }

        let opted =
            recipe.with_target(target.inheriting(Some(lab_login(Some(FieldSource::Session)))));
        assert_eq!(password(&opted), stored, "{case}: the opt-in sends it");
        let verdict = &opted
            .target
            .inherited_login
            .as_ref()
            .expect("inherited")
            .verdict;
        assert_eq!(
            matches!(verdict, Verdict::UseUnencrypted { .. }),
            !checks,
            "{case}: {verdict:?}"
        );
    }
}

/// Answers the question about a password for an unverified server with `agree`, counting
/// the questions.
struct Consent {
    agree: bool,
    asked: Mutex<Vec<u8>>,
}

impl IdentityPrompter for Consent {
    fn confirm_identity<'a>(
        &'a self,
        _identity: &'a PresentedIdentity,
        _previous: Option<Fingerprint>,
    ) -> BoxFuture<'a, transitus_rfb::security::TrustDecision> {
        Box::pin(async { transitus_rfb::security::TrustDecision::Reject })
    }

    fn confirm_unverified_login<'a>(
        &'a self,
        login: &'a transitus_rfb::security::UnverifiedLogin,
    ) -> BoxFuture<'a, bool> {
        self.asked.lock().unwrap().push(login.security_type);
        let agree = self.agree;
        Box::pin(async move { agree })
    }
}

/// A server offering `types` (RFB 3.8) that answers a VNC auth choice with a challenge and
/// success; returns every byte the client sent after its version line.
async fn serve(mut io: tokio::io::DuplexStream, types: &'static [u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    io.write_all(b"RFB 003.008\n").await.unwrap();
    let mut greeting = [0u8; 12];
    io.read_exact(&mut greeting).await.unwrap();
    io.write_u8(types.len() as u8).await.unwrap();
    io.write_all(types).await.unwrap();
    let mut sent = Vec::new();
    let Ok(chosen) = io.read_u8().await else {
        return sent;
    };
    sent.push(chosen);
    if chosen == 2 {
        io.write_all(&[0x21; 16]).await.unwrap();
        let mut response = [0u8; 16];
        io.read_exact(&mut response).await.unwrap();
        sent.extend_from_slice(&response);
        io.write_u32(0).await.unwrap();
    }
    sent
}

/// Negotiates `recipe` with the stored password against a server offering `types`.
async fn negotiate(
    recipe: &Recipe,
    agree: bool,
    types: &'static [u8],
) -> (Result<NegotiatedSecurity, RfbError>, Vec<u8>, Vec<u8>) {
    let consent = Arc::new(Consent {
        agree,
        asked: Mutex::new(Vec::new()),
    });
    let (client, server) = tokio::io::duplex(1024);
    let server = tokio::spawn(serve(server, types));
    let result = recipe
        .negotiator(None, consent.clone())
        .negotiate(client)
        .await
        .map(|negotiated| negotiated.security());
    let sent = server.await.unwrap();
    let asked = consent.asked.lock().unwrap().clone();
    (result, sent, asked)
}

fn pinned(recipe: &mut Recipe) {
    let pins = transitus_rfb::security::MemoryPinStore::new();
    pins.pin(
        &recipe.target.host,
        recipe.target.port,
        IdentityKind::TlsCertificate,
        Fingerprint::of(b"cert"),
        None,
    )
    .unwrap();
    recipe.pins = Arc::new(pins);
}

#[tokio::test]
async fn auto_refuses_a_pinned_server_that_offers_only_types_without_server_proof() {
    let (mut recipe, _dir) = recipe_with_credential(None);
    assert_eq!(recipe.target.settings.security, VncSecurityPreference::Auto);
    pinned(&mut recipe);

    let (result, sent, asked) = negotiate(&recipe, true, &[30, 113, 2, 1]).await;
    assert!(
        matches!(result, Err(RfbError::DowngradeRefused)),
        "{result:?}"
    );
    assert!(sent.is_empty(), "no type was chosen and no password sent");
    assert!(asked.is_empty());
}

#[tokio::test]
async fn auto_asks_before_the_password_goes_to_an_unpinned_server_over_vnc_auth() {
    let (recipe, _dir) = recipe_with_credential(None);

    let (result, sent, asked) = negotiate(&recipe, false, &[2, 1]).await;
    assert!(
        matches!(result, Err(RfbError::PasswordWithheld)),
        "{result:?}"
    );
    assert!(sent.is_empty(), "refused before the type was chosen");
    assert_eq!(asked, [2]);

    let (result, sent, asked) = negotiate(&recipe, true, &[2, 1]).await;
    assert_eq!(result.unwrap(), NegotiatedSecurity::VncAuth);
    assert_eq!(sent.len(), 17, "the choice and the response went out");
    assert_eq!(asked, [2]);
}

#[tokio::test]
async fn a_security_type_the_session_chose_is_used_without_the_guard() {
    let (mut recipe, _dir) = recipe_with_credential(None);
    recipe.target.settings.security = VncSecurityPreference::VncAuth;
    pinned(&mut recipe);

    let (result, _sent, asked) = negotiate(&recipe, false, &[2]).await;
    assert_eq!(result.unwrap(), NegotiatedSecurity::VncAuth);
    assert!(asked.is_empty());
}
