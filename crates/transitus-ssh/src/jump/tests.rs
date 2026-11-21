use std::sync::Mutex;

use transitus_core::model::{
    FolderId, SocksVersion, SshAuthMethod, TelnetSessionConfig, TerminalSettings,
};
use transitus_core::settings::ProxyKind;

use super::*;

fn ssh_session(name: &str, port: u16, proxy: Option<ProxyRef>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: format!("{}.example", name.to_lowercase()),
            port: Some(port),
            auth_method: Some(SshAuthMethod::Password),
            algorithm_profile: None,
            credential: Some(CredentialRef::random().into()),
            proxy: proxy.map(Into::into),
            transfer_mode: Some(transitus_core::model::TransferMode::default()),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

fn set_proxy(session: &mut Session, proxy: ProxyRef) {
    if let ProtocolConfig::Ssh(ssh) = &mut session.protocol {
        ssh.proxy = Some(proxy.into());
    }
}

fn store(sessions: &[&Session]) -> HashMap<SessionId, Session> {
    sessions
        .iter()
        .map(|session| (session.id, (*session).clone()))
        .collect()
}

fn labels(chain: &ProxyChain) -> Vec<String> {
    chain.hops().iter().map(JumpHop::label).collect()
}

#[test]
fn resolves_jump_hosts_in_dial_order() {
    let a = ssh_session("A", 22, None);
    let b = ssh_session("B", 2201, Some(ProxyRef::Session(a.id)));
    let c = ssh_session("C", 2202, Some(ProxyRef::Session(b.id)));
    let chain = ProxyChain::resolve(c.id, &store(&[&a, &b, &c])).unwrap();
    assert_eq!(labels(&chain), ["A", "B"]);
    assert_eq!(
        (chain.destination().host.as_str(), chain.destination().port),
        ("c.example", 2202)
    );
    assert_eq!(chain.describe(), "A -> B -> C");
    // Each hop keeps its own session's credential.
    let JumpHop::Ssh(first) = &chain.hops()[0] else {
        panic!("ssh hop expected");
    };
    assert_eq!(first.credential, a.protocol.credential());
    assert_eq!(first.port, 22);
}

#[test]
fn cycles_are_reported_with_their_path() {
    let mut a = ssh_session("A", 22, None);
    let b = ssh_session("B", 22, Some(ProxyRef::Session(a.id)));
    set_proxy(&mut a, ProxyRef::Session(b.id));
    let err = ProxyChain::resolve(a.id, &store(&[&a, &b])).unwrap_err();
    assert_eq!(err.to_string(), "cycle detected: A -> B -> A");

    let mut solo = ssh_session("Solo", 22, None);
    let id = solo.id;
    set_proxy(&mut solo, ProxyRef::Session(id));
    let err = ProxyChain::resolve(id, &store(&[&solo])).unwrap_err();
    assert_eq!(err.to_string(), "cycle detected: Solo -> Solo");

    // A cycle further out than the target: T -> X -> Y -> X.
    let mut x = ssh_session("X", 22, None);
    let y = ssh_session("Y", 22, Some(ProxyRef::Session(x.id)));
    set_proxy(&mut x, ProxyRef::Session(y.id));
    let t = ssh_session("T", 22, Some(ProxyRef::Session(x.id)));
    let err = ProxyChain::resolve(t.id, &store(&[&t, &x, &y])).unwrap_err();
    assert_eq!(err.to_string(), "cycle detected: T -> X -> Y -> X");
}

#[test]
fn overlong_chains_are_rejected() {
    let mut sessions = vec![ssh_session("S0", 22, None)];
    for i in 1..=MAX_CHAIN_HOPS + 1 {
        let previous = sessions[i - 1].id;
        sessions.push(ssh_session(
            &format!("S{i}"),
            22,
            Some(ProxyRef::Session(previous)),
        ));
    }
    let all: Vec<&Session> = sessions.iter().collect();
    let map = store(&all);
    let last = sessions.last().unwrap().id;
    assert!(matches!(
        ProxyChain::resolve(last, &map),
        Err(ChainError::TooManyHops { .. })
    ));
    // Exactly MAX_CHAIN_HOPS hops is fine.
    let at_limit = sessions[MAX_CHAIN_HOPS].id;
    assert_eq!(
        ProxyChain::resolve(at_limit, &map).unwrap().hops().len(),
        MAX_CHAIN_HOPS
    );
    let hops = vec![JumpHop::Ssh(SshHop::ad_hoc("h", 22)); MAX_CHAIN_HOPS + 1];
    assert!(ProxyChain::new(hops, "t", 22).is_err());
}

#[test]
fn invalid_references_fail_cleanly() {
    let missing = SessionId::random();
    let t = ssh_session("T", 22, Some(ProxyRef::Session(missing)));
    let err = ProxyChain::resolve(t.id, &store(&[&t])).unwrap_err();
    assert!(matches!(
        err,
        ChainError::MissingSession { id, referenced_by: Some(ref by) } if id == missing && by == "T"
    ));
    assert!(matches!(
        ProxyChain::resolve(SessionId::random(), &store(&[])),
        Err(ChainError::MissingSession {
            referenced_by: None,
            ..
        })
    ));

    let telnet = Session {
        protocol: ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "switch".into(),
            port: Some(23),
            terminal_type: Some("vt100".into()),
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        }),
        ..ssh_session("Switch", 23, None)
    };
    let t = ssh_session("T", 22, Some(ProxyRef::Session(telnet.id)));
    let err = ProxyChain::resolve(t.id, &store(&[&t, &telnet])).unwrap_err();
    assert_eq!(
        err.to_string(),
        "session `Switch` is a telnet session and cannot be a jump host"
    );
    // A telnet session is a fine destination, though.
    let jump = ssh_session("J", 22, None);
    let telnet_target = Session {
        protocol: ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "switch".into(),
            port: Some(23),
            terminal_type: Some("vt100".into()),
            credential: None,
            proxy: Some(ProxyRef::Session(jump.id).into()),
            allow_cleartext_credential: None,
        }),
        ..ssh_session("Switch", 23, None)
    };
    let chain = ProxyChain::resolve(telnet_target.id, &store(&[&jump, &telnet_target])).unwrap();
    assert_eq!(chain.describe(), "J -> Switch");

    assert!(matches!(
        ProxyChain::new(vec![JumpHop::Ssh(SshHop::ad_hoc(" ", 22))], "t", 22),
        Err(ChainError::InvalidEndpoint(_))
    ));
    assert!(ProxyChain::direct("t", 0).is_err());
}

#[test]
fn a_local_shell_is_neither_a_jump_host_nor_a_network_target() {
    let shell = Session {
        protocol: ProtocolConfig::LocalShell(Default::default()),
        ..ssh_session("Here", 22, None)
    };
    let err = ProxyChain::resolve(shell.id, &store(&[&shell])).unwrap_err();
    assert_eq!(
        err.to_string(),
        "session `Here` is a local shell session and has no network endpoint"
    );
    let via = ssh_session("T", 22, Some(ProxyRef::Session(shell.id)));
    let err = ProxyChain::resolve(via.id, &store(&[&via, &shell])).unwrap_err();
    assert_eq!(
        err.to_string(),
        "session `Here` is a local shell session and cannot be a jump host"
    );
}

fn as_protocol(session: &Session, wrap: fn(SshSessionConfig) -> ProtocolConfig) -> Session {
    let ssh = session.protocol.ssh().expect("an ssh session").clone();
    Session {
        protocol: wrap(ssh),
        ..session.clone()
    }
}

#[test]
fn sftp_and_scp_sessions_are_jump_hosts_and_ftp_sessions_destinations_only() {
    for wrap in [ProtocolConfig::Sftp, ProtocolConfig::Scp] {
        let a = as_protocol(&ssh_session("A", 2200, None), wrap);
        let t = as_protocol(&ssh_session("T", 22, Some(ProxyRef::Session(a.id))), wrap);
        let chain = ProxyChain::resolve(t.id, &store(&[&a, &t])).unwrap();
        assert_eq!(chain.describe(), "A -> T");
        let JumpHop::Ssh(hop) = &chain.hops()[0] else {
            panic!("ssh hop expected");
        };
        assert_eq!((hop.port, hop.credential), (2200, a.protocol.credential()));
        assert_eq!(hop.ssh_config(), a.protocol.ssh());
    }

    let jump = ssh_session("J", 22, None);
    let ftp = Session {
        protocol: ProtocolConfig::Ftp(transitus_core::model::FtpSessionConfig {
            host: "files.example".into(),
            proxy: Some(ProxyRef::Session(jump.id).into()),
            ..Default::default()
        }),
        ..ssh_session("Files", 21, None)
    };
    let chain = ProxyChain::resolve(ftp.id, &store(&[&jump, &ftp])).unwrap();
    assert_eq!(chain.describe(), "J -> Files");
    assert_eq!(
        (chain.destination().host.as_str(), chain.destination().port),
        ("files.example", 21)
    );
    let t = ssh_session("T", 22, Some(ProxyRef::Session(ftp.id)));
    let err = ProxyChain::resolve(t.id, &store(&[&t, &ftp])).unwrap_err();
    assert_eq!(
        err.to_string(),
        "session `Files` is a FTPS session and cannot be a jump host"
    );
}

#[test]
fn proxies_and_default_proxy_are_placed_first() {
    let credential = CredentialRef::random();
    let a = ssh_session(
        "A",
        22,
        Some(ProxyRef::http("proxy.corp", 3128, Some(credential))),
    );
    let t = ssh_session("T", 22, Some(ProxyRef::Session(a.id)));
    let sessions = store(&[&a, &t]);
    let chain = ProxyChain::resolve(t.id, &sessions).unwrap();
    assert_eq!(labels(&chain), ["proxy.corp:3128 (HTTP CONNECT)", "A"]);
    let JumpHop::Proxy(proxy) = &chain.hops()[0] else {
        panic!("proxy hop expected");
    };
    assert_eq!(proxy.credential, Some(credential));
    assert_eq!(proxy.username, None);

    let default = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "socks.corp".into(),
        port: 1080,
        credential: None,
        username: None,
        socks_version: SocksVersion::V5,
    });
    let options = ResolveOptions::from_proxy_mode(&default);
    // The chain already starts with a proxy: the default is not added.
    let chain = ProxyChain::resolve_with(t.id, &sessions, &options).unwrap();
    assert_eq!(chain.hops().len(), 2);
    // A chain dialled directly gets the default proxy first.
    let plain = ssh_session("Plain", 22, None);
    let chain = ProxyChain::resolve_with(plain.id, &store(&[&plain]), &options).unwrap();
    assert_eq!(labels(&chain), ["proxy socks.corp:1080 (SOCKS5)"]);
    assert_eq!(
        ResolveOptions::from_proxy_mode(&ProxyMode::System),
        ResolveOptions::default()
    );
}

#[test]
fn an_app_wide_hop_is_named_by_its_origin_and_a_session_hop_is_not() {
    let plain = ssh_session("Plain", 22, None);
    let sessions = store(&[&plain]);
    let config = ProxyConfig {
        kind: ProxyKind::Http,
        host: "p.corp".into(),
        port: 3128,
        credential: None,
        username: None,
        socks_version: SocksVersion::V5,
    };
    for (origin, expected) in [
        (
            HopOrigin::AppSystem,
            "system proxy p.corp:3128 (HTTP CONNECT) -> Plain",
        ),
        (
            HopOrigin::AppCustom,
            "proxy p.corp:3128 (HTTP CONNECT) -> Plain",
        ),
        (HopOrigin::Session, "p.corp:3128 (HTTP CONNECT) -> Plain"),
    ] {
        let options = ResolveOptions {
            default_proxy: Some(config.clone()),
            default_origin: origin,
        };
        let chain = ProxyChain::resolve_with(plain.id, &sessions, &options).unwrap();
        assert_eq!(chain.describe(), expected, "{origin:?}");
    }
    assert_eq!(HopOrigin::of_mode(&ProxyMode::System), HopOrigin::AppSystem);
    assert_eq!(
        HopOrigin::of_mode(&ProxyMode::Custom(config)),
        HopOrigin::AppCustom
    );
    assert_eq!(HopOrigin::default(), HopOrigin::Session);
}

fn hop_of(proxy: ProxyRef) -> ProxyHop {
    ProxyHop::from_proxy_ref(&proxy).expect("a proxy hop")
}

#[test]
fn a_proxy_ref_maps_to_the_hop_protocol_user_name_and_credential() {
    let credential = CredentialRef::random();
    let http = hop_of(ProxyRef::Http {
        host: "h".into(),
        port: 8080,
        credential: Some(credential),
        username: Some("alice".into()),
    });
    assert_eq!(http.protocol, ProxyProtocol::HttpConnect);
    assert_eq!(http.username.as_deref(), Some("alice"));
    assert_eq!(http.credential, Some(credential));

    let socks = |version, credential, username: Option<&str>| {
        hop_of(ProxyRef::Socks {
            host: "s".into(),
            port: 1080,
            credential,
            username: username.map(str::to_owned),
            version,
        })
    };
    assert_eq!(
        socks(SocksVersion::V4, None, Some("bob")).protocol,
        ProxyProtocol::Socks4
    );
    let v4a = socks(SocksVersion::V4a, None, Some("bob"));
    assert_eq!(v4a.protocol, ProxyProtocol::Socks4a);
    assert_eq!(v4a.username.as_deref(), Some("bob"));
    let v5 = socks(SocksVersion::V5, Some(credential), Some("carol"));
    assert_eq!(v5.protocol, ProxyProtocol::Socks5);
    assert_eq!(v5.username.as_deref(), Some("carol"));
    assert_eq!(v5.credential, Some(credential));
    assert_eq!(
        hop_of(ProxyRef::socks("s", 1, None)).protocol,
        ProxyProtocol::Socks5
    );
    assert_eq!(hop_of(ProxyRef::socks("s", 1, None)).username, None);
}

#[test]
fn the_app_wide_proxy_maps_to_the_hop_protocol_user_name_and_credential() {
    let credential = CredentialRef::random();
    let config = |kind, socks_version, credential, username: Option<&str>| ProxyConfig {
        kind,
        host: "p.corp".into(),
        port: 1080,
        credential,
        username: username.map(str::to_owned),
        socks_version,
    };
    for (version, protocol) in [
        (SocksVersion::V5, ProxyProtocol::Socks5),
        (SocksVersion::V4, ProxyProtocol::Socks4),
        (SocksVersion::V4a, ProxyProtocol::Socks4a),
    ] {
        let hop = ProxyHop::from_config(&config(ProxyKind::Socks, version, None, Some("bob")));
        assert_eq!(hop.protocol, protocol);
        assert_eq!(hop.username.as_deref(), Some("bob"));
        assert_eq!((hop.host.as_str(), hop.port), ("p.corp", 1080));
    }
    let http = ProxyHop::from_config(&config(
        ProxyKind::Http,
        SocksVersion::V4,
        Some(credential),
        Some("alice"),
    ));
    assert_eq!(http.protocol, ProxyProtocol::HttpConnect);
    assert_eq!(http.username.as_deref(), Some("alice"));
    assert_eq!(http.credential, Some(credential));
    let bare = ProxyHop::from_config(&config(ProxyKind::Socks, SocksVersion::V5, None, None));
    assert_eq!(
        (bare.protocol, bare.username),
        (ProxyProtocol::Socks5, None)
    );
}

#[test]
fn only_socks4_hops_send_a_user_name_without_a_credential() {
    let user_id = |protocol, username: Option<&str>| {
        let mut hop = ProxyHop::new(protocol, "p", 1);
        hop.username = username.map(str::to_owned);
        hop.user_id()
            .map(|credentials| credentials.username().to_owned())
    };
    assert_eq!(
        user_id(ProxyProtocol::Socks4, Some("bob")).as_deref(),
        Some("bob")
    );
    assert_eq!(
        user_id(ProxyProtocol::Socks4a, Some("bob")).as_deref(),
        Some("bob")
    );
    assert_eq!(user_id(ProxyProtocol::Socks4, None), None);
    assert_eq!(user_id(ProxyProtocol::Socks5, Some("bob")), None);
    assert_eq!(user_id(ProxyProtocol::HttpConnect, Some("bob")), None);
}

#[test]
fn resolves_from_the_typed_session_store() {
    let dir = tempfile::tempdir().unwrap();
    let sessions = TypedStore::<Session>::open(dir.path(), 1).unwrap();
    let a = ssh_session("A", 22, None);
    let t = ssh_session("T", 22, Some(ProxyRef::Session(a.id)));
    sessions.save(&a).unwrap();
    sessions.save(&t).unwrap();
    assert_eq!(
        ProxyChain::resolve(t.id, &sessions).unwrap().describe(),
        "A -> T"
    );
    assert!(matches!(
        ProxyChain::resolve(SessionId::random(), &sessions),
        Err(ChainError::MissingSession { .. })
    ));
}

#[test]
fn hop_errors_name_the_hop() {
    let err = ChainError::hop(
        1,
        endpoint("::1", 22),
        HopFailure::Ssh(SshError::HostKeyRejected("changed".into())),
    );
    assert_eq!(
        err.to_string(),
        "hop 2 ([::1]:22): host key rejected: changed"
    );
    assert_eq!(err.hop_index(), Some(1));
    assert!(matches!(
        err.hop_failure(),
        Some(HopFailure::Ssh(SshError::HostKeyRejected(_)))
    ));
    assert!(std::error::Error::source(&err).is_some());
    assert!(ChainError::TooManyHops { limit: 1 }.hop_failure().is_none());
    assert!(matches!(
        TransportError::from(err),
        TransportError::Untrusted(_)
    ));
}

#[test]
fn a_hop_failure_keeps_its_kind_and_retryability_as_a_transport_error() {
    let at_hop = |failure| TransportError::from(ChainError::hop(0, endpoint("h", 22), failure));
    let refused = at_hop(HopFailure::Io(std::io::ErrorKind::ConnectionRefused.into()));
    assert!(refused.retryable() && refused.to_string().contains("hop 1 (h:22)"));
    assert_eq!(
        refused.io_kind(),
        Some(std::io::ErrorKind::ConnectionRefused)
    );
    assert_eq!(refused.failed_at(), Some("h:22"), "the hop that failed");
    let timed_out = at_hop(HopFailure::Timeout(Duration::from_secs(1)));
    assert_eq!(timed_out.io_kind(), Some(std::io::ErrorKind::TimedOut));
    let proxy = at_hop(HopFailure::Proxy(ProxyError::Io(
        std::io::ErrorKind::HostUnreachable.into(),
    )));
    assert_eq!(proxy.io_kind(), Some(std::io::ErrorKind::HostUnreachable));
    assert!(at_hop(HopFailure::Timeout(Duration::from_secs(1))).retryable());
    let auth = at_hop(HopFailure::Ssh(SshError::Auth(
        crate::auth::AuthError::Cancelled,
    )));
    assert!(matches!(auth, TransportError::Auth(_)) && !auth.retryable());
    let sign_in = at_hop(HopFailure::Ssh(SshError::Timeout {
        target: "h:22".into(),
        timeout: Duration::from_secs(1),
        phase: Some(crate::error::ConnectPhase::SignIn),
    }));
    assert!(matches!(sign_in, TransportError::Connect(_)));
    assert!(matches!(
        TransportError::from(ChainError::TooManyHops { limit: 1 }),
        TransportError::Connect(_)
    ));
}

#[test]
fn a_chain_says_whether_opening_it_again_may_help() {
    let at_hop = |failure| ChainError::hop(0, endpoint("h", 22), failure);
    assert!(at_hop(HopFailure::Io(std::io::ErrorKind::ConnectionRefused.into())).retryable());
    assert!(at_hop(HopFailure::Timeout(Duration::from_secs(1))).retryable());
    assert!(
        at_hop(HopFailure::Ssh(SshError::HandshakeClosed(
            russh::Error::Disconnect
        )))
        .retryable()
    );
    for transient in [
        ProxyError::Io(std::io::ErrorKind::ConnectionRefused.into()),
        ProxyError::Timeout(Duration::from_secs(1)),
        ProxyError::UnexpectedEof,
    ] {
        assert!(at_hop(HopFailure::Proxy(transient)).retryable());
    }
    for permanent in [
        ProxyError::AuthRejected {
            schemes: Vec::new(),
        },
        ProxyError::AuthRequired {
            schemes: Vec::new(),
        },
        ProxyError::HttpRefused {
            status: 403,
            reason: "Forbidden".into(),
        },
        ProxyError::Io(std::io::ErrorKind::PermissionDenied.into()),
    ] {
        assert!(!at_hop(HopFailure::Proxy(permanent)).retryable());
    }
    for permanent in [
        at_hop(HopFailure::Ssh(SshError::Auth(
            crate::auth::AuthError::Cancelled,
        ))),
        at_hop(HopFailure::Ssh(SshError::HostKeyRejected("changed".into()))),
        at_hop(HopFailure::Setup(HopSetupError("no settings".into()))),
        at_hop(HopFailure::Io(std::io::ErrorKind::PermissionDenied.into())),
        ChainError::TooManyHops { limit: 1 },
    ] {
        assert!(!permanent.retryable(), "{permanent}");
    }
}

struct FakeHop {
    name: &'static str,
    log: Arc<Mutex<Vec<String>>>,
    hang: bool,
}

impl HopTeardown for FakeHop {
    fn disconnect_hop(&self) -> BoxFuture<'_, ()> {
        self.log
            .lock()
            .unwrap()
            .push(format!("disconnect {}", self.name));
        Box::pin(async {})
    }

    fn hop_closed(&self) -> BoxFuture<'_, ()> {
        let hang = self.hang;
        Box::pin(async move {
            if hang {
                std::future::pending::<()>().await;
            }
            self.log
                .lock()
                .unwrap()
                .push(format!("closed {}", self.name));
        })
    }
}

impl Drop for FakeHop {
    fn drop(&mut self) {
        self.log.lock().unwrap().push(format!("drop {}", self.name));
    }
}

#[tokio::test]
async fn teardown_runs_last_hop_first_and_waits_for_each() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let hops = ["A", "B", "C"]
        .map(|name| FakeHop {
            name,
            log: log.clone(),
            hang: name == "B",
        })
        .into_iter()
        .collect();
    close_in_reverse(hops, Duration::from_millis(50)).await;
    assert_eq!(
        *log.lock().unwrap(),
        [
            "disconnect C",
            "closed C",
            "drop C",
            // B never reports closed: the per-hop bound moves teardown on.
            "disconnect B",
            "drop B",
            "disconnect A",
            "closed A",
            "drop A",
        ]
    );
}
