use ironrdp_mstsgu::GwExtendedAuthentication;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::crypto::CryptoProvider;
use transitus_proto::transport::ErrorKind;

use super::*;
use crate::pins::{MemoryPinStore, PinStore as _};
use crate::tls::{CertificateInfo, TrustDecision, TrustProblem};

const GATEWAY_CERT: &[u8] = b"gateway certificate";

fn gateway() -> GatewayEndpoint {
    GatewayEndpoint::new("gw.example", None).expect("endpoint")
}

#[test]
fn an_endpoint_defaults_to_443_and_brackets_ipv6_hosts() {
    assert_eq!(gateway().authority(), "gw.example:443");
    assert_eq!(gateway().port(), GatewayEndpoint::DEFAULT_PORT);
    let custom = GatewayEndpoint::new(" gw.example ", Some(8443)).expect("port");
    assert_eq!((custom.host(), custom.port()), ("gw.example", 8443));
    for typed in ["[2001:db8::1]", "2001:db8::1"] {
        let v6 = GatewayEndpoint::new(typed, Some(8443)).expect(typed);
        assert_eq!(v6.host(), "2001:db8::1");
        assert_eq!(v6.authority(), "[2001:db8::1]:8443");
    }
    assert_eq!(
        GatewayEndpoint::new("10.0.0.1", None)
            .expect("v4")
            .to_string(),
        "10.0.0.1:443"
    );
}

#[test]
fn an_endpoint_refuses_what_is_not_a_host() {
    for (typed, error) in [
        ("", GatewayEndpointError::Empty),
        ("  ", GatewayEndpointError::Empty),
        ("https://gw", GatewayEndpointError::Invalid),
        ("user@gw", GatewayEndpointError::Invalid),
        ("gw/path", GatewayEndpointError::Invalid),
        ("g w", GatewayEndpointError::Invalid),
        ("gw:8443", GatewayEndpointError::Invalid),
        ("gw\u{7}", GatewayEndpointError::Invalid),
        ("[gw]", GatewayEndpointError::Invalid),
        ("[]", GatewayEndpointError::Invalid),
    ] {
        assert_eq!(GatewayEndpoint::new(typed, None), Err(error), "{typed:?}");
    }
    assert_eq!(
        GatewayEndpoint::new(&"a".repeat(MAX_HOST_LEN + 1), None),
        Err(GatewayEndpointError::TooLong)
    );
    assert!(GatewayEndpoint::new(&"a".repeat(MAX_HOST_LEN), None).is_ok());
    assert_eq!(
        GatewayEndpoint::new("gw", Some(0)),
        Err(GatewayEndpointError::PortZero)
    );
}

#[test]
fn the_gateway_credentials_never_show_the_password() {
    let credentials =
        GatewayCredentials::new(" CORP\\alice ", Secret::new("hunter2-gateway".to_owned()));
    assert_eq!(credentials.account(), "CORP\\alice");
    let printed = format!("{credentials:?}");
    assert!(!printed.contains("hunter2"), "{printed}");
    assert!(printed.contains("CORP\\\\alice"), "{printed}");
}

#[test]
fn redirection_flags_turn_off_the_clipboard_and_the_drive_only() {
    let limits = |flags| GatewayLimits::from_redirection_flags(flags);
    let off = |clipboard_off, drive_off| GatewayLimits {
        clipboard_off,
        drive_off,
        webauthn_off: clipboard_off && drive_off,
    };
    assert_eq!(limits(None), off(false, false));
    assert_eq!(limits(Some(0)), off(false, false));
    assert_eq!(limits(Some(REDIR_DISABLE_DRIVE)), off(false, true));
    assert_eq!(limits(Some(REDIR_DISABLE_CLIPBOARD)), off(true, false));
    // Printers (0x2), ports (0x4) and Plug and Play devices (0x10) are never redirected.
    assert_eq!(limits(Some(0x2 | 0x4 | 0x10)), off(false, false));
    assert_eq!(limits(Some(REDIR_DISABLE_ALL)), off(true, true));
    assert_eq!(
        limits(Some(REDIR_ENABLE_ALL | REDIR_DISABLE_DRIVE)),
        off(false, false),
        "enable all overrides the single flags"
    );
    assert_eq!(
        limits(Some(REDIR_ENABLE_ALL | REDIR_DISABLE_ALL)),
        off(true, true),
        "a contradiction fails closed"
    );
    assert!(off(true, false).any() && off(false, true).any());
    assert!(!off(false, false).any());
}

/// The gateway's own trust with `pinned` for its endpoint.
fn trust(pinned: Option<&[u8]>) -> Arc<CertificateTrust> {
    let pins = Arc::new(MemoryPinStore::default());
    if let Some(der) = pinned {
        pins.pin("gw.example:443", Fingerprint::of(der))
            .expect("pin");
    }
    Arc::new(CertificateTrust::pins_only(pins))
}

fn check(trust: &CertificateTrust) -> GatewayCertificateCheck {
    let endpoint = gateway().authority();
    let known = trust.known(&endpoint).expect("known");
    GatewayCertificateCheck::new(endpoint, known)
}

#[test]
fn a_pinned_gateway_certificate_passes_the_callback() {
    let check = check(&trust(Some(GATEWAY_CERT)));
    assert!((check.callback())(
        GATEWAY_CERT,
        "gw.example",
        "UnknownIssuer"
    ));
    assert_eq!(check.refused(), None);
}

#[tokio::test]
async fn a_gateway_certificate_accepted_once_passes_the_callback() {
    let trust = trust(None);
    let refused = UntrustedCertificate {
        info: CertificateInfo::from_der("gw.example:443", GATEWAY_CERT),
        problem: TrustProblem::Unknown {
            reason: "UnknownIssuer".into(),
        },
        role: CertificateRole::Gateway,
    };
    trust
        .decide(&refused, TrustDecision::AcceptOnce)
        .await
        .expect("accepted");

    assert!(check(&trust).check(GATEWAY_CERT, "UnknownIssuer"));
}

#[test]
fn an_unknown_gateway_certificate_is_refused_and_recorded_for_the_question() {
    let check = check(&trust(None));
    assert!(!(check.callback())(
        GATEWAY_CERT,
        "gw.example",
        "UnknownIssuer"
    ));

    let refused = check.refused().expect("recorded");
    assert_eq!(refused.role, CertificateRole::Gateway);
    assert_eq!(refused.info.endpoint, "gw.example:443");
    assert_eq!(refused.info.fingerprint, Fingerprint::of(GATEWAY_CERT));
    assert_eq!(
        refused.problem,
        TrustProblem::Unknown {
            reason: "UnknownIssuer".into()
        }
    );
    assert_eq!(check.refused(), None, "taken once");
}

#[test]
fn a_gateway_certificate_that_differs_from_the_pin_is_refused_as_changed() {
    let check = check(&trust(Some(b"the pinned one")));
    assert!(!check.check(GATEWAY_CERT, "UnknownIssuer"));
    assert_eq!(
        check.refused().map(|refused| refused.problem),
        Some(TrustProblem::Changed {
            pinned: Fingerprint::of(b"the pinned one")
        })
    );
}

fn classified(kind: &GwErrorKind) -> RdpError {
    classify(kind, "detail".into(), &gateway(), "win:3389")
}

#[test]
fn gateway_failures_are_sorted_for_the_session() {
    for status in [401, 403] {
        let error = classified(&GwErrorKind::HttpStatus(status));
        assert!(
            matches!(&error, RdpError::GatewayAuthentication(text) if text.contains("gw.example:443")),
            "{error}"
        );
        assert_eq!(error.kind(), ErrorKind::Auth);
        assert!(!error.is_transient());
    }
    for code in [
        0x8007_59DA,
        0x0000_59DB,
        0x8007_59DB,
        0x8009_030C,
        0x0000_59FB,
    ] {
        let error = classified(&GwErrorKind::GatewayCode(code));
        assert!(
            matches!(error, RdpError::GatewayAuthentication(_)),
            "{code:#x}: {error}"
        );
    }
    assert!(
        classified(&GwErrorKind::GatewayCode(0x8007_59DA))
            .to_string()
            .contains("E_PROXY_RAP_ACCESSDENIED")
    );
    for kind in [
        GwErrorKind::UnsupportedExtendedAuthentication(GwExtendedAuthentication::SmartCard),
        GwErrorKind::UnsupportedFeature,
        GwErrorKind::GatewayCode(0x8007_59F9),
    ] {
        let error = classified(&kind);
        assert!(matches!(error, RdpError::Negotiation(_)), "{error}");
        assert!(!error.is_transient());
    }
    for kind in [
        GwErrorKind::GatewayCode(0x8007_59DD),
        GwErrorKind::GatewayCode(0x1234),
        GwErrorKind::HttpStatus(503),
        GwErrorKind::PacketEof,
        GwErrorKind::Connect,
        GwErrorKind::Custom,
    ] {
        let error = classified(&kind);
        assert!(
            matches!(&error, RdpError::Connect { endpoint, .. }
                if endpoint == "win:3389 through the RD Gateway gw.example:443"),
            "{kind:?}: {error}"
        );
        assert!(error.is_transient(), "{kind:?}");
    }
    assert!(matches!(
        classified(&GwErrorKind::Decode),
        RdpError::Protocol(_)
    ));
}

#[test]
fn a_gateway_failure_comes_out_of_the_dialer_error_as_it_was_sorted() {
    let wrapped = GatewayFailure(RdpError::GatewayAuthentication("refused".into())).into_io();
    assert!(matches!(
        RdpError::from_dial("win:3389".into(), wrapped),
        RdpError::GatewayAuthentication(text) if text == "refused"
    ));

    let plain = io::Error::from(io::ErrorKind::ConnectionRefused);
    assert!(matches!(
        RdpError::from_dial("win:3389".into(), plain),
        RdpError::Connect { endpoint, source }
            if endpoint == "win:3389" && source.kind() == io::ErrorKind::ConnectionRefused
    ));
}

/// A gateway dialer whose tunnels are recorded (gateway, server and whether the gateway
/// certificate would pass) instead of opened.
fn recording(trust: Arc<CertificateTrust>, seen: Arc<Mutex<Vec<String>>>) -> Dialer {
    recording_over(RdpGatewayTransport::Http, trust, seen)
}

fn recording_over(
    transport: RdpGatewayTransport,
    trust: Arc<CertificateTrust>,
    seen: Arc<Mutex<Vec<String>>>,
) -> Dialer {
    GatewayDialer {
        gateway: gateway(),
        transport,
        credentials: Arc::new(GatewayCredentials::new(
            "alice",
            Secret::new("pw".to_owned()),
        )),
        trust,
        client_name: "client".into(),
        open: Box::new(move |tunnel| {
            let trusted = tunnel.check.check(GATEWAY_CERT, "UnknownIssuer");
            seen.lock().expect("seen").push(format!(
                "{} -> {}:{} over {:?} trusted={trusted}",
                tunnel.gateway, tunnel.server_host, tunnel.server_port, tunnel.transport
            ));
            Box::pin(async { Err(io::Error::other("recorded")) })
        }),
    }
    .route("win1", 3389)
}

#[tokio::test]
async fn a_redirect_keeps_the_gateway_and_tunnels_to_the_new_server() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let dialer = recording(trust(None), seen.clone());

    let _ = dialer.dial().await;
    let _ = dialer
        .redirected("win2", 3390)
        .expect("routed")
        .dial()
        .await;

    assert_eq!(
        *seen.lock().expect("seen"),
        [
            "gw.example:443 -> win1:3389 over Http trusted=false",
            "gw.example:443 -> win2:3390 over Http trusted=false"
        ]
    );
}

#[tokio::test]
async fn rpc_over_http_is_kept_for_every_dial_and_redirect() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let dialer = recording_over(
        RdpGatewayTransport::RpcOverHttp,
        trust(Some(GATEWAY_CERT)),
        seen.clone(),
    );

    let _ = dialer.dial().await;
    let _ = dialer
        .redirected("win2", 3390)
        .expect("routed")
        .dial()
        .await;

    assert_eq!(
        *seen.lock().expect("seen"),
        [
            "gw.example:443 -> win1:3389 over RpcOverHttp trusted=true",
            "gw.example:443 -> win2:3390 over RpcOverHttp trusted=true"
        ]
    );
}

#[test]
fn rpc_over_http_redirection_flags_limit_like_the_http_bit_field() {
    let flags = |change: fn(&mut GwRpchRedirectionFlags)| {
        let mut flags = GwRpchRedirectionFlags::default();
        change(&mut flags);
        GatewayLimits::from_rpch_flags(flags)
    };
    let all_off = GatewayLimits {
        clipboard_off: true,
        drive_off: true,
        webauthn_off: true,
    };
    assert_eq!(flags(|_| {}), GatewayLimits::default());
    assert_eq!(
        flags(|f| f.clipboard_disabled = true),
        GatewayLimits {
            clipboard_off: true,
            ..GatewayLimits::default()
        }
    );
    assert_eq!(
        flags(|f| f.drive_disabled = true),
        GatewayLimits {
            drive_off: true,
            ..GatewayLimits::default()
        }
    );
    // Printers, ports and Plug and Play devices are never redirected.
    assert_eq!(
        flags(|f| {
            f.printer_disabled = true;
            f.port_disabled = true;
            f.pnp_disabled = true;
        }),
        GatewayLimits::default()
    );
    assert_eq!(flags(|f| f.disable_all = true), all_off);
    assert_eq!(
        flags(|f| {
            f.enable_all = true;
            f.drive_disabled = true;
        }),
        GatewayLimits::default(),
        "enable all overrides the single flags"
    );
    assert_eq!(
        flags(|f| {
            f.enable_all = true;
            f.disable_all = true;
        }),
        all_off,
        "a contradiction fails closed"
    );
}

#[tokio::test]
async fn every_dial_reads_the_gateway_pins_anew() {
    let trust = trust(None);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let dialer = recording(trust.clone(), seen.clone());
    let _ = dialer.dial().await;

    let refused = UntrustedCertificate {
        info: CertificateInfo::from_der("gw.example:443", GATEWAY_CERT),
        problem: TrustProblem::Unknown {
            reason: "UnknownIssuer".into(),
        },
        role: CertificateRole::Gateway,
    };
    trust
        .decide(&refused, TrustDecision::AcceptAndRemember)
        .await
        .expect("pinned");
    let _ = dialer.dial().await;

    let seen = seen.lock().expect("seen");
    assert!(seen[0].ends_with("trusted=false"), "{seen:?}");
    assert!(seen[1].ends_with("trusted=true"), "{seen:?}");
}

/// rustls cannot choose a default provider while `ring` and `aws-lc-rs` are both compiled in
/// (sspi's HTTP client brings the second), and `ironrdp-tls` relies on that default.
#[test]
fn the_process_provider_makes_default_rustls_configs_buildable() {
    ensure_process_provider();
    ensure_process_provider();

    assert!(CryptoProvider::get_default().is_some());
    let _config = ClientConfig::builder()
        .with_root_certificates(tokio_rustls::rustls::RootCertStore::empty())
        .with_no_client_auth();
    let _gateway = ironrdp_tls::rustls_client_config(
        CertificateValidation::Strict,
        "gw.example:443",
        Some(Arc::new(|_: &[u8], _: &str, _: &str| false)),
    );
}

#[tokio::test]
async fn a_future_on_its_own_thread_returns_its_value_and_its_spawned_tasks_run_here() {
    let value = on_own_thread("test-own-thread", || async {
        // Spawned onto the caller's runtime, which keeps driving it after the thread ends.
        let (sent, received) = oneshot::channel();
        tokio::spawn(async move { sent.send(7).expect("send") });
        received.await.expect("received") + 1
    })
    .await
    .expect("the thread starts");

    assert_eq!(value, Some(8));
}

#[tokio::test]
async fn a_panic_on_its_own_thread_is_none_and_never_reaches_the_caller() {
    let value = on_own_thread("test-own-thread", || async {
        panic!("a malformed gateway packet");
    })
    .await
    .expect("the thread starts");

    assert_eq!(value, None::<()>);
}

#[tokio::test]
async fn dropping_the_wait_ends_the_future_on_its_own_thread() {
    struct Dropped(std::sync::mpsc::Sender<()>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    let (dropped, ended) = std::sync::mpsc::channel();
    let waiting = on_own_thread("test-own-thread", move || async move {
        let _guard = Dropped(dropped);
        std::future::pending::<()>().await;
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), waiting)
            .await
            .is_err(),
        "it never ends on its own"
    );

    ended
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the future was dropped on its thread");
}
