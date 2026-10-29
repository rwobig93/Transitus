//! The account an RDP session signs in with leaves only after the server's certificate is
//! trusted: against an in-process server that answers the X.224 negotiation and then offers TLS
//! with a self-signed certificate, a rejected certificate ends the connect before CredSSP (or the
//! logon) sees a byte, and an empty routing cookie keeps the user name out of the one request
//! sent before the handshake.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use transitus_core::logging::Secret;
use transitus_display::{Framebuffer, SharedFramebuffer};
use transitus_proto::lifecycle::ReconnectPolicy;
use transitus_proto::transport::TransportState;
use transitus_rdp::{
    BoxFuture, CertificateTrust, Credentials, Dialer, MemoryPinStore, RdpConfig, RdpEvent,
    RdpSecurity, RdpSession, RoutingCookie, SessionEnv, TrustDecision, TrustPrompter,
    UntrustedCertificate,
};

const STEP: Duration = Duration::from_secs(20);

/// What the fake server saw of one connection.
#[derive(Debug, Default)]
struct Seen {
    /// The X.224 Connection Request, the only bytes before TLS.
    request: Vec<u8>,
    /// The TLS handshake completed on the server's side.
    handshake: bool,
    /// Bytes that arrived inside TLS (CredSSP or the logon).
    inside: usize,
}

/// A server for one connection: reads the Connection Request, confirms `security`, offers TLS
/// with a fresh self-signed certificate and counts what arrives inside it.
async fn server(security: ironrdp_pdu::nego::SecurityProtocol) -> (u16, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let record = seen.clone();
    tokio::spawn(async move {
        let Ok((mut tcp, _)) = listener.accept().await else {
            return;
        };
        let mut header = [0u8; 4];
        tcp.read_exact(&mut header).await.expect("TPKT header");
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let mut rest = vec![0u8; length - 4];
        tcp.read_exact(&mut rest).await.expect("connection request");
        record.lock().expect("seen").request = [header.as_slice(), &rest].concat();
        let confirm = ironrdp_core::encode_vec(&ironrdp_pdu::x224::X224(
            ironrdp_pdu::nego::ConnectionConfirm::Response {
                flags: ironrdp_pdu::nego::ResponseFlags::empty(),
                protocol: security,
            },
        ))
        .expect("connection confirm");
        tcp.write_all(&confirm).await.expect("confirm");
        let Ok(mut tls) = acceptor().accept(tcp).await else {
            return;
        };
        record.lock().expect("seen").handshake = true;
        let mut buffer = [0u8; 1024];
        while let Ok(read) = tls.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            record.lock().expect("seen").inside += read;
        }
    });
    (port, seen)
}

fn acceptor() -> TlsAcceptor {
    let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).expect("cert");
    let config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(key.cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
    )
    .expect("server config");
    TlsAcceptor::from(Arc::new(config))
}

/// Rejects every certificate and counts the questions.
#[derive(Default)]
struct Rejecting(Mutex<usize>);

impl TrustPrompter for Rejecting {
    fn ask(&self, _: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        *self.0.lock().expect("asked") += 1;
        Box::pin(async { TrustDecision::Reject })
    }
}

/// Connects to `port` as `alice` with `security` and `cookie`, rejecting the certificate; returns
/// the session's states once it gave up and how often the user was asked.
async fn connect(
    port: u16,
    security: RdpSecurity,
    cookie: RoutingCookie,
) -> (Vec<TransportState>, usize) {
    let mut config = RdpConfig::new(
        "127.0.0.1",
        port,
        Credentials::new("alice", Secret::new("hunter2".to_owned())),
    );
    config.security = security;
    config.routing_cookie = cookie;
    let prompter = Arc::new(Rejecting::default());
    let env = SessionEnv {
        dialer: Dialer::tcp("127.0.0.1".to_owned(), port),
        trust: Arc::new(CertificateTrust::new(Arc::new(MemoryPinStore::default()))),
        gateway_trust: None,
        prompter: prompter.clone(),
        reconnect: ReconnectPolicy {
            enabled: false,
            ..ReconnectPolicy::default()
        },
        scale_override: None,
    };
    let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("framebuffer"));
    let (session, mut events) = RdpSession::spawn(config, env, framebuffer).expect("spawn");
    let mut states = Vec::new();
    tokio::time::timeout(STEP, async {
        while let Some(event) = events.recv().await {
            if let RdpEvent::State(state) = event {
                let failed = matches!(state, TransportState::Failed(_));
                states.push(state);
                if failed {
                    break;
                }
            }
        }
    })
    .await
    .expect("the session gives up");
    drop(session);
    let asked = *prompter.0.lock().expect("asked");
    (states, asked)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_certificate_ends_the_connect_before_the_account_is_sent() {
    use ironrdp_pdu::nego::SecurityProtocol;

    for (security, protocol) in [
        (RdpSecurity::Nla, SecurityProtocol::HYBRID),
        (RdpSecurity::TlsOnly, SecurityProtocol::SSL),
    ] {
        let (port, seen) = server(protocol).await;
        let (states, asked) = connect(port, security, RoutingCookie::Empty).await;

        assert_eq!(asked, 1, "{security:?}: the user decided");
        assert!(
            !states.contains(&TransportState::Connected),
            "{security:?}: {states:?}"
        );
        let seen = seen.lock().expect("seen");
        assert_eq!(
            seen.inside, 0,
            "{security:?}: neither CredSSP nor the logon crossed an untrusted TLS"
        );
        let request = String::from_utf8_lossy(&seen.request);
        assert!(request.contains("mstshash=\r\n"), "{request:?}");
        assert!(!request.contains("alice"), "{security:?}: {request:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_routing_cookie_carries_the_user_name_by_default() {
    let (port, seen) = server(ironrdp_pdu::nego::SecurityProtocol::HYBRID).await;
    let _ = connect(port, RdpSecurity::Nla, RoutingCookie::UserName).await;
    let seen = seen.lock().expect("seen");
    assert!(String::from_utf8_lossy(&seen.request).contains("mstshash=alice"));
    assert_eq!(seen.inside, 0);
}
