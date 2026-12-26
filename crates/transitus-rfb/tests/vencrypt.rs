//! VeNCrypt against an in-process rustls server with a self-signed certificate.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio_rustls::TlsAcceptor;
use transitus_rfb::RfbError;
use transitus_rfb::security::{
    BoxFuture, Confidentiality, Credentials, Fingerprint, IdentityKind, IdentityPrompter,
    MemoryPinStore, NegotiatedSecurity, PinStore, PresentedIdentity, SecureStream,
    SecurityNegotiator, ServerIdentity, ServerTrust, TrustDecision, UntrustedReason,
    VencryptSubtype, vnc_auth_response,
};
use transitus_rfb::session::{
    DrawOp, FramebufferSink, ReconnectPolicy, RfbConnection, SessionEvent, SessionOptions,
};

const CHALLENGE: [u8; 16] = [0x5A; 16];

fn acceptor() -> TlsAcceptor {
    let provider = Arc::new(transitus_proto::certificate_trust::ring_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(CERT_DER.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY_DER.to_vec())),
        )
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

/// What the mock server saw from inside the tunnel.
#[derive(Debug, Default)]
struct Seen {
    subtype: u32,
    inner: Vec<u8>,
}

/// Runs the inner auth the subtype implies, then SecurityResult + ServerInit.
async fn serve_inner<S>(io: &mut S, subtype: VencryptSubtype, seen: &mut Seen)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match subtype {
        VencryptSubtype::TlsVnc | VencryptSubtype::X509Vnc => {
            io.write_all(&CHALLENGE).await.unwrap();
            io.flush().await.unwrap();
            let mut response = [0u8; 16];
            io.read_exact(&mut response).await.unwrap();
            seen.inner = response.to_vec();
        }
        VencryptSubtype::Plain | VencryptSubtype::TlsPlain | VencryptSubtype::X509Plain => {
            let user_len = io.read_u32().await.unwrap() as usize;
            let pass_len = io.read_u32().await.unwrap() as usize;
            let mut body = vec![0u8; user_len + pass_len];
            io.read_exact(&mut body).await.unwrap();
            seen.inner = body;
        }
        _ => {}
    }
    serve_result_and_init(io, b"vencrypt-desk", &[]).await;
}

/// Mock VeNCrypt 0.2 server offering `subtypes`. For TLS subtypes, if the client drops the
/// connection after the TLS handshake, `inner` stays empty (nothing crossed the tunnel).
async fn vencrypt_server(mut io: DuplexStream, subtypes: Vec<u32>) -> Seen {
    let mut seen = Seen::default();
    assert_eq!(serve_version_and_types(&mut io, &[1, 2, 19]).await, 19);
    io.write_all(&[0, 2]).await.unwrap();
    let mut version = [0u8; 2];
    io.read_exact(&mut version).await.unwrap();
    assert_eq!(version, [0, 2]);
    io.write_u8(0).await.unwrap();
    io.write_u8(subtypes.len() as u8).await.unwrap();
    for code in &subtypes {
        io.write_u32(*code).await.unwrap();
    }
    seen.subtype = match io.read_u32().await {
        Ok(code) => code,
        Err(_) => return seen, // client aborted before choosing
    };
    let subtype = VencryptSubtype::from_code(seen.subtype).unwrap();
    if !subtype.uses_tls() {
        serve_inner(&mut io, subtype, &mut seen).await;
        return seen;
    }
    io.write_u8(1).await.unwrap();
    // A client that refuses the certificate hangs up right after its Finished, which can
    // break the server's post-handshake write (session tickets) - that is a hang-up, not a bug.
    let Ok(mut tls) = acceptor().accept(io).await else {
        return seen;
    };
    match subtype {
        VencryptSubtype::TlsNone | VencryptSubtype::X509None => {
            serve_result_and_init(&mut tls, b"vencrypt-desk", &[]).await;
        }
        VencryptSubtype::TlsVnc | VencryptSubtype::X509Vnc => {
            // Send the challenge, then see whether the client answers at all.
            if tls.write_all(&CHALLENGE).await.is_err() || tls.flush().await.is_err() {
                return seen;
            }
            let mut response = [0u8; 16];
            if tls.read_exact(&mut response).await.is_err() {
                return seen;
            }
            seen.inner = response.to_vec();
            serve_result_and_init(&mut tls, b"vencrypt-desk", &[]).await;
        }
        _ => {
            let mut first = [0u8; 8];
            if tls.read_exact(&mut first).await.is_err() {
                return seen;
            }
            let user_len = u32::from_be_bytes(first[..4].try_into().unwrap()) as usize;
            let pass_len = u32::from_be_bytes(first[4..].try_into().unwrap()) as usize;
            let mut body = vec![0u8; user_len + pass_len];
            tls.read_exact(&mut body).await.unwrap();
            seen.inner = body;
            serve_result_and_init(&mut tls, b"vencrypt-desk", &[]).await;
        }
    }
    seen
}

fn pinned_trust() -> ServerTrust {
    let store = Arc::new(MemoryPinStore::new());
    store
        .pin(
            HOST,
            PORT,
            IdentityKind::TlsCertificate,
            Fingerprint::of(CERT_DER),
            None,
        )
        .unwrap();
    ServerTrust::new(store, Arc::new(transitus_rfb::security::NoIdentityPrompter))
}

struct Recording {
    answer: TrustDecision,
    asked: Mutex<Vec<PresentedIdentity>>,
    /// The `previous` fingerprint of every prompt.
    previous: Mutex<Vec<Option<Fingerprint>>>,
}

impl Recording {
    fn new(answer: TrustDecision) -> Arc<Self> {
        Arc::new(Self {
            answer,
            asked: Mutex::new(Vec::new()),
            previous: Mutex::new(Vec::new()),
        })
    }
}

impl IdentityPrompter for Recording {
    fn confirm_identity<'a>(
        &'a self,
        identity: &'a PresentedIdentity,
        previous: Option<Fingerprint>,
    ) -> BoxFuture<'a, TrustDecision> {
        self.asked.lock().unwrap().push(identity.clone());
        self.previous.lock().unwrap().push(previous);
        let answer = self.answer;
        Box::pin(async move { answer })
    }
}

#[tokio::test]
async fn x509_with_a_self_signed_certificate_and_no_pin_fails_closed() {
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(vencrypt_server(server, vec![261]));

    let err = SecurityNegotiator::new(HOST, PORT)
        .with_credentials(Credentials::new().with_password("secret42"))
        .negotiate(client)
        .await
        .unwrap_err();

    let RfbError::UntrustedServer(untrusted) = err else {
        panic!("expected UntrustedServer, got {err:?}");
    };
    assert_eq!(untrusted.reason, UntrustedReason::PromptUnavailable);
    assert_eq!(untrusted.identity.fingerprint, Fingerprint::of(CERT_DER));
    assert!(untrusted.identity.chain_error.is_some());
    let seen = server.await.unwrap();
    assert_eq!(seen.subtype, 261);
    assert!(
        seen.inner.is_empty(),
        "no VNC response may cross an untrusted tunnel"
    );
}

#[tokio::test]
async fn an_unknown_certificate_prompts_and_accept_and_store_pins_it() {
    let prompter = Recording::new(TrustDecision::AcceptAndStore);
    let store = Arc::new(MemoryPinStore::new());
    let trust = ServerTrust::new(store.clone(), prompter.clone());

    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(vencrypt_server(server, vec![260]));
    let negotiated = SecurityNegotiator::new(HOST, PORT)
        .with_trust(trust)
        .negotiate(client)
        .await
        .unwrap();
    assert_eq!(
        negotiated.security(),
        NegotiatedSecurity::VeNCrypt(VencryptSubtype::X509None)
    );
    assert_eq!(
        negotiated.identity(),
        Some(&ServerIdentity {
            kind: IdentityKind::TlsCertificate,
            fingerprint: Fingerprint::of(CERT_DER).to_string(),
        })
    );
    negotiated.into_client().init(true).await.unwrap();
    server.await.unwrap();

    let asked = prompter.asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].kind, IdentityKind::TlsCertificate);
    assert_eq!(asked[0].host, HOST);
    assert_eq!(
        *prompter.previous.lock().unwrap(),
        vec![None],
        "an unknown identity has no previous fingerprint"
    );
    assert_eq!(
        store.pinned(HOST, PORT, IdentityKind::TlsCertificate),
        Some(Fingerprint::of(CERT_DER))
    );
}

#[tokio::test]
async fn a_rejected_prompt_fails_closed() {
    let prompter = Recording::new(TrustDecision::Reject);
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(vencrypt_server(server, vec![262]));
    let err = SecurityNegotiator::new(HOST, PORT)
        .with_credentials(Credentials::new().with_username("u").with_password("p"))
        .with_trust(ServerTrust::new(Arc::new(MemoryPinStore::new()), prompter))
        .negotiate(client)
        .await
        .unwrap_err();
    assert!(matches!(&err, RfbError::UntrustedServer(u) if u.reason == UntrustedReason::Rejected));
    assert!(
        server.await.unwrap().inner.is_empty(),
        "no credentials sent"
    );
}

fn store_with_old_pin() -> Arc<MemoryPinStore> {
    let store = Arc::new(MemoryPinStore::new());
    store
        .pin(
            HOST,
            PORT,
            IdentityKind::TlsCertificate,
            Fingerprint::of(b"old certificate"),
            None,
        )
        .unwrap();
    store
}

#[tokio::test]
async fn a_changed_certificate_prompts_and_accept_replaces_the_pin() {
    let prompter = Recording::new(TrustDecision::AcceptAndStore);
    let store = store_with_old_pin();
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(vencrypt_server(server, vec![260]));
    let negotiated = SecurityNegotiator::new(HOST, PORT)
        .with_trust(ServerTrust::new(store.clone(), prompter.clone()))
        .negotiate(client)
        .await
        .unwrap();
    negotiated.into_client().init(true).await.unwrap();
    server.await.unwrap();

    assert_eq!(
        *prompter.previous.lock().unwrap(),
        vec![Some(Fingerprint::of(b"old certificate"))],
        "the prompter learns which pin the identity replaces"
    );
    assert_eq!(
        prompter.asked.lock().unwrap()[0].fingerprint,
        Fingerprint::of(CERT_DER)
    );
    assert_eq!(
        store.pinned(HOST, PORT, IdentityKind::TlsCertificate),
        Some(Fingerprint::of(CERT_DER)),
        "the new certificate replaced the old pin"
    );

    // The replaced pin matches: the next connection needs no prompt at all.
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(vencrypt_server(server, vec![260]));
    let trust = ServerTrust::new(store, Arc::new(transitus_rfb::security::NoIdentityPrompter));
    let negotiated = SecurityNegotiator::new(HOST, PORT)
        .with_trust(trust)
        .negotiate(client)
        .await
        .unwrap();
    negotiated.into_client().init(true).await.unwrap();
    server.await.unwrap();
    assert_eq!(prompter.asked.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_changed_certificate_that_is_not_accepted_closes_and_keeps_the_old_pin() {
    // Reject and accept-once (not offered for a changed identity) both close; a headless run
    // (no prompter) does too.
    let no_prompter: Option<TrustDecision> = None;
    for answer in [
        Some(TrustDecision::Reject),
        Some(TrustDecision::AcceptOnce),
        no_prompter,
    ] {
        let store = store_with_old_pin();
        let trust = match answer {
            Some(answer) => ServerTrust::new(store.clone(), Recording::new(answer)),
            None => ServerTrust::new(
                store.clone(),
                Arc::new(transitus_rfb::security::NoIdentityPrompter),
            ),
        };
        let (client, server) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(vencrypt_server(server, vec![258]));
        let err = SecurityNegotiator::new(HOST, PORT)
            .with_credentials(Credentials::new().with_password("secret42"))
            .with_trust(trust)
            .negotiate(client)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                RfbError::UntrustedServer(u) if u.reason
                    == UntrustedReason::Changed { pinned: Fingerprint::of(b"old certificate") }
            ),
            "{answer:?}: {err:?}"
        );
        assert!(
            server.await.unwrap().inner.is_empty(),
            "{answer:?}: nothing may cross the tunnel"
        );
        assert_eq!(
            store.pinned(HOST, PORT, IdentityKind::TlsCertificate),
            Some(Fingerprint::of(b"old certificate")),
            "{answer:?}: the old pin is kept"
        );
    }
}

/// TLSNone / TLSVnc / TLSPlain: the None and VNC auth and the Plain credentials run inside
/// the tunnel (the server reads them from the TLS stream and nothing leaks on the raw wire),
/// then SecurityResult and ServerInit flow over TLS through `into_client`.
#[tokio::test]
async fn tls_subtypes_layer_the_inner_auth_inside_the_tunnel() {
    for (code, subtype) in [
        (257, VencryptSubtype::TlsNone),
        (258, VencryptSubtype::TlsVnc),
        (259, VencryptSubtype::TlsPlain),
    ] {
        let credentials = match subtype {
            VencryptSubtype::TlsNone => Credentials::new(),
            VencryptSubtype::TlsVnc => Credentials::new().with_password("secret42"),
            _ => Credentials::new()
                .with_username("alice")
                .with_password("hunter2hunter2"),
        };
        let (client, server) = tokio::io::duplex(1 << 16);
        let (client, wire) = Tap::new(client);
        let server = tokio::spawn(vencrypt_server(server, vec![code]));

        let negotiated = SecurityNegotiator::new(HOST, PORT)
            .with_credentials(credentials)
            .with_trust(pinned_trust())
            .negotiate(client)
            .await
            .unwrap();
        assert_eq!(negotiated.security(), NegotiatedSecurity::VeNCrypt(subtype));
        assert!(matches!(negotiated.stream(), SecureStream::Tls(_)));
        assert_eq!(
            negotiated.classification().confidentiality,
            Confidentiality::Encrypted
        );
        assert!(!negotiated.session().weak_auth);

        let mut rfb = negotiated.into_client();
        let init = rfb.init(true).await.unwrap();
        assert_eq!(init.name, "vencrypt-desk");

        let seen = server.await.unwrap();
        assert_eq!(seen.subtype, code);
        let wire = wire.lock().unwrap().clone();
        match subtype {
            VencryptSubtype::TlsNone => assert!(seen.inner.is_empty()),
            VencryptSubtype::TlsVnc => {
                let expected = vnc_auth_response(b"secret42", &CHALLENGE);
                assert_eq!(seen.inner, expected);
                assert!(
                    !contains(&wire, &expected),
                    "DES response leaked outside TLS"
                );
            }
            _ => {
                assert_eq!(seen.inner, b"alicehunter2hunter2");
                assert!(
                    !contains(&wire, b"hunter2hunter2"),
                    "password leaked outside TLS"
                );
            }
        }
    }
}

#[tokio::test]
async fn cleartext_plain_is_refused_by_default_and_flagged_when_allowed() {
    // Only Plain offered and no opt-in: the client aborts without sending anything.
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(vencrypt_server(server, vec![256]));
    let err = SecurityNegotiator::new(HOST, PORT)
        .with_credentials(
            Credentials::new()
                .with_username("u")
                .with_password("pw123456"),
        )
        .negotiate(client)
        .await
        .unwrap_err();
    assert!(matches!(err, RfbError::SecurityHandshakeFailed(_)));
    assert_eq!(server.await.unwrap().subtype, 0, "no subtype was chosen");

    // Plain and a TLS subtype offered, opt-in given: TLS still wins.
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(vencrypt_server(server, vec![256, 259]));
    let negotiated = SecurityNegotiator::new(HOST, PORT)
        .with_credentials(
            Credentials::new()
                .with_username("u")
                .with_password("pw123456"),
        )
        .with_trust(pinned_trust())
        .allow_plaintext_credentials(true)
        .negotiate(client)
        .await
        .unwrap();
    assert_eq!(
        negotiated.security(),
        NegotiatedSecurity::VeNCrypt(VencryptSubtype::TlsPlain)
    );
    let mut rfb = negotiated.into_client();
    rfb.init(true).await.unwrap();
    server.await.unwrap();

    // Plain only, opted in: works, credentials visible on the wire, session flagged weak.
    let (client, server) = tokio::io::duplex(1 << 16);
    let (client, wire) = Tap::new(client);
    let server = tokio::spawn(vencrypt_server(server, vec![256]));
    let negotiated = SecurityNegotiator::new(HOST, PORT)
        .with_credentials(
            Credentials::new()
                .with_username("u")
                .with_password("pw123456"),
        )
        .allow_plaintext_credentials(true)
        .negotiate(client)
        .await
        .unwrap();
    assert!(negotiated.session().weak_auth);
    assert!(negotiated.classification().is_unencrypted());
    negotiated.into_client().init(true).await.unwrap();
    server.await.unwrap();
    assert!(contains(&wire.lock().unwrap(), b"pw123456"));
}

#[tokio::test]
async fn a_pinned_server_negotiates_vencrypt_under_the_downgrade_guard_but_never_plain() {
    // VeNCrypt, VNC auth and None offered: the pinned certificate is used as before.
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(vencrypt_server(server, vec![261]));
    let negotiated = SecurityNegotiator::new(HOST, PORT)
        .with_credentials(Credentials::new().with_password("secret42"))
        .with_trust(pinned_trust())
        .guard_unverified_servers(true)
        .negotiate(client)
        .await
        .unwrap();
    assert_eq!(
        negotiated.security(),
        NegotiatedSecurity::VeNCrypt(VencryptSubtype::X509Vnc)
    );
    negotiated.into_client().init(true).await.unwrap();
    server.await.unwrap();

    // Only cleartext Plain left in the VeNCrypt offer: refused even with the opt-in.
    let (client, server) = tokio::io::duplex(1 << 16);
    let (client, wire) = Tap::new(client);
    let server = tokio::spawn(vencrypt_server(server, vec![256]));
    let err = SecurityNegotiator::new(HOST, PORT)
        .with_credentials(
            Credentials::new()
                .with_username("u")
                .with_password("pw123456"),
        )
        .with_trust(pinned_trust())
        .allow_plaintext_credentials(true)
        .guard_unverified_servers(true)
        .negotiate(client)
        .await
        .unwrap_err();
    assert!(
        matches!(err, RfbError::SecurityHandshakeFailed(_)),
        "{err:?}"
    );
    assert_eq!(server.await.unwrap().subtype, 0, "no subtype was chosen");
    assert!(!contains(&wire.lock().unwrap(), b"pw123456"));
}

#[tokio::test]
async fn a_server_refusing_version_0_2_or_the_tls_ack_aborts_cleanly() {
    let (client, mut server) = tokio::io::duplex(1024);
    let server = tokio::spawn(async move {
        serve_version_and_types(&mut server, &[19]).await;
        server.write_all(&[0, 1]).await.unwrap(); // VeNCrypt 0.1 only
        let mut rest = Vec::new();
        let _ = server.read_to_end(&mut rest).await;
        rest
    });
    let err = SecurityNegotiator::new(HOST, PORT)
        .negotiate(client)
        .await
        .unwrap_err();
    assert!(matches!(err, RfbError::SecurityHandshakeFailed(m) if m.contains("0.2")));
    assert!(server.await.unwrap().is_empty());

    let (client, mut server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        serve_version_and_types(&mut server, &[19]).await;
        server.write_all(&[0, 2]).await.unwrap();
        let mut version = [0u8; 2];
        server.read_exact(&mut version).await.unwrap();
        server.write_all(&[0, 1]).await.unwrap();
        server.write_u32(260).await.unwrap();
        server.read_u32().await.unwrap();
        server.write_u8(0).await.unwrap(); // refuse the TLS subtype
        let mut rest = Vec::new();
        let _ = server.read_to_end(&mut rest).await;
    });
    let err = SecurityNegotiator::new(HOST, PORT)
        .negotiate(client)
        .await
        .unwrap_err();
    assert!(matches!(err, RfbError::SecurityHandshakeFailed(m) if m.contains("refused")));
}

struct Undrawn;

impl FramebufferSink for Undrawn {
    fn apply(&mut self, _: &[DrawOp]) -> Result<(), String> {
        Ok(())
    }
}

#[tokio::test]
async fn input_passes_the_tunnel_while_an_update_is_half_received() {
    let (near, mut far) = tokio::io::duplex(1 << 16);
    let near = Mutex::new(Some(near));
    let mut connection = RfbConnection::spawn(
        move || std::future::ready(Ok(near.lock().unwrap().take().expect("one connect"))),
        SecurityNegotiator::new(HOST, PORT).with_trust(pinned_trust()),
        SessionOptions::default(),
        ReconnectPolicy::default(),
        Box::new(Undrawn),
    );
    assert_eq!(serve_version_and_types(&mut far, &[19]).await, 19);
    far.write_all(&[0, 2]).await.unwrap();
    assert_eq!(far.read_u16().await.unwrap(), 2);
    far.write_all(&[0, 1, 0, 0, 1, 1]).await.unwrap();
    assert_eq!(far.read_u32().await.unwrap(), 257, "TLSNone");
    far.write_u8(1).await.unwrap();
    let mut server = acceptor().accept(far).await.unwrap();
    serve_result_and_init(&mut server, b"vencrypt-desk", &[]).await;
    let mut setup = [0u8; 20 + 4];
    server.read_exact(&mut setup).await.unwrap();
    let encodings = usize::from(u16::from_be_bytes([setup[22], setup[23]]));
    let mut rest = vec![0u8; encodings * 4 + 10];
    server.read_exact(&mut rest).await.unwrap();
    while !matches!(
        connection.events.recv().await.expect("the connection runs"),
        SessionEvent::Connected(_)
    ) {}

    // One of the two Raw pixels.
    let update = [
        0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 9, 9, 9, 0, 8, 8, 8, 0,
    ];
    server.write_all(&update[..20]).await.unwrap();
    server.flush().await.unwrap();
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(connection.handle.pointer(1, 5, 6));
    let mut pointer = [0u8; 6];
    let read = server.read_exact(&mut pointer);
    tokio::time::timeout(std::time::Duration::from_secs(10), read)
        .await
        .expect("the input arrives before the update ends")
        .unwrap();
    assert_eq!(pointer, [5, 1, 0, 5, 0, 6]);

    server.write_all(&update[20..]).await.unwrap();
    server.flush().await.unwrap();
    let mut request = [0u8; 10];
    server.read_exact(&mut request).await.unwrap();
    assert_eq!(request[..2], [3, 1]);
}
