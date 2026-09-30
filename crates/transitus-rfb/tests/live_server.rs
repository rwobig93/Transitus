//! Live interop check against a real VNC server; ignored by default (7-10 runs it in CI).
//!
//! ```text
//! TRANSITUS_RFB_LIVE_ADDR=host:port          required
//! TRANSITUS_RFB_LIVE_USER / _PASSWORD        credentials, optional (test-only values)
//! TRANSITUS_RFB_LIVE_PIN=<sha256 hex>        trust this TLS certificate / RA2 key, optional
//! TRANSITUS_RFB_LIVE_EXPECT=<type id>        e.g. 19 for VeNCrypt, optional
//! TRANSITUS_RFB_LIVE_ENCRYPTED=1             require a session-encrypting type, optional
//! cargo test -p transitus-rfb --test live_server -- --ignored --nocapture
//! ```

use std::sync::Arc;

use tokio::net::TcpStream;
use transitus_rfb::security::{
    Credentials, Fingerprint, IdentityKind, MemoryPinStore, NoIdentityPrompter, PinStore,
    SecurityNegotiator, ServerTrust,
};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

#[tokio::test]
#[ignore = "needs a live VNC server: set TRANSITUS_RFB_LIVE_ADDR"]
async fn live_server_negotiates_and_initialises() {
    let addr = var("TRANSITUS_RFB_LIVE_ADDR").expect("TRANSITUS_RFB_LIVE_ADDR=host:port");
    let (host, port) = addr.rsplit_once(':').expect("host:port");
    let port: u16 = port.parse().expect("numeric port");

    let mut credentials = Credentials::new();
    if let Some(user) = var("TRANSITUS_RFB_LIVE_USER") {
        credentials = credentials.with_username(user);
    }
    if let Some(password) = var("TRANSITUS_RFB_LIVE_PASSWORD") {
        credentials = credentials.with_password(password);
    }
    let store = Arc::new(MemoryPinStore::new());
    if let Some(pin) = var("TRANSITUS_RFB_LIVE_PIN") {
        let pin = Fingerprint::from_hex(&pin).expect("SHA-256 fingerprint in hex");
        for kind in [IdentityKind::TlsCertificate, IdentityKind::Ra2PublicKey] {
            store.pin(host, port, kind, pin).unwrap();
        }
    }

    let tcp = TcpStream::connect(&addr).await.expect("connect");
    let negotiated = SecurityNegotiator::new(host, port)
        .with_credentials(credentials)
        .with_trust(ServerTrust::new(store, Arc::new(NoIdentityPrompter)))
        .negotiate(tcp)
        .await
        .unwrap_or_else(|e| panic!("negotiation with {addr} failed: {e}"));
    eprintln!(
        "negotiated {:?}, classification {:?}, weak_auth {}",
        negotiated.security(),
        negotiated.classification(),
        negotiated.session().weak_auth
    );
    if let Some(expected) = var("TRANSITUS_RFB_LIVE_EXPECT") {
        assert_eq!(
            negotiated.session().security_type.to_string(),
            expected,
            "unexpected security type"
        );
    }
    if var("TRANSITUS_RFB_LIVE_ENCRYPTED").as_deref() == Some("1") {
        assert!(!negotiated.classification().is_unencrypted());
    }

    let mut client = negotiated.into_client();
    let init = client.init(true).await.expect("ServerInit");
    eprintln!(
        "desktop {:?} {}x{}",
        init.name, init.framebuffer_width, init.framebuffer_height
    );
    assert!(init.framebuffer_width > 0 && init.framebuffer_height > 0);
}
