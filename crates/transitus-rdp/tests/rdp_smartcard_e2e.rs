//! Live test of smart card redirection (7-11) against xrdp from `ci/rdp-xrdp.Dockerfile`, with a
//! vsmartcard virtual card (GPLv3, an external test fixture run by the script, never linked)
//! in the first of two local virtual readers.
//!
//! Ignored by default; `scripts/rdp-smartcard-e2e.sh` runs it on Linux next to `pcscd`, `vpcd`
//! and `vicc`, with `TRANSITUS_RDP_E2E=1`, the host, TLS port and account of `rdp_e2e.rs`, and
//! `TRANSITUS_RDP_SMARTCARD_READER` / `TRANSITUS_RDP_SMARTCARD_OTHER_READER` naming the reader
//! with the card and the one that must stay hidden. The xrdp session lists the readers it sees,
//! connects to the card and sends a VERIFY with its PIN, then copies the result to the
//! clipboard (see the test for why the VERIFY itself is not asserted). A second test (7-12)
//! connects with smart card sign-in, which turns NLA off for that session.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use transitus_core::logging::Secret;
use transitus_core::model::ClipboardSharing;
use transitus_display::{Framebuffer, SharedFramebuffer};
use transitus_proto::lifecycle::ReconnectPolicy;
use transitus_proto::transport::TransportState;
use transitus_rdp::{
    BoxFuture, CertificateTrust, ChannelConfig, Credentials, Dialer, MemoryPinStore, RdpConfig,
    RdpEvent, RdpSecurity, RdpSession, SessionEnv, SmartCardShare, TrustDecision, TrustPrompter,
    UntrustedCertificate,
};

/// xrdp starts its smart card service a while after the session starts.
const PROBE_WAIT: Duration = Duration::from_secs(120);

fn var(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is not set (scripts/rdp-smartcard-e2e.sh)"))
}

struct AcceptOnce;

impl TrustPrompter for AcceptOnce {
    fn ask(&self, _: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        Box::pin(async { TrustDecision::AcceptOnce })
    }
}

fn start(reader: &str) -> (RdpSession, mpsc::Receiver<RdpEvent>) {
    assert_eq!(
        std::env::var("TRANSITUS_RDP_E2E").as_deref(),
        Ok("1"),
        "set TRANSITUS_RDP_E2E=1 (scripts/rdp-smartcard-e2e.sh does) to run this test"
    );
    let host = var("TRANSITUS_RDP_HOST");
    let port: u16 = var("TRANSITUS_RDP_TLS_PORT").parse().expect("port");
    let credentials = Credentials::new(
        &var("TRANSITUS_RDP_USERNAME"),
        Secret::new(var("TRANSITUS_RDP_PASSWORD")),
    );
    let mut config = RdpConfig::new(host.clone(), port, credentials);
    config.security = RdpSecurity::TlsOnly;
    config.channels = ChannelConfig {
        // The session reports back over the clipboard.
        clipboard: ClipboardSharing::FromRemote,
        drive: None,
        smartcard: Some(SmartCardShare::new(reader)),
    };
    let env = SessionEnv {
        dialer: Dialer::tcp(host, port),
        trust: Arc::new(CertificateTrust::new(Arc::new(MemoryPinStore::default()))),
        gateway_trust: None,
        prompter: Arc::new(AcceptOnce),
        reconnect: ReconnectPolicy {
            enabled: false,
            ..ReconnectPolicy::default()
        },
        scale_override: None,
    };
    let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("framebuffer"));
    RdpSession::spawn(config, env, framebuffer).expect("spawn")
}

/// Acceptance (7-11): the selected reader and its card reach the xrdp session and the other
/// local reader does not; the session connects to the card.
///
/// The VERIFY after that cannot succeed through xrdp 0.9.24: its `Connect_Return` parser skips
/// the handle's context as if it were empty (as mstsc apparently sends it) and takes the
/// context value for the card handle, so its `Transmit` names a handle this client never
/// issued and is refused with `SCARD_E_INVALID_HANDLE` (xrdp then reports an empty response).
/// This client keeps the context in the handle, as MS-RDPESC 2.2.1.2, FreeRDP and IronRDP's
/// encoder do; PIN verification is covered by the handler's unit tests and the manual Windows
/// Server checklist.
#[tokio::test]
#[ignore = "needs xrdp and a virtual smart card (scripts/rdp-smartcard-e2e.sh)"]
async fn rdp_smartcard_e2e_only_the_selected_reader_reaches_the_xrdp_session() {
    let reader = var("TRANSITUS_RDP_SMARTCARD_READER");
    let other = var("TRANSITUS_RDP_SMARTCARD_OTHER_READER");
    let (session, mut events) = start(&reader);
    let probe = tokio::time::timeout(PROBE_WAIT, async {
        while let Some(event) = events.recv().await {
            match event {
                RdpEvent::ClipboardOffered => {
                    if let Ok(text) = session.request_clipboard().await
                        && let Some(result) = text.strip_prefix("scard:")
                    {
                        return Some(result.to_owned());
                    }
                }
                RdpEvent::State(state @ (TransportState::Closed | TransportState::Failed(_))) => {
                    panic!("the session ended: {state:?}")
                }
                _ => {}
            }
        }
        None
    })
    .await
    .expect("the session's smart card probe in time")
    .expect("the session's smart card probe");
    session.disconnect();

    let (readers, verify) = probe.split_once("verify:").expect("both probe parts");
    assert!(readers.contains(&reader), "the selected reader: {probe}");
    assert!(
        !readers.contains(&other),
        "the other reader stays hidden: {probe}"
    );
    assert!(
        verify.contains("Using T=1 protocol"),
        "the session connected to the card: {probe}"
    );
}

/// Acceptance (7-12): a session that keeps NLA in its own settings but signs in with its
/// redirected card connects to xrdp (which has no NLA, so an NLA session is refused, see
/// `rdp_e2e_nla_is_enforced_against_a_server_without_it`) with TLS only, and reports it. xrdp
/// then shows its own sign-in screen; it has no Windows smart card logon, so the sign-in itself
/// is on the manual Windows Server checklist.
#[tokio::test]
#[ignore = "needs xrdp and a virtual smart card (scripts/rdp-smartcard-e2e.sh)"]
async fn rdp_smartcard_e2e_card_sign_in_connects_without_nla() {
    let reader = var("TRANSITUS_RDP_SMARTCARD_READER");
    assert_eq!(
        std::env::var("TRANSITUS_RDP_E2E").as_deref(),
        Ok("1"),
        "set TRANSITUS_RDP_E2E=1 (scripts/rdp-smartcard-e2e.sh does) to run this test"
    );
    let host = var("TRANSITUS_RDP_HOST");
    let port: u16 = var("TRANSITUS_RDP_TLS_PORT").parse().expect("port");
    let credentials = Credentials::new(
        &var("TRANSITUS_RDP_USERNAME"),
        Secret::new(var("TRANSITUS_RDP_PASSWORD")),
    );
    let mut config = RdpConfig::new(host.clone(), port, credentials);
    assert_eq!(
        config.security,
        RdpSecurity::Nla,
        "the session's own choice"
    );
    config.channels = ChannelConfig {
        smartcard: Some(SmartCardShare::new(reader).sign_in_without_nla()),
        ..ChannelConfig::default()
    };
    assert_eq!(config.security_in_use(), RdpSecurity::TlsOnly);
    let env = SessionEnv {
        dialer: Dialer::tcp(host, port),
        trust: Arc::new(CertificateTrust::new(Arc::new(MemoryPinStore::default()))),
        gateway_trust: None,
        prompter: Arc::new(AcceptOnce),
        reconnect: ReconnectPolicy {
            enabled: false,
            ..ReconnectPolicy::default()
        },
        scale_override: None,
    };
    let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("framebuffer"));
    let (session, mut events) = RdpSession::spawn(config, env, framebuffer).expect("spawn");
    let info = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(event) = events.recv().await {
            match event {
                RdpEvent::Connected(info) => return info,
                RdpEvent::State(state @ (TransportState::Closed | TransportState::Failed(_))) => {
                    panic!("the session ended: {state:?}")
                }
                _ => {}
            }
        }
        panic!("the session ended without connecting")
    })
    .await
    .expect("connected in time");
    session.disconnect();
    assert_eq!(info.security, RdpSecurity::TlsOnly);
}
