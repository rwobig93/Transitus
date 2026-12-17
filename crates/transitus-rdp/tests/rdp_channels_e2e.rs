//! Live tests of the RDP virtual channels against xrdp from `ci/rdp-xrdp.Dockerfile`, whose
//! X session probes the clipboard and any redirected drive (see the Dockerfile's `.xsession`).
//!
//! Ignored by default; `scripts/rdp-e2e.sh` runs them with the variables of `rdp_e2e.rs`
//! (`TRANSITUS_RDP_E2E=1`, host, TLS port, account) and `TRANSITUS_RDP_E2E_DRIVE=1` when the
//! container can mount FUSE (xrdp exposes redirected drives only through it).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use transitus_core::logging::Secret;
use transitus_core::model::ClipboardSharing;
use transitus_display::{ClipboardBridge, ClipboardContent, Framebuffer, SharedFramebuffer};
use transitus_rdp::{
    BoxFuture, CertificateTrust, ChannelConfig, ClipboardFailure, ConnectAttempts, Credentials,
    Dialer, DriveShare, MemoryPinStore, RDP_CONNECT_TIMEOUT, RdpConfig, RdpEvent, RdpSecurity,
    RdpSession, SessionEnv, TrustDecision, TrustPrompter, UntrustedCertificate,
};

const STEP: Duration = Duration::from_secs(30);
/// xrdp mounts the drive a while after the session starts.
const DRIVE_WAIT: Duration = Duration::from_secs(90);

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set (scripts/rdp-e2e.sh)"))
}

/// Accepts the test server's self-signed certificate for this session only.
struct AcceptOnce;

impl TrustPrompter for AcceptOnce {
    fn ask(&self, _: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        Box::pin(async { TrustDecision::AcceptOnce })
    }
}

/// Connects to xrdp (TLS only) with `channels`.
fn start(channels: ChannelConfig) -> (RdpSession, mpsc::Receiver<RdpEvent>) {
    assert_eq!(
        std::env::var("TRANSITUS_RDP_E2E").as_deref(),
        Ok("1"),
        "set TRANSITUS_RDP_E2E=1 (scripts/rdp-e2e.sh does) to run the RDP channel tests"
    );
    let host = var("TRANSITUS_RDP_HOST");
    let port: u16 = var("TRANSITUS_RDP_TLS_PORT").parse().expect("port");
    let credentials = Credentials::new(
        &var("TRANSITUS_RDP_USERNAME"),
        Secret::new(var("TRANSITUS_RDP_PASSWORD")),
    );
    let mut config = RdpConfig::new(host.clone(), port, credentials);
    config.security = RdpSecurity::TlsOnly;
    config.channels = channels;
    let env = SessionEnv {
        dialer: Dialer::tcp(host, port),
        trust: Arc::new(CertificateTrust::new(Arc::new(MemoryPinStore::default()))),
        gateway_trust: None,
        prompter: Arc::new(AcceptOnce),
        connect: ConnectAttempts::off(RDP_CONNECT_TIMEOUT),
        scale_override: None,
    };
    let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("framebuffer"));
    RdpSession::spawn(config, env, framebuffer).expect("spawn")
}

/// Waits for the first event `pick` accepts.
async fn wait_for(
    events: &mut mpsc::Receiver<RdpEvent>,
    what: &str,
    mut pick: impl FnMut(&RdpEvent) -> bool,
) {
    let found = tokio::time::timeout(STEP, async {
        while let Some(event) = events.recv().await {
            if pick(&event) {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(
        found,
        Ok(true),
        "no {what} (timed out or the session ended)"
    );
}

/// Acceptance: clipboard text goes to xrdp and comes back through the bridge within its
/// timeout. The server reads `to-server:<nonce>` (a paste there) and copies `echo:<nonce>`.
#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_channels_e2e_clipboard_text_round_trips_with_xrdp() {
    let (session, mut events) = start(ChannelConfig {
        clipboard: ClipboardSharing::Both,
        drive: None,
        smartcard: None,
        webauthn: None,
        audio_output: false,
        h264: false,
    });
    wait_for(&mut events, "connection", |e| {
        matches!(e, RdpEvent::Connected(_))
    })
    .await;

    let nonce = format!("{:x}", std::process::id() ^ 0x7e4);
    let mut bridge = ClipboardBridge::default();
    // The channel is ready a moment after the connection; until then offers are refused.
    let deadline = tokio::time::Instant::now() + STEP;
    loop {
        let text = ClipboardContent::Text(format!("to-server:{nonce}"));
        let sent = bridge
            .send(text, |ClipboardContent::Text(text)| {
                session.send_clipboard(text)
            })
            .await;
        match sent {
            Ok(()) => break,
            Err(err) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the offer was never taken: {err}"
                );
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }

    wait_for(&mut events, "clipboard offer from the server", |e| {
        matches!(e, RdpEvent::ClipboardOffered)
    })
    .await;
    let request = session.request_clipboard();
    let received = bridge
        .receive(async move { request.await.map(ClipboardContent::Text) })
        .await;
    assert_eq!(
        received,
        Ok(ClipboardContent::Text(format!("echo:{nonce}"))),
        "the server's copy of what it pasted"
    );
    session.disconnect();
}

/// Two pastes issued back to back (a double Ctrl+C) leave the newest one with the server's
/// text and the older one resolved. xrdp answers only one of two outstanding data requests,
/// so the pastes must share one request rather than each wait for its own answer.
#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_channels_e2e_back_to_back_pastes_end_with_the_servers_text() {
    let (session, mut events) = start(ChannelConfig {
        clipboard: ClipboardSharing::Both,
        drive: None,
        smartcard: None,
        webauthn: None,
        audio_output: false,
        h264: false,
    });
    wait_for(&mut events, "connection", |e| {
        matches!(e, RdpEvent::Connected(_))
    })
    .await;

    let nonce = format!("{:x}", std::process::id() ^ 0x7e5);
    // The channel is ready a moment after the connection; until then offers are refused.
    let deadline = tokio::time::Instant::now() + STEP;
    loop {
        match session.send_clipboard(format!("to-server:{nonce}")).await {
            Ok(()) => break,
            Err(err) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the offer was never taken: {err}"
                );
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }
    wait_for(&mut events, "clipboard offer from the server", |e| {
        matches!(e, RdpEvent::ClipboardOffered)
    })
    .await;

    // Both requests are queued before either is awaited.
    let older = session.request_clipboard();
    let newer = session.request_clipboard();
    let newer = tokio::time::timeout(STEP, newer)
        .await
        .expect("the newest paste was never answered");
    assert_eq!(
        newer,
        Ok(format!("echo:{nonce}")),
        "the newest paste gets the server's text"
    );
    let resolved = tokio::time::timeout(STEP, older).await;
    assert!(resolved.is_ok(), "the abandoned paste was never resolved");
    session.disconnect();
}

/// A session without the clipboard never offers or accepts text.
#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_channels_e2e_the_clipboard_is_off_by_default() {
    let (session, mut events) = start(ChannelConfig::default());
    wait_for(&mut events, "connection", |e| {
        matches!(e, RdpEvent::Connected(_))
    })
    .await;
    assert_eq!(
        session.send_clipboard("to-server:off".into()).await,
        Err(ClipboardFailure::NotAllowed)
    );
    assert_eq!(
        session.request_clipboard().await,
        Err(ClipboardFailure::NotAllowed)
    );
    session.disconnect();
}

/// `link` in the share pointing at `target` outside it (a junction on Windows, which needs no
/// privilege).
fn link_dir(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("symlink");
    #[cfg(windows)]
    {
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("mklink");
        assert!(made.status.success(), "mklink /J failed: {made:?}");
    }
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .expect("read_dir")
        .map(|entry| entry.expect("entry").path())
        .collect();
    files.sort();
    files
}

/// Acceptance: xrdp sees the shared folder and nothing beside it; a link inside that
/// points out of it is refused; the server can write (create, write, rename) inside it.
#[tokio::test]
#[ignore = "needs the RDP test servers with FUSE (scripts/rdp-e2e.sh)"]
async fn rdp_channels_e2e_only_the_shared_folder_is_visible_to_xrdp() {
    assert_eq!(
        std::env::var("TRANSITUS_RDP_E2E_DRIVE").as_deref(),
        Ok("1"),
        "set TRANSITUS_RDP_E2E_DRIVE=1 and give the server container /dev/fuse"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let share = dir.path().join("e2e-share");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&share).expect("share");
    std::fs::create_dir(&outside).expect("outside");
    std::fs::write(share.join("inside.txt"), "INSIDE-CONTENT").expect("inside");
    std::fs::write(share.join("probe-request"), "").expect("request");
    std::fs::write(outside.join("secret.txt"), "TOP-SECRET-CONTENT").expect("secret");
    link_dir(&outside, &share.join("escape"));
    let outside_before = files_in(&outside);

    let (session, mut events) = start(ChannelConfig {
        clipboard: ClipboardSharing::Off,
        drive: Some(DriveShare::new(&share).expect("drive")),
        smartcard: None,
        webauthn: None,
        audio_output: false,
        h264: false,
    });
    wait_for(&mut events, "connection", |e| {
        matches!(e, RdpEvent::Connected(_))
    })
    .await;

    let result = share.join("probe-result");
    let deadline = tokio::time::Instant::now() + DRIVE_WAIT;
    while !result.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "xrdp never wrote the probe result into the shared folder"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    session.disconnect();

    let text = std::fs::read_to_string(&result).expect("probe result");
    let section = |name: &str| {
        text.split(&format!("{name}:\n"))
            .nth(1)
            .and_then(|rest| rest.split(":\n").next())
            .unwrap_or_default()
            .to_owned()
    };
    let listing = section("listing");
    for name in ["inside.txt", "probe-request", "escape"] {
        assert!(listing.contains(name), "{name} missing from {listing:?}");
    }
    assert!(
        !listing.contains("secret.txt") && !listing.contains("outside"),
        "{listing:?}"
    );
    assert!(section("inside").contains("INSIDE-CONTENT"), "{text:?}");
    assert!(
        !text.contains("TOP-SECRET-CONTENT"),
        "the link leaked: {text:?}"
    );
    assert!(section("escape").contains("refused"), "{text:?}");
    assert_eq!(
        files_in(&outside),
        outside_before,
        "nothing written outside"
    );
    assert!(
        !share.join("probe-result.tmp").exists(),
        "renamed, not copied"
    );
}
