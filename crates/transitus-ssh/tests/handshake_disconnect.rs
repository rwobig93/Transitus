//! A server that ends the connection before key exchange completes: with an
//! `SSH_MSG_DISCONNECT` its code and message are reported for the handshake phase, and with a
//! bare close the connection is reported as closed during the handshake.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::ed25519_key;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::error::{ConnectPhase, SshError};
use transitus_ssh::verifier::PinnedHostKeys;

async fn bounded<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("test step timed out")
}

/// An unencrypted `SSH_MSG_DISCONNECT` packet (RFC 4253 section 6 framing, block size 8).
fn disconnect_packet(code: u32, description: &str) -> Vec<u8> {
    let mut payload = vec![1u8];
    payload.extend(code.to_be_bytes());
    payload.extend((description.len() as u32).to_be_bytes());
    payload.extend(description.as_bytes());
    payload.extend(0u32.to_be_bytes());
    let mut padding = 8 - (payload.len() + 5) % 8;
    if padding < 4 {
        padding += 8;
    }
    let mut packet = ((payload.len() + padding + 1) as u32)
        .to_be_bytes()
        .to_vec();
    packet.push(padding as u8);
    packet.extend(payload);
    packet.extend(std::iter::repeat_n(0u8, padding));
    packet
}

/// Reads the client's identification line, then answers with its own.
async fn exchange_versions(server: &mut DuplexStream) {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\r\n") {
        server.read_exact(&mut byte).await.expect("client version");
        line.push(byte[0]);
    }
    assert!(line.starts_with(b"SSH-2.0-"), "{line:?}");
    server
        .write_all(b"SSH-2.0-fixture\r\n")
        .await
        .expect("version");
}

async fn connect(client_end: DuplexStream) -> Result<SshClient, SshError> {
    let verifier = Arc::new(PinnedHostKeys::new([ed25519_key().public_key().clone()]));
    let config = SshConnectConfig::new("127.0.0.1", 22, "alice");
    bounded(SshClient::connect_stream(client_end, config, verifier)).await
}

#[tokio::test]
async fn a_disconnect_before_key_exchange_reports_the_servers_code_and_message() {
    let (client_end, mut server_end) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        exchange_versions(&mut server_end).await;
        server_end
            .write_all(&disconnect_packet(7, "Service not available"))
            .await
            .expect("disconnect");
        server_end.flush().await.expect("flush");
        // Held open so the client sees the message, not an end of stream.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let err = match connect(client_end).await {
        Ok(_) => panic!("the server hung up"),
        Err(err) => err,
    };
    match &err {
        SshError::ServerDisconnected {
            code,
            description,
            phase,
            ..
        } => {
            assert_eq!(*code, Some(7));
            assert_eq!(description, "Service not available");
            assert_eq!(*phase, ConnectPhase::Handshake);
        }
        other => panic!("expected the server's disconnect, got {other:?}"),
    }
    assert!(
        err.to_string()
            .starts_with("the server closed the connection during the handshake"),
        "{err}"
    );
    server.abort();
}

#[tokio::test]
async fn a_close_before_key_exchange_is_a_closed_handshake() {
    let (client_end, mut server_end) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        exchange_versions(&mut server_end).await;
        drop(server_end);
    });

    let err = match connect(client_end).await {
        Ok(_) => panic!("the server hung up"),
        Err(err) => err,
    };
    assert!(
        matches!(err, SshError::HandshakeClosed(_)),
        "expected a closed handshake, got {err:?}"
    );
}
