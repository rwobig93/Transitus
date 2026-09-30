//! Shared helpers for the in-process mock RFB servers.
#![allow(dead_code)]

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Test-only self-signed ECDSA P-256 certificate for `vnc.test` (100-year validity), made with
/// `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -subj /CN=vnc.test
/// -addext subjectAltName=DNS:vnc.test` and converted to DER / PKCS#8 DER.
pub const CERT_DER: &[u8] = include_bytes!("../fixtures/vnc-tls-cert.der");
pub const KEY_DER: &[u8] = include_bytes!("../fixtures/vnc-tls-key.der");
/// Test-only 1024-bit RSA keys (PKCS#8 DER).
pub const RA2_SERVER_KEY_DER: &[u8] = include_bytes!("../fixtures/ra2-server-key.der");
pub const RA2_CLIENT_KEY_DER: &[u8] = include_bytes!("../fixtures/ra2-client-key.der");

pub const HOST: &str = "vnc.test";
pub const PORT: u16 = 5900;

/// Records every byte the client writes to the wire, to check what an eavesdropper sees.
pub struct Tap<S> {
    inner: S,
    pub written: Arc<Mutex<Vec<u8>>>,
}

impl<S> Tap<S> {
    pub fn new(inner: S) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let written = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                written: written.clone(),
            },
            written,
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.written.lock().unwrap().extend_from_slice(&buf[..n]);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Server side of the version exchange plus a 3.8 security-type list; returns the chosen id.
pub async fn serve_version_and_types<S>(io: &mut S, offered: &[u8]) -> u8
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    io.write_all(b"RFB 003.008\n").await.unwrap();
    let mut greeting = [0u8; 12];
    io.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"RFB 003.008\n");
    io.write_u8(offered.len() as u8).await.unwrap();
    io.write_all(offered).await.unwrap();
    io.read_u8().await.unwrap()
}

/// SecurityResult OK, then ClientInit / a minimal ServerInit named `name`, optionally followed
/// by `extra` bytes (the Tight capability extension).
pub async fn serve_result_and_init<S>(io: &mut S, name: &[u8], extra: &[u8])
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    io.write_u32(0).await.unwrap();
    io.flush().await.unwrap();
    let _shared = io.read_u8().await.unwrap();
    let mut init = Vec::new();
    init.extend_from_slice(&640u16.to_be_bytes());
    init.extend_from_slice(&480u16.to_be_bytes());
    init.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    init.extend_from_slice(&(name.len() as u32).to_be_bytes());
    init.extend_from_slice(name);
    init.extend_from_slice(extra);
    io.write_all(&init).await.unwrap();
    io.flush().await.unwrap();
}
