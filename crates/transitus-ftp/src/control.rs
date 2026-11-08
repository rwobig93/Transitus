//! The byte stream of a control or data connection ([`Stream`], plain or TLS) and the control
//! connection's command/reply exchange ([`Control`]).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::ServerName;
use transitus_ssh::transfer::paths::display_safe;

use crate::dial::FtpIo;
use crate::error::FtpError;
use crate::reply::{Reply, ReplyDecoder};
use crate::tls::untrusted_in;

/// Bytes read from the control connection at a time.
const READ_CHUNK: usize = 4096;

/// A connection's bytes, before or after its TLS handshake.
pub(crate) enum Stream {
    Plain(Box<dyn FtpIo>),
    Tls(Box<TlsStream<Box<dyn FtpIo>>>),
}

/// The TLS side of one server: the shared client configuration and the name it is checked as.
#[derive(Clone)]
pub(crate) struct TlsSetup {
    pub config: Arc<ClientConfig>,
    pub name: ServerName<'static>,
}

impl TlsSetup {
    pub fn new(config: Arc<ClientConfig>, host: &str) -> Result<Self, FtpError> {
        let name = ServerName::try_from(host.to_owned()).map_err(|err| {
            FtpError::Tls(format!(
                "invalid server name `{}`: {err}",
                display_safe(host)
            ))
        })?;
        Ok(Self { config, name })
    }

    /// Runs the client handshake over `io`, bounded by `timeout`.
    pub async fn handshake(
        &self,
        io: Box<dyn FtpIo>,
        timeout: Duration,
    ) -> Result<Stream, FtpError> {
        let connect = TlsConnector::from(self.config.clone()).connect(self.name.clone(), io);
        match tokio::time::timeout(timeout, connect).await {
            Err(_) => Err(FtpError::timeout("TLS handshake")),
            Ok(Ok(tls)) => Ok(Stream::Tls(Box::new(tls))),
            Ok(Err(err)) => Err(match untrusted_in(&err) {
                Some(untrusted) => FtpError::Untrusted(Box::new(untrusted)),
                None => FtpError::Tls(display_safe(&err.to_string())),
            }),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_read(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_write(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_flush(cx),
            Self::Tls(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_shutdown(cx),
            Self::Tls(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}

/// Refuses an argument that would end the command line early (RFC 959 has no escaping).
pub(crate) fn check_argument(arg: &str) -> Result<(), FtpError> {
    if arg.contains(['\r', '\n', '\0']) {
        return Err(FtpError::LineBreak(display_safe(arg)));
    }
    Ok(())
}

/// The control connection: commands out, replies in, every reply bounded in size and time.
pub(crate) struct Control {
    stream: Option<Stream>,
    decoder: ReplyDecoder,
    timeout: Duration,
}

impl Control {
    pub fn new(io: Box<dyn FtpIo>, timeout: Duration) -> Self {
        Self {
            stream: Some(Stream::Plain(io)),
            decoder: ReplyDecoder::new(),
            timeout,
        }
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn stream(&mut self) -> Result<&mut Stream, FtpError> {
        self.stream.as_mut().ok_or(FtpError::Closed)
    }

    /// Switches to TLS (implicit FTPS before the greeting, explicit after `AUTH TLS`). Bytes the
    /// server sent ahead of the handshake would be read as if protected, so they fail it.
    pub async fn start_tls(&mut self, tls: &TlsSetup) -> Result<(), FtpError> {
        if !self.decoder.is_empty() {
            return Err(FtpError::Protocol(
                "the server sent data before the TLS handshake".into(),
            ));
        }
        let io = match self.stream.take() {
            Some(Stream::Plain(io)) => io,
            Some(tls_stream @ Stream::Tls(_)) => {
                self.stream = Some(tls_stream);
                return Err(FtpError::Protocol("the connection already uses TLS".into()));
            }
            None => return Err(FtpError::Closed),
        };
        self.stream = Some(tls.handshake(io, self.timeout).await?);
        Ok(())
    }

    /// Sends `verb` with an optional argument. Logs the verb only (arguments can be passwords).
    pub async fn send(&mut self, verb: &str, arg: Option<&str>) -> Result<(), FtpError> {
        let mut line = String::from(verb);
        if let Some(arg) = arg {
            check_argument(arg)?;
            line.push(' ');
            line.push_str(arg);
        }
        line.push_str("\r\n");
        tracing::trace!(verb, "ftp command");
        let timeout = self.timeout;
        let stream = self.stream()?;
        let write = async {
            stream.write_all(line.as_bytes()).await?;
            stream.flush().await
        };
        match tokio::time::timeout(timeout, write).await {
            Err(_) => Err(FtpError::timeout("sending a command")),
            Ok(result) => result.map_err(FtpError::Io),
        }
    }

    /// The next reply.
    pub async fn read_reply(&mut self) -> Result<Reply, FtpError> {
        let timeout = self.timeout;
        match tokio::time::timeout(timeout, self.read_reply_unbounded()).await {
            Err(_) => Err(FtpError::timeout("waiting for a reply")),
            Ok(result) => result,
        }
    }

    async fn read_reply_unbounded(&mut self) -> Result<Reply, FtpError> {
        let mut chunk = [0u8; READ_CHUNK];
        loop {
            if let Some(reply) = self.decoder.next_reply()? {
                tracing::trace!(code = reply.code, "ftp reply");
                return Ok(reply);
            }
            let read = self.stream()?.read(&mut chunk).await?;
            if read == 0 {
                return Err(FtpError::Closed);
            }
            self.decoder.extend(&chunk[..read])?;
        }
    }

    /// Sends a command and reads its first reply.
    pub async fn command(&mut self, verb: &str, arg: Option<&str>) -> Result<Reply, FtpError> {
        self.send(verb, arg).await?;
        self.read_reply().await
    }

    /// Sends a command and fails unless its reply has code `expected`.
    pub async fn expect(
        &mut self,
        verb: &str,
        arg: Option<&str>,
        expected: u16,
    ) -> Result<Reply, FtpError> {
        let reply = self.command(verb, arg).await?;
        if reply.code == expected {
            Ok(reply)
        } else {
            Err(FtpError::reply(&reply))
        }
    }

    /// `QUIT`, bounded, ignoring the answer.
    pub async fn quit(&mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            if self.send("QUIT", None).await.is_ok() {
                let _ = self.read_reply().await;
            }
            if let Some(stream) = self.stream.as_mut() {
                let _ = stream.shutdown().await;
            }
        })
        .await;
    }
}
