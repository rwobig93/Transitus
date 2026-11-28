//! FTP and FTPS client for Transitus: plain FTP, explicit FTPS (`AUTH TLS`) and implicit FTPS,
//! passive (default) or active data connections, over direct TCP or the session's proxy or jump
//! chain.
//!
//! Layers, bottom up:
//! - [`reply`] and [`listing`] - the sans-IO readers of everything the server sends (control
//!   replies, `MLSD`/`MLST`/`LIST` listings), bounded and fuzzed (`fuzz/` target `ftp_listing`
//!   compiles both files in by `#[path]`).
//! - [`dial`] - where connections come from: [`dial::TcpDialer`] or [`dial::ChainDialer`]
//!   (a `transitus_ssh` proxy/jump chain per connection).
//! - [`tls`] - FTPS certificate trust: OS store, pins, a [`tls::TrustPrompter`] the app
//!   implements; one rustls configuration per server, shared by control and data connections.
//! - [`client::FtpClient`] - one signed-in control connection and its commands.
//! - [`fs::FtpFs`] - a session: a pool of connections behind `transitus_ssh::sftp::RemoteFs`,
//!   so the file browser and the transfer queue (`TransferProtocol::Ftp`, run by
//!   `FsTransferBackend`) work against FTP as against SFTP.
//!
//! Connecting a saved session:
//!
//! ```no_run
//! # async fn demo(
//! #     session: &transitus_core::model::FtpSessionConfig,
//! #     password: transitus_core::logging::Secret<String>,
//! #     queue: &transitus_ssh::transfer::TransferQueue,
//! #     pins_path: std::path::PathBuf,
//! # ) -> Result<(), transitus_ftp::FtpError> {
//! use std::sync::Arc;
//! use transitus_ftp::{CertificateTrust, FilePinStore, FtpConnectConfig, FtpFs, RejectUntrusted, TcpDialer};
//!
//! let config = FtpConnectConfig::from_session(session, Some("vault-user"), Some(password))?;
//! let trust = Arc::new(CertificateTrust::new(Arc::new(FilePinStore::new(pins_path))));
//! let fs = FtpFs::connect(config, Arc::new(TcpDialer), trust, Arc::new(RejectUntrusted)).await?;
//! fs.register_transfers(queue);
//! let _keepalive = fs.start_keepalive(transitus_ftp::KEEPALIVE_INTERVAL);
//! # Ok(())
//! # }
//! ```
//!
//! Passwords travel as [`transitus_core::logging::Secret`] and are never logged; the session
//! keeps its password for the life of the [`FtpFs`] because every pooled connection signs in.

#![warn(clippy::unwrap_used, clippy::expect_used)]

pub mod client;
pub mod config;
mod control;
mod data;
pub mod dial;
pub mod error;
pub mod fs;
pub mod listing;
pub mod reply;
pub mod tls;

pub use client::{Features, FtpClient};
pub use config::{DataMode, FtpConnectConfig};
pub use dial::{ChainDialer, Dialed, Dialer, FtpIo, TcpDialer};
pub use error::FtpError;
pub use fs::{FtpFs, KEEPALIVE_INTERVAL, KeepaliveTask};
pub use tls::{
    CertificateInfo, CertificateTrust, FTP_PROMPT_TIMEOUT, FilePinStore, Fingerprint,
    MemoryPinStore, PinError, PinStore, RejectUntrusted, ServerCertificate, TrustDecision,
    TrustProblem, TrustPrompter, UntrustedCertificate,
};
pub use transitus_core::model::{FtpSecurity, FtpSessionConfig};

/// A warning a UI must show for the whole life of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityWarning {
    /// Stable identifier for the UI to key on.
    pub code: &'static str,
    pub message: &'static str,
    /// Always `false` here: a persistent indicator, not a one-time dialog.
    pub dismissible: bool,
}

/// Plain FTP sends the user name, the password and every file in cleartext.
pub const UNENCRYPTED_WARNING: SecurityWarning = SecurityWarning {
    code: "ftp.unencrypted",
    message: "Unencrypted connection: FTP sends your user name, password and files in cleartext. \
              Use FTPS or SFTP where possible.",
    dismissible: false,
};
