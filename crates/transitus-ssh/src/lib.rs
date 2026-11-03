//! SSH client for Transitus, built on [`russh`] (0.64, `ring` crypto backend).
//!
//! Layers, bottom up:
//! - [`client::SshClient`] - bounded-timeout TCP connect (or [`client::SshClient::connect_stream`]
//!   over any byte stream, for 5-4 jump chaining), key exchange with the host key checked
//!   through a [`verifier::HostKeyVerifier`] hook (5-2 supplies the TOFU implementation; the
//!   default rejects every key), authentication and session channels.
//! - [`auth`] - the pluggable auth pipeline: an [`auth::AuthRegistry`] of
//!   [`auth::AuthMethod`]s run in a configurable [`auth::AuthOrder`] by
//!   [`auth::AuthNegotiator`]. Publickey auth signs through [`signer::SshSigner`] backends
//!   (agent/Pageant here, FIDO in 5-13, PKCS#11/CNG in 5-14) and gssapi-with-mic through a
//!   [`auth::GssapiBackend`] (5-10); all register from outside `auth.rs` without touching the
//!   dispatch loop.
//! - [`agent`] - [`agent::SshAgentClient`] connectors: Unix `SSH_AUTH_SOCK`, the Windows
//!   OpenSSH agent named pipe and Pageant, selected at runtime by [`agent::SystemAgent`].
//! - [`keys`] - OpenSSH/PEM/PKCS#8 and PuTTY PPK (v2/v3) private key loading; PPK parsing is
//!   `ssh-key`'s `ppk` feature, reached through `russh::keys::decode_secret_key`.
//! - [`smartcard`] - [`smartcard::SmartCardSigner`], the CAC/PIV/YubiKey publickey signer over
//!   PKCS#11 (via `transitus-smartcard`) or the Windows certificate store and NCrypt.
//! - [`pty`] - PTY/shell/exec session channels, resize and teardown.
//! - [`forward`] - local (`-L`), remote (`-R`) and dynamic SOCKS5 (`-D`) port forwarding through a
//!   [`forward::ForwardManager`] tied to the session's lifetime.
//! - [`x11`] - X11 forwarding: untrusted by default, fake-cookie substitution, relay of the
//!   server-opened `x11` channels to the local X server.
//! - [`sftp`], [`scp`] and [`transfer`] - SFTP and legacy SCP over the session's connection and
//!   the protocol-neutral transfer queue both run their jobs through; the session's
//!   `TransferMode` picks between them ([`scp::prepare_transfers`]).
//! - [`transport::SshTransport`] - the `transitus_proto::transport::Transport` implementation
//!   plus keepalive hooks (`keepalive@openssh.com` and the custom idle payload) for the 2-6
//!   scheduler.
//!
//! Secrets (passwords, passphrases, keyboard-interactive answers, key files read from disk)
//! travel as [`transitus_core::logging::Secret`] and are zeroized on drop; decoded private
//! keys are `ssh-key` types that zeroize their own key material. Nothing in this crate logs
//! secret values. Residual copies inside russh/ssh-key parsing buffers are outside our
//! control (see [`keys`]).

use std::future::Future;
use std::pin::Pin;

pub mod agent;
pub mod algorithms;
pub mod auth;
pub mod cert;
pub mod client;
pub mod credentials;
pub mod error;
pub mod events;
pub mod exec;
// 5-13: FIDO/U2F security key (sk-*) signer and platform backends.
pub mod fido;
pub mod forward;
// 5-10: Kerberos `gssapi-with-mic` backend (SSPI on Windows, system GSSAPI on Unix).
pub mod gssapi;
mod handler;
pub use handler::{EndCause, SessionEnd};
pub mod hostkey;
// 5-4: jump hosts and proxies (`jump`), HTTP CONNECT/SOCKS handshakes (`proxy`) and the
// russh-free `TunnelStream` for other protocols (`tunnel`).
pub mod jump;
pub mod keys;
pub mod known_hosts;
pub mod profile;
pub mod prompt;
pub mod proxy;
pub mod pty;
pub mod resources;
// 5-12: legacy SCP over an exec channel; `scp::wire` is the sans-IO codec the fuzz crate reuses.
pub mod scp;
// 5-7: SFTP session, `RemoteFs`, SFTP transfer backend and planner.
pub mod sftp;
pub mod signer;
// 5-14: PKCS#11 and Windows CNG smart card signers (`SshSigner` backends).
pub mod smartcard;
pub mod socks5_wire;
// 5-7: protocol-neutral transfer queue (also used by the 5-12 SCP client).
pub mod transfer;
pub mod transport;
pub mod tunnel;
pub mod verifier;
pub mod x11;

/// The russh version this crate is built against, re-exported so downstream items (5-2..5-14)
/// use exactly the same types (`russh::keys::PublicKey`, `russh::client::Handle`, ...).
pub use russh;

/// A boxed, `Send` future: the object-safe return type of every plug-in trait in this crate
/// (`dyn AuthMethod`, `dyn SshSigner`, `dyn HostKeyVerifier`, ...), which must be usable as
/// trait objects so backends can be registered at runtime.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
