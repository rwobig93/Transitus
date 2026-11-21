//! Tight security type (16), per the rfbproto "Tight Security Type" section: tunnel
//! capability list (only `NOTUNNEL` is supported), then the authentication capability list
//! (None and VNC auth supported), then the negotiated auth. Selecting it also extends
//! `ServerInit` with capability lists, see [`skip_server_init_extension`]. Distinct from the VNC decoder set's
//! Tight *encoding*.
//!
//! Tight never encrypts: the session is always classified unencrypted. Unix Login (129) and
//! External (130) auth, which send cleartext credentials, are not offered.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::SecurityType;
use super::credentials::Credentials;
use super::negotiate::PasswordGate;
use super::vnc_auth::perform_vnc_auth;
use crate::error::RfbError;

/// Wire value of the Tight security type.
pub const TIGHT_ID: u8 = 16;

/// Most capabilities accepted in one tunnel or auth list; real servers send a handful.
pub const MAX_CAPABILITIES: u32 = 64;

/// A 16-byte Tight capability: code, vendor, signature. All three must match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    pub code: i32,
    pub vendor: [u8; 4],
    pub signature: [u8; 8],
}

impl Capability {
    pub const NO_TUNNEL: Self = Self::new(0, b"TGHT", b"NOTUNNEL");
    pub const NO_AUTH: Self = Self::new(1, b"STDV", b"NOAUTH__");
    pub const VNC_AUTH: Self = Self::new(2, b"STDV", b"VNCAUTH_");

    pub const fn new(code: i32, vendor: &[u8; 4], signature: &[u8; 8]) -> Self {
        Self {
            code,
            vendor: *vendor,
            signature: *signature,
        }
    }

    pub fn from_bytes(bytes: &[u8; 16]) -> Self {
        let mut vendor = [0u8; 4];
        let mut signature = [0u8; 8];
        vendor.copy_from_slice(&bytes[4..8]);
        signature.copy_from_slice(&bytes[8..16]);
        Self {
            code: i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            vendor,
            signature,
        }
    }
}

/// The authentication negotiated inside Tight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TightAuth {
    None,
    VncAuth,
}

/// Registry metadata for Tight. Weak: no transport encryption. Ranked below plain VNC auth
/// because it adds nothing security-wise and costs the `ServerInit` extension.
#[derive(Debug, Clone, Copy, Default)]
pub struct TightSecurity;

impl SecurityType for TightSecurity {
    fn id(&self) -> u8 {
        TIGHT_ID
    }

    fn name(&self) -> &'static str {
        "Tight"
    }

    fn is_weak(&self) -> bool {
        true
    }

    fn preference(&self) -> u8 {
        15
    }
}

async fn read_capabilities<S: AsyncRead + Unpin>(
    stream: &mut S,
    what: &str,
) -> Result<Vec<Capability>, RfbError> {
    let count = stream.read_u32().await?;
    if count > MAX_CAPABILITIES {
        return Err(RfbError::Protocol(format!(
            "Tight {what} list of {count} entries exceeds the {MAX_CAPABILITIES}-entry cap"
        )));
    }
    let mut capabilities = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let mut bytes = [0u8; 16];
        stream.read_exact(&mut bytes).await?;
        capabilities.push(Capability::from_bytes(&bytes));
    }
    Ok(capabilities)
}

/// Runs the tunnel and auth negotiation plus the chosen auth. The caller reads
/// `SecurityResult` and must skip the `ServerInit` extension later.
pub(crate) async fn negotiate<S>(
    stream: &mut S,
    credentials: &Credentials,
    gate: &PasswordGate<'_>,
) -> Result<TightAuth, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let failed = |why: String| RfbError::SecurityHandshakeFailed(format!("Tight: {why}"));

    let tunnels = read_capabilities(stream, "tunnel").await?;
    if !tunnels.is_empty() {
        if !tunnels.contains(&Capability::NO_TUNNEL) {
            return Err(failed(format!(
                "server requires a tunnel and does not offer NOTUNNEL: {tunnels:?}"
            )));
        }
        stream.write_i32(Capability::NO_TUNNEL.code).await?;
        stream.flush().await?;
    }

    let auths = read_capabilities(stream, "auth").await?;
    if auths.is_empty() {
        return Ok(TightAuth::None);
    }
    // First acceptable entry in the server's order of preference.
    let chosen = auths
        .iter()
        .find_map(|cap| match *cap {
            Capability::NO_AUTH => Some(TightAuth::None),
            Capability::VNC_AUTH if credentials.has_password() => Some(TightAuth::VncAuth),
            _ => None,
        })
        .ok_or_else(|| {
            // VNC auth is the only entry skipped, and only for want of a password.
            if auths.contains(&Capability::VNC_AUTH) {
                RfbError::CredentialsRequired
            } else {
                failed(format!("no usable auth type in {auths:?}"))
            }
        })?;
    if chosen == TightAuth::VncAuth {
        gate.pass(TIGHT_ID).await?;
    }
    let code = match chosen {
        TightAuth::None => Capability::NO_AUTH.code,
        TightAuth::VncAuth => Capability::VNC_AUTH.code,
    };
    stream.write_i32(code).await?;
    stream.flush().await?;

    if chosen == TightAuth::VncAuth {
        let password = credentials.password().unwrap_or_default();
        perform_vnc_auth(stream, password).await?;
        stream.flush().await?;
    }
    Ok(chosen)
}

/// Consumes the capability lists the Tight security type appends to `ServerInit`
/// (server-message, client-message and encoding capabilities after a `u16` count header).
/// They are informational only; counts are `u16`, so at most ~3 MiB is skipped.
pub async fn skip_server_init_extension<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(), RfbError> {
    let server_messages = u64::from(stream.read_u16().await?);
    let client_messages = u64::from(stream.read_u16().await?);
    let encodings = u64::from(stream.read_u16().await?);
    let _padding = stream.read_u16().await?;
    let total = (server_messages + client_messages + encodings) * 16;
    let skipped = tokio::io::copy(&mut (&mut *stream).take(total), &mut tokio::io::sink()).await?;
    if skipped != total {
        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap_bytes(cap: Capability) -> Vec<u8> {
        [&cap.code.to_be_bytes()[..], &cap.vendor, &cap.signature].concat()
    }

    #[tokio::test]
    async fn notunnel_then_vnc_auth_runs_the_des_exchange() {
        let (mut server, mut client) = tokio::io::duplex(1024);
        let credentials = Credentials::new().with_password("secret42");
        let server_task = tokio::spawn(async move {
            server.write_u32(1).await.unwrap();
            server
                .write_all(&cap_bytes(Capability::NO_TUNNEL))
                .await
                .unwrap();
            assert_eq!(server.read_i32().await.unwrap(), 0);
            server.write_u32(2).await.unwrap();
            // A capability with the right code but the wrong vendor must not match.
            server
                .write_all(&cap_bytes(Capability::new(2, b"XXXX", b"VNCAUTH_")))
                .await
                .unwrap();
            server
                .write_all(&cap_bytes(Capability::VNC_AUTH))
                .await
                .unwrap();
            assert_eq!(server.read_i32().await.unwrap(), 2);
            let challenge = [0x33u8; 16];
            server.write_all(&challenge).await.unwrap();
            let mut response = [0u8; 16];
            server.read_exact(&mut response).await.unwrap();
            assert_eq!(
                response,
                crate::security::vnc_auth_response(b"secret42", &challenge)
            );
        });
        let auth = negotiate(&mut client, &credentials, &PasswordGate::OPEN)
            .await
            .unwrap();
        server_task.await.unwrap();
        assert_eq!(auth, TightAuth::VncAuth);
    }

    #[tokio::test]
    async fn empty_lists_mean_no_tunnel_request_and_no_auth() {
        let (mut server, mut client) = tokio::io::duplex(64);
        server.write_u32(0).await.unwrap();
        server.write_u32(0).await.unwrap();
        let auth = negotiate(&mut client, &Credentials::new(), &PasswordGate::OPEN)
            .await
            .unwrap();
        assert_eq!(auth, TightAuth::None);
        drop(client);
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert!(
            rest.is_empty(),
            "client must not send a tunnel or auth request"
        );
    }

    #[tokio::test]
    async fn a_tunnel_only_server_and_oversized_lists_are_rejected() {
        let (mut server, mut client) = tokio::io::duplex(64);
        server.write_u32(1).await.unwrap();
        server
            .write_all(&cap_bytes(Capability::new(1, b"SICR", b"SCHANNEL")))
            .await
            .unwrap();
        let err = negotiate(&mut client, &Credentials::new(), &PasswordGate::OPEN)
            .await
            .unwrap_err();
        assert!(matches!(err, RfbError::SecurityHandshakeFailed(_)));

        let mut input: &[u8] = &u32::MAX.to_be_bytes();
        let err = read_capabilities(&mut input, "auth").await.unwrap_err();
        assert!(matches!(err, RfbError::Protocol(_)));
    }

    #[tokio::test]
    async fn vnc_auth_without_a_password_asks_for_one() {
        let (mut server, mut client) = tokio::io::duplex(64);
        server.write_u32(0).await.unwrap();
        server.write_u32(1).await.unwrap();
        server
            .write_all(&cap_bytes(Capability::VNC_AUTH))
            .await
            .unwrap();
        let err = negotiate(&mut client, &Credentials::new(), &PasswordGate::OPEN)
            .await
            .unwrap_err();
        assert!(matches!(err, RfbError::CredentialsRequired), "{err:?}");
        drop(client);
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "no auth type is chosen");
    }

    #[tokio::test]
    async fn no_auth_is_chosen_over_a_missing_password() {
        let (mut server, mut client) = tokio::io::duplex(64);
        server.write_u32(0).await.unwrap();
        server.write_u32(2).await.unwrap();
        for capability in [Capability::VNC_AUTH, Capability::NO_AUTH] {
            server.write_all(&cap_bytes(capability)).await.unwrap();
        }
        let auth = negotiate(&mut client, &Credentials::new(), &PasswordGate::OPEN)
            .await
            .unwrap();
        assert_eq!(auth, TightAuth::None);
        assert_eq!(server.read_i32().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn an_unknown_auth_type_is_a_failure_not_a_password_question() {
        let (mut server, mut client) = tokio::io::duplex(64);
        server.write_u32(0).await.unwrap();
        server.write_u32(1).await.unwrap();
        server
            .write_all(&cap_bytes(Capability::new(2, b"XXXX", b"VNCAUTH_")))
            .await
            .unwrap();
        let err = negotiate(&mut client, &Credentials::new(), &PasswordGate::OPEN)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RfbError::SecurityHandshakeFailed(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn server_init_extension_is_skipped_exactly() {
        let mut bytes = vec![0, 1, 0, 1, 0, 2, 0, 0];
        bytes.extend_from_slice(&[0xEE; 4 * 16]);
        bytes.extend_from_slice(b"next");
        let mut input: &[u8] = &bytes;
        skip_server_init_extension(&mut input).await.unwrap();
        assert_eq!(input, b"next");

        let mut truncated: &[u8] = &[0, 1, 0, 0, 0, 0, 0, 0, 1, 2];
        assert!(skip_server_init_extension(&mut truncated).await.is_err());
    }
}
