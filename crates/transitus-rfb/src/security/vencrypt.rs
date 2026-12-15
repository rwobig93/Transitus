//! VeNCrypt (security type 19), version 0.2, per the rfbproto "VeNCrypt" section
//! (github.com/rfbproto/rfbproto `rfbproto.rst`): version exchange and ack, `u8` count of `u32`
//! subtypes, the client's `u32` choice, a `1` ack before the TLS handshake for TLS/X509
//! subtypes, then the inner None / VNC / Plain authentication inside the tunnel.
//!
//! TLS runs on rustls (ring provider) and every certificate goes through [`ServerTrust`]: OS
//! trust store, then pin, then prompt - never a silent accept. rfbproto's TLS* subtypes expect
//! *anonymous* TLS; rustls has no anonymous cipher suites, so TLS* only works against servers
//! that present a certificate, which is then verified exactly like X509*. VeNCrypt 0.1
//! (`u8` subtypes) is not supported.

use std::sync::{Arc, Mutex};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::SecurityType;
use super::credentials::Credentials;
use super::stream::SecureStream;
use super::trust::{Fingerprint, IdentityKind, PresentedIdentity, ServerIdentity, ServerTrust};
use super::vnc_auth::perform_vnc_auth;
use crate::error::RfbError;

/// Wire value of the VeNCrypt security type.
pub const VENCRYPT_ID: u8 = 19;

/// The seven implemented VeNCrypt subtypes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VencryptSubtype {
    /// Cleartext username and password - only with explicit opt-in.
    Plain,
    TlsNone,
    TlsVnc,
    TlsPlain,
    X509None,
    X509Vnc,
    X509Plain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InnerAuth {
    None,
    Vnc,
    Plain,
}

impl VencryptSubtype {
    /// Client preference, most preferred first: certificate-based subtypes before anonymous
    /// ones, and Plain last (only when allowed).
    pub const PREFERENCE: [Self; 7] = [
        Self::X509Plain,
        Self::X509Vnc,
        Self::X509None,
        Self::TlsPlain,
        Self::TlsVnc,
        Self::TlsNone,
        Self::Plain,
    ];

    pub fn code(self) -> u32 {
        match self {
            Self::Plain => 256,
            Self::TlsNone => 257,
            Self::TlsVnc => 258,
            Self::TlsPlain => 259,
            Self::X509None => 260,
            Self::X509Vnc => 261,
            Self::X509Plain => 262,
        }
    }

    pub fn from_code(code: u32) -> Option<Self> {
        Self::PREFERENCE
            .into_iter()
            .find(|subtype| subtype.code() == code)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Plain => "Plain",
            Self::TlsNone => "TLSNone",
            Self::TlsVnc => "TLSVnc",
            Self::TlsPlain => "TLSPlain",
            Self::X509None => "X509None",
            Self::X509Vnc => "X509Vnc",
            Self::X509Plain => "X509Plain",
        }
    }

    pub fn uses_tls(self) -> bool {
        !matches!(self, Self::Plain)
    }

    fn inner(self) -> InnerAuth {
        match self {
            Self::TlsNone | Self::X509None => InnerAuth::None,
            Self::TlsVnc | Self::X509Vnc => InnerAuth::Vnc,
            Self::Plain | Self::TlsPlain | Self::X509Plain => InnerAuth::Plain,
        }
    }

    fn usable_with(self, credentials: &Credentials) -> bool {
        match self.inner() {
            InnerAuth::None => true,
            InnerAuth::Vnc => credentials.has_password(),
            InnerAuth::Plain => credentials.has_username() && credentials.has_password(),
        }
    }
}

/// Registry metadata for VeNCrypt. Not weak: Plain is only negotiated with explicit opt-in, and
/// the negotiated subtype's own classification is what the session reports.
#[derive(Debug, Clone, Copy, Default)]
pub struct VencryptSecurity;

impl SecurityType for VencryptSecurity {
    fn id(&self) -> u8 {
        VENCRYPT_ID
    }

    fn name(&self) -> &'static str {
        "VeNCrypt"
    }

    fn is_weak(&self) -> bool {
        false
    }

    fn preference(&self) -> u8 {
        100
    }

    fn authenticates_server(&self) -> bool {
        true
    }
}

/// Picks the most preferred offered subtype the credentials can satisfy.
pub(crate) fn choose_subtype(
    offered: &[u32],
    credentials: &Credentials,
    allow_plain: bool,
) -> Option<VencryptSubtype> {
    VencryptSubtype::PREFERENCE.into_iter().find(|subtype| {
        offered.contains(&subtype.code())
            && subtype.usable_with(credentials)
            && (subtype.uses_tls() || allow_plain)
    })
}

/// Why none of the `offered` subtypes could be chosen, one reason per subtype: unknown, Plain
/// without the session's opt-in, or credentials the session does not have.
fn subtypes_left_out(offered: &[u32], allow_plain: bool) -> String {
    let reasons: Vec<String> = offered
        .iter()
        .map(|&code| {
            let Some(subtype) = VencryptSubtype::from_code(code) else {
                return format!("subtype {code} is not supported");
            };
            let name = subtype.name();
            if !subtype.uses_tls() && !allow_plain {
                format!(
                    "{name} ({code}) sends the password unencrypted, which the session does not \
                     allow"
                )
            } else if subtype.inner() == InnerAuth::Plain {
                format!(
                    "{name} ({code}) needs a user name and a password, and the session does not \
                     have both"
                )
            } else {
                format!("{name} ({code}) needs a password the session does not have")
            }
        })
        .collect();
    reasons.join("; ")
}

/// Runs the VeNCrypt sub-negotiation, TLS upgrade and inner authentication. The caller reads
/// `SecurityResult` from the returned stream.
pub(crate) async fn negotiate<S>(
    mut stream: S,
    credentials: &Credentials,
    trust: &ServerTrust,
    host: &str,
    port: u16,
    allow_plain: bool,
) -> Result<(SecureStream<S>, VencryptSubtype, Option<ServerIdentity>), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let failed = |why: String| RfbError::SecurityHandshakeFailed(format!("VeNCrypt: {why}"));

    let mut version = [0u8; 2];
    stream.read_exact(&mut version).await?;
    if version[0] != 0 || version[1] < 2 {
        return Err(failed(format!(
            "server offers version {}.{}, this client needs 0.2",
            version[0], version[1]
        )));
    }
    stream.write_all(&[0, 2]).await?;
    stream.flush().await?;
    if stream.read_u8().await? != 0 {
        return Err(failed("server refused version 0.2".into()));
    }

    let count = stream.read_u8().await?;
    let mut offered = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        offered.push(stream.read_u32().await?);
    }
    let subtype = choose_subtype(&offered, credentials, allow_plain).ok_or_else(|| {
        failed(format!(
            "no usable subtype: {}",
            subtypes_left_out(&offered, allow_plain)
        ))
    })?;
    stream.write_u32(subtype.code()).await?;
    stream.flush().await?;

    if !subtype.uses_tls() {
        inner_auth(&mut stream, subtype, credentials).await?;
        return Ok((SecureStream::Plain(stream), subtype, None));
    }

    if stream.read_u8().await? != 1 {
        return Err(failed(format!("server refused subtype {}", subtype.name())));
    }
    let (mut tls, identity) = upgrade(stream, host, port, trust).await?;
    inner_auth(&mut tls, subtype, credentials).await?;
    Ok((SecureStream::Tls(Box::new(tls)), subtype, Some(identity)))
}

async fn inner_auth<S>(
    stream: &mut S,
    subtype: VencryptSubtype,
    credentials: &Credentials,
) -> Result<(), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match subtype.inner() {
        InnerAuth::None => return Ok(()),
        InnerAuth::Vnc => {
            let password = credentials
                .password()
                .ok_or_else(|| RfbError::Authentication("VNC auth requires a password".into()))?;
            perform_vnc_auth(stream, password).await?;
        }
        InnerAuth::Plain => {
            let missing =
                || RfbError::Authentication("Plain requires username and password".into());
            let username = credentials.username().ok_or_else(missing)?.as_bytes();
            let password = credentials.password().ok_or_else(missing)?;
            let length = |field: &[u8]| {
                u32::try_from(field.len())
                    .map_err(|_| RfbError::Authentication("credential too long".into()))
            };
            let mut message = zeroize::Zeroizing::new(Vec::new());
            message.extend_from_slice(&length(username)?.to_be_bytes());
            message.extend_from_slice(&length(password)?.to_be_bytes());
            message.extend_from_slice(username);
            message.extend_from_slice(password);
            stream.write_all(&message).await?;
        }
    }
    stream.flush().await?;
    Ok(())
}

/// Records the presented certificate and the OS trust store's verdict. The trust decision is
/// deferred to [`upgrade`], which enforces [`ServerTrust`] right after the handshake and before
/// a single byte crosses the tunnel; handshake signatures are still verified here, so a pinned
/// certificate proves the server holds its key.
#[derive(Debug)]
struct CertificateRecorder {
    provider: Arc<CryptoProvider>,
    platform: Result<rustls_platform_verifier::Verifier, String>,
    seen: Mutex<Option<SeenCertificate>>,
}

#[derive(Debug)]
struct SeenCertificate {
    der: Vec<u8>,
    chain_error: Option<String>,
}

impl ServerCertVerifier for CertificateRecorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let chain_error = match &self.platform {
            Ok(platform) => platform
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .err()
                .map(|e| e.to_string()),
            Err(e) => Some(format!("OS trust store unavailable: {e}")),
        };
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(SeenCertificate {
            der: end_entity.to_vec(),
            chain_error,
        });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Runs the TLS handshake and applies [`ServerTrust`] to the presented certificate.
pub(crate) async fn upgrade<S>(
    stream: S,
    host: &str,
    port: u16,
    trust: &ServerTrust,
) -> Result<(TlsStream<S>, ServerIdentity), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let failed = |why: String| RfbError::SecurityHandshakeFailed(format!("VeNCrypt TLS: {why}"));
    let provider = Arc::new(transitus_proto::certificate_trust::ring_provider());
    let recorder = Arc::new(CertificateRecorder {
        provider: provider.clone(),
        platform: rustls_platform_verifier::Verifier::new(provider.clone())
            .map_err(|e| e.to_string()),
        seen: Mutex::new(None),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| failed(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    // Resumption would skip certificate verification; every connection verifies afresh.
    config.resumption = Resumption::disabled();

    let name = ServerName::try_from(host.to_owned())
        .map_err(|_| failed(format!("{host:?} is not a valid server name")))?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|e| failed(format!("handshake failed: {e}")))?;

    let seen = recorder
        .seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| failed("server presented no certificate".into()))?;
    let fingerprint = Fingerprint::of(&seen.der);
    let chain_trusted = seen.chain_error.is_none();
    let identity = PresentedIdentity {
        host: host.to_owned(),
        port,
        kind: IdentityKind::TlsCertificate,
        fingerprint,
        display_fingerprint: fingerprint.to_string(),
        chain_error: seen.chain_error,
    };
    let accepted = ServerIdentity::from(&identity);
    trust.verify(identity, chain_trusted).await?;
    Ok((tls, accepted))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_CODES: [u32; 7] = [256, 257, 258, 259, 260, 261, 262];

    #[test]
    fn each_unusable_subtype_says_what_left_it_out() {
        let text = subtypes_left_out(&[256, 258, 262, 263], false);
        assert_eq!(
            text,
            "Plain (256) sends the password unencrypted, which the session does not allow; \
             TLSVnc (258) needs a password the session does not have; X509Plain (262) needs a \
             user name and a password, and the session does not have both; subtype 263 is not \
             supported"
        );
        assert!(
            subtypes_left_out(&[256], true).starts_with("Plain (256) needs a user name"),
            "with the opt-in only the credentials are missing"
        );
    }

    #[test]
    fn subtype_codes_match_rfbproto() {
        for code in ALL_CODES {
            assert_eq!(VencryptSubtype::from_code(code).unwrap().code(), code);
        }
        assert_eq!(VencryptSubtype::from_code(263), None); // TLSSASL: not implemented
        assert_eq!(VencryptSubtype::X509Vnc.code(), 261);
    }

    #[test]
    fn subtype_choice_prefers_x509_and_matches_the_credentials() {
        let full = Credentials::new().with_username("u").with_password("p");
        let password_only = Credentials::new().with_password("p");
        let nothing = Credentials::new();

        assert_eq!(
            choose_subtype(&ALL_CODES, &full, false),
            Some(VencryptSubtype::X509Plain)
        );
        assert_eq!(
            choose_subtype(&ALL_CODES, &password_only, false),
            Some(VencryptSubtype::X509Vnc)
        );
        assert_eq!(
            choose_subtype(&ALL_CODES, &nothing, false),
            Some(VencryptSubtype::X509None)
        );
        assert_eq!(
            choose_subtype(&[257, 258], &password_only, false),
            Some(VencryptSubtype::TlsVnc)
        );
    }

    #[test]
    fn cleartext_plain_needs_explicit_opt_in() {
        let full = Credentials::new().with_username("u").with_password("p");
        assert_eq!(choose_subtype(&[256], &full, false), None);
        assert_eq!(
            choose_subtype(&[256], &full, true),
            Some(VencryptSubtype::Plain)
        );
        // Even when allowed, any TLS subtype wins over Plain (downgrade resistance).
        assert_eq!(
            choose_subtype(&[256, 257], &full, true),
            Some(VencryptSubtype::TlsNone)
        );
    }
}
