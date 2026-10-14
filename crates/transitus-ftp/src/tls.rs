//! FTPS server certificate trust: the OS trust store first ([`rustls_platform_verifier`]), then
//! the user's pins ([`PinStore`]) and the certificates accepted for this session. Anything else
//! fails the handshake as an [`UntrustedCertificate`] for the [`TrustPrompter`] the app
//! implements; nothing is ever accepted silently.
//!
//! One rustls client configuration ([`CertificateTrust::client_config`]) serves the control
//! connection and every data connection of a server, so data connections resume the control
//! connection's TLS session (servers such as vsftpd require that) and are checked against the
//! same trust. The handshake signature is always verified against the presented certificate,
//! so a pin also proves the server holds the pinned certificate's private key.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{self, CryptoProvider};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    self, CertificateError, ClientConfig, DigitallySignedStruct, OtherError, SignatureScheme,
};
use transitus_core::storage::{AtomicWriter, FileLock, ensure_private_dir};
use transitus_ssh::BoxFuture;
use x509_cert::der::Decode as _;

use crate::error::FtpError;

/// How long an untrusted-certificate question may wait before the connection fails closed;
/// the same as the SSH host key, RDP and VNC prompts.
pub const FTP_PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Largest pin file read; anything bigger is refused rather than parsed.
const MAX_PIN_FILE_BYTES: u64 = 1024 * 1024;
const PIN_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const PIN_HEADER: &str = "# Transitus FTPS server certificates (endpoint sha256:<fingerprint>)\n";

/// The SHA-256 fingerprint of a DER certificate.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn of(der: &[u8]) -> Self {
        Self(Sha256::digest(der).into())
    }

    /// `AB:CD:...`, the way certificate dialogs show it.
    pub fn colon_hex(&self) -> String {
        self.0
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    fn parse(text: &str) -> Option<Self> {
        let hex = text.strip_prefix("sha256:")?;
        if hex.len() != 64 || !hex.is_ascii() {
            return None;
        }
        let mut bytes = [0; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Self(bytes))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256:")?;
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// What the trust prompt shows about a server certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateInfo {
    /// `host:port` the certificate was presented for.
    pub endpoint: String,
    pub fingerprint: Fingerprint,
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
}

impl CertificateInfo {
    fn from_der(endpoint: &str, der: &[u8]) -> Self {
        let parsed = x509_cert::Certificate::from_der(der).ok();
        let tbs = parsed.as_ref().map(|cert| &cert.tbs_certificate);
        let unknown = || "?".to_owned();
        Self {
            endpoint: endpoint.to_owned(),
            fingerprint: Fingerprint::of(der),
            subject: tbs.map_or_else(unknown, |tbs| tbs.subject.to_string()),
            issuer: tbs.map_or_else(unknown, |tbs| tbs.issuer.to_string()),
            not_after: tbs.map_or_else(unknown, |tbs| tbs.validity.not_after.to_string()),
        }
    }
}

/// Why a certificate is not trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustProblem {
    /// Never seen, and the OS trust store does not vouch for it (`reason` says why; a
    /// self-signed certificate is the usual case).
    Unknown { reason: String },
    /// Differs from the certificate pinned for this endpoint: a reinstalled server, or an
    /// attack.
    Changed { pinned: Fingerprint },
}

/// A certificate the handshake refused, for the prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UntrustedCertificate {
    pub info: CertificateInfo,
    pub problem: TrustProblem,
}

impl fmt::Display for UntrustedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the certificate of {} is not trusted",
            self.info.endpoint
        )
    }
}

impl std::error::Error for UntrustedCertificate {}

/// The user's answer to an [`UntrustedCertificate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustDecision {
    Reject,
    /// Trust it for this session (reconnects included), not after. Not allowed for a
    /// [`TrustProblem::Changed`] certificate: there it counts as [`TrustDecision::Reject`].
    AcceptOnce,
    /// Pin it for this endpoint; for a changed certificate this replaces the old pin.
    AcceptAndRemember,
}

/// Asks the user about an untrusted certificate. Dropping the future (the session closed or
/// [`FTP_PROMPT_TIMEOUT`] passed) counts as a rejection.
pub trait TrustPrompter: Send + Sync {
    fn ask(&self, certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision>;
}

/// Rejects every untrusted certificate (headless use and tests).
#[derive(Debug, Default)]
pub struct RejectUntrusted;

impl TrustPrompter for RejectUntrusted {
    fn ask(&self, _certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        Box::pin(async { TrustDecision::Reject })
    }
}

/// Why the pin store could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum PinError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{0} is larger than 1 MiB")]
    TooLarge(PathBuf),
    #[error(transparent)]
    Lock(#[from] transitus_core::storage::LockError),
    #[error(transparent)]
    Write(#[from] transitus_core::storage::AtomicWriteError),
}

/// Where accepted certificates are remembered. Endpoints are `host:port`, compared without
/// regard to the host's case.
pub trait PinStore: Send + Sync {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinError>;
    /// Remembers `fingerprint` for `endpoint`, replacing an older pin.
    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError>;
}

fn pin_key(endpoint: &str) -> String {
    endpoint.to_ascii_lowercase()
}

/// Pins in memory only (tests, and sessions with no data directory).
#[derive(Debug, Default)]
pub struct MemoryPinStore(Mutex<BTreeMap<String, Fingerprint>>);

impl PinStore for MemoryPinStore {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinError> {
        let pins = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(pins.get(&pin_key(endpoint)).copied())
    }

    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError> {
        let mut pins = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        pins.insert(pin_key(endpoint), fingerprint);
        Ok(())
    }
}

/// Pins in a text file, one `endpoint sha256:<hex>` line per server, written atomically under a
/// lock. Lines it cannot read are kept as they are.
#[derive(Debug)]
pub struct FilePinStore {
    path: PathBuf,
}

impl FilePinStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `<data>/ftp/certificates`, in a directory of its own (the lock is per directory).
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("ftp").join("certificates")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> Result<String, PinError> {
        let io = |source| PinError::Io {
            path: self.path.clone(),
            source,
        };
        match std::fs::metadata(&self.path) {
            Ok(meta) if meta.len() > MAX_PIN_FILE_BYTES => {
                Err(PinError::TooLarge(self.path.clone()))
            }
            Ok(_) => std::fs::read_to_string(&self.path).map_err(io),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(err) => Err(io(err)),
        }
    }

    fn dir(&self) -> PathBuf {
        match self.path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
            _ => PathBuf::from("."),
        }
    }
}

/// The endpoint and fingerprint of a pin line, `None` for comments and unreadable lines.
fn parse_pin_line(line: &str) -> Option<(&str, Fingerprint)> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    let (endpoint, fingerprint) = line.split_once(char::is_whitespace)?;
    Some((endpoint, Fingerprint::parse(fingerprint.trim())?))
}

impl PinStore for FilePinStore {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinError> {
        let wanted = pin_key(endpoint);
        Ok(self
            .read()?
            .lines()
            .filter_map(parse_pin_line)
            .filter(|(line_endpoint, _)| pin_key(line_endpoint) == wanted)
            .map(|(_, fingerprint)| fingerprint)
            .next_back())
    }

    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError> {
        let dir = self.dir();
        ensure_private_dir(&dir).map_err(|source| PinError::Io {
            path: dir.clone(),
            source,
        })?;
        let _lock = FileLock::acquire_timeout(&dir, PIN_LOCK_TIMEOUT)?;
        let wanted = pin_key(endpoint);
        let old = self.read()?;
        let mut text = String::new();
        if old.is_empty() {
            text.push_str(PIN_HEADER);
        }
        for line in old.lines() {
            if !parse_pin_line(line).is_some_and(|(e, _)| pin_key(e) == wanted) {
                text.push_str(line);
                text.push('\n');
            }
        }
        text.push_str(&format!("{wanted} {fingerprint:?}\n"));
        AtomicWriter::write(&self.path, text.as_bytes())?;
        Ok(())
    }
}

/// Server certificate trust for FTPS connections: the OS store, the pins and the certificates
/// accepted for this session. Share one per app (or per session) behind an `Arc`.
pub struct CertificateTrust {
    provider: Arc<CryptoProvider>,
    os: Option<Arc<rustls_platform_verifier::Verifier>>,
    pins: Arc<dyn PinStore>,
    accepted: Mutex<HashSet<(String, Fingerprint)>>,
}

impl fmt::Debug for CertificateTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateTrust")
            .field("os_store", &self.os.is_some())
            .finish_non_exhaustive()
    }
}

impl CertificateTrust {
    /// The OS trust store plus `pins`. Without a usable OS store every certificate needs a pin
    /// or a prompt (fails closed, never open).
    pub fn new(pins: Arc<dyn PinStore>) -> Self {
        let provider = Arc::new(crypto::ring::default_provider());
        let os = match rustls_platform_verifier::Verifier::new(provider.clone()) {
            Ok(verifier) => Some(Arc::new(verifier)),
            Err(err) => {
                tracing::warn!(error = %err, "the OS certificate store is unavailable for FTPS");
                None
            }
        };
        Self {
            provider,
            os,
            pins,
            accepted: Mutex::default(),
        }
    }

    /// Pins only, no OS store (tests: a certificate the test did not pin is never trusted).
    pub fn pins_only(pins: Arc<dyn PinStore>) -> Self {
        Self {
            provider: Arc::new(crypto::ring::default_provider()),
            os: None,
            pins,
            accepted: Mutex::default(),
        }
    }

    /// Applies the user's decision about `certificate`. A changed certificate is only trusted
    /// by [`TrustDecision::AcceptAndRemember`], which replaces the pin; if the replacement
    /// cannot be written the decision still holds for this session.
    pub fn decide(
        &self,
        certificate: &UntrustedCertificate,
        decision: TrustDecision,
    ) -> Result<(), FtpError> {
        let info = &certificate.info;
        let changed = matches!(certificate.problem, TrustProblem::Changed { .. });
        match decision {
            TrustDecision::Reject => Err(FtpError::CertificateRejected),
            TrustDecision::AcceptOnce if changed => Err(FtpError::CertificateRejected),
            TrustDecision::AcceptOnce => {
                self.accept_for_session(info);
                Ok(())
            }
            TrustDecision::AcceptAndRemember => {
                match self.pins.pin(&info.endpoint, info.fingerprint) {
                    Ok(()) => Ok(()),
                    Err(error) if changed => {
                        tracing::warn!(
                            endpoint = %info.endpoint,
                            %error,
                            "the updated FTPS server certificate could not be pinned"
                        );
                        self.accept_for_session(info);
                        Ok(())
                    }
                    Err(error) => Err(FtpError::Pins(error.to_string())),
                }
            }
        }
    }

    fn accept_for_session(&self, info: &CertificateInfo) {
        self.accepted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((pin_key(&info.endpoint), info.fingerprint));
    }

    fn accepted_once(&self, endpoint: &str, fingerprint: Fingerprint) -> bool {
        self.accepted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&(pin_key(endpoint), fingerprint))
    }

    /// The rustls configuration for every connection to `endpoint` (`host:port`): control and
    /// data connections share it, and with it the TLS session cache.
    pub fn client_config(self: &Arc<Self>, endpoint: &str) -> Result<Arc<ClientConfig>, FtpError> {
        let verifier = TrustVerifier {
            trust: self.clone(),
            endpoint: endpoint.to_owned(),
        };
        let config = ClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|err| FtpError::Tls(err.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    fn verify(
        &self,
        endpoint: &str,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fingerprint = Fingerprint::of(end_entity.as_ref());
        let pinned = self
            .pins
            .pinned(endpoint)
            .map_err(|err| rustls::Error::General(format!("certificate pins: {err}")))?;
        if pinned == Some(fingerprint) || self.accepted_once(endpoint, fingerprint) {
            return Ok(ServerCertVerified::assertion());
        }
        let reason = match &self.os {
            Some(os) => {
                match os.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                ) {
                    Ok(verified) => return Ok(verified),
                    Err(err) => err.to_string(),
                }
            }
            None => "no trusted certificate store is in use".to_owned(),
        };
        let problem = match pinned {
            Some(pinned) => TrustProblem::Changed { pinned },
            None => TrustProblem::Unknown { reason },
        };
        let untrusted = UntrustedCertificate {
            info: CertificateInfo::from_der(endpoint, end_entity.as_ref()),
            problem,
        };
        Err(rustls::Error::InvalidCertificate(CertificateError::Other(
            OtherError(Arc::new(untrusted)),
        )))
    }
}

/// The certificate a failed handshake refused, if that is why it failed.
pub(crate) fn untrusted_in(err: &io::Error) -> Option<UntrustedCertificate> {
    let rustls::Error::InvalidCertificate(CertificateError::Other(other)) =
        err.get_ref()?.downcast_ref::<rustls::Error>()?
    else {
        return None;
    };
    other.0.downcast_ref::<UntrustedCertificate>().cloned()
}

#[derive(Debug)]
struct TrustVerifier {
    trust: Arc<CertificateTrust>,
    endpoint: String,
}

impl ServerCertVerifier for TrustVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.trust.verify(
            &self.endpoint,
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.trust.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.trust.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.trust
            .provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn untrusted(problem: TrustProblem) -> UntrustedCertificate {
        UntrustedCertificate {
            info: CertificateInfo::from_der("Host:21", b"not a certificate"),
            problem,
        }
    }

    #[test]
    fn fingerprints_round_trip_and_reject_garbage() {
        let fp = Fingerprint::of(b"certificate");
        assert_eq!(Fingerprint::parse(&format!("{fp:?}")), Some(fp));
        assert_eq!(fp.colon_hex().len(), 32 * 3 - 1);
        for bad in ["sha256:zz", "md5:00", "", "sha256:", &format!("{fp:?}0")] {
            assert_eq!(Fingerprint::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_file_store_pins_replaces_and_keeps_other_lines() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = FilePinStore::new(FilePinStore::default_path(dir.path()));
        let (a, b) = (Fingerprint::of(b"a"), Fingerprint::of(b"b"));
        assert_eq!(store.pinned("host:21").expect("read"), None);
        store.pin("Host:21", a).expect("pin");
        store.pin("other:990", b).expect("pin");
        assert_eq!(store.pinned("HOST:21").expect("read"), Some(a));
        store.pin("host:21", b).expect("replace");
        assert_eq!(store.pinned("host:21").expect("read"), Some(b));
        let text = std::fs::read_to_string(store.path()).expect("file");
        assert_eq!(text.lines().filter(|l| l.starts_with("host:")).count(), 1);
        assert!(text.starts_with('#'));
        std::fs::write(store.path(), vec![b'#'; MAX_PIN_FILE_BYTES as usize + 1]).expect("write");
        assert!(matches!(store.pinned("h:1"), Err(PinError::TooLarge(_))));
    }

    #[test]
    fn decisions_follow_the_problem() {
        let pins = Arc::new(MemoryPinStore::default());
        let trust = CertificateTrust::pins_only(pins.clone());
        let unknown = untrusted(TrustProblem::Unknown {
            reason: "self-signed".into(),
        });
        let changed = untrusted(TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        });
        let fingerprint = unknown.info.fingerprint;

        assert!(matches!(
            trust.decide(&unknown, TrustDecision::Reject),
            Err(FtpError::CertificateRejected)
        ));
        assert!(matches!(
            trust.decide(&changed, TrustDecision::AcceptOnce),
            Err(FtpError::CertificateRejected)
        ));
        assert!(!trust.accepted_once("host:21", fingerprint));

        trust
            .decide(&unknown, TrustDecision::AcceptOnce)
            .expect("accepted");
        assert!(trust.accepted_once("HOST:21", fingerprint));
        assert_eq!(
            pins.pinned("host:21").expect("read"),
            None,
            "once is not a pin"
        );

        trust
            .decide(&changed, TrustDecision::AcceptAndRemember)
            .expect("pinned");
        assert_eq!(pins.pinned("host:21").expect("read"), Some(fingerprint));
    }

    #[test]
    fn an_untrusted_certificate_survives_the_trip_through_io_errors() {
        let certificate = untrusted(TrustProblem::Unknown { reason: "x".into() });
        let err = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                certificate.clone(),
            )))),
        );
        assert_eq!(untrusted_in(&err), Some(certificate));
        assert_eq!(untrusted_in(&io::Error::other("plain")), None);
    }
}
