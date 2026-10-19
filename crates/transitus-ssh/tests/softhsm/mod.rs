//! A hermetic SoftHSM2 (BSD-2-Clause) fixture for the smart card tests: one PKCS#11 module per
//! test process with its own token store, plus builders for tokens holding RSA and ECDSA keys
//! exposed the way real cards do - as public-key objects, as X.509 certificates only (PIV/CAC
//! style), or both.
//!
//! SoftHSM2 is absent on plain dev machines (this repository's Windows host, for one). Tests
//! then print a loud skip and pass, unless `TRANSITUS_REQUIRE_SOFTHSM` is set - the CI Linux
//! image sets it so a missing module fails instead of silently skipping.
//!
//! `C_Initialize` and `SOFTHSM2_CONF` are per process, so one module is shared by every test
//! in a process (plain `cargo test` runs them as threads). Each test provisions its own token
//! with a unique label; provisioning is serialized because SoftHSM2 always keeps exactly one
//! blank slot for `C_InitToken`.
#![allow(dead_code, unsafe_code)]

use std::sync::{Arc, Mutex, OnceLock};

use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, CertificateType, ObjectClass};
use cryptoki::session::SessionState;
use cryptoki::slot::Slot;
use cryptoki::types::{AuthPin, Ulong};
use russh::keys::PublicKey;
use russh::keys::ssh_key::Mpint;
use russh::keys::ssh_key::public::{EcdsaPublicKey, KeyData, RsaPublicKey};
use transitus_smartcard::pin::{MockPinPrompt, PinRequest};
use transitus_smartcard::pkcs11::{Pkcs11Module, Pkcs11Session, discover_module_path};

pub const SO_PIN: &str = "12345678";

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];

pub struct SoftHsm {
    pub module: Arc<Pkcs11Module>,
    pub module_path: std::path::PathBuf,
    provisioning: Mutex<()>,
    exclusive: tokio::sync::Mutex<()>,
    _dir: tempfile::TempDir,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Rsa,
    P256,
    P384,
    P521,
}

/// How a generated key is exposed on the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exposure {
    /// A `CKO_PUBLIC_KEY` object only.
    PublicKey,
    /// An X.509 certificate only; the public-key object is destroyed.
    Certificate,
    /// Only the private key: the public-key object is destroyed and there is no certificate,
    /// so nothing is listed before login.
    PrivateOnly,
    /// A `CKO_PUBLIC_KEY` object marked private (`CKA_PRIVATE`), visible only after login.
    LoginOnly,
    /// Both, as OpenSC shows most PIV cards.
    Both,
}

#[derive(Clone, Copy, Debug)]
pub struct KeySpec {
    pub kind: KeyKind,
    pub label: &'static str,
    pub id: u8,
    pub exposure: Exposure,
}

impl KeySpec {
    pub const fn new(kind: KeyKind, label: &'static str, id: u8, exposure: Exposure) -> Self {
        Self {
            kind,
            label,
            id,
            exposure,
        }
    }
}

/// A provisioned token: its label, PIN and the SSH public keys of its keys, in spec order.
pub struct Token {
    pub label: String,
    pub pin: &'static str,
    pub slot: Slot,
    pub keys: Vec<PublicKey>,
}

/// The shared fixture, or `None` (after a loud skip note) when SoftHSM2 is not installed.
pub fn softhsm() -> Option<&'static SoftHsm> {
    static FIXTURE: OnceLock<Option<SoftHsm>> = OnceLock::new();
    FIXTURE.get_or_init(SoftHsm::set_up).as_ref()
}

impl SoftHsm {
    fn set_up() -> Option<Self> {
        let required = std::env::var_os("TRANSITUS_REQUIRE_SOFTHSM").is_some();
        let module_path = match discover_module_path(None) {
            Some(path)
                if path
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("softhsm") =>
            {
                path
            }
            _ if required => panic!(
                "TRANSITUS_REQUIRE_SOFTHSM is set but auto-discovery found no SoftHSM2 module; \
                 CI must not skip these tests - check ci/linux/Dockerfile"
            ),
            _ => {
                eprintln!(
                    "SKIPPING SoftHSM2-backed smart card tests: no SoftHSM2 module found by \
                     discovery on this host (set TRANSITUS_REQUIRE_SOFTHSM=1 to make this fatal)"
                );
                return None;
            }
        };
        let dir = tempfile::tempdir().expect("temp dir");
        let tokens = dir.path().join("tokens");
        std::fs::create_dir_all(&tokens).expect("token dir");
        let conf = dir.path().join("softhsm2.conf");
        std::fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                tokens.display()
            ),
        )
        .expect("softhsm2.conf");
        // SAFETY: runs once inside the `OnceLock` initializer, before this process loads
        // SoftHSM2 and before any test reads the environment through it; the tests read no
        // environment variable concurrently with this initializer's `set_var` (the fixture is
        // always obtained first).
        unsafe { std::env::set_var("SOFTHSM2_CONF", &conf) };
        let module = Pkcs11Module::load_shared(&module_path).expect("load SoftHSM2");
        Some(Self {
            module,
            module_path,
            provisioning: Mutex::new(()),
            exclusive: tokio::sync::Mutex::new(()),
            _dir: dir,
        })
    }

    /// Serializes a whole test against the others in this process. SoftHSM2 renumbers slots
    /// whenever a token is added, so a test must not run while another creates tokens (real
    /// readers do not do this; it is a property of provisioning on the fly).
    pub async fn serialize(&'static self) -> tokio::sync::MutexGuard<'static, ()> {
        self.exclusive.lock().await
    }

    /// Creates an initialized token labelled `label` with user PIN `pin` and generates `keys`
    /// on it.
    pub fn provision(&self, label: &str, pin: &'static str, keys: &[KeySpec]) -> Token {
        let _serial = self.provisioning.lock().unwrap_or_else(|e| e.into_inner());
        let blank = self
            .module
            .slots_with_token()
            .expect("slots")
            .into_iter()
            .find(|slot| {
                self.module
                    .token_info(*slot)
                    .is_ok_and(|info| !info.token_initialized())
            })
            .expect("SoftHSM2 keeps one blank slot for C_InitToken");
        let so_pin = AuthPin::new(SO_PIN.into());
        self.module
            .init_token(blank, &so_pin, label)
            .expect("init token");
        let slot = self.find_slot(label);
        self.module
            .init_user_pin(slot, &so_pin, &AuthPin::new(pin.into()))
            .expect("init user pin");

        let session = self.login(slot, label, pin);
        let public_keys = keys
            .iter()
            .map(|spec| generate(session.inner(), *spec))
            .collect();
        session.close();
        Token {
            label: label.to_owned(),
            pin,
            slot,
            keys: public_keys,
        }
    }

    fn find_slot(&self, label: &str) -> Slot {
        self.module
            .slots_with_initialized_token()
            .expect("initialized slots")
            .into_iter()
            .find(|slot| {
                self.module
                    .token_info(*slot)
                    .is_ok_and(|info| info.label() == label)
            })
            .expect("find the token just initialized")
    }

    fn login(&self, slot: Slot, label: &str, pin: &str) -> Pkcs11Session {
        let prompt = MockPinPrompt::returning_pin(pin);
        futures::executor::block_on(
            self.module
                .open_session(slot, &prompt, PinRequest::new(label)),
        )
        .expect("log in to the fixture token")
    }

    /// The login state of the token, observed through a fresh public session.
    pub fn session_state(&self, token: &Token) -> SessionState {
        let probe = self.module.open_public_session(token.slot).expect("probe");
        probe
            .inner()
            .get_session_info()
            .expect("session info")
            .session_state()
    }

    /// `(login state, open session count if the module reports it)` seen through `probe`.
    pub fn observe(&self, token: &Token, probe: &Pkcs11Session) -> (SessionState, Option<u64>) {
        let state = probe
            .inner()
            .get_session_info()
            .expect("session info")
            .session_state();
        let count = self
            .module
            .token_info(token.slot)
            .expect("token info")
            .session_count();
        (state, count)
    }

    /// The token's user PIN retry state. SoftHSM2 reports "count low" after a failed login but
    /// (as built by Debian/Ubuntu) never advances to final-try or locked, so those paths are
    /// covered by unit tests instead.
    pub fn pin_flags(&self, token: &Token) -> PinFlags {
        let info = self.module.token_info(token.slot).expect("token info");
        PinFlags {
            locked: info.user_pin_locked(),
            final_try: info.user_pin_final_try(),
            count_low: info.user_pin_count_low(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PinFlags {
    pub locked: bool,
    pub final_try: bool,
    pub count_low: bool,
}

fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        len @ 0..=0x7F => out.push(len as u8),
        len @ 0x80..=0xFF => out.extend([0x81, len as u8]),
        len => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend_from_slice(contents);
    out
}

pub fn spki(public: &PublicKey) -> Vec<u8> {
    let (algorithm, key_bytes) = match public.key_data() {
        KeyData::Rsa(rsa) => {
            let mut params = der(0x06, OID_RSA);
            params.extend([0x05, 0x00]);
            let mut key = der(0x02, &positive(rsa.n().as_positive_bytes().unwrap()));
            key.extend(der(0x02, &positive(rsa.e().as_positive_bytes().unwrap())));
            (params, der(0x30, &key))
        }
        KeyData::Ecdsa(ecdsa) => {
            let curve = match ecdsa {
                EcdsaPublicKey::NistP256(_) => OID_P256,
                EcdsaPublicKey::NistP384(_) => OID_P384,
                EcdsaPublicKey::NistP521(_) => OID_P521,
            };
            let mut params = der(0x06, OID_EC_PUBLIC_KEY);
            params.extend(der(0x06, curve));
            (params, ecdsa.as_sec1_bytes().to_vec())
        }
        _ => unreachable!("not generated by this fixture"),
    };
    let mut spki = der(0x30, &algorithm);
    let mut bits = vec![0];
    bits.extend(key_bytes);
    spki.extend(der(0x03, &bits));
    der(0x30, &spki)
}

/// Big-endian INTEGER contents for an unsigned value (prefix 0x00 when the high bit is set).
fn positive(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(bytes);
    out
}

/// A syntactically valid unsigned X.509 certificate around `public` (the token never verifies
/// certificate signatures; only the public key inside matters).
pub fn certificate(public: &PublicKey) -> Vec<u8> {
    let empty_name = der(0x30, &[]);
    let sig_alg = der(0x30, &der(0x06, OID_P256));
    let mut tbs = der(0xA0, &der(0x02, &[2]));
    tbs.extend(der(0x02, &[1]));
    tbs.extend(&sig_alg);
    tbs.extend(&empty_name);
    tbs.extend(der(0x30, &[]));
    tbs.extend(&empty_name);
    tbs.extend(spki(public));
    let mut certificate = der(0x30, &tbs);
    certificate.extend(&sig_alg);
    certificate.extend(der(0x03, &[0, 1, 2, 3]));
    der(0x30, &certificate)
}

fn generate(session: &cryptoki::session::Session, spec: KeySpec) -> PublicKey {
    let id = vec![spec.id];
    let label = spec.label.as_bytes().to_vec();
    let mut public_template = vec![
        Attribute::Token(true),
        Attribute::Private(spec.exposure == Exposure::LoginOnly),
        Attribute::Verify(true),
        Attribute::Id(id.clone()),
        Attribute::Label(label.clone()),
    ];
    let private_template = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Sign(true),
        Attribute::Id(id.clone()),
        Attribute::Label(label.clone()),
    ];
    let mechanism = match spec.kind {
        KeyKind::Rsa => {
            public_template.push(Attribute::ModulusBits(Ulong::new(2048)));
            public_template.push(Attribute::PublicExponent(vec![1, 0, 1]));
            Mechanism::RsaPkcsKeyPairGen
        }
        KeyKind::P256 => {
            public_template.push(Attribute::EcParams(der(0x06, OID_P256)));
            Mechanism::EccKeyPairGen
        }
        KeyKind::P384 => {
            public_template.push(Attribute::EcParams(der(0x06, OID_P384)));
            Mechanism::EccKeyPairGen
        }
        KeyKind::P521 => {
            public_template.push(Attribute::EcParams(der(0x06, OID_P521)));
            Mechanism::EccKeyPairGen
        }
    };
    let (public_handle, _private) = session
        .generate_key_pair(&mechanism, &public_template, &private_template)
        .expect("generate key pair");

    let attributes = session
        .get_attributes(
            public_handle,
            &[
                cryptoki::object::AttributeType::Modulus,
                cryptoki::object::AttributeType::PublicExponent,
                cryptoki::object::AttributeType::EcPoint,
            ],
        )
        .expect("public key attributes");
    let (mut modulus, mut exponent, mut point) = (Vec::new(), Vec::new(), Vec::new());
    for attribute in attributes {
        match attribute {
            Attribute::Modulus(bytes) => modulus = bytes,
            Attribute::PublicExponent(bytes) => exponent = bytes,
            Attribute::EcPoint(bytes) => point = bytes,
            _ => {}
        }
    }
    let public = match spec.kind {
        KeyKind::Rsa => PublicKey::from(KeyData::Rsa(
            RsaPublicKey::new(
                Mpint::from_positive_bytes(&exponent),
                Mpint::from_positive_bytes(&modulus),
            )
            .expect("rsa public key"),
        )),
        KeyKind::P256 | KeyKind::P384 | KeyKind::P521 => {
            // CKA_EC_POINT is a DER OCTET STRING around the SEC1 point.
            assert_eq!(point[0], 0x04, "expected an OCTET STRING");
            let inner = &point[point.len() - point_len(spec.kind)..];
            PublicKey::from(KeyData::Ecdsa(
                EcdsaPublicKey::from_sec1_bytes(inner).expect("ec point"),
            ))
        }
    };

    if matches!(spec.exposure, Exposure::Certificate | Exposure::Both) {
        session
            .create_object(&[
                Attribute::Class(ObjectClass::CERTIFICATE),
                Attribute::CertificateType(CertificateType::X_509),
                Attribute::Token(true),
                Attribute::Private(false),
                Attribute::Id(id),
                Attribute::Label(label),
                Attribute::Subject(der(0x30, &[])),
                Attribute::Value(certificate(&public)),
            ])
            .expect("create certificate object");
    }
    if matches!(spec.exposure, Exposure::Certificate | Exposure::PrivateOnly) {
        session
            .destroy_object(public_handle)
            .expect("hide the public key object");
    }
    public
}

fn point_len(kind: KeyKind) -> usize {
    match kind {
        KeyKind::P256 => 65,
        KeyKind::P384 => 97,
        KeyKind::P521 => 133,
        KeyKind::Rsa => 0,
    }
}
