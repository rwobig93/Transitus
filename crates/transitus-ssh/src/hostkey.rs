//! Host key verification policy: [`KnownHostsVerifier`] is the production
//! [`HostKeyVerifier`] - known_hosts lookup, trust on first use through a
//! [`HostKeyPrompter`], `@cert-authority` host CAs, `@revoked` keys, changed-key hard fail with
//! an explicit out-of-band override, strict KEX (Terrapin) and legacy algorithm policy.
//!
//! Decision order for a presented key (plain, or the key inside an untrusted certificate):
//! 1. `@revoked` for the key (or the certificate's CA) in any source: reject, no override.
//! 2. A trusted CA for the host signed the certificate: accept if the certificate is valid
//!    ([`cert`](crate::cert)), reject otherwise. No trusted CA: continue with the certified
//!    key as a plain key (OpenSSH behaviour).
//! 3. Legacy key (DSA, RSA < 2048 bits) while policy forbids it: reject.
//! 4. Any plain entry for the host holds this key: accept.
//! 5. Any plain entry for the host holds another key (of any type): the key CHANGED - reject.
//!    No code path accepts it; the UI is notified ([`HostKeyPrompter::host_key_changed`]) and
//!    only [`KnownHostsVerifier::override_changed_key`], which needs the user to re-enter the
//!    new key's fingerprint after verifying it out of band, replaces the stored key (and logs
//!    the override). The caller then reconnects. With the admin policy
//!    ([`KnownHostsVerifier::with_forbid_changed_key_override`]) even that is refused
//!    ([`OverrideError::Forbidden`]) and the stored key stays.
//! 6. Unknown host: refuse TOFU when a source could not be read completely, when a malformed
//!    line names the host, or when policy disables TOFU; otherwise ask the prompter (bounded by
//!    [`KnownHostsVerifier::with_prompt_timeout`], since the connect timeout is paused while a
//!    verifier runs) and persist the key on "accept and store". If storing fails the user's
//!    decision still stands for this connection (logged, and reported as
//!    [`SshWarning::HostKeyNotStored`]); the next connection prompts again.
//!    A host a trusted CA covers that came without a valid certificate from it may be a MITM that
//!    stripped the certificate: the prompt names the CAs ([`HostKeyPromptRequest::covering_cas`])
//!    so the UI asks with a danger prompt, and the admin policy
//!    ([`KnownHostsVerifier::with_require_ca_certificate`]) refuses it instead. OpenSSH prompts as
//!    usual here.
//!
//! A source that cannot be read only blocks TOFU (step 6): a key positively listed in a
//! readable source is still accepted, although a `@revoked` line in the unreadable source
//! would then be missed; such an acceptance is reported as [`SshWarning::KnownHostsUnreadable`].
//!
//! Treating a different key *type* as a change is stricter than OpenSSH, which prompts; it
//! stops an attacker from downgrading a known host to a TOFU prompt by offering another key
//! type. [`KnownHostsVerifier::prepare_algorithms`] keeps it from firing spuriously by putting
//! the host key types already known for the host first, as OpenSSH does.
//!
//! Strict KEX: [`ensure_strict_kex`] always advertises `kex-strict-c-v00@openssh.com`; the
//! connection handler warns ([`SshWarning::StrictKexNotNegotiated`]) when the server does not
//! support it, and [`HostKeyPolicy::strict_kex_required`] refuses such servers.
//!
//! [`SshWarning::StrictKexNotNegotiated`]: crate::events::SshWarning::StrictKexNotNegotiated
//! [`SshWarning::HostKeyNotStored`]: crate::events::SshWarning::HostKeyNotStored
//! [`SshWarning::KnownHostsUnreadable`]: crate::events::SshWarning::KnownHostsUnreadable

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use russh::keys::ssh_key::public::KeyData;
use russh::keys::ssh_key::{Algorithm, EcdsaCurve, Fingerprint, HashAlg};
use russh::keys::{Certificate, PublicKey, PublicKeyOrCertificate};
use transitus_proto::restriction::{RestrictedSetting, Restriction, RestrictionLayer};

use crate::BoxFuture;
use crate::cert::{CertificateCheck, check_host_certificate, unix_now};
use crate::events::{NegotiatedAlgorithms, SshWarning};
use crate::known_hosts::{
    HostName, KnownHostsError, KnownHostsFile, KnownHostsStore, Marker, ReadOnlyKnownHosts,
    ReplaceOutcome, printable,
};
use crate::verifier::{HostKeyContext, HostKeyDecision, HostKeyVerifier, KexVerdict};

/// Default bound on how long a TOFU prompt may wait for the user.
pub const DEFAULT_PROMPT_TIMEOUT: Duration = Duration::from_secs(120);
/// RSA keys below this size count as legacy.
pub const MIN_RSA_BITS: u32 = 2048;
/// Longest reason text carried by a host key [`SshWarning`].
const MAX_WARNING_REASON_CHARS: usize = 600;

// ---------------------------------------------------------------------------------------
// Fingerprints and randomart
// ---------------------------------------------------------------------------------------

/// A SHA-256 host key fingerprint, displayed as OpenSSH does (`SHA256:<unpadded base64>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HostKeyFingerprint(Fingerprint);

impl HostKeyFingerprint {
    pub fn from_key(key: &PublicKey) -> Self {
        Self::from_key_data(key.key_data())
    }

    pub fn from_key_data(key: &KeyData) -> Self {
        Self(key.fingerprint(HashAlg::Sha256))
    }

    /// The fingerprint of what a server presented: the key itself, or the certified key of a
    /// host certificate.
    pub fn from_presented(presented: &PublicKeyOrCertificate) -> Self {
        match presented {
            PublicKeyOrCertificate::PublicKey { key, .. } => Self::from_key_data(key.key_data()),
            PublicKeyOrCertificate::Certificate(certificate) => {
                Self::from_key_data(certificate.public_key())
            }
        }
    }

    /// Whether user-entered `text` names this fingerprint: with or without the `SHA256:`
    /// prefix, trailing `=` padding and surrounding whitespace ignored. Base64 is compared
    /// case-sensitively.
    pub fn matches_text(&self, text: &str) -> bool {
        let text = text.trim();
        let text = text.strip_prefix("SHA256:").unwrap_or(text);
        let text = text.trim_end_matches('=');
        let own = self.to_string();
        let own = own.strip_prefix("SHA256:").unwrap_or(&own);
        !text.is_empty() && text == own
    }

    /// OpenSSH-style randomart ("drunken bishop") for this fingerprint, titled with `key`'s
    /// type and size (`[ED25519 256]`), as `ssh-keygen -lv` prints it.
    pub fn randomart(&self, key: &KeyData) -> String {
        self.0.to_randomart(&randomart_title(key))
    }
}

impl fmt::Display for HostKeyFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Randomart title per OpenSSH `sshkey_fingerprint_randomart`: `[TYPE BITS]`, or `[TYPE]` if
/// that does not fit the 17-column frame.
fn randomart_title(key: &KeyData) -> String {
    let (kind, bits) = match key {
        KeyData::Dsa(dsa) => ("DSA", mpint_bits(dsa.p().as_positive_bytes())),
        KeyData::Ecdsa(ecdsa) => (
            "ECDSA",
            match ecdsa.curve() {
                EcdsaCurve::NistP256 => 256,
                EcdsaCurve::NistP384 => 384,
                EcdsaCurve::NistP521 => 521,
            },
        ),
        KeyData::Ed25519(_) => ("ED25519", 256),
        KeyData::Rsa(rsa) => ("RSA", rsa.key_size()),
        KeyData::SkEcdsaSha2NistP256(_) => ("ECDSA-SK", 256),
        KeyData::SkEd25519(_) => ("ED25519-SK", 256),
        _ => ("UNKNOWN", 0),
    };
    let title = format!("[{kind} {bits}]");
    if title.len() <= 17 {
        title
    } else {
        format!("[{kind}]")
    }
}

fn mpint_bits(bytes: Option<&[u8]>) -> u32 {
    let bytes = bytes.unwrap_or_default();
    let Some((&first, rest)) = bytes.split_first() else {
        return 0;
    };
    let rest_bits = u32::try_from(rest.len()).unwrap_or(u32::MAX / 8) * 8;
    rest_bits + (8 - first.leading_zeros())
}

// ---------------------------------------------------------------------------------------
// Algorithm policy helpers
// ---------------------------------------------------------------------------------------

/// DSA keys and RSA keys under [`MIN_RSA_BITS`].
pub fn is_legacy_key(key: &KeyData) -> bool {
    match key {
        KeyData::Dsa(_) => true,
        KeyData::Rsa(rsa) => rsa.key_size() < MIN_RSA_BITS,
        _ => false,
    }
}

/// Negotiated host key algorithms signing with SHA-1 or DSA (`ssh-rsa`, `ssh-dss` and their
/// certificate forms).
pub fn is_legacy_host_key_algorithm(name: &str) -> bool {
    matches!(
        name,
        "ssh-rsa" | "ssh-dss" | "ssh-rsa-cert-v01@openssh.com" | "ssh-dss-cert-v01@openssh.com"
    )
}

fn is_legacy_algorithm(algorithm: &Algorithm) -> bool {
    matches!(algorithm, Algorithm::Dsa | Algorithm::Rsa { hash: None })
}

/// Adds the client strict-KEX pseudo-algorithm (`kex-strict-c-v00@openssh.com`, the Terrapin
/// CVE-2023-48795 countermeasure) to `preferred.kex` if an algorithm profile left it out. It
/// costs nothing with servers that do not know it (unknown names are ignored), so it is never
/// removed.
pub fn ensure_strict_kex(mut preferred: russh::Preferred) -> russh::Preferred {
    let strict = russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT;
    if !preferred.kex.contains(&strict) {
        preferred.kex.to_mut().push(strict);
    }
    preferred
}

/// Whether `algorithm` signs with a key of the same type as `key` (any RSA hash for RSA).
fn same_key_family(algorithm: &Algorithm, key: &Algorithm) -> bool {
    match (algorithm, key) {
        (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
        (a, k) => a == k,
    }
}

// ---------------------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------------------

/// Effective host key policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostKeyPolicy {
    /// Trust on first use: prompt for unknown hosts. `false` is OpenSSH
    /// `StrictHostKeyChecking=yes` - unknown hosts are refused.
    pub tofu: bool,
    /// Refuse servers that do not support strict KEX instead of only warning.
    pub strict_kex_required: bool,
    /// Accept DSA / short RSA host and CA keys and SHA-1 (`ssh-rsa`) host key signatures.
    pub allow_legacy_hostkey_algos: bool,
    /// Which layer set each field, so a refusal can name it.
    pub sources: HostKeyPolicySources,
}

impl Default for HostKeyPolicy {
    fn default() -> Self {
        Self {
            tofu: true,
            strict_kex_required: false,
            allow_legacy_hostkey_algos: false,
            sources: HostKeyPolicySources::default(),
        }
    }
}

/// Which settings layer a [`HostKeyPolicy`] field comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PolicySource {
    /// No layer sets it.
    #[default]
    Default,
    /// The user's settings.
    User,
    /// The admin policy overlay.
    Admin,
}

impl PolicySource {
    /// The layer a refusal by this value names: a default is the user's global setting left
    /// as it is.
    pub fn layer(self) -> RestrictionLayer {
        match self {
            Self::Default | Self::User => RestrictionLayer::UserSetting,
            Self::Admin => RestrictionLayer::AdminPolicy,
        }
    }
}

/// The [`PolicySource`] of each [`HostKeyPolicy`] field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostKeyPolicySources {
    pub tofu: PolicySource,
    pub strict_kex_required: PolicySource,
    pub allow_legacy_hostkey_algos: PolicySource,
}

/// One settings layer (user settings or the admin policy overlay): `None` leaves the
/// field to the layer below.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostKeyPolicyOverlay {
    pub tofu: Option<bool>,
    pub strict_kex_required: Option<bool>,
    pub allow_legacy_hostkey_algos: Option<bool>,
}

impl HostKeyPolicy {
    /// `self` with every field `overlay` sets replaced and recorded as coming from `source`.
    pub fn with_overlay(mut self, overlay: &HostKeyPolicyOverlay, source: PolicySource) -> Self {
        let set = |value: Option<bool>, field: &mut bool, from: &mut PolicySource| {
            if let Some(value) = value {
                *field = value;
                *from = source;
            }
        };
        let sources = &mut self.sources;
        set(overlay.tofu, &mut self.tofu, &mut sources.tofu);
        set(
            overlay.strict_kex_required,
            &mut self.strict_kex_required,
            &mut sources.strict_kex_required,
        );
        set(
            overlay.allow_legacy_hostkey_algos,
            &mut self.allow_legacy_hostkey_algos,
            &mut sources.allow_legacy_hostkey_algos,
        );
        self
    }

    /// Defaults, then user settings, then the admin policy overlay (which wins; the UI should
    /// show the fields it sets as locked).
    pub fn resolve(user: &HostKeyPolicyOverlay, admin: &HostKeyPolicyOverlay) -> Self {
        Self::default()
            .with_overlay(user, PolicySource::User)
            .with_overlay(admin, PolicySource::Admin)
    }

    /// What refuses a legacy host key while
    /// [`allow_legacy_hostkey_algos`](Self::allow_legacy_hostkey_algos) is off.
    pub fn legacy_restriction(&self) -> Restriction {
        Restriction::new(
            self.sources.allow_legacy_hostkey_algos.layer(),
            RestrictedSetting::LegacyHostKeys,
        )
    }

    /// What refuses an unknown host while [`tofu`](Self::tofu) is off.
    pub fn tofu_restriction(&self) -> Restriction {
        Restriction::new(
            self.sources.tofu.layer(),
            RestrictedSetting::ConfirmNewHosts,
        )
    }

    /// What refuses a server without strict KEX while
    /// [`strict_kex_required`](Self::strict_kex_required) is on.
    pub fn strict_kex_restriction(&self) -> Restriction {
        Restriction::new(
            self.sources.strict_kex_required.layer(),
            RestrictedSetting::StrictKex,
        )
    }
}

// ---------------------------------------------------------------------------------------
// Prompt
// ---------------------------------------------------------------------------------------

/// A first-seen host key awaiting the user's decision. The UI shows host, key type,
/// fingerprint and randomart, and must render them as plain text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeyPromptRequest {
    pub host: String,
    pub port: u16,
    /// SSH key type, e.g. `ssh-ed25519`.
    pub key_type: String,
    pub fingerprint: HostKeyFingerprint,
    /// Multi-line OpenSSH randomart.
    pub randomart: String,
    /// The server presented a certificate from a CA that is not trusted for this host; the
    /// fingerprint is that of the certified key.
    pub presented_as_certificate: bool,
    /// The CAs (`@cert-authority`) trusted for this host. Non-empty means the host should have
    /// presented a certificate from one of them and did not, which an attacker who strips the
    /// certificate would also cause: the UI shows a danger prompt instead of the usual one.
    pub covering_cas: Vec<HostKeyFingerprint>,
}

/// The user's answer to a [`HostKeyPromptRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyPromptResponse {
    /// Trust the key and add it to the Transitus known_hosts store.
    AcceptAndStore,
    /// Trust the key for this connection only.
    AcceptOnce,
    Reject,
    /// No interactive user (headless run): the connection is refused.
    Unavailable,
}

/// UI callback for host key decisions (the session layer wires it to the status bar / dialog).
pub trait HostKeyPrompter: Send + Sync {
    /// Asks whether to trust a first-seen host key. Only ever called for unknown hosts - never
    /// for a changed key. The verifier bounds the wait and holds a lock so only one prompt is
    /// shown at a time.
    fn confirm_new_host_key<'a>(
        &'a self,
        request: &'a HostKeyPromptRequest,
    ) -> BoxFuture<'a, HostKeyPromptResponse>;

    /// Notification that a connection was refused because the host key changed. The UI shows
    /// the warning and may offer [`KnownHostsVerifier::override_changed_key`]; there is no
    /// return value because nothing here can accept the key. Must not block.
    fn host_key_changed(&self, _change: &ChangedHostKey) {}
}

/// Prompter for headless sessions: unknown hosts are refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHostKeyPrompter;

impl HostKeyPrompter for NoHostKeyPrompter {
    fn confirm_new_host_key<'a>(
        &'a self,
        _request: &'a HostKeyPromptRequest,
    ) -> BoxFuture<'a, HostKeyPromptResponse> {
        Box::pin(async { HostKeyPromptResponse::Unavailable })
    }
}

// ---------------------------------------------------------------------------------------
// Changed keys and the override flow
// ---------------------------------------------------------------------------------------

/// Where a trusted key for a host is recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownKeyLocation {
    pub path: PathBuf,
    /// 1-based line number.
    pub line: usize,
    pub key_type: String,
    pub fingerprint: HostKeyFingerprint,
}

impl fmt::Display for KnownKeyLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} ({}:{})",
            self.key_type,
            self.fingerprint,
            self.path.display(),
            self.line
        )
    }
}

/// A refused connection whose host presented a key different from every key known for it.
/// Only [`KnownHostsVerifier`] creates these (no public constructor), so the override flow can
/// only be fed a change the verifier actually observed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangedHostKey {
    name: HostName,
    presented: KeyData,
    presented_fingerprint: HostKeyFingerprint,
    known: Vec<KnownKeyLocation>,
}

impl ChangedHostKey {
    pub fn host(&self) -> &str {
        self.name.host()
    }

    pub fn port(&self) -> u16 {
        self.name.port()
    }

    pub fn presented_key_type(&self) -> String {
        self.presented.algorithm().to_string()
    }

    pub fn presented_fingerprint(&self) -> HostKeyFingerprint {
        self.presented_fingerprint
    }

    pub fn presented_randomart(&self) -> String {
        self.presented_fingerprint.randomart(&self.presented)
    }

    /// The previously trusted keys for the host.
    pub fn known(&self) -> &[KnownKeyLocation] {
        &self.known
    }

    /// Whether a key of the presented type was known (a same-type change is the classic
    /// "REMOTE HOST IDENTIFICATION HAS CHANGED"; otherwise the server offered a type never
    /// seen for this host).
    pub fn same_key_type(&self) -> bool {
        let presented = self.presented_key_type();
        self.known.iter().any(|known| known.key_type == presented)
    }
}

/// Result of a successful [`KnownHostsVerifier::override_changed_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverrideOutcome {
    pub store: ReplaceOutcome,
    /// Old keys still trusted by read-only sources (for example `~/.ssh/known_hosts`), which
    /// Transitus never edits; the user may want to remove them there.
    pub still_trusted_elsewhere: Vec<KnownKeyLocation>,
}

/// Why an override was refused.
#[derive(Debug, thiserror::Error)]
pub enum OverrideError {
    /// The admin policy forbids accepting a changed host key; nothing changed.
    #[error("the administrator does not allow accepting a changed host key; nothing changed")]
    Forbidden,
    #[error("no pending host key change for {0}; reconnect to observe the current key")]
    NotPending(String),
    /// Deliberately does not echo the expected fingerprint, so the error text cannot be
    /// pasted back as the "confirmation".
    #[error("the entered fingerprint does not match the presented key; nothing changed")]
    FingerprintMismatch,
    #[error("the presented key is revoked ({0}) and cannot be trusted")]
    Revoked(String),
    #[error("known_hosts could not be read completely, so the override cannot be checked: {0}")]
    Unreadable(String),
    #[error(transparent)]
    Store(#[from] KnownHostsError),
    #[error("known_hosts task failed: {0}")]
    Task(String),
}

// ---------------------------------------------------------------------------------------
// Verifier
// ---------------------------------------------------------------------------------------

/// The known_hosts content consulted for one decision.
struct Snapshot {
    sources: Vec<(PathBuf, Arc<KnownHostsFile>)>,
    /// Sources that could not be read completely; unknown hosts are then refused rather than
    /// prompted, since a lost entry could turn a changed key into a TOFU prompt.
    problems: Vec<String>,
}

enum Lookup {
    Revoked(KnownKeyLocation),
    Known,
    Changed(Vec<KnownKeyLocation>),
    Unknown,
}

impl Snapshot {
    fn load(store: &KnownHostsStore, read_only: &[Arc<ReadOnlyKnownHosts>]) -> Self {
        let mut snapshot = Snapshot {
            sources: Vec::new(),
            problems: Vec::new(),
        };
        let own = (store.path().to_path_buf(), store.load());
        let foreign = read_only
            .iter()
            .map(|source| (source.path().to_path_buf(), source.load()));
        for (path, loaded) in std::iter::once(own).chain(foreign) {
            match loaded {
                Ok(file) => {
                    if file.is_truncated() {
                        snapshot.problems.push(format!(
                            "`{}` exceeds the known_hosts size limits",
                            path.display()
                        ));
                    }
                    snapshot.sources.push((path, file));
                }
                Err(err) => snapshot.problems.push(err.to_string()),
            }
        }
        snapshot
    }

    fn location(
        path: &std::path::Path,
        entry: &crate::known_hosts::KnownHostEntry,
    ) -> KnownKeyLocation {
        KnownKeyLocation {
            path: path.to_path_buf(),
            line: entry.line,
            key_type: entry.key.algorithm().to_string(),
            fingerprint: HostKeyFingerprint::from_key(&entry.key),
        }
    }

    fn entries<'a>(
        &'a self,
        name: &'a HostName,
        marker: Option<Marker>,
    ) -> impl Iterator<Item = KnownKeyLocationRef<'a>> + 'a {
        self.sources.iter().flat_map(move |(path, file)| {
            file.matching(name)
                .filter(move |entry| entry.marker == marker)
                .map(move |entry| KnownKeyLocationRef { path, entry })
        })
    }

    fn revoked(&self, name: &HostName, key: &KeyData) -> Option<KnownKeyLocation> {
        self.entries(name, Some(Marker::Revoked))
            .find(|found| found.entry.key.key_data() == key)
            .map(|found| found.location())
    }

    fn trusted_cas(&self, name: &HostName) -> Vec<KeyData> {
        self.entries(name, Some(Marker::CertAuthority))
            .map(|found| found.entry.key.key_data().clone())
            .collect()
    }

    /// The fingerprints of the CAs trusted for `name`, each once.
    fn covering_cas(&self, name: &HostName) -> Vec<HostKeyFingerprint> {
        let mut fingerprints = Vec::new();
        for ca in self.trusted_cas(name) {
            let fingerprint = HostKeyFingerprint::from_key_data(&ca);
            if !fingerprints.contains(&fingerprint) {
                fingerprints.push(fingerprint);
            }
        }
        fingerprints
    }

    fn classify(&self, name: &HostName, key: &KeyData) -> Lookup {
        if let Some(location) = self.revoked(name, key) {
            return Lookup::Revoked(location);
        }
        let mut known = Vec::new();
        for found in self.entries(name, None) {
            if found.entry.key.key_data() == key {
                return Lookup::Known;
            }
            known.push(found.location());
        }
        if known.is_empty() {
            Lookup::Unknown
        } else {
            Lookup::Changed(known)
        }
    }

    fn malformed_for(&self, name: &HostName) -> Vec<String> {
        self.sources
            .iter()
            .flat_map(|(path, file)| {
                file.malformed_lines_for(name)
                    .into_iter()
                    .map(move |line| format!("{}:{line}", path.display()))
            })
            .collect()
    }
}

struct KnownKeyLocationRef<'a> {
    path: &'a PathBuf,
    entry: &'a crate::known_hosts::KnownHostEntry,
}

impl KnownKeyLocationRef<'_> {
    fn location(&self) -> KnownKeyLocation {
        Snapshot::location(self.path, self.entry)
    }
}

fn reject(reason: impl Into<String>) -> HostKeyDecision {
    HostKeyDecision::reject(reason)
}

fn warning_reason(text: &str) -> String {
    printable(text, MAX_WARNING_REASON_CHARS)
}

/// The production [`HostKeyVerifier`]; see the module docs for the decision order. One
/// instance can serve every connection (and every jump-host hop) of the app.
pub struct KnownHostsVerifier {
    store: Arc<KnownHostsStore>,
    read_only: RwLock<Vec<Arc<ReadOnlyKnownHosts>>>,
    policy: RwLock<HostKeyPolicy>,
    prompter: Arc<dyn HostKeyPrompter>,
    prompt_timeout: Duration,
    /// One TOFU prompt at a time; a second connection to the same new host re-checks the
    /// store after the first prompt instead of asking again.
    prompt_turn: tokio::sync::Mutex<()>,
    pending: Mutex<HashMap<HostName, ChangedHostKey>>,
    clock: fn() -> u64,
    /// Admin policy: [`Self::override_changed_key`] always refuses.
    forbid_changed_key_override: AtomicBool,
    /// Admin policy: a host a trusted CA covers is refused without a valid certificate instead
    /// of being offered for TOFU.
    require_ca_certificate: AtomicBool,
}

impl KnownHostsVerifier {
    pub fn new(store: Arc<KnownHostsStore>, prompter: Arc<dyn HostKeyPrompter>) -> Self {
        Self {
            store,
            read_only: RwLock::new(Vec::new()),
            policy: RwLock::new(HostKeyPolicy::default()),
            prompter,
            prompt_timeout: DEFAULT_PROMPT_TIMEOUT,
            prompt_turn: tokio::sync::Mutex::new(()),
            pending: Mutex::new(HashMap::new()),
            clock: unix_now,
            forbid_changed_key_override: AtomicBool::new(false),
            require_ca_certificate: AtomicBool::new(false),
        }
    }

    /// Applies the admin policy that forbids accepting a changed host key:
    /// [`Self::override_changed_key`] then refuses with [`OverrideError::Forbidden`] whatever
    /// the caller passes. Unknown hosts (TOFU) are unaffected.
    pub fn with_forbid_changed_key_override(self, forbid: bool) -> Self {
        self.set_forbid_changed_key_override(forbid);
        self
    }

    /// Changes that admin policy for the connections that follow.
    pub fn set_forbid_changed_key_override(&self, forbid: bool) {
        self.forbid_changed_key_override
            .store(forbid, Ordering::Relaxed);
    }

    /// Whether the admin policy forbids the changed-key override, for the UI.
    pub fn forbids_changed_key_override(&self) -> bool {
        self.forbid_changed_key_override.load(Ordering::Relaxed)
    }

    /// Applies the admin policy that refuses a host a trusted CA covers when it comes without
    /// a valid certificate from that CA, instead of asking with the danger prompt.
    pub fn with_require_ca_certificate(self, require: bool) -> Self {
        self.set_require_ca_certificate(require);
        self
    }

    /// Changes that admin policy for the connections that follow.
    pub fn set_require_ca_certificate(&self, require: bool) {
        self.require_ca_certificate
            .store(require, Ordering::Relaxed);
    }

    pub fn requires_ca_certificate(&self) -> bool {
        self.require_ca_certificate.load(Ordering::Relaxed)
    }

    pub fn with_policy(self, policy: HostKeyPolicy) -> Self {
        self.set_policy(policy);
        self
    }

    /// Changes the host key policy for the connections that follow; a connection already past
    /// its host key check keeps the answer it got.
    pub fn set_policy(&self, policy: HostKeyPolicy) {
        *self.policy.write().unwrap_or_else(PoisonError::into_inner) = policy;
    }

    /// Also consult `source` (for example [`ReadOnlyKnownHosts::openssh_user`]) for lookups,
    /// CAs and revocations. It is never written.
    pub fn with_read_only(self, source: Arc<ReadOnlyKnownHosts>) -> Self {
        self.read_only
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(source);
        self
    }

    /// Consults `sources` instead of the read-only sources so far, for the connections that
    /// follow (see [`OpenSshKnownHosts::sources`](crate::known_hosts::OpenSshKnownHosts::sources)).
    /// Nothing changes, and the parsed files stay cached, when the paths are the same; returns
    /// whether they differed.
    pub fn set_read_only(&self, sources: Vec<Arc<ReadOnlyKnownHosts>>) -> bool {
        let mut held = self
            .read_only
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let same = held.len() == sources.len()
            && held
                .iter()
                .zip(&sources)
                .all(|(held, new)| held.path() == new.path());
        if !same {
            *held = sources;
        }
        !same
    }

    fn read_only_sources(&self) -> Vec<Arc<ReadOnlyKnownHosts>> {
        self.read_only
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn with_prompt_timeout(mut self, timeout: Duration) -> Self {
        self.prompt_timeout = timeout;
        self
    }

    /// Clock for certificate validity checks (Unix seconds); tests pin it.
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    pub fn policy(&self) -> HostKeyPolicy {
        *self.policy.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn store(&self) -> &Arc<KnownHostsStore> {
        &self.store
    }

    /// The last refused key change for `host:port`, if the override has not been used yet.
    pub fn pending_change(&self, host: &str, port: u16) -> Option<ChangedHostKey> {
        let name = HostName::new(host, port).ok()?;
        self.pending_lock().get(&name).cloned()
    }

    fn pending_lock(&self) -> std::sync::MutexGuard<'_, HashMap<HostName, ChangedHostKey>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn snapshot(&self) -> Snapshot {
        let store = self.store.clone();
        let read_only = self.read_only_sources();
        match tokio::task::spawn_blocking(move || Snapshot::load(&store, &read_only)).await {
            Ok(snapshot) => snapshot,
            Err(err) => Snapshot {
                sources: Vec::new(),
                problems: vec![format!("known_hosts load task failed: {err}")],
            },
        }
    }

    /// The explicit "I have verified the new key out of band" flow for a refused key change.
    /// `confirmed_fingerprint` must be the presented key's SHA-256 fingerprint as the user
    /// obtained it independently (typed or pasted - a separate confirmation from any dialog
    /// button). On success the Transitus store trusts only the new key for the host, the
    /// override is logged, and the caller reconnects. Fails without changing anything if the
    /// change is not pending, the fingerprint differs, or the key is revoked.
    pub async fn override_changed_key(
        &self,
        change: &ChangedHostKey,
        confirmed_fingerprint: &str,
    ) -> Result<OverrideOutcome, OverrideError> {
        if self.forbids_changed_key_override() {
            return Err(OverrideError::Forbidden);
        }
        if self.pending_lock().get(&change.name) != Some(change) {
            return Err(OverrideError::NotPending(change.name.to_string()));
        }
        if !change
            .presented_fingerprint
            .matches_text(confirmed_fingerprint)
        {
            return Err(OverrideError::FingerprintMismatch);
        }
        let snapshot = self.snapshot().await;
        if let Some(location) = snapshot.revoked(&change.name, &change.presented) {
            return Err(OverrideError::Revoked(location.to_string()));
        }
        if !snapshot.problems.is_empty() {
            return Err(OverrideError::Unreadable(snapshot.problems.join("; ")));
        }
        let store = self.store.clone();
        let (name, key) = (change.name.clone(), change.presented.clone());
        let outcome = tokio::task::spawn_blocking(move || store.replace_host_key(&name, &key))
            .await
            .map_err(|err| OverrideError::Task(err.to_string()))??;
        let store_path = self.store.path();
        let still_trusted_elsewhere: Vec<KnownKeyLocation> = snapshot
            .entries(&change.name, None)
            .filter(|found| {
                found.path != store_path && found.entry.key.key_data() != &change.presented
            })
            .map(|found| found.location())
            .collect();
        let previous: Vec<String> = change.known.iter().map(ToString::to_string).collect();
        tracing::warn!(
            host = %change.name.host(),
            port = change.name.port(),
            new_key_type = %change.presented_key_type(),
            new_fingerprint = %change.presented_fingerprint,
            previous = ?previous,
            removed = outcome.removed,
            "host key override: user confirmed the changed host key out of band; stored key replaced"
        );
        self.pending_lock().remove(&change.name);
        Ok(OverrideOutcome {
            store: outcome,
            still_trusted_elsewhere,
        })
    }

    /// The decision plus the warnings to show for an acceptance under degraded conditions.
    async fn decide(
        &self,
        context: &HostKeyContext,
        key: &PublicKeyOrCertificate,
    ) -> (HostKeyDecision, Vec<SshWarning>) {
        let name = match HostName::new(&context.host, context.port) {
            Ok(name) => name,
            Err(err) => return (reject(err.to_string()), Vec::new()),
        };
        let snapshot = self.snapshot().await;
        let unreadable = (!snapshot.problems.is_empty()).then(|| snapshot.problems.join("; "));
        let mut warnings = Vec::new();
        let decision = match key {
            PublicKeyOrCertificate::Certificate(certificate) => {
                self.decide_certificate(&name, certificate, snapshot, &mut warnings)
                    .await
            }
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                self.decide_plain(&name, key.key_data(), false, snapshot, &mut warnings)
                    .await
            }
        };
        if decision != HostKeyDecision::Accept {
            return (decision, Vec::new());
        }
        if let Some(problems) = unreadable {
            tracing::warn!(host = %name.host(), port = name.port(), %problems, "host key accepted although known_hosts could not be read completely; a revocation listed there would be missed");
            warnings.push(SshWarning::KnownHostsUnreadable(warning_reason(&problems)));
        }
        (decision, warnings)
    }

    async fn decide_certificate(
        &self,
        name: &HostName,
        certificate: &Certificate,
        snapshot: Snapshot,
        warnings: &mut Vec<SshWarning>,
    ) -> HostKeyDecision {
        for (what, key) in [
            ("certified host key", certificate.public_key()),
            ("certificate authority", certificate.signature_key()),
        ] {
            if let Some(location) = snapshot.revoked(name, key) {
                return reject(format!("the {what} of {name} is revoked ({location})"));
            }
        }
        let cas = snapshot.trusted_cas(name);
        match check_host_certificate(
            certificate,
            name,
            cas.iter(),
            (self.clock)(),
            self.policy().allow_legacy_hostkey_algos,
        ) {
            CertificateCheck::Trusted { ca } => {
                tracing::info!(host = %name, %ca, key_id = certificate.key_id(), "host certificate accepted");
                HostKeyDecision::Accept
            }
            CertificateCheck::Invalid { reason } => reject(reason),
            CertificateCheck::NoTrustedAuthority => {
                self.decide_plain(name, certificate.public_key(), true, snapshot, warnings)
                    .await
            }
        }
    }

    async fn decide_plain(
        &self,
        name: &HostName,
        key: &KeyData,
        via_certificate: bool,
        snapshot: Snapshot,
        warnings: &mut Vec<SshWarning>,
    ) -> HostKeyDecision {
        let policy = self.policy();
        if !policy.allow_legacy_hostkey_algos && is_legacy_key(key) {
            let by = policy.legacy_restriction();
            return HostKeyDecision::Reject {
                reason: format!(
                    "{name} presented a legacy {} host key, which {by} does not allow",
                    key.algorithm()
                ),
                by: Some(by),
            };
        }
        match snapshot.classify(name, key) {
            Lookup::Known => HostKeyDecision::Accept,
            Lookup::Revoked(location) => {
                reject(format!("the host key of {name} is revoked ({location})"))
            }
            Lookup::Changed(known) => self.refuse_changed(name, key, known),
            Lookup::Unknown => {
                self.first_seen(name, key, via_certificate, snapshot, warnings)
                    .await
            }
        }
    }

    fn refuse_changed(
        &self,
        name: &HostName,
        key: &KeyData,
        known: Vec<KnownKeyLocation>,
    ) -> HostKeyDecision {
        let change = ChangedHostKey {
            name: name.clone(),
            presented: key.clone(),
            presented_fingerprint: HostKeyFingerprint::from_key_data(key),
            known,
        };
        let known_list: Vec<String> = change.known.iter().map(ToString::to_string).collect();
        let reason = format!(
            "the host key of {name} has CHANGED: it presented {} {}, but known_hosts trusts {}. \
             Someone could be intercepting the connection (man-in-the-middle), or the host key \
             was replaced. Verify the new fingerprint out of band before overriding.",
            change.presented_key_type(),
            change.presented_fingerprint,
            known_list.join(", ")
        );
        tracing::warn!(
            host = %name.host(),
            port = name.port(),
            presented = %change.presented_fingerprint,
            known = ?known_list,
            "host key changed; connection refused"
        );
        self.pending_lock().insert(name.clone(), change.clone());
        self.prompter.host_key_changed(&change);
        reject(reason)
    }

    async fn first_seen(
        &self,
        name: &HostName,
        key: &KeyData,
        via_certificate: bool,
        snapshot: Snapshot,
        warnings: &mut Vec<SshWarning>,
    ) -> HostKeyDecision {
        if let Some(refusal) = self.tofu_refusal(name, &snapshot) {
            return refusal;
        }
        let _turn = self.prompt_turn.lock().await;
        // Another connection may have stored (or changed) the key while we waited.
        let snapshot = self.snapshot().await;
        if let Some(refusal) = self.tofu_refusal(name, &snapshot) {
            return refusal;
        }
        match snapshot.classify(name, key) {
            Lookup::Known => return HostKeyDecision::Accept,
            Lookup::Revoked(location) => {
                return reject(format!("the host key of {name} is revoked ({location})"));
            }
            Lookup::Changed(known) => return self.refuse_changed(name, key, known),
            Lookup::Unknown => {}
        }
        let fingerprint = HostKeyFingerprint::from_key_data(key);
        let request = HostKeyPromptRequest {
            host: name.host().to_owned(),
            port: name.port(),
            key_type: key.algorithm().to_string(),
            fingerprint,
            randomart: fingerprint.randomart(key),
            presented_as_certificate: via_certificate,
            covering_cas: snapshot.covering_cas(name),
        };
        if !request.covering_cas.is_empty() {
            tracing::warn!(host = %name.host(), port = name.port(), %fingerprint, "host covered by a trusted CA presented no valid certificate from it; asking with the danger prompt");
        }
        let answer = tokio::time::timeout(
            self.prompt_timeout,
            self.prompter.confirm_new_host_key(&request),
        )
        .await;
        match answer {
            Err(_) => reject(format!(
                "no answer to the host key confirmation for {name} within {:?}",
                self.prompt_timeout
            )),
            Ok(HostKeyPromptResponse::AcceptAndStore) => {
                let store = self.store.clone();
                let (stored_name, stored_key) = (name.clone(), key.clone());
                let stored = tokio::task::spawn_blocking(move || {
                    store.add_host_key(&stored_name, &stored_key)
                })
                .await;
                let failure = match stored {
                    Ok(Ok(_)) => {
                        tracing::info!(host = %name.host(), port = name.port(), %fingerprint, "new host key trusted and stored");
                        None
                    }
                    Ok(Err(err)) => {
                        tracing::error!(host = %name.host(), port = name.port(), error = %err, "could not store the accepted host key");
                        Some(err.to_string())
                    }
                    Err(err) => {
                        tracing::error!(host = %name.host(), port = name.port(), error = %err, "host key store task failed");
                        Some(format!("known_hosts task failed: {err}"))
                    }
                };
                // The user trusted the key, so this connection proceeds; the next one prompts
                // again.
                if let Some(reason) = failure {
                    warnings.push(SshWarning::HostKeyNotStored(warning_reason(&reason)));
                }
                HostKeyDecision::Accept
            }
            Ok(HostKeyPromptResponse::AcceptOnce) => {
                tracing::info!(host = %name.host(), port = name.port(), %fingerprint, "new host key trusted for this connection only");
                HostKeyDecision::Accept
            }
            Ok(HostKeyPromptResponse::Reject) => reject(format!(
                "the host key of {name} ({fingerprint}) was not accepted"
            )),
            Ok(HostKeyPromptResponse::Unavailable) => reject(format!(
                "{name} is not a known host and no interactive user is available to confirm its key ({fingerprint})"
            )),
        }
    }

    /// Why an unknown host must not be offered for TOFU, if it must not.
    fn tofu_refusal(&self, name: &HostName, snapshot: &Snapshot) -> Option<HostKeyDecision> {
        if !snapshot.problems.is_empty() {
            return Some(reject(format!(
                "cannot verify {name}: known_hosts could not be read completely ({})",
                snapshot.problems.join("; ")
            )));
        }
        let malformed = snapshot.malformed_for(name);
        if !malformed.is_empty() {
            return Some(reject(format!(
                "cannot verify {name}: its known_hosts entry is malformed ({}); fix or remove it",
                malformed.join(", ")
            )));
        }
        let policy = self.policy();
        if !policy.tofu {
            let by = policy.tofu_restriction();
            return Some(HostKeyDecision::Reject {
                reason: format!("{name} is not a known host, and {by} does not allow new hosts"),
                by: Some(by),
            });
        }
        if self.requires_ca_certificate() {
            let cas = snapshot.covering_cas(name);
            if !cas.is_empty() {
                let cas: Vec<String> = cas.iter().map(ToString::to_string).collect();
                return Some(reject(format!(
                    "{name} is covered by the trusted host CA {} but presented no valid \
                     certificate from it, and the administrator policy requires one",
                    cas.join(", ")
                )));
            }
        }
        None
    }
}

impl HostKeyVerifier for KnownHostsVerifier {
    fn verify<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, HostKeyDecision> {
        Box::pin(async move { self.decide(context, key).await.0 })
    }

    fn verify_noted<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, (HostKeyDecision, Vec<SshWarning>)> {
        Box::pin(self.decide(context, key))
    }

    /// Puts host key types already known for the host first (so a server with several keys
    /// presents the one we know) and, when a host CA is trusted for the host and the profile
    /// does not list certificate algorithms, advertises certificate variants of the allowed
    /// host key algorithms.
    fn prepare_algorithms<'a>(
        &'a self,
        context: &'a HostKeyContext,
        mut preferred: russh::Preferred,
    ) -> BoxFuture<'a, russh::Preferred> {
        Box::pin(async move {
            let Ok(name) = HostName::new(&context.host, context.port) else {
                return preferred;
            };
            let snapshot = self.snapshot().await;
            let known: Vec<Algorithm> = snapshot
                .entries(&name, None)
                .map(|found| found.entry.key.algorithm())
                .collect();
            if !known.is_empty() {
                let (mut first, rest): (Vec<Algorithm>, Vec<Algorithm>) = preferred
                    .key
                    .iter()
                    .cloned()
                    .partition(|a| known.iter().any(|k| same_key_family(a, k)));
                first.extend(rest);
                preferred.key = first.into();
            }
            if !snapshot.trusted_cas(&name).is_empty() && preferred.host_key_certificates.is_empty()
            {
                let allow_legacy = self.policy().allow_legacy_hostkey_algos;
                preferred.host_key_certificates = preferred
                    .key
                    .iter()
                    .filter(|a| allow_legacy || !is_legacy_algorithm(a))
                    .cloned()
                    .collect::<Vec<_>>()
                    .into();
            }
            preferred
        })
    }

    fn review_kex(
        &self,
        context: &HostKeyContext,
        negotiated: &NegotiatedAlgorithms,
    ) -> KexVerdict {
        let policy = self.policy();
        if policy.strict_kex_required && !negotiated.strict_kex {
            let by = policy.strict_kex_restriction();
            return KexVerdict::Refuse {
                reason: format!(
                    "{}:{} does not support strict key exchange (kex-strict-s-v00@openssh.com) and \
                     {by} requires it (Terrapin, CVE-2023-48795)",
                    context.host, context.port
                ),
                by: Some(by),
            };
        }
        if !policy.allow_legacy_hostkey_algos && is_legacy_host_key_algorithm(&negotiated.host_key)
        {
            let by = policy.legacy_restriction();
            return KexVerdict::Refuse {
                reason: format!(
                    "{}:{} only offers the legacy host key algorithm {}, which {by} does not allow",
                    context.host, context.port, negotiated.host_key
                ),
                by: Some(by),
            };
        }
        KexVerdict::Proceed
    }
}

#[cfg(test)]
mod tests;
