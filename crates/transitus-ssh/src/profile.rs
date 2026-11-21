//! SSH algorithm profiles: ordered preference lists mapped onto russh's [`Preferred`], the
//! built-in "Modern" and "Legacy network gear" profiles, per-session selection under admin
//! policy, and the legacy-algorithm report behind the persistent warning indicator.
//!
//! [`AlgorithmProfile`] is the typed, validated form. The persisted form is
//! `transitus_core::model::SshConfigProfile` (names as strings); [`AlgorithmProfile::from_core`]
//! is the save-time gate (unknown names are rejected with per-name diagnostics before anything
//! is persisted) and [`AlgorithmProfile::to_preferred`] re-validates at connect time.
//!
//! There is never an automatic downgrade: a connection that fails under a strict profile stays
//! failed. Legacy algorithms appear only in profiles with `allow_legacy` set, and only after
//! every modern option of their list.
//!
//! Wiring for a session:
//! ```text
//! let library = ProfileLibrary::new();               // + save() for stored profiles
//! let profile = library.select(session.algorithm_profile, &policy)?;
//! profile.apply_to(&mut connect_config, &host_key_policy)?; // fills SshConnectConfig::algorithms
//! let indicator = profile.legacy_report();            // the profile editors and the session layer standing warning
//! ```

use std::borrow::Cow;

use russh::Preferred;
use transitus_core::model::{
    InlineAlgorithms, SshConfigProfile as StoredProfile, SshConfigProfileId,
};
use transitus_core::profiles::ProfileValidator;
use transitus_core::settings::SshAlgorithmPolicy;
use transitus_proto::restriction::{RestrictedSetting, Restriction, RestrictionLayer};
use uuid::Uuid;

use crate::algorithms::{
    AlgorithmCatalog, AlgorithmKind, CipherAlgo, CompressionAlgo, HostKeyAlgo, IssueKind,
    KEX_EXTENSIONS, KexAlgo, MacAlgo, ProfileError, ProfileIssue, SshAlgorithm, resolve_names,
};
use crate::client::SshConnectConfig;
use crate::events::NegotiatedAlgorithms;
use crate::hostkey::HostKeyPolicy;

/// Stable id of the built-in "Modern" profile, so sessions can reference it like a saved one.
pub const MODERN_PROFILE_ID: SshConfigProfileId =
    SshConfigProfileId(Uuid::from_u128(0x7f2d_a8c1_5b3e_4c6a_9d10_0000_0000_0001));
/// Stable id of the built-in "Legacy network gear" profile.
pub const LEGACY_NETWORK_GEAR_PROFILE_ID: SshConfigProfileId =
    SshConfigProfileId(Uuid::from_u128(0x7f2d_a8c1_5b3e_4c6a_9d10_0000_0000_0002));
/// Id given to the profile built from a session's inline override; never a saved profile.
pub const INLINE_PROFILE_ID: SshConfigProfileId =
    SshConfigProfileId(Uuid::from_u128(0x7f2d_a8c1_5b3e_4c6a_9d10_0000_0000_0003));

/// Ordered algorithm preferences for one SSH connection. Order is the negotiation preference
/// (first entry wins when the server supports it); every list must be non-empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmProfile {
    pub id: SshConfigProfileId,
    pub name: String,
    pub kex: Vec<KexAlgo>,
    /// Host key algorithms. Certificate variants ([`HostKeyAlgo::is_certificate`]) are routed
    /// to russh's certificate list, which russh always advertises ahead of plain keys.
    pub host_key: Vec<HostKeyAlgo>,
    pub cipher: Vec<CipherAlgo>,
    pub mac: Vec<MacAlgo>,
    pub compression: Vec<CompressionAlgo>,
    /// Explicit opt-in for legacy algorithms; without it a profile listing one is invalid.
    pub allow_legacy: bool,
}

impl AlgorithmProfile {
    pub const MODERN_NAME: &'static str = "Modern";
    pub const LEGACY_NETWORK_GEAR_NAME: &'static str = "Legacy network gear";
    pub const INLINE_NAME: &'static str = "Session override";

    /// The default profile: post-quantum hybrid and modern KEX first, AEAD ciphers, ETM MACs,
    /// no compression, no legacy algorithms.
    ///
    /// The OpenSSH host certificate algorithms come first, as in OpenSSH's default
    /// `HostKeyAlgorithms`, so a server with a certified host key presents it.
    /// `KnownHostsVerifier` accepts it from a trusted `@cert-authority` line and otherwise
    /// continues with the certified key as a plain key.
    pub fn modern() -> Self {
        use CipherAlgo::*;
        use HostKeyAlgo::*;
        use KexAlgo::*;
        use MacAlgo::*;
        Self {
            id: MODERN_PROFILE_ID,
            name: Self::MODERN_NAME.to_owned(),
            kex: vec![
                Mlkem768x25519Sha256,
                Curve25519Sha256,
                Curve25519Libssh,
                EcdhNistp256,
                EcdhNistp384,
                EcdhNistp521,
                DhGexSha256,
                DhG16Sha512,
                DhG18Sha512,
                DhG14Sha256,
            ],
            host_key: vec![
                Ed25519Cert,
                EcdsaNistp256Cert,
                EcdsaNistp384Cert,
                EcdsaNistp521Cert,
                RsaSha512Cert,
                RsaSha256Cert,
                Ed25519,
                EcdsaNistp256,
                EcdsaNistp384,
                EcdsaNistp521,
                RsaSha512,
                RsaSha256,
            ],
            cipher: vec![
                Chacha20Poly1305,
                Aes256Gcm,
                Aes128Gcm,
                Aes256Ctr,
                Aes192Ctr,
                Aes128Ctr,
            ],
            mac: vec![HmacSha512Etm, HmacSha256Etm, HmacSha512, HmacSha256],
            compression: vec![CompressionAlgo::Uncompressed],
            allow_legacy: false,
        }
    }

    /// [`modern`](Self::modern) plus the legacy algorithms old network gear still requires,
    /// appended after every modern option (never first, never alone). `allow_legacy` is set,
    /// so every session using it shows the standing warning.
    pub fn legacy_network_gear() -> Self {
        let mut profile = Self::modern();
        profile.id = LEGACY_NETWORK_GEAR_PROFILE_ID;
        profile.name = Self::LEGACY_NETWORK_GEAR_NAME.to_owned();
        profile
            .kex
            .extend([KexAlgo::DhGexSha1, KexAlgo::DhG14Sha1, KexAlgo::DhG1Sha1]);
        profile.host_key.push(HostKeyAlgo::SshRsa);
        profile.cipher.extend([
            CipherAlgo::Aes256Cbc,
            CipherAlgo::Aes192Cbc,
            CipherAlgo::Aes128Cbc,
            CipherAlgo::TripleDesCbc,
        ]);
        profile
            .mac
            .extend([MacAlgo::HmacSha1Etm, MacAlgo::HmacSha1]);
        profile.allow_legacy = true;
        profile
    }

    /// Both built-ins, in display order.
    pub fn builtins() -> [Self; 2] {
        [Self::modern(), Self::legacy_network_gear()]
    }

    pub fn is_builtin(id: SshConfigProfileId) -> bool {
        id == MODERN_PROFILE_ID || id == LEGACY_NETWORK_GEAR_PROFILE_ID
    }

    /// Checks the profile: no empty list, no duplicate name, and no legacy algorithm unless
    /// `allow_legacy` is set. Reports every problem, not just the first.
    pub fn validate(&self) -> Result<(), ProfileError> {
        let mut issues = Vec::new();
        self.collect_issues(&mut issues);
        self.issues_to_result(issues)
    }

    fn collect_issues(&self, issues: &mut Vec<ProfileIssue>) {
        fn check<A: SshAlgorithm>(list: &[A], allow_legacy: bool, issues: &mut Vec<ProfileIssue>) {
            let names: Vec<String> = list.iter().map(|a| a.name().to_owned()).collect();
            let _: Vec<A> = resolve_names(&names, allow_legacy, issues);
        }
        check(&self.kex, self.allow_legacy, issues);
        check(&self.host_key, self.allow_legacy, issues);
        check(&self.cipher, self.allow_legacy, issues);
        check(&self.mac, self.allow_legacy, issues);
        check(&self.compression, self.allow_legacy, issues);
    }

    fn issues_to_result(&self, issues: Vec<ProfileIssue>) -> Result<(), ProfileError> {
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ProfileError {
                profile: self.name.clone(),
                issues,
            })
        }
    }

    /// Builds russh's algorithm preferences, validating first (connect-time check). The KEX
    /// list gets russh's `ext-info` and strict-KEX markers appended; they are not user
    /// choices (see [`KEX_EXTENSIONS`]).
    pub fn to_preferred(&self) -> Result<Preferred, ProfileError> {
        self.validate()?;
        let kex = self
            .kex
            .iter()
            .map(|a| a.to_russh())
            .chain(KEX_EXTENSIONS)
            .collect::<Vec<_>>();
        let (certificates, keys): (Vec<HostKeyAlgo>, Vec<HostKeyAlgo>) = self
            .host_key
            .iter()
            .copied()
            .partition(|a| a.is_certificate());
        Ok(Preferred {
            kex: Cow::Owned(kex),
            key: Cow::Owned(keys.into_iter().map(HostKeyAlgo::to_russh).collect()),
            host_key_certificates: Cow::Owned(
                certificates
                    .into_iter()
                    .map(HostKeyAlgo::to_russh)
                    .collect(),
            ),
            cipher: Cow::Owned(self.cipher.iter().map(|a| a.to_russh()).collect()),
            mac: Cow::Owned(self.mac.iter().map(|a| a.to_russh()).collect()),
            compression: Cow::Owned(self.compression.iter().map(|a| a.to_russh()).collect()),
        })
    }

    /// [`to_preferred`](Self::to_preferred) for a connection under `policy`: unless the policy
    /// allows legacy host key algorithms they are left out of the offer, so the server picks a
    /// modern host key instead of the connection being refused after negotiation. A profile
    /// whose host key list holds nothing else fails here, naming itself.
    pub fn to_preferred_for(&self, policy: &HostKeyPolicy) -> Result<Preferred, ProfileError> {
        self.validate()?;
        let Some(withheld) = self.withheld_under(policy) else {
            return self.to_preferred();
        };
        let host_key: Vec<HostKeyAlgo> = self
            .host_key
            .iter()
            .copied()
            .filter(|a| !a.is_legacy())
            .collect();
        if host_key.is_empty() {
            let reason = match withheld.by.layer {
                RestrictionLayer::AdminPolicy => {
                    "the administrator policy does not allow legacy host key algorithms"
                }
                _ => {
                    "the global setting Legacy host keys does not allow legacy host key algorithms"
                }
            };
            return Err(ProfileError {
                profile: self.name.clone(),
                issues: self
                    .host_key
                    .iter()
                    .map(|a| ProfileIssue {
                        kind: AlgorithmKind::HostKey,
                        name: a.name().to_owned(),
                        problem: IssueKind::Unsupported { reason },
                    })
                    .collect(),
            });
        }
        Self {
            host_key,
            ..self.clone()
        }
        .to_preferred()
    }

    /// The algorithms this profile lists that a connection under `policy` leaves out of its
    /// offer (legacy host keys while the policy does not allow them), with what keeps them out.
    pub fn withheld_under(&self, policy: &HostKeyPolicy) -> Option<WithheldAlgorithms> {
        if policy.allow_legacy_hostkey_algos {
            return None;
        }
        let names: Vec<String> = self
            .host_key
            .iter()
            .filter(|a| a.is_legacy())
            .map(|a| a.name().to_owned())
            .collect();
        (!names.is_empty()).then(|| WithheldAlgorithms {
            kind: AlgorithmKind::HostKey,
            names,
            profile: self.name.clone(),
            by: policy.legacy_restriction(),
        })
    }

    /// Sets `config.algorithms` from this profile (validated) for a connection under `policy`,
    /// see [`to_preferred_for`](Self::to_preferred_for), and `config.withheld` to what the
    /// policy left out.
    pub fn apply_to(
        &self,
        config: &mut SshConnectConfig,
        policy: &HostKeyPolicy,
    ) -> Result<(), ProfileError> {
        config.algorithms = self.to_preferred_for(policy)?;
        config.withheld = self.withheld_under(policy).into_iter().collect();
        Ok(())
    }

    /// Save-time gate for a persisted profile: resolves every name against the catalog and
    /// returns per-name diagnostics for anything unknown, unavailable, duplicated, empty or
    /// legacy-without-opt-in. Persist the stored profile only when this returns `Ok`.
    ///
    /// The stored compression list is validated like the other lists: `none` is a valid entry,
    /// and an old on/off flag was already turned into its canonical list on load.
    pub fn from_core(stored: &StoredProfile) -> Result<Self, ProfileError> {
        let mut issues = Vec::new();
        let allow = stored.allow_legacy;
        let kex = resolve_names(&stored.kex, allow, &mut issues);
        let host_key = resolve_names(&stored.host_key_algorithms, allow, &mut issues);
        let cipher = resolve_names(&stored.ciphers, allow, &mut issues);
        let mac = resolve_names(&stored.macs, allow, &mut issues);
        let compression = resolve_names(&stored.compression, allow, &mut issues);
        if issues.is_empty() {
            Ok(Self {
                id: stored.id,
                name: stored.name.clone(),
                kex,
                host_key,
                cipher,
                mac,
                compression,
                allow_legacy: allow,
            })
        } else {
            Err(ProfileError {
                profile: stored.name.clone(),
                issues,
            })
        }
    }

    /// The persisted form, every list in preference order.
    pub fn to_core(&self) -> StoredProfile {
        fn names<A: SshAlgorithm>(list: &[A]) -> Vec<String> {
            list.iter().map(|a| a.name().to_owned()).collect()
        }
        StoredProfile {
            id: self.id,
            name: self.name.clone(),
            kex: names(&self.kex),
            host_key_algorithms: names(&self.host_key),
            ciphers: names(&self.cipher),
            macs: names(&self.mac),
            compression: names(&self.compression),
            allow_legacy: self.allow_legacy,
            schema_version: StoredProfile::SCHEMA_VERSION,
        }
    }

    /// Legacy algorithms this profile offers and whether the standing warning applies.
    pub fn legacy_report(&self) -> LegacyReport {
        fn collect<A: SshAlgorithm>(list: &[A], out: &mut Vec<LegacyUse>) {
            out.extend(list.iter().filter_map(|a| {
                a.legacy_reason().map(|reason| LegacyUse {
                    kind: A::KIND,
                    name: a.name(),
                    reason,
                })
            }));
        }
        let mut offered = Vec::new();
        collect(&self.kex, &mut offered);
        collect(&self.host_key, &mut offered);
        collect(&self.cipher, &mut offered);
        collect(&self.mac, &mut offered);
        LegacyReport {
            profile: self.name.clone(),
            allow_legacy: self.allow_legacy,
            offered,
        }
    }
}

/// Algorithms of one kind a profile lists that a connection leaves out of its offer, and the
/// setting that keeps them out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithheldAlgorithms {
    pub kind: AlgorithmKind,
    /// Wire names, in the profile's order.
    pub names: Vec<String>,
    /// The name of the profile that lists them.
    pub profile: String,
    pub by: Restriction,
}

impl WithheldAlgorithms {
    /// The part of these the server offers in `theirs`, when there is one.
    pub fn offered_in(&self, theirs: &[String]) -> Option<Self> {
        let names: Vec<String> = self
            .names
            .iter()
            .filter(|name| theirs.contains(name))
            .cloned()
            .collect();
        (!names.is_empty()).then(|| Self {
            names,
            ..self.clone()
        })
    }
}

/// One legacy algorithm, with the reason the UI shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyUse {
    pub kind: AlgorithmKind,
    pub name: &'static str,
    pub reason: &'static str,
}

/// What a session's standing legacy warning shows (the profile editors tab indicator, the session layer status bar). The
/// indicator is derived from the active profile, not from an event, so it stays visible for
/// the life of the session regardless of tab focus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyReport {
    pub profile: String,
    pub allow_legacy: bool,
    /// Legacy algorithms the profile offers to the server.
    pub offered: Vec<LegacyUse>,
}

impl LegacyReport {
    /// Whether the session must show the standing warning.
    pub fn needs_warning(&self) -> bool {
        self.allow_legacy || !self.offered.is_empty()
    }

    /// One-line text for a tooltip or status bar.
    pub fn summary(&self) -> String {
        if !self.needs_warning() {
            return String::new();
        }
        let mut text = format!(
            "Profile \"{}\" allows legacy SSH algorithms: ",
            self.profile
        );
        if self.offered.is_empty() {
            text.push_str("none currently listed");
        }
        for (i, used) in self.offered.iter().enumerate() {
            if i > 0 {
                text.push_str(", ");
            }
            text.push_str(used.name);
        }
        text
    }
}

/// Legacy algorithms in what a connection actually negotiated (host key, KEX, cipher, MACs).
/// Non-empty means the live session is running on a legacy algorithm, which is a stronger
/// signal than [`LegacyReport::offered`].
pub fn legacy_in_use(negotiated: &NegotiatedAlgorithms) -> Vec<LegacyUse> {
    let mut out: Vec<LegacyUse> = Vec::new();
    let mut check = |kind: AlgorithmKind, name: &str| {
        if let Some(info) = AlgorithmCatalog::find(kind, name)
            && let Some(reason) = info.legacy
            && !out.iter().any(|u| u.kind == kind && u.name == info.name)
        {
            out.push(LegacyUse {
                kind,
                name: info.name,
                reason,
            });
        }
    };
    check(AlgorithmKind::Kex, &negotiated.kex);
    check(AlgorithmKind::HostKey, &negotiated.host_key);
    check(AlgorithmKind::Cipher, &negotiated.cipher);
    check(AlgorithmKind::Mac, &negotiated.client_mac);
    check(AlgorithmKind::Mac, &negotiated.server_mac);
    out
}

/// Admin policy for algorithm profiles. It always wins over user selection and never falls
/// back to another profile: a denied session fails with the reason.
///
/// Built from the effective settings with `AlgorithmPolicy::from(&settings.ssh_algorithm_policy)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlgorithmPolicy {
    /// Forbid every profile with `allow_legacy` set.
    pub forbid_legacy: bool,
    /// When `Some`, only these profiles may be used.
    pub allowed_profiles: Option<Vec<SshConfigProfileId>>,
}

impl AlgorithmPolicy {
    /// Checks `profile` against the policy: a saved profile through
    /// [`ProfileLibrary::select`], and a session's inline override (its id is
    /// [`INLINE_PROFILE_ID`], which an allowed list does not normally name) the same way.
    pub fn check(&self, profile: &AlgorithmProfile) -> Result<(), SelectError> {
        if self.forbid_legacy && profile.allow_legacy {
            return Err(SelectError::LegacyForbidden {
                profile: profile.name.clone(),
            });
        }
        if let Some(allowed) = &self.allowed_profiles
            && !allowed.contains(&profile.id)
        {
            return Err(SelectError::NotAllowed {
                profile: profile.name.clone(),
            });
        }
        Ok(())
    }
}

impl From<&SshAlgorithmPolicy> for AlgorithmPolicy {
    fn from(policy: &SshAlgorithmPolicy) -> Self {
        Self {
            forbid_legacy: policy.forbid_legacy,
            allowed_profiles: policy.allowed_profiles.clone(),
        }
    }
}

/// Why a profile could not be selected for a session.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectError {
    #[error("SSH algorithm profile {0:?} does not exist")]
    UnknownProfile(SshConfigProfileId),
    #[error("admin policy forbids legacy SSH algorithms; profile `{profile}` allows them")]
    LegacyForbidden { profile: String },
    #[error("admin policy does not allow SSH algorithm profile `{profile}`")]
    NotAllowed { profile: String },
}

impl SelectError {
    /// The setting that refused the profile, when a policy value did.
    pub fn restriction(&self) -> Option<Restriction> {
        match self {
            Self::UnknownProfile(_) => None,
            Self::LegacyForbidden { .. } | Self::NotAllowed { .. } => {
                Some(Restriction::admin(RestrictedSetting::AlgorithmProfiles))
            }
        }
    }
}

/// Why a profile could not be saved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SaveError {
    #[error(transparent)]
    Invalid(#[from] ProfileError),
    #[error("built-in profile `{0}` cannot be modified; save a copy instead")]
    BuiltinReadOnly(String),
}

/// The built-in profiles plus the user's saved ones, validated.
#[derive(Clone, Debug)]
pub struct ProfileLibrary {
    profiles: Vec<AlgorithmProfile>,
}

impl Default for ProfileLibrary {
    fn default() -> Self {
        Self::new()
    }
}

impl ProfileLibrary {
    /// A library holding only the built-ins.
    pub fn new() -> Self {
        Self {
            profiles: AlgorithmProfile::builtins().into(),
        }
    }

    /// Builds a library from persisted profiles. Invalid ones are left out and returned so the
    /// UI can show them; they are not silently repaired.
    pub fn load<'a>(
        stored: impl IntoIterator<Item = &'a StoredProfile>,
    ) -> (Self, Vec<(SshConfigProfileId, SaveError)>) {
        let mut library = Self::new();
        let mut rejected = Vec::new();
        for profile in stored {
            if let Err(err) = library.save(profile) {
                rejected.push((profile.id, err));
            }
        }
        (library, rejected)
    }

    /// Validates and stores (or replaces, by id) a profile. Call this before persisting: an
    /// `Err` means the profile must not be written.
    pub fn save(&mut self, stored: &StoredProfile) -> Result<&AlgorithmProfile, SaveError> {
        if AlgorithmProfile::is_builtin(stored.id) {
            return Err(SaveError::BuiltinReadOnly(stored.name.clone()));
        }
        let profile = AlgorithmProfile::from_core(stored)?;
        let index = match self.profiles.iter().position(|p| p.id == profile.id) {
            Some(i) => {
                self.profiles[i] = profile;
                i
            }
            None => {
                self.profiles.push(profile);
                self.profiles.len() - 1
            }
        };
        Ok(&self.profiles[index])
    }

    /// Removes a saved profile; built-ins cannot be removed. Sessions still referencing the
    /// id fail with [`SelectError::UnknownProfile`] rather than falling back.
    pub fn remove(&mut self, id: SshConfigProfileId) -> bool {
        if AlgorithmProfile::is_builtin(id) {
            return false;
        }
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        self.profiles.len() != before
    }

    pub fn get(&self, id: SshConfigProfileId) -> Option<&AlgorithmProfile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    /// Built-ins first, then saved profiles in insertion order.
    pub fn profiles(&self) -> &[AlgorithmProfile] {
        &self.profiles
    }

    /// Picks the profile for a session: the session's own reference if set, else "Modern". The
    /// result is checked against `policy`; there is no fallback on any failure. Dropping the
    /// session override reverts to Modern on the next call.
    pub fn select(
        &self,
        session_override: Option<SshConfigProfileId>,
        policy: &AlgorithmPolicy,
    ) -> Result<&AlgorithmProfile, SelectError> {
        let id = session_override.unwrap_or(MODERN_PROFILE_ID);
        let profile = self.get(id).ok_or(SelectError::UnknownProfile(id))?;
        policy.check(profile)?;
        Ok(profile)
    }
}

impl TryFrom<&InlineAlgorithms> for AlgorithmProfile {
    type Error = ProfileError;

    /// A session's inline override, validated like a saved profile ([`Self::from_core`]) and
    /// given the stable [`INLINE_PROFILE_ID`].
    fn try_from(inline: &InlineAlgorithms) -> Result<Self, ProfileError> {
        Self::from_core(&StoredProfile {
            id: INLINE_PROFILE_ID,
            name: AlgorithmProfile::INLINE_NAME.to_owned(),
            kex: inline.kex.clone(),
            host_key_algorithms: inline.host_key_algorithms.clone(),
            ciphers: inline.ciphers.clone(),
            macs: inline.macs.clone(),
            compression: inline.compression.names(),
            allow_legacy: inline.allow_legacy,
            schema_version: StoredProfile::SCHEMA_VERSION,
        })
    }
}

/// The save-time gate of [`AlgorithmProfile::from_core`] as the core store's validator, with
/// each issue worded as its `Display` does. The automation API uses it; the editor words the
/// same issues from its own strings.
pub struct AlgorithmValidator;

impl ProfileValidator<StoredProfile> for AlgorithmValidator {
    fn validate(&self, profile: &StoredProfile) -> Result<(), Vec<String>> {
        AlgorithmProfile::from_core(profile)
            .map(drop)
            .map_err(|error| error.issues.iter().map(ToString::to_string).collect())
    }
}

#[cfg(test)]
mod tests {
    use russh::kex;
    use transitus_core::model::InlineCompression;
    use transitus_core::profiles::ProfileKind;

    use super::*;
    use crate::algorithms::IssueKind;
    use crate::hostkey::HostKeyPolicyOverlay;

    fn inline_of(profile: &AlgorithmProfile) -> InlineAlgorithms {
        let stored = profile.to_core();
        InlineAlgorithms {
            compression: InlineCompression::of_names(&stored.compression),
            kex: stored.kex,
            host_key_algorithms: stored.host_key_algorithms,
            ciphers: stored.ciphers,
            macs: stored.macs,
            allow_legacy: stored.allow_legacy,
        }
    }

    #[test]
    fn an_inline_override_becomes_a_validated_profile() {
        let modern = AlgorithmProfile::modern();
        let mut inline = inline_of(&modern);
        inline.compression = InlineCompression::Both;
        let profile = AlgorithmProfile::try_from(&inline).expect("valid");
        assert_eq!(profile.id, INLINE_PROFILE_ID);
        assert!(!AlgorithmProfile::is_builtin(profile.id));
        assert_eq!(profile.kex, modern.kex);
        assert_eq!(profile.cipher, modern.cipher);
        assert_eq!(profile.compression[0], CompressionAlgo::ZlibOpenssh);
    }

    #[test]
    fn each_inline_compression_state_offers_its_russh_list() {
        let modern = AlgorithmProfile::modern();
        let offered = |state: InlineCompression| {
            let mut inline = inline_of(&modern);
            inline.compression = state;
            AlgorithmProfile::try_from(&inline)
                .expect("valid")
                .compression
        };
        assert_eq!(
            offered(InlineCompression::None),
            [CompressionAlgo::Uncompressed]
        );
        assert_eq!(
            offered(InlineCompression::Zlib),
            [CompressionAlgo::Zlib, CompressionAlgo::Uncompressed]
        );
        assert_eq!(
            offered(InlineCompression::Both),
            [
                CompressionAlgo::ZlibOpenssh,
                CompressionAlgo::Zlib,
                CompressionAlgo::Uncompressed
            ]
        );
    }

    #[test]
    fn an_inline_override_is_rejected_like_a_saved_profile() {
        let mut inline = inline_of(&AlgorithmProfile::modern());
        inline.ciphers.push("rot13".into());
        let err = AlgorithmProfile::try_from(&inline).expect_err("unknown cipher");
        assert!(err.issues.iter().any(|i| i.name == "rot13"));

        let mut legacy = inline_of(&AlgorithmProfile::modern());
        legacy.kex.push("diffie-hellman-group1-sha1".into());
        assert!(AlgorithmProfile::try_from(&legacy).is_err());
        legacy.allow_legacy = true;
        assert!(AlgorithmProfile::try_from(&legacy).is_ok());

        assert!(AlgorithmProfile::try_from(&InlineAlgorithms::default()).is_err());
    }

    #[test]
    fn the_admin_policy_applies_to_an_inline_override_like_to_a_profile() {
        let modern = AlgorithmProfile::try_from(&inline_of(&AlgorithmProfile::modern())).unwrap();
        let legacy =
            AlgorithmProfile::try_from(&inline_of(&AlgorithmProfile::legacy_network_gear()))
                .unwrap();
        let forbid = AlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: None,
        };
        assert_eq!(forbid.check(&modern), Ok(()));
        assert!(matches!(
            forbid.check(&legacy),
            Err(SelectError::LegacyForbidden { profile }) if profile == AlgorithmProfile::INLINE_NAME
        ));

        let listed = AlgorithmPolicy {
            forbid_legacy: false,
            allowed_profiles: Some(vec![MODERN_PROFILE_ID, LEGACY_NETWORK_GEAR_PROFILE_ID]),
        };
        assert!(
            matches!(listed.check(&modern), Err(SelectError::NotAllowed { .. })),
            "the same algorithms as an allowed profile are still not that profile"
        );
        assert_eq!(listed.check(&AlgorithmProfile::modern()), Ok(()));
    }

    fn stored(name: &str) -> StoredProfile {
        AlgorithmProfile {
            name: name.to_owned(),
            id: SshConfigProfileId::random(),
            ..AlgorithmProfile::modern()
        }
        .to_core()
    }

    #[test]
    fn built_in_profiles_validate_and_have_stable_ids() {
        for profile in AlgorithmProfile::builtins() {
            assert_eq!(profile.validate(), Ok(()), "{}", profile.name);
            assert!(AlgorithmProfile::is_builtin(profile.id));
        }
        assert_ne!(MODERN_PROFILE_ID, LEGACY_NETWORK_GEAR_PROFILE_ID);
    }

    #[test]
    fn a_new_profile_has_the_lists_of_the_modern_algorithm_profile() {
        let modern = AlgorithmProfile::modern().to_core();
        let blank = StoredProfile::blank("Test".to_owned());

        assert_eq!(blank.kex, modern.kex);
        assert_eq!(blank.host_key_algorithms, modern.host_key_algorithms);
        assert_eq!(blank.ciphers, modern.ciphers);
        assert_eq!(blank.macs, modern.macs);
        assert_eq!(blank.compression, modern.compression);
        assert_eq!(blank.allow_legacy, modern.allow_legacy);
    }

    #[test]
    fn modern_has_no_legacy_and_leads_with_the_post_quantum_hybrid() {
        let modern = AlgorithmProfile::modern();
        assert!(!modern.allow_legacy);
        assert_eq!(modern.kex[0], KexAlgo::Mlkem768x25519Sha256);
        assert_eq!(modern.cipher[0], CipherAlgo::Chacha20Poly1305);
        assert!(!modern.legacy_report().needs_warning());
        assert_eq!(modern.legacy_report().summary(), "");
        assert!(modern.legacy_report().offered.is_empty());
    }

    #[test]
    fn modern_offers_every_certificate_form_before_the_plain_keys_but_not_the_sha1_one() {
        let modern = AlgorithmProfile::modern();
        let (certs, plain): (Vec<&HostKeyAlgo>, Vec<&HostKeyAlgo>) =
            modern.host_key.iter().partition(|a| a.is_certificate());
        assert_eq!(certs.len(), plain.len());
        assert!(
            modern.host_key[..certs.len()]
                .iter()
                .all(|a| a.is_certificate())
        );
        assert!(!modern.host_key.contains(&HostKeyAlgo::SshRsaCert));
        let legacy = AlgorithmProfile::legacy_network_gear();
        assert_eq!(&legacy.host_key[..modern.host_key.len()], modern.host_key);
    }

    #[test]
    fn legacy_profile_appends_legacy_after_every_modern_option() {
        let modern = AlgorithmProfile::modern();
        let legacy = AlgorithmProfile::legacy_network_gear();
        assert!(legacy.allow_legacy);

        fn tail_is_legacy<A: SshAlgorithm>(modern: &[A], legacy: &[A]) {
            assert_eq!(&legacy[..modern.len()], modern, "modern prefix preserved");
            assert!(legacy.len() > modern.len(), "{}: no legacy added", A::KIND);
            assert!(legacy[..modern.len()].iter().all(|a| !a.is_legacy()));
            assert!(legacy[modern.len()..].iter().all(|a| a.is_legacy()));
        }
        tail_is_legacy(&modern.kex, &legacy.kex);
        tail_is_legacy(&modern.host_key, &legacy.host_key);
        tail_is_legacy(&modern.cipher, &legacy.cipher);
        tail_is_legacy(&modern.mac, &legacy.mac);
        assert_eq!(modern.compression, legacy.compression);
        assert!(legacy.kex.contains(&KexAlgo::DhG1Sha1));
        assert!(legacy.host_key.contains(&HostKeyAlgo::SshRsa));
        assert!(legacy.cipher.contains(&CipherAlgo::Aes128Cbc));
        assert!(legacy.mac.contains(&MacAlgo::HmacSha1));
    }

    #[test]
    fn only_the_legacy_profile_offers_3des_cbc_and_last() {
        let legacy = AlgorithmProfile::legacy_network_gear();
        let aes_cbc = legacy
            .cipher
            .iter()
            .rposition(|c| *c == CipherAlgo::Aes128Cbc)
            .expect("aes128-cbc");
        assert_eq!(legacy.cipher.last(), Some(&CipherAlgo::TripleDesCbc));
        assert_eq!(
            legacy.cipher.len(),
            aes_cbc + 2,
            "3des-cbc follows the AES CBC ciphers"
        );
        assert!(
            !AlgorithmProfile::modern()
                .cipher
                .contains(&CipherAlgo::TripleDesCbc)
        );

        let mut forbidden = AlgorithmProfile::modern();
        forbidden.cipher.push(CipherAlgo::TripleDesCbc);
        assert!(forbidden.validate().is_err(), "needs allow_legacy");
        forbidden.allow_legacy = true;
        forbidden.validate().expect("allowed with allow_legacy");
        assert!(
            legacy
                .legacy_report()
                .offered
                .iter()
                .any(|u| u.name == "3des-cbc")
        );
    }

    #[test]
    fn legacy_profile_reports_every_legacy_algorithm_it_offers() {
        let report = AlgorithmProfile::legacy_network_gear().legacy_report();
        assert!(report.needs_warning());
        let names: Vec<_> = report.offered.iter().map(|u| u.name).collect();
        assert!(names.contains(&"diffie-hellman-group1-sha1"));
        assert!(names.contains(&"ssh-rsa"));
        assert!(names.contains(&"aes128-cbc"));
        assert!(names.contains(&"hmac-sha1"));
        assert!(report.summary().contains("Legacy network gear"));
        assert!(report.summary().contains("ssh-rsa"));
    }

    #[test]
    fn allow_legacy_alone_triggers_the_warning() {
        let mut profile = AlgorithmProfile::modern();
        profile.allow_legacy = true;
        let report = profile.legacy_report();
        assert!(report.offered.is_empty());
        assert!(report.needs_warning());
    }

    #[test]
    fn to_preferred_preserves_order_and_appends_kex_extensions() {
        let preferred = AlgorithmProfile::modern().to_preferred().expect("valid");
        let kex_names: Vec<&str> = preferred.kex.iter().map(|k| k.as_ref()).collect();
        assert_eq!(
            &kex_names[..3],
            [
                "mlkem768x25519-sha256",
                "curve25519-sha256",
                "curve25519-sha256@libssh.org"
            ]
        );
        let tail: Vec<&str> = kex_names[kex_names.len() - 4..].to_vec();
        assert_eq!(
            tail,
            [
                "ext-info-c",
                "ext-info-s",
                "kex-strict-c-v00@openssh.com",
                "kex-strict-s-v00@openssh.com"
            ]
        );
        let certs: Vec<String> = preferred
            .host_key_certificates
            .iter()
            .map(|a| a.to_certificate_type())
            .collect();
        assert_eq!(
            certs,
            [
                "ssh-ed25519-cert-v01@openssh.com",
                "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                "ecdsa-sha2-nistp521-cert-v01@openssh.com",
                "rsa-sha2-512-cert-v01@openssh.com",
                "rsa-sha2-256-cert-v01@openssh.com"
            ]
        );
        let keys: Vec<String> = preferred.key.iter().map(ToString::to_string).collect();
        assert_eq!(
            keys,
            [
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "rsa-sha2-512",
                "rsa-sha2-256"
            ]
        );
        assert_eq!(
            preferred.cipher[0].as_ref(),
            "chacha20-poly1305@openssh.com"
        );
        assert_eq!(preferred.mac[0].as_ref(), "hmac-sha2-512-etm@openssh.com");
        assert_eq!(preferred.compression.len(), 1);
    }

    #[test]
    fn to_preferred_orders_a_custom_list_exactly_as_given() {
        let mut profile = AlgorithmProfile::modern();
        profile.kex = vec![KexAlgo::DhG14Sha256, KexAlgo::Curve25519Sha256];
        profile.cipher = vec![CipherAlgo::Aes128Ctr, CipherAlgo::Chacha20Poly1305];
        let preferred = profile.to_preferred().expect("valid");
        assert_eq!(preferred.kex[0], kex::DH_G14_SHA256);
        assert_eq!(preferred.kex[1], kex::CURVE25519);
        assert_eq!(preferred.cipher[0].as_ref(), "aes128-ctr");
        assert_eq!(
            preferred.cipher[1].as_ref(),
            "chacha20-poly1305@openssh.com"
        );
    }

    #[test]
    fn certificate_algorithms_are_routed_to_the_certificate_list() {
        let mut profile = AlgorithmProfile::modern();
        profile.host_key = vec![
            HostKeyAlgo::Ed25519Cert,
            HostKeyAlgo::Ed25519,
            HostKeyAlgo::RsaSha512Cert,
            HostKeyAlgo::RsaSha512,
        ];
        let preferred = profile.to_preferred().expect("valid");
        let certs: Vec<String> = preferred
            .host_key_certificates
            .iter()
            .map(|a| a.to_certificate_type())
            .collect();
        assert_eq!(
            certs,
            [
                "ssh-ed25519-cert-v01@openssh.com",
                "rsa-sha2-512-cert-v01@openssh.com"
            ]
        );
        let keys: Vec<String> = preferred.key.iter().map(ToString::to_string).collect();
        assert_eq!(keys, ["ssh-ed25519", "rsa-sha2-512"]);
    }

    #[test]
    fn legacy_profile_builds_preferences_that_include_the_legacy_names() {
        let preferred = AlgorithmProfile::legacy_network_gear()
            .to_preferred()
            .expect("valid");
        assert!(preferred.kex.contains(&kex::DH_G1_SHA1));
        assert!(preferred.key.iter().any(|k| k.to_string() == "ssh-rsa"));
        assert!(preferred.cipher.iter().any(|c| c.as_ref() == "aes128-cbc"));
        assert!(preferred.mac.iter().any(|m| m.as_ref() == "hmac-sha1"));
        assert_ne!(preferred.kex[0], kex::DH_G1_SHA1, "legacy is never first");
    }

    #[test]
    fn a_legacy_algorithm_without_allow_legacy_is_rejected_at_connect_time() {
        let mut profile = AlgorithmProfile::modern();
        profile.kex.push(KexAlgo::DhG1Sha1);
        let err = profile.to_preferred().expect_err("legacy not allowed");
        assert_eq!(err.issues.len(), 1);
        assert!(matches!(
            err.issues[0].problem,
            IssueKind::LegacyNotAllowed { .. }
        ));
    }

    #[test]
    fn empty_and_duplicate_lists_fail_validation() {
        let mut profile = AlgorithmProfile::modern();
        profile.mac.clear();
        profile.cipher.push(CipherAlgo::Chacha20Poly1305);
        let err = profile.validate().expect_err("invalid");
        assert!(
            err.issues
                .iter()
                .any(|i| i.kind == AlgorithmKind::Mac && i.problem == IssueKind::Empty)
        );
        assert!(
            err.issues
                .iter()
                .any(|i| i.kind == AlgorithmKind::Cipher && i.problem == IssueKind::Duplicate)
        );
    }

    #[test]
    fn apply_to_fills_the_connect_config() {
        let mut config = SshConnectConfig::new("h", 22, "u");
        let policy = HostKeyPolicy::default();
        AlgorithmProfile::legacy_network_gear()
            .apply_to(&mut config, &policy)
            .expect("valid");
        assert!(config.algorithms.kex.contains(&kex::DH_G1_SHA1));
        let mut bad = AlgorithmProfile::modern();
        bad.kex.clear();
        assert!(bad.apply_to(&mut config, &policy).is_err());
    }

    fn host_key_names(preferred: &Preferred) -> Vec<String> {
        preferred
            .key
            .iter()
            .map(ToString::to_string)
            .chain(
                preferred
                    .host_key_certificates
                    .iter()
                    .map(|a| format!("cert:{a}")),
            )
            .collect()
    }

    fn legacy_host_keys(allow: bool) -> HostKeyPolicy {
        HostKeyPolicy {
            allow_legacy_hostkey_algos: allow,
            ..HostKeyPolicy::default()
        }
    }

    #[test]
    fn legacy_host_key_algorithms_are_left_out_of_the_offer_unless_the_policy_allows_them() {
        let mut profile = AlgorithmProfile::legacy_network_gear();
        profile.host_key.push(HostKeyAlgo::SshRsaCert);

        let allowed = profile
            .to_preferred_for(&legacy_host_keys(true))
            .expect("valid");
        assert_eq!(
            host_key_names(&allowed),
            [
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ssh-rsa",
                "cert:ssh-ed25519",
                "cert:ecdsa-sha2-nistp256",
                "cert:ecdsa-sha2-nistp384",
                "cert:ecdsa-sha2-nistp521",
                "cert:rsa-sha2-512",
                "cert:rsa-sha2-256",
                "cert:ssh-rsa",
            ],
            "unchanged when the policy allows legacy host keys"
        );

        let forbidden = profile
            .to_preferred_for(&legacy_host_keys(false))
            .expect("valid");
        assert_eq!(
            host_key_names(&forbidden),
            [
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "cert:ssh-ed25519",
                "cert:ecdsa-sha2-nistp256",
                "cert:ecdsa-sha2-nistp384",
                "cert:ecdsa-sha2-nistp521",
                "cert:rsa-sha2-512",
                "cert:rsa-sha2-256",
            ]
        );
        assert_eq!(forbidden.kex, allowed.kex, "only host keys are filtered");
        assert_eq!(forbidden.cipher, allowed.cipher);
    }

    #[test]
    fn a_profile_with_only_legacy_host_keys_fails_early_naming_itself() {
        let mut profile = AlgorithmProfile::legacy_network_gear();
        profile.name = "Old switch".into();
        profile.host_key = vec![HostKeyAlgo::SshRsa];

        assert!(profile.to_preferred_for(&legacy_host_keys(true)).is_ok());
        let err = profile
            .to_preferred_for(&legacy_host_keys(false))
            .expect_err("nothing left to offer");
        let text = err.to_string();
        assert!(
            text.contains("`Old switch`") && text.contains("`ssh-rsa`"),
            "{text}"
        );
        assert!(
            text.contains("the global setting Legacy host keys"),
            "{text}"
        );

        let admin = HostKeyPolicy::resolve(
            &HostKeyPolicyOverlay::default(),
            &HostKeyPolicyOverlay {
                allow_legacy_hostkey_algos: Some(false),
                ..HostKeyPolicyOverlay::default()
            },
        );
        let text = profile
            .to_preferred_for(&admin)
            .expect_err("nothing left to offer")
            .to_string();
        assert!(text.contains("the administrator policy"), "{text}");
    }

    #[test]
    fn the_legacy_host_keys_left_out_are_recorded_with_the_setting_that_left_them_out() {
        let profile = AlgorithmProfile::legacy_network_gear();
        let mut config = SshConnectConfig::new("h", 22, "u");
        profile
            .apply_to(&mut config, &legacy_host_keys(true))
            .expect("valid");
        assert!(config.withheld.is_empty(), "nothing is left out");

        profile
            .apply_to(&mut config, &legacy_host_keys(false))
            .expect("valid");
        assert_eq!(
            config.withheld,
            [WithheldAlgorithms {
                kind: AlgorithmKind::HostKey,
                names: vec!["ssh-rsa".to_owned()],
                profile: AlgorithmProfile::LEGACY_NETWORK_GEAR_NAME.to_owned(),
                by: Restriction::user(RestrictedSetting::LegacyHostKeys),
            }]
        );
        let withheld = &config.withheld[0];
        assert_eq!(
            withheld.offered_in(&["ssh-rsa".to_owned(), "x".to_owned()]),
            Some(withheld.clone())
        );
        assert_eq!(withheld.offered_in(&["ssh-ed25519".to_owned()]), None);

        assert!(
            AlgorithmProfile::modern()
                .withheld_under(&legacy_host_keys(false))
                .is_none(),
            "a profile without legacy host keys loses nothing"
        );
    }

    #[test]
    fn an_admin_refusal_of_a_profile_names_the_administrator_policy() {
        let policy = AlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: None,
        };
        let err = policy
            .check(&AlgorithmProfile::legacy_network_gear())
            .expect_err("legacy forbidden");
        assert_eq!(
            err.restriction(),
            Some(Restriction::admin(RestrictedSetting::AlgorithmProfiles))
        );
        assert_eq!(
            SelectError::UnknownProfile(MODERN_PROFILE_ID).restriction(),
            None
        );
    }

    #[test]
    fn the_settings_policy_maps_field_for_field_onto_the_selection_policy() {
        assert_eq!(
            AlgorithmPolicy::from(&SshAlgorithmPolicy::default()),
            AlgorithmPolicy::default()
        );
        let settings = SshAlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: Some(vec![MODERN_PROFILE_ID]),
        };
        assert_eq!(
            AlgorithmPolicy::from(&settings),
            AlgorithmPolicy {
                forbid_legacy: true,
                allowed_profiles: Some(vec![MODERN_PROFILE_ID]),
            }
        );
    }

    #[test]
    fn from_core_rejects_unknown_names_with_diagnostics() {
        let mut profile = stored("custom");
        profile.kex.insert(0, "curve9999-sha256".into());
        profile.ciphers.push("rot13".into());
        profile.macs.push("hmac-md5".into());
        profile.host_key_algorithms.push("ssh-dss".into());
        let err = AlgorithmProfile::from_core(&profile).expect_err("unknown names");
        assert_eq!(err.profile, "custom");
        let by_name = |name: &str| err.issues.iter().find(|i| i.name == name).expect(name);
        assert_eq!(by_name("curve9999-sha256").problem, IssueKind::Unknown);
        assert_eq!(by_name("rot13").problem, IssueKind::Unknown);
        assert!(matches!(
            by_name("hmac-md5").problem,
            IssueKind::Unsupported { .. }
        ));
        assert!(matches!(
            by_name("ssh-dss").problem,
            IssueKind::Unsupported { .. }
        ));
        let text = err.to_string();
        assert!(
            text.contains("`curve9999-sha256`") && text.contains("`rot13`"),
            "{text}"
        );
    }

    #[test]
    fn from_core_requires_allow_legacy_for_legacy_names() {
        let mut profile = stored("custom");
        profile.kex.push("diffie-hellman-group1-sha1".into());
        let err = AlgorithmProfile::from_core(&profile).expect_err("legacy without opt-in");
        assert!(matches!(
            err.issues[0].problem,
            IssueKind::LegacyNotAllowed { .. }
        ));
        profile.allow_legacy = true;
        assert!(AlgorithmProfile::from_core(&profile).is_ok());
    }

    #[test]
    fn the_validator_lists_every_issue_and_accepts_a_good_profile() {
        let mut profile = stored("custom");
        assert_eq!(AlgorithmValidator.validate(&profile), Ok(()));
        profile.kex.insert(0, "curve9999-sha256".into());
        profile.ciphers.push("rot13".into());

        let problems = AlgorithmValidator
            .validate(&profile)
            .expect_err("unknown names");

        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("`curve9999-sha256`"), "{problems:?}");
        assert!(problems[1].contains("`rot13`"), "{problems:?}");
    }

    #[test]
    fn built_ins_round_trip_through_the_stored_model() {
        for profile in AlgorithmProfile::builtins() {
            let stored = profile.to_core();
            assert_eq!(AlgorithmProfile::from_core(&stored).as_ref(), Ok(&profile));
        }
    }

    #[test]
    fn stored_compression_list_keeps_names_and_order() {
        let mut profile = stored("z");
        profile.compression = vec!["zlib".into(), "none".into(), "zlib@openssh.com".into()];
        let typed = AlgorithmProfile::from_core(&profile).expect("valid");
        assert_eq!(
            typed.compression,
            [
                CompressionAlgo::Zlib,
                CompressionAlgo::Uncompressed,
                CompressionAlgo::ZlibOpenssh
            ]
        );
        assert_eq!(typed.to_core().compression, profile.compression);
        let preferred = typed.to_preferred().expect("valid");
        let wire: Vec<&str> = preferred.compression.iter().map(AsRef::as_ref).collect();
        assert_eq!(wire, ["zlib", "none", "zlib@openssh.com"]);
    }

    #[test]
    fn stored_compression_is_validated_like_the_other_lists() {
        let mut profile = stored("z");
        let problem = |names: &[&str], profile: &mut StoredProfile| {
            profile.compression = names.iter().map(|n| (*n).to_owned()).collect();
            let err = AlgorithmProfile::from_core(profile).expect_err("invalid");
            assert!(
                err.issues
                    .iter()
                    .all(|i| i.kind == crate::algorithms::AlgorithmKind::Compression)
            );
            err.issues[0].problem.clone()
        };
        assert_eq!(problem(&["lz4"], &mut profile), IssueKind::Unknown);
        assert_eq!(
            problem(&["zlib", "zlib"], &mut profile),
            IssueKind::Duplicate
        );
        assert_eq!(problem(&[], &mut profile), IssueKind::Empty);
        assert_eq!(problem(&[""], &mut profile), IssueKind::Unknown);
    }

    #[test]
    fn a_profile_file_with_the_old_compression_flag_converts_both_ways() {
        let current = toml::to_string(&stored("old")).expect("serialize");
        let list = "compression = [\"none\"]";
        assert!(current.contains(list), "{current}");
        for (flag, first) in [
            ("true", CompressionAlgo::ZlibOpenssh),
            ("false", CompressionAlgo::Uncompressed),
        ] {
            let old = current.replace(list, &format!("compression = {flag}"));
            let loaded: StoredProfile = toml::from_str(&old).expect("old file loads");
            let typed = AlgorithmProfile::from_core(&loaded).expect("valid");
            assert_eq!(typed.compression[0], first);
            assert_eq!(typed.to_core().compression_enabled(), flag == "true");
        }
    }

    #[test]
    fn library_rejects_invalid_profiles_before_they_are_stored() {
        let mut library = ProfileLibrary::new();
        let mut bad = stored("bad");
        bad.ciphers = vec!["nope".into()];
        assert!(matches!(library.save(&bad), Err(SaveError::Invalid(_))));
        assert!(library.get(bad.id).is_none());
        assert_eq!(library.profiles().len(), 2);
    }

    #[test]
    fn library_save_replaces_by_id_and_protects_built_ins() {
        let mut library = ProfileLibrary::new();
        let mut custom = stored("mine");
        library.save(&custom).expect("valid");
        custom.name = "renamed".into();
        library.save(&custom).expect("valid");
        assert_eq!(library.profiles().len(), 3);
        assert_eq!(
            library.get(custom.id).map(|p| p.name.as_str()),
            Some("renamed")
        );

        let mut builtin = AlgorithmProfile::modern().to_core();
        builtin.name = "hacked".into();
        assert!(matches!(
            library.save(&builtin),
            Err(SaveError::BuiltinReadOnly(_))
        ));
        assert!(!library.remove(MODERN_PROFILE_ID));
        assert!(library.remove(custom.id));
        assert!(!library.remove(custom.id));
    }

    #[test]
    fn library_load_reports_invalid_stored_profiles() {
        let good = stored("good");
        let mut bad = stored("bad");
        bad.kex = vec!["nope".into()];
        let (library, rejected) = ProfileLibrary::load([&good, &bad]);
        assert!(library.get(good.id).is_some());
        assert!(library.get(bad.id).is_none());
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].0, bad.id);
    }

    #[test]
    fn selection_prefers_the_session_override_then_modern() {
        let mut library = ProfileLibrary::new();
        let custom = stored("custom");
        library.save(&custom).expect("valid");
        let policy = AlgorithmPolicy::default();

        let picked = |session| library.select(session, &policy).map(|p| p.id);
        assert_eq!(picked(None), Ok(MODERN_PROFILE_ID));
        assert_eq!(picked(Some(custom.id)), Ok(custom.id));
        // Removing the override reverts to Modern on the next connect.
        assert_eq!(picked(None), Ok(MODERN_PROFILE_ID));
    }

    #[test]
    fn selecting_an_unknown_profile_fails_instead_of_falling_back() {
        let library = ProfileLibrary::new();
        let missing = SshConfigProfileId::random();
        assert_eq!(
            library
                .select(Some(missing), &AlgorithmPolicy::default())
                .map(|p| p.id),
            Err(SelectError::UnknownProfile(missing))
        );
    }

    #[test]
    fn policy_forbidding_legacy_overrides_the_user_selection() {
        let library = ProfileLibrary::new();
        let policy = AlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: None,
        };
        assert_eq!(
            library
                .select(Some(LEGACY_NETWORK_GEAR_PROFILE_ID), &policy)
                .map(|p| p.id),
            Err(SelectError::LegacyForbidden {
                profile: "Legacy network gear".into()
            })
        );
        assert!(library.select(Some(MODERN_PROFILE_ID), &policy).is_ok());
    }

    #[test]
    fn policy_can_pin_the_allowed_profile_set() {
        let library = ProfileLibrary::new();
        let policy = AlgorithmPolicy {
            forbid_legacy: false,
            allowed_profiles: Some(vec![MODERN_PROFILE_ID]),
        };
        assert!(library.select(None, &policy).is_ok());
        assert_eq!(
            library
                .select(Some(LEGACY_NETWORK_GEAR_PROFILE_ID), &policy)
                .map(|p| p.id),
            Err(SelectError::NotAllowed {
                profile: "Legacy network gear".into()
            })
        );
    }

    fn negotiated(kex: &str, host_key: &str, cipher: &str, mac: &str) -> NegotiatedAlgorithms {
        NegotiatedAlgorithms {
            kex: kex.into(),
            host_key: host_key.into(),
            cipher: cipher.into(),
            client_mac: mac.into(),
            server_mac: mac.into(),
            strict_kex: true,
            host_key_fingerprint: None,
        }
    }

    #[test]
    fn legacy_in_use_flags_negotiated_legacy_algorithms_once() {
        let used = legacy_in_use(&negotiated(
            "diffie-hellman-group1-sha1",
            "ssh-ed25519",
            "aes128-cbc",
            "hmac-sha1",
        ));
        let names: Vec<_> = used.iter().map(|u| u.name).collect();
        assert_eq!(
            names,
            ["diffie-hellman-group1-sha1", "aes128-cbc", "hmac-sha1"]
        );

        let modern = legacy_in_use(&negotiated(
            "mlkem768x25519-sha256",
            "ssh-ed25519",
            "chacha20-poly1305@openssh.com",
            "none",
        ));
        assert!(modern.is_empty());
    }
}
