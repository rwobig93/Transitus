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
                    "the global setting Accept legacy host keys does not allow legacy host key algorithms"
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

/// What a profile allows or offers in legacy algorithms (the profile editors tab indicator). It
/// describes the profile, not a connection: whether a connection actually uses legacy
/// algorithms is what [`legacy_in_use`] reports for its negotiated set.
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
    check(AlgorithmKind::Cipher, &negotiated.client_cipher);
    check(AlgorithmKind::Cipher, &negotiated.server_cipher);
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
mod tests;
