//! Where an update becomes trusted: the minisign check of the release manifest against the
//! embedded release keys, and the independent SHA-256 and size check of each downloaded asset
//! against that verified manifest.
//!
//! Both committed public keys are embedded at build time: `packaging/keys/transitus.pub`
//! (primary) and `packaging/keys/transitus-next.pub` (rotation). A manifest is accepted when its
//! signature verifies against either one, so moving the release signer to the next key does not
//! strand clients built before the move. Only pre-hashed (current minisign) signatures are
//! accepted; the legacy whole-message mode is refused.
//!
//! The types carry the trust: a [`VerifiedManifest`] only comes out of
//! [`TrustedKeys::verify_manifest`], a [`TrustedAsset`] only out of a verified manifest, and a
//! [`VerifiedAsset`] only from a file whose bytes match a trusted asset.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use minisign_verify::{PublicKey, Signature};
use semver::Version;
use sha2::{Digest, Sha256};

use crate::manifest::{Manifest, ManifestAsset, ManifestError};

const PRIMARY_PUBLIC_KEY: &str = include_str!("../../../packaging/keys/transitus.pub");
const NEXT_PUBLIC_KEY: &str = include_str!("../../../packaging/keys/transitus-next.pub");

/// minisign key ID of the primary release key, as `minisign` prints it.
pub const PRIMARY_KEY_ID: &str = "23E96C26D7128E8C";
/// minisign key ID of the rotation (next) release key.
pub const NEXT_KEY_ID: &str = "A5771C1D4CABF440";
/// A minisign signature file is about 300 bytes; anything far larger is not one.
pub const MAX_SIGNATURE_BYTES: usize = 4096;

/// Which embedded key verified a manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySlot {
    Primary,
    Next,
}

/// Why a manifest was not trusted. Carries no manifest or signature content.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("the manifest signature is larger than {MAX_SIGNATURE_BYTES} bytes")]
    SignatureTooLarge,
    #[error("the manifest signature is not a minisign signature")]
    MalformedSignature,
    #[error("the manifest is signed by a key that is not a Transitus release key")]
    UnknownKey,
    #[error("the manifest signature uses the legacy minisign mode, which is not accepted")]
    LegacySignature,
    #[error("the manifest signature does not match the manifest")]
    BadSignature,
    #[error("the signed manifest is invalid: {0}")]
    Manifest(#[from] ManifestError),
}

/// The release public keys a manifest signature is checked against, primary first.
#[derive(Clone)]
pub struct TrustedKeys {
    keys: Vec<(KeySlot, PublicKey)>,
}

impl TrustedKeys {
    /// The two release keys compiled into this build.
    pub fn embedded() -> Self {
        Self {
            keys: vec![
                (KeySlot::Primary, decode_key(PRIMARY_PUBLIC_KEY)),
                (KeySlot::Next, decode_key(NEXT_PUBLIC_KEY)),
            ],
        }
    }

    /// The keys this build verifies with: the embedded release keys, or in an e2e hooks build
    /// only the test key of [`Self::from_e2e_env`] - never the release keys, and no key at
    /// all when the variable is unusable (fail closed).
    #[cfg(not(feature = "e2e-test-hooks"))]
    pub(crate) fn for_build() -> Self {
        Self::embedded()
    }

    #[cfg(feature = "e2e-test-hooks")]
    pub(crate) fn for_build() -> Self {
        Self::from_e2e_env().unwrap_or_else(|err| {
            tracing::warn!(error = %err, "e2e hooks build without a usable test key: no update is trusted");
            Self { keys: Vec::new() }
        })
    }

    /// e2e hooks build only: the one minisign public key in the file named by
    /// `TRANSITUS_E2E_UPDATE_PUBKEY`, in place of (not next to) the release keys. A file holding
    /// a release key is refused. See [`crate::e2e`].
    #[cfg(feature = "e2e-test-hooks")]
    pub fn from_e2e_env() -> Result<Self, crate::e2e::E2eHookError> {
        Self::from_e2e(&crate::e2e::E2eEnv::from_process())
    }

    #[cfg(feature = "e2e-test-hooks")]
    pub(crate) fn from_e2e(env: &crate::e2e::E2eEnv) -> Result<Self, crate::e2e::E2eHookError> {
        let file = env.public_key(&[PRIMARY_PUBLIC_KEY, NEXT_PUBLIC_KEY])?;
        let key =
            PublicKey::decode(file.text()).map_err(|_| crate::e2e::E2eHookError::InvalidPubkey)?;
        Ok(Self {
            keys: vec![(KeySlot::Primary, key)],
        })
    }

    /// Test seam: throwaway keys in place of the release keys. Production code cannot reach it.
    #[cfg(test)]
    pub(crate) fn for_tests(primary_pub_file: &str, next_pub_file: &str) -> Self {
        Self {
            keys: vec![
                (KeySlot::Primary, decode_key(primary_pub_file)),
                (KeySlot::Next, decode_key(next_pub_file)),
            ],
        }
    }

    /// Verifies `signature` (the `.minisig` file) over exactly `manifest_bytes`, trying the
    /// primary key and then the next key, and only then parses the manifest from those bytes.
    pub fn verify_manifest(
        &self,
        manifest_bytes: &[u8],
        signature: &[u8],
    ) -> Result<VerifiedManifest, VerifyError> {
        if signature.len() > MAX_SIGNATURE_BYTES {
            return Err(VerifyError::SignatureTooLarge);
        }
        let text = std::str::from_utf8(signature).map_err(|_| VerifyError::MalformedSignature)?;
        let signature = Signature::decode(text).map_err(|_| VerifyError::MalformedSignature)?;

        let mut failure = VerifyError::UnknownKey;
        for (slot, key) in &self.keys {
            match key.verify(manifest_bytes, &signature, false) {
                Ok(()) => {
                    let manifest = Manifest::parse(manifest_bytes)?;
                    return Ok(VerifiedManifest {
                        manifest,
                        key: *slot,
                        trusted_comment: signature.trusted_comment().to_string(),
                    });
                }
                Err(minisign_verify::Error::UnexpectedKeyId) => {}
                Err(minisign_verify::Error::UnexpectedAlgorithm) => {
                    failure = VerifyError::LegacySignature;
                }
                Err(_) => failure = VerifyError::BadSignature,
            }
        }
        Err(failure)
    }
}

impl fmt::Debug for TrustedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.keys.iter().map(|(slot, _)| slot))
            .finish()
    }
}

#[expect(
    clippy::expect_used,
    reason = "the embedded release keys are compiled in and decoded by the verify tests"
)]
fn decode_key(pub_file: &str) -> PublicKey {
    PublicKey::decode(pub_file.trim_start_matches('\u{feff}'))
        .expect("an embedded minisign public key is valid (checked by the verify tests)")
}

/// A release manifest whose signature verified against an embedded release key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManifest {
    manifest: Manifest,
    key: KeySlot,
    trusted_comment: String,
}

impl VerifiedManifest {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn version(&self) -> &Version {
        &self.manifest.version
    }

    /// The embedded key that verified the signature.
    pub fn key(&self) -> KeySlot {
        self.key
    }

    /// The signed comment `scripts/release/sign-manifest.sh` writes (timestamp, file, tag).
    pub fn trusted_comment(&self) -> &str {
        &self.trusted_comment
    }

    /// When the release was signed, from the `timestamp:` field of the signed comment; `None`
    /// when the comment has none or it is not a plain number of seconds.
    pub fn signed_at(&self) -> Option<SystemTime> {
        let seconds = self
            .trusted_comment
            .split_whitespace()
            .find_map(|field| field.strip_prefix("timestamp:"))?;
        if seconds.is_empty() || !seconds.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds.parse().ok()?))
    }

    /// The single asset for this package kind and platform, or `None` when the release has no
    /// such asset or (malformed) lists more than one.
    pub fn select_asset(&self, kind: &str, os: &str, arch: &str) -> Option<TrustedAsset> {
        let mut matches = self
            .manifest
            .assets
            .iter()
            .filter(|asset| asset.kind == kind && asset.os == os && asset.arch == arch);
        let asset = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(TrustedAsset(asset.clone()))
    }
}

/// An asset entry taken from a [`VerifiedManifest`]: its name, size and hash are signed data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedAsset(ManifestAsset);

impl TrustedAsset {
    pub fn name(&self) -> &str {
        &self.0.name
    }

    pub fn kind(&self) -> &str {
        &self.0.kind
    }

    pub fn size(&self) -> u64 {
        self.0.size
    }

    pub fn sha256(&self) -> &str {
        &self.0.sha256
    }
}

/// Why a downloaded file does not match its trusted asset entry.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AssetError {
    #[error("could not read the downloaded file: {0}")]
    Io(String),
    #[error("the downloaded file has {actual} bytes, the signed manifest says {expected}")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("the downloaded file's SHA-256 does not match the signed manifest")]
    DigestMismatch,
}

/// An open downloaded file whose size and SHA-256 matched a [`TrustedAsset`] when it was opened.
///
/// On Windows the handle is opened without write or delete sharing, so for as long as it lives
/// no other process can change or replace the bytes that were checked.
#[derive(Debug)]
pub struct VerifiedAsset {
    file: File,
    path: PathBuf,
    asset: TrustedAsset,
}

impl VerifiedAsset {
    /// Opens `path` and checks it against `asset`; any mismatch is an error and nothing else
    /// happens to the file.
    pub fn open(path: &Path, asset: &TrustedAsset) -> Result<Self, AssetError> {
        let io_error = |err: io::Error| AssetError::Io(err.to_string());
        let mut file = open_locked(path).map_err(io_error)?;

        let actual = file.metadata().map_err(io_error)?.len();
        if actual != asset.size() {
            return Err(AssetError::SizeMismatch {
                expected: asset.size(),
                actual,
            });
        }
        if sha256_hex(&mut file).map_err(io_error)? != asset.sha256() {
            return Err(AssetError::DigestMismatch);
        }
        file.seek(SeekFrom::Start(0)).map_err(io_error)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            asset: asset.clone(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn asset(&self) -> &TrustedAsset {
        &self.asset
    }

    /// The open handle of the checked file.
    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    /// The checked bytes, read from the start.
    pub fn reader(&mut self) -> io::Result<&mut File> {
        self.file.seek(SeekFrom::Start(0))?;
        Ok(&mut self.file)
    }
}

#[cfg(windows)]
fn open_locked(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_SHARE_READ only: other readers (msiexec) may open it, writers and deleters may not.
    const FILE_SHARE_READ: u32 = 0x1;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

#[cfg(not(windows))]
fn open_locked(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Lowercase hex SHA-256 of everything `reader` yields.
pub(crate) fn sha256_hex(reader: &mut dyn Read) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(test)]
mod contract_tests;

#[cfg(test)]
mod tests {
    use base64::Engine;
    use serde_json::json;

    use super::*;
    use crate::test_sign::TestKey;

    fn manifest_bytes(sha256: &str, size: u64) -> Vec<u8> {
        json!({
            "schema_version": 1,
            "name": "transitus",
            "version": "1.2.0",
            "tag": "v1.2.0",
            "assets": [
                {"name": "transitus-1.2.0-windows-x86_64.zip", "kind": "zip",
                 "os": "windows", "arch": "x86_64", "size": size, "sha256": sha256},
                {"name": "transitus-1.2.0-linux-x86_64.tar.gz", "kind": "tarball",
                 "os": "linux", "arch": "x86_64", "size": size, "sha256": sha256},
            ]
        })
        .to_string()
        .into_bytes()
    }

    fn keys() -> (TestKey, TestKey, TrustedKeys) {
        let primary = TestKey::new(1);
        let next = TestKey::new(2);
        let trusted = TrustedKeys::for_tests(&primary.public_key_file(), &next.public_key_file());
        (primary, next, trusted)
    }

    fn sha_of(bytes: &[u8]) -> String {
        sha256_hex(&mut &bytes[..]).expect("hash")
    }

    #[test]
    fn the_embedded_keys_are_the_committed_release_keys_with_their_published_ids() {
        // Decoding must not panic, and the IDs must match what the release process publishes.
        let _ = TrustedKeys::embedded();
        let key_id = |file: &str| {
            let line = file.lines().nth(1).expect("key line").trim();
            let raw = base64::engine::general_purpose::STANDARD
                .decode(line)
                .expect("base64 key");
            let id = u64::from_le_bytes(raw[2..10].try_into().expect("8 byte key id"));
            format!("{id:016X}")
        };
        assert_eq!(key_id(PRIMARY_PUBLIC_KEY), PRIMARY_KEY_ID);
        assert_eq!(key_id(NEXT_PUBLIC_KEY), NEXT_KEY_ID);
        assert!(PRIMARY_PUBLIC_KEY.contains(PRIMARY_KEY_ID));
        assert!(NEXT_PUBLIC_KEY.contains(NEXT_KEY_ID));
    }

    #[test]
    fn a_manifest_signed_with_the_primary_key_is_accepted() {
        let (primary, _, trusted) = keys();
        let bytes = manifest_bytes(&sha_of(b"x"), 1);

        let verified = trusted
            .verify_manifest(&bytes, primary.sign(&bytes).as_bytes())
            .expect("valid signature");

        assert_eq!(verified.key(), KeySlot::Primary);
        assert_eq!(verified.version(), &Version::new(1, 2, 0));
        assert!(
            verified
                .trusted_comment()
                .contains("file:release-manifest.json")
        );
    }

    #[test]
    fn the_signing_time_is_read_from_the_signed_comment() {
        let (primary, _, trusted) = keys();
        let bytes = manifest_bytes(&sha_of(b"x"), 1);
        let verified = trusted
            .verify_manifest(&bytes, primary.sign(&bytes).as_bytes())
            .expect("valid signature");
        assert_eq!(
            verified.signed_at(),
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        );

        let with_comment = |comment: &str| VerifiedManifest {
            trusted_comment: comment.to_owned(),
            ..verified.clone()
        };
        assert_eq!(with_comment("file:m.json tag:v1.2.0").signed_at(), None);
        for malformed in [
            "timestamp: file:m.json",
            "timestamp:-5 file:m.json",
            "timestamp:12x file:m.json",
            "timestamp:1.5 file:m.json",
            "timestamp:99999999999999999999999 file:m.json",
            "timestamp:18446744073709551615 file:m.json",
        ] {
            assert_eq!(with_comment(malformed).signed_at(), None, "{malformed}");
        }
        assert_eq!(
            with_comment("file:m.json timestamp:60 tag:v1").signed_at(),
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(60))
        );
    }

    #[test]
    fn a_manifest_signed_only_with_the_next_key_is_still_accepted() {
        let (_, next, trusted) = keys();
        let bytes = manifest_bytes(&sha_of(b"x"), 1);

        let verified = trusted
            .verify_manifest(&bytes, next.sign(&bytes).as_bytes())
            .expect("rotation key accepted");

        assert_eq!(verified.key(), KeySlot::Next);
    }

    #[test]
    fn a_tampered_manifest_is_rejected() {
        let (primary, _, trusted) = keys();
        let bytes = manifest_bytes(&sha_of(b"x"), 1);
        let signature = primary.sign(&bytes);

        let mut tampered = bytes.clone();
        let at = tampered.iter().position(|&b| b == b'1').expect("a digit");
        tampered[at] = b'9';

        assert_eq!(
            trusted.verify_manifest(&tampered, signature.as_bytes()),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn a_tampered_trusted_comment_is_rejected() {
        let (primary, _, trusted) = keys();
        let bytes = manifest_bytes(&sha_of(b"x"), 1);
        let signature = primary.sign(&bytes).replace("tag:v1.2.0", "tag:v9.9.9");

        assert_eq!(
            trusted.verify_manifest(&bytes, signature.as_bytes()),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn a_signature_from_any_other_key_is_rejected() {
        let (_, _, trusted) = keys();
        let stranger = TestKey::new(3);
        let bytes = manifest_bytes(&sha_of(b"x"), 1);

        assert_eq!(
            trusted.verify_manifest(&bytes, stranger.sign(&bytes).as_bytes()),
            Err(VerifyError::UnknownKey)
        );
        // The production keys do not accept a test signature either.
        assert_eq!(
            TrustedKeys::embedded().verify_manifest(&bytes, stranger.sign(&bytes).as_bytes()),
            Err(VerifyError::UnknownKey)
        );
    }

    #[test]
    fn a_key_id_collision_with_a_wrong_key_is_still_a_bad_signature() {
        let (primary, _, trusted) = keys();
        let impostor = TestKey::with_key_id(9, primary.key_id());
        let bytes = manifest_bytes(&sha_of(b"x"), 1);

        assert_eq!(
            trusted.verify_manifest(&bytes, impostor.sign(&bytes).as_bytes()),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn legacy_and_malformed_signatures_are_rejected() {
        let (primary, _, trusted) = keys();
        let bytes = manifest_bytes(&sha_of(b"x"), 1);

        assert_eq!(
            trusted.verify_manifest(&bytes, primary.sign_legacy(&bytes).as_bytes()),
            Err(VerifyError::LegacySignature)
        );
        for garbage in [
            &b""[..],
            b"untrusted comment: x\n",
            b"\xff\xfe",
            b"a\nb\nc\nd\n",
        ] {
            assert_eq!(
                trusted.verify_manifest(&bytes, garbage),
                Err(VerifyError::MalformedSignature)
            );
        }
        assert_eq!(
            trusted.verify_manifest(&bytes, &vec![b'a'; MAX_SIGNATURE_BYTES + 1]),
            Err(VerifyError::SignatureTooLarge)
        );
    }

    #[test]
    fn a_validly_signed_but_malformed_manifest_is_still_refused() {
        let (primary, _, trusted) = keys();
        let bytes = br#"{"schema_version": 2}"#.to_vec();

        assert!(matches!(
            trusted.verify_manifest(&bytes, primary.sign(&bytes).as_bytes()),
            Err(VerifyError::Manifest(_))
        ));
    }

    #[test]
    fn assets_are_selected_by_kind_os_and_arch_only_from_the_verified_manifest() {
        let (primary, _, trusted) = keys();
        let bytes = manifest_bytes(&sha_of(b"x"), 1);
        let verified = trusted
            .verify_manifest(&bytes, primary.sign(&bytes).as_bytes())
            .expect("valid");

        let zip = verified
            .select_asset("zip", "windows", "x86_64")
            .expect("zip asset");
        assert_eq!(zip.name(), "transitus-1.2.0-windows-x86_64.zip");
        assert!(verified.select_asset("zip", "linux", "x86_64").is_none());
        assert!(verified.select_asset("msi", "windows", "x86_64").is_none());
        assert!(verified.select_asset("zip", "windows", "aarch64").is_none());
    }

    #[test]
    fn an_asset_is_verified_by_size_and_sha256() {
        let (primary, _, trusted) = keys();
        let content = b"the real release asset";
        let bytes = manifest_bytes(&sha_of(content), content.len() as u64);
        let verified = trusted
            .verify_manifest(&bytes, primary.sign(&bytes).as_bytes())
            .expect("valid");
        let asset = verified
            .select_asset("tarball", "linux", "x86_64")
            .expect("asset");
        let dir = tempfile::tempdir().expect("tempdir");

        let good = dir.path().join("good");
        std::fs::write(&good, content).expect("write");
        let mut opened = VerifiedAsset::open(&good, &asset).expect("matches");
        let mut read_back = Vec::new();
        opened
            .reader()
            .expect("reader")
            .read_to_end(&mut read_back)
            .expect("read");
        assert_eq!(read_back, content);

        let tampered = dir.path().join("tampered");
        let mut flipped = content.to_vec();
        flipped[0] ^= 1;
        std::fs::write(&tampered, &flipped).expect("write");
        assert_eq!(
            VerifiedAsset::open(&tampered, &asset).map(|_| ()),
            Err(AssetError::DigestMismatch)
        );

        let truncated = dir.path().join("truncated");
        std::fs::write(&truncated, &content[1..]).expect("write");
        assert_eq!(
            VerifiedAsset::open(&truncated, &asset).map(|_| ()),
            Err(AssetError::SizeMismatch {
                expected: content.len() as u64,
                actual: content.len() as u64 - 1,
            })
        );
    }
}
