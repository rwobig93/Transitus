//! A minimal minisign signer for the tests, so signatures are made at test time with throwaway
//! keys and no secret key is ever committed. It writes the same format `minisign -S` does
//! (pre-hashed `ED` signatures plus the signed trusted comment); verification goes through the
//! independent `minisign-verify` implementation, so a format mistake here fails the tests.
//!
//! Also public with the `e2e-test-hooks` feature (15-9), for the release server of the
//! end-to-end update test (15-10); never part of a release build.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signer, SigningKey};

const TRUSTED_COMMENT: &str = "timestamp:1700000000 file:release-manifest.json tag:v1.2.0";

pub struct TestKey {
    signing: SigningKey,
    key_id: [u8; 8],
}

impl TestKey {
    /// A deterministic throwaway key; different seeds give different keys and key IDs.
    pub fn new(seed: u8) -> Self {
        Self::with_key_id(seed, [seed, 0x7e, 0x57, 0x4b, 0x45, 0x59, 0x00, seed])
    }

    pub fn with_key_id(seed: u8, key_id: [u8; 8]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&[seed; 32]),
            key_id,
        }
    }

    pub fn key_id(&self) -> [u8; 8] {
        self.key_id
    }

    /// The `.pub` file text, as `minisign -G` writes it.
    pub fn public_key_file(&self) -> String {
        let mut raw = b"Ed".to_vec();
        raw.extend_from_slice(&self.key_id);
        raw.extend_from_slice(self.signing.verifying_key().as_bytes());
        format!(
            "untrusted comment: minisign public key {:016X}\n{}\n",
            u64::from_le_bytes(self.key_id),
            STANDARD.encode(raw)
        )
    }

    /// A pre-hashed signature file over `message`.
    pub fn sign(&self, message: &[u8]) -> String {
        let digest = Blake2b512::digest(message);
        self.signature_file(b"ED", &digest)
    }

    /// A legacy (whole-message) signature file, which the verifier must refuse.
    pub fn sign_legacy(&self, message: &[u8]) -> String {
        self.signature_file(b"Ed", message)
    }

    fn signature_file(&self, algorithm: &[u8; 2], signed: &[u8]) -> String {
        let signature = self.signing.sign(signed).to_bytes();
        let mut line = algorithm.to_vec();
        line.extend_from_slice(&self.key_id);
        line.extend_from_slice(&signature);

        let mut global = signature.to_vec();
        global.extend_from_slice(TRUSTED_COMMENT.as_bytes());
        let global_signature = self.signing.sign(&global).to_bytes();

        format!(
            "untrusted comment: signature from minisign secret key\n{}\ntrusted comment: {TRUSTED_COMMENT}\n{}\n",
            STANDARD.encode(line),
            STANDARD.encode(global_signature)
        )
    }
}
