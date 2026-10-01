use crate::bundle::ImportBundle;
use crate::error::Result;
use crate::format::{Envelope, Passphrase};
use crate::importer::Importer;

/// Imports Transitus's own export files. Order of checks: size, magic, version and KDF bounds
/// ([`Envelope::parse`]), then key derivation and authenticated decryption, then payload
/// structure ([`ImportBundle::from_payload`]) - no domain object is built from unauthenticated
/// bytes.
pub struct NativeImporter {
    passphrase: Passphrase,
}

impl NativeImporter {
    pub fn new(passphrase: Passphrase) -> Self {
        Self { passphrase }
    }
}

impl Importer for NativeImporter {
    fn parse(&self, bytes: &[u8]) -> Result<ImportBundle> {
        let payload = Envelope::parse(bytes)?.open(&self.passphrase)?;
        ImportBundle::from_payload(&payload)
    }
}
