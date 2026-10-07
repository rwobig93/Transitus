use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_core::storage::{StoredEntity, Versioned};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::codec::{Reader, put_prefixed};
use crate::dek::Dek;
use crate::error::{Result, VaultError};
use crate::header::{Header, Purpose, Sealed};

/// A decrypted credential. Plaintext types deliberately do not implement `Serialize` (a
/// compile-time assertion below enforces it), so no serde path can write them to disk.
#[derive(Debug)]
pub enum EntryKind {
    Password(Secret<String>),
    SshKey {
        private_key: Secret<Vec<u8>>,
        passphrase: Option<Secret<String>>,
    },
    /// A path to a key file on disk; the path itself is not secret, but keeping it in the
    /// vault keeps session files free of credential details.
    KeyFileRef(PathBuf),
}

#[derive(Debug)]
pub struct VaultEntry {
    pub id: CredentialRef,
    pub kind: EntryKind,
}

impl VaultEntry {
    /// A new entry with a fresh random id.
    pub fn new(kind: EntryKind) -> Self {
        Self {
            id: CredentialRef::random(),
            kind,
        }
    }
}

/// Compile-time proof that plaintext types are not `Serialize`: if either ever gains an
/// impl, the `_` below becomes ambiguous and the crate stops compiling.
const _: () = {
    trait AmbiguousIfSerialize<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfSerialize<()> for T {}
    struct Invalid;
    impl<T: ?Sized + Serialize> AmbiguousIfSerialize<Invalid> for T {}

    let _ = <VaultEntry as AmbiguousIfSerialize<_>>::some_item;
    let _ = <EntryKind as AmbiguousIfSerialize<_>>::some_item;
    let _ = <Dek as AmbiguousIfSerialize<_>>::some_item;
};

/// The on-disk form of one entry (`entries/<id>.toml`): id, header and ciphertext only.
/// There is no field that could hold plaintext, and the only constructor is
/// [`XChaChaEntryCipher`]'s encrypt, so every save path writes ciphertext (the mRemoteNG
/// #1346 "saved decrypted after upgrade" failure is not representable). Unknown fields are
/// rejected on load, so a record carrying anything extra fails loudly.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntryRecord {
    schema_version: u32,
    id: CredentialRef,
    sealed: Sealed,
}

impl EntryRecord {
    const SCHEMA_VERSION: u32 = 1;

    pub(crate) fn id(&self) -> CredentialRef {
        self.id
    }

    #[cfg(test)]
    pub(crate) fn sealed_mut(&mut self) -> &mut Sealed {
        &mut self.sealed
    }
}

impl Versioned for EntryRecord {
    const SCHEMA_VERSION: u32 = Self::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl StoredEntity for EntryRecord {
    type Id = CredentialRef;
    const KIND_DIR: &'static str = "entries";

    fn id(&self) -> Self::Id {
        self.id
    }

    fn id_uuid(id: Self::Id) -> Uuid {
        id.0
    }

    fn id_from_uuid(uuid: Uuid) -> Self::Id {
        CredentialRef(uuid)
    }
}

/// Per-entry encryption seam. Crate-private so no outside implementation can produce an
/// [`EntryRecord`]; it exists so tests can wrap the real cipher in an instrumented double
/// and so a future validated crypto backend can be swapped in behind the header's
/// algorithm tag without a format change.
pub(crate) trait EntryCipher: Send + Sync {
    fn encrypt(&self, dek: &Dek, entry: &VaultEntry) -> Result<EntryRecord>;
    fn decrypt(&self, dek: &Dek, record: &EntryRecord) -> Result<VaultEntry>;

    /// Decrypts with the first of `deks` that authenticates the record (during a key
    /// rotation an entry is under either DEK). Only a failed authentication moves on to the
    /// next key; any other error is returned as is.
    fn decrypt_with_any(&self, deks: &[&Dek], record: &EntryRecord) -> Result<VaultEntry> {
        let mut result = Err(VaultError::Decrypt);
        for dek in deks {
            result = self.decrypt(dek, record);
            if !matches!(result, Err(VaultError::Decrypt)) {
                break;
            }
        }
        result
    }
}

pub(crate) struct XChaChaEntryCipher;

impl EntryCipher for XChaChaEntryCipher {
    /// Fresh random nonce per entry per save; the header binds the entry id, so a record's
    /// ciphertext cannot be moved to another id.
    fn encrypt(&self, dek: &Dek, entry: &VaultEntry) -> Result<EntryRecord> {
        let plaintext = encode(&entry.kind)?;
        let header = Header::new(Purpose::Entry, entry.id.0, None)?;
        Ok(EntryRecord {
            schema_version: EntryRecord::SCHEMA_VERSION,
            id: entry.id,
            sealed: Sealed::seal(dek.key(), &header, &plaintext)?,
        })
    }

    fn decrypt(&self, dek: &Dek, record: &EntryRecord) -> Result<VaultEntry> {
        let header = record.sealed.header()?;
        if header.purpose != Purpose::Entry || header.kdf.is_some() {
            return Err(VaultError::MalformedHeader("not a vault entry"));
        }
        let plaintext = record.sealed.open(&header, dek.key())?;
        if header.subject != record.id.0 {
            return Err(VaultError::EntryIdMismatch);
        }
        Ok(VaultEntry {
            id: record.id,
            kind: decode(&plaintext)?,
        })
    }
}

const TAG_PASSWORD: u8 = 1;
const TAG_SSH_KEY: u8 = 2;
const TAG_KEY_FILE_REF: u8 = 3;

/// Plaintext layout: kind tag u8, a length-prefixed required field, and for SSH keys a
/// presence byte plus the optional length-prefixed passphrase. The buffer is sized up front,
/// so no reallocation leaves partial plaintext copies behind, and zeroized on drop.
fn encode(kind: &EntryKind) -> Result<Zeroizing<Vec<u8>>> {
    let (tag, required, optional): (u8, &[u8], Option<Option<&[u8]>>) = match kind {
        EntryKind::Password(password) => (TAG_PASSWORD, password.expose_secret().as_bytes(), None),
        EntryKind::SshKey {
            private_key,
            passphrase,
        } => (
            TAG_SSH_KEY,
            private_key.expose_secret(),
            Some(passphrase.as_ref().map(|p| p.expose_secret().as_bytes())),
        ),
        EntryKind::KeyFileRef(path) => {
            let path = path
                .to_str()
                .ok_or(VaultError::MalformedEntry("key file path is not UTF-8"))?;
            (TAG_KEY_FILE_REF, path.as_bytes(), None)
        }
    };
    let too_long = || VaultError::MalformedEntry("field too long");
    let len = 1
        + 4
        + required.len()
        + optional.map_or(0, |field| 1 + field.map_or(0, |bytes| 4 + bytes.len()));
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    out.push(tag);
    put_prefixed(&mut out, required).ok_or_else(too_long)?;
    if let Some(field) = optional {
        out.push(u8::from(field.is_some()));
        if let Some(bytes) = field {
            put_prefixed(&mut out, bytes).ok_or_else(too_long)?;
        }
    }
    Ok(out)
}

fn decode(bytes: &[u8]) -> Result<EntryKind> {
    let truncated = || VaultError::MalformedEntry("truncated");
    let mut r = Reader::new(bytes);
    let string = |r: &mut Reader<'_>| -> Result<Secret<String>> {
        let raw = r.prefixed().ok_or_else(truncated)?;
        let text = std::str::from_utf8(raw).map_err(|_| VaultError::MalformedEntry("not UTF-8"))?;
        Ok(Secret::new(text.to_owned()))
    };
    let kind = match r.u8().ok_or_else(truncated)? {
        TAG_PASSWORD => EntryKind::Password(string(&mut r)?),
        TAG_SSH_KEY => {
            let private_key = Secret::new(r.prefixed().ok_or_else(truncated)?.to_vec());
            let passphrase = match r.u8().ok_or_else(truncated)? {
                0 => None,
                1 => Some(string(&mut r)?),
                _ => return Err(VaultError::MalformedEntry("bad passphrase flag")),
            };
            EntryKind::SshKey {
                private_key,
                passphrase,
            }
        }
        TAG_KEY_FILE_REF => EntryKind::KeyFileRef(PathBuf::from(string(&mut r)?.expose_secret())),
        _ => return Err(VaultError::MalformedEntry("unknown entry kind")),
    };
    if !r.is_empty() {
        return Err(VaultError::MalformedEntry("trailing bytes"));
    }
    Ok(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(kind: EntryKind) -> EntryKind {
        let dek = Dek::generate().expect("dek");
        let entry = VaultEntry::new(kind);
        let record = XChaChaEntryCipher.encrypt(&dek, &entry).expect("encrypt");
        XChaChaEntryCipher
            .decrypt(&dek, &record)
            .expect("decrypt")
            .kind
    }

    #[test]
    fn every_entry_kind_round_trips() {
        match round_trip(EntryKind::Password(Secret::new("pässword".into()))) {
            EntryKind::Password(p) => assert_eq!(p.expose_secret(), "pässword"),
            other => panic!("wrong kind: {other:?}"),
        }
        for passphrase in [None, Some("phrase")] {
            let kind = EntryKind::SshKey {
                private_key: Secret::new(vec![0, 1, 2, 255]),
                passphrase: passphrase.map(|p| Secret::new(p.to_owned())),
            };
            match round_trip(kind) {
                EntryKind::SshKey {
                    private_key,
                    passphrase: got,
                } => {
                    assert_eq!(private_key.expose_secret(), &[0, 1, 2, 255]);
                    assert_eq!(got.as_ref().map(|p| p.expose_secret().as_str()), passphrase);
                }
                other => panic!("wrong kind: {other:?}"),
            }
        }
        match round_trip(EntryKind::KeyFileRef(PathBuf::from(
            "/home/u/.ssh/id_ed25519",
        ))) {
            EntryKind::KeyFileRef(p) => assert_eq!(p, PathBuf::from("/home/u/.ssh/id_ed25519")),
            other => panic!("wrong kind: {other:?}"),
        }
    }

    #[test]
    fn ciphertext_moved_to_another_id_is_rejected() {
        let dek = Dek::generate().expect("dek");
        let a = XChaChaEntryCipher
            .encrypt(
                &dek,
                &VaultEntry::new(EntryKind::Password(Secret::new("a".into()))),
            )
            .expect("encrypt");
        let mut swapped = a.clone();
        swapped.id = CredentialRef::random();

        assert!(matches!(
            XChaChaEntryCipher.decrypt(&dek, &swapped),
            Err(VaultError::EntryIdMismatch)
        ));
    }

    /// Moving a ciphertext to another id together with a re-encoded header for that id (same
    /// nonce, so every field check passes) must fail: only the AAD binding catches it.
    #[test]
    fn ciphertext_rebound_to_another_id_with_a_forged_header_is_rejected() {
        let dek = Dek::generate().expect("dek");
        let a = XChaChaEntryCipher
            .encrypt(
                &dek,
                &VaultEntry::new(EntryKind::Password(Secret::new("a".into()))),
            )
            .expect("encrypt");
        let target = CredentialRef::random();
        let mut forged = a.clone();
        forged.id = target;
        let header = Header {
            subject: target.0,
            ..forged.sealed.header().expect("header")
        };
        *forged.sealed_mut().raw_header_mut() = header.to_bytes();

        assert!(matches!(
            XChaChaEntryCipher.decrypt(&dek, &forged),
            Err(VaultError::Decrypt)
        ));
    }

    #[test]
    fn debug_output_never_contains_secrets() {
        let entry = VaultEntry::new(EntryKind::SshKey {
            private_key: Secret::new(b"PRIVATE-KEY-SENTINEL".to_vec()),
            passphrase: Some(Secret::new("PASSPHRASE-SENTINEL".into())),
        });
        let debug = format!("{entry:?}");
        assert!(!debug.contains("SENTINEL"));
    }

    #[test]
    fn malformed_payloads_are_errors_not_panics() {
        for bad in [
            &[][..],
            &[9],
            &[TAG_PASSWORD, 0, 0, 0, 5, b'a'],
            &[TAG_SSH_KEY, 0, 0, 0, 0, 7],
        ] {
            assert!(matches!(decode(bad), Err(VaultError::MalformedEntry(_))));
        }
    }
}
