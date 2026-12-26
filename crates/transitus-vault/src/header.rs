use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::aead::{self, NONCE_LEN};
use crate::codec::Reader;
use crate::error::{Result, VaultError};
use crate::kdf::{KdfParams, SALT_LEN};
use crate::kek::Slot;
use crate::key::KeyMaterial;

const MAGIC: [u8; 4] = *b"TXVH";

fn truncated() -> VaultError {
    VaultError::MalformedHeader("truncated")
}

/// Current header format version. A header with a newer version is rejected rather than
/// guessed at.
pub(crate) const FORMAT_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Algorithm {
    XChaCha20Poly1305,
}

/// What the ciphertext is, bound into the AAD so a sealed blob cannot be replayed as a
/// different kind of record (a DEK slot as an entry, one slot as another).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    Entry,
    /// The secret of an entry that only the scripts on its list may read. Sealed apart from
    /// [`Purpose::Entry`], so removing the list from the file does not lift the restriction.
    EntryRestricted,
    /// The display label next to an entry, sealed apart from its secret.
    EntryLabel,
    /// The optional username next to an entry, sealed apart from its secret and label.
    EntryUsername,
    /// The session tags an entry is applied by, sealed apart from its secret, label and username.
    EntryTags,
    /// The host an entry is for, sealed apart from its other blobs.
    EntryHost,
    /// An entry's custom fields, sealed apart from its other blobs.
    EntryFields,
    /// The scripts allowed to read an entry's secret, sealed apart from its other blobs.
    EntryScripts,
    /// Where a link entry's secret lives (source id, item id, expected kind), sealed apart
    /// from the entry's other blobs.
    EntryExternal,
    /// A script secret's name, sealed apart from its value and allowed list.
    ScriptSecretName,
    /// A script secret's value.
    ScriptSecretValue,
    /// The scripts allowed to use a script secret, sealed apart from its name and value.
    ScriptSecretAllowed,
    Dek(Slot),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KdfSpec {
    pub(crate) params: KdfParams,
    pub(crate) salt: [u8; SALT_LEN],
}

/// Versioned header stored in front of every ciphertext. Its exact stored bytes are the
/// AEAD associated data, so changing any header byte - version, algorithm, purpose, subject
/// id, KDF parameters, salt or nonce - makes decryption fail.
///
/// Encoding (big-endian): magic `TXVH` | version u16 | algorithm u8 | purpose u8 |
/// subject 16 | kdf tag u8 [| m u32 | t u32 | p u32 | salt 16] | nonce 24.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) version: u16,
    pub(crate) algorithm: Algorithm,
    pub(crate) purpose: Purpose,
    /// Entry id for entries, script secret id for script secrets, vault id for DEK slots.
    pub(crate) subject: Uuid,
    pub(crate) kdf: Option<KdfSpec>,
    pub(crate) nonce: [u8; NONCE_LEN],
}

impl Header {
    /// A current-version header with a fresh random nonce; every save gets a new one.
    pub(crate) fn new(purpose: Purpose, subject: Uuid, kdf: Option<KdfSpec>) -> Result<Self> {
        Ok(Self {
            version: FORMAT_VERSION,
            algorithm: Algorithm::XChaCha20Poly1305,
            purpose,
            subject,
            kdf,
            nonce: aead::random_nonce()?,
        })
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(match self.algorithm {
            Algorithm::XChaCha20Poly1305 => 1,
        });
        out.push(match self.purpose {
            Purpose::Entry => 1,
            Purpose::Dek(Slot::Interactive) => 2,
            Purpose::Dek(Slot::Unattended) => 3,
            Purpose::EntryLabel => 4,
            Purpose::EntryUsername => 5,
            Purpose::ScriptSecretName => 6,
            Purpose::ScriptSecretValue => 7,
            Purpose::ScriptSecretAllowed => 8,
            Purpose::EntryTags => 9,
            Purpose::EntryExternal => 10,
            Purpose::EntryHost => 11,
            Purpose::EntryFields => 12,
            Purpose::EntryScripts => 13,
            Purpose::EntryRestricted => 14,
        });
        out.extend_from_slice(self.subject.as_bytes());
        match &self.kdf {
            None => out.push(0),
            Some(spec) => {
                out.push(1);
                out.extend_from_slice(&spec.params.m_cost_kib.to_be_bytes());
                out.extend_from_slice(&spec.params.t_cost.to_be_bytes());
                out.extend_from_slice(&spec.params.p_cost.to_be_bytes());
                out.extend_from_slice(&spec.salt);
            }
        }
        out.extend_from_slice(&self.nonce);
        out
    }

    /// Parses untrusted header bytes, rejecting unknown tags, trailing bytes and
    /// out-of-bounds KDF parameters before any key derivation happens.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.array::<4>().ok_or_else(truncated)? != MAGIC {
            return Err(VaultError::MalformedHeader("bad magic"));
        }
        let version = r.u16().ok_or_else(truncated)?;
        if version != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        let algorithm = match r.u8().ok_or_else(truncated)? {
            1 => Algorithm::XChaCha20Poly1305,
            _ => return Err(VaultError::MalformedHeader("unknown algorithm")),
        };
        let purpose = match r.u8().ok_or_else(truncated)? {
            1 => Purpose::Entry,
            2 => Purpose::Dek(Slot::Interactive),
            3 => Purpose::Dek(Slot::Unattended),
            4 => Purpose::EntryLabel,
            5 => Purpose::EntryUsername,
            6 => Purpose::ScriptSecretName,
            7 => Purpose::ScriptSecretValue,
            8 => Purpose::ScriptSecretAllowed,
            9 => Purpose::EntryTags,
            10 => Purpose::EntryExternal,
            11 => Purpose::EntryHost,
            12 => Purpose::EntryFields,
            13 => Purpose::EntryScripts,
            14 => Purpose::EntryRestricted,
            _ => return Err(VaultError::MalformedHeader("unknown purpose")),
        };
        let subject = Uuid::from_bytes(r.array().ok_or_else(truncated)?);
        let kdf = match r.u8().ok_or_else(truncated)? {
            0 => None,
            1 => {
                let params = KdfParams {
                    m_cost_kib: r.u32().ok_or_else(truncated)?,
                    t_cost: r.u32().ok_or_else(truncated)?,
                    p_cost: r.u32().ok_or_else(truncated)?,
                };
                params.validate()?;
                let salt = r.array().ok_or_else(truncated)?;
                Some(KdfSpec { params, salt })
            }
            _ => return Err(VaultError::MalformedHeader("unknown KDF")),
        };
        let nonce = r.array().ok_or_else(truncated)?;
        if !r.is_empty() {
            return Err(VaultError::MalformedHeader("trailing bytes"));
        }
        Ok(Self {
            version,
            algorithm,
            purpose,
            subject,
            kdf,
            nonce,
        })
    }
}

/// The only persisted shape of encrypted data: header bytes plus ciphertext, never
/// plaintext. It can only be built by [`Sealed::seal`] (which always encrypts) or by
/// deserializing an existing file. Equality compares header and ciphertext bytes, which are
/// not secret, so it need not be constant-time.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sealed {
    #[serde(with = "base64_bytes")]
    header: Vec<u8>,
    #[serde(with = "base64_bytes")]
    ciphertext: Vec<u8>,
}

impl Sealed {
    pub(crate) fn seal(key: &KeyMaterial, header: &Header, plaintext: &[u8]) -> Result<Self> {
        let header_bytes = header.to_bytes();
        let ciphertext = aead::seal(key, &header.nonce, &header_bytes, plaintext)?;
        Ok(Self {
            header: header_bytes,
            ciphertext,
        })
    }

    pub(crate) fn header(&self) -> Result<Header> {
        Header::parse(&self.header)
    }

    /// Decrypts using the stored header bytes verbatim as AAD; `header` must be the result
    /// of [`Sealed::header`] on this value (it supplies the nonce).
    pub(crate) fn open(&self, header: &Header, key: &KeyMaterial) -> Result<Zeroizing<Vec<u8>>> {
        aead::open(key, &header.nonce, &self.header, &self.ciphertext)
    }

    #[cfg(test)]
    pub(crate) fn raw_header_mut(&mut self) -> &mut Vec<u8> {
        &mut self.header
    }

    #[cfg(test)]
    pub(crate) fn raw_ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

mod base64_bytes {
    use base64ct::{Base64, Encoding};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Base64::encode_string(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        Base64::decode_vec(&text).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(kdf: Option<KdfSpec>) -> Header {
        Header::new(Purpose::Dek(Slot::Interactive), Uuid::new_v4(), kdf).expect("header")
    }

    #[test]
    fn round_trips_with_and_without_kdf() {
        let with_kdf = sample(Some(KdfSpec {
            params: KdfParams::RECOMMENDED,
            salt: [9; SALT_LEN],
        }));
        let without = sample(None);

        for header in [with_kdf, without] {
            assert_eq!(Header::parse(&header.to_bytes()).expect("parse"), header);
        }
    }

    /// Production KDF defaults are exercised here (the round trip above) without running a
    /// 46 MiB derivation in tests: the header carries them faithfully.
    #[test]
    fn default_master_password_params_are_recorded_in_the_header() {
        let spec = KdfSpec {
            params: KdfParams::RECOMMENDED,
            salt: [0; SALT_LEN],
        };
        let parsed = Header::parse(&sample(Some(spec)).to_bytes()).expect("parse");
        assert_eq!(parsed.kdf.expect("kdf").params, KdfParams::RECOMMENDED);
    }

    #[test]
    fn newer_versions_and_trailing_bytes_are_rejected() {
        let mut bytes = sample(None).to_bytes();
        bytes[4..6].copy_from_slice(&(FORMAT_VERSION + 1).to_be_bytes());
        assert!(matches!(
            Header::parse(&bytes),
            Err(VaultError::UnsupportedVersion(v)) if v == FORMAT_VERSION + 1
        ));

        let mut bytes = sample(None).to_bytes();
        bytes.push(0);
        assert!(matches!(
            Header::parse(&bytes),
            Err(VaultError::MalformedHeader("trailing bytes"))
        ));
    }

    #[test]
    fn every_purpose_round_trips_with_its_own_tag() {
        let purposes = [
            Purpose::Entry,
            Purpose::Dek(Slot::Interactive),
            Purpose::Dek(Slot::Unattended),
            Purpose::EntryLabel,
            Purpose::EntryUsername,
            Purpose::ScriptSecretName,
            Purpose::ScriptSecretValue,
            Purpose::ScriptSecretAllowed,
            Purpose::EntryTags,
            Purpose::EntryExternal,
            Purpose::EntryHost,
            Purpose::EntryFields,
            Purpose::EntryScripts,
            Purpose::EntryRestricted,
        ];
        let mut tags = Vec::new();
        for purpose in purposes {
            let bytes = Header::new(purpose, Uuid::new_v4(), None)
                .expect("header")
                .to_bytes();
            assert_eq!(Header::parse(&bytes).expect("parse").purpose, purpose);
            tags.push(bytes[7]);
        }
        assert_eq!(tags, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);

        let mut unknown = sample(None).to_bytes();
        unknown[7] = 15;
        assert!(matches!(
            Header::parse(&unknown),
            Err(VaultError::MalformedHeader("unknown purpose"))
        ));
    }

    #[test]
    fn each_save_gets_a_fresh_nonce() {
        assert_ne!(sample(None).nonce, sample(None).nonce);
    }

    /// AAD binding proof: swap in a different but well-formed header that keeps the nonce
    /// (so the keystream is unchanged) and call the open path directly, bypassing every
    /// caller-side field check. Only the AEAD authenticating the header bytes can reject it;
    /// without AAD each of these opens would succeed.
    #[test]
    fn a_different_valid_header_with_the_same_nonce_fails_authentication() {
        let key = KeyMaterial::random().expect("key");
        let original = Header::new(Purpose::Entry, Uuid::new_v4(), None).expect("header");
        let sealed = Sealed::seal(&key, &original, b"payload").expect("seal");
        let forged = [
            Header {
                subject: Uuid::new_v4(),
                ..original.clone()
            },
            Header {
                purpose: Purpose::Dek(Slot::Unattended),
                ..original.clone()
            },
            Header {
                kdf: Some(KdfSpec {
                    params: KdfParams::RECOMMENDED,
                    salt: [3; SALT_LEN],
                }),
                ..original.clone()
            },
        ];

        for header in forged {
            let swapped = Sealed {
                header: header.to_bytes(),
                ciphertext: sealed.ciphertext.clone(),
            };
            let reparsed = swapped.header().expect("forged header is well-formed");
            assert_eq!(reparsed.nonce, original.nonce);
            assert!(matches!(
                swapped.open(&reparsed, &key),
                Err(VaultError::Decrypt)
            ));
        }
        assert_eq!(
            sealed
                .open(&original, &key)
                .expect("original opens")
                .as_slice(),
            b"payload"
        );
    }
}
