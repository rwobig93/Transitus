//! The native export file: a fixed plaintext header followed by one XChaCha20-Poly1305
//! ciphertext of the payload, keyed by Argon2id(passphrase, salt).
//!
//! Header (big-endian, [`HEADER_LEN`] bytes): magic `TXEXPORT` | version u16 | cipher u8 |
//! KDF u8 | m_cost u32 | t_cost u32 | p_cost u32 | salt 16 | nonce 24. The exact header bytes
//! are the AEAD associated data, so changing any of them fails decryption.
//!
//! Payload (plaintext, only ever held in zeroized memory): u32-prefixed JSON of
//! [`Entities`] | credential count u32 | per credential: id 16 | kind tag u8 | u32-prefixed
//! field | for SSH keys a passphrase flag u8 and optional u32-prefixed passphrase. Credentials
//! stay out of serde so their bytes are copied exactly once into pre-sized buffers.

use std::path::PathBuf;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_vault::{EntryKind, KdfParams, VaultEntry};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::bundle::{Entities, ImportBundle, ItemKind, MAX_ITEMS_PER_KIND};
use crate::error::{ImportError, Result};

pub const MAGIC: [u8; 8] = *b"TXEXPORT";
pub const FORMAT_VERSION: u16 = 1;
/// Largest export file accepted or produced; checked before anything else is parsed.
pub const MAX_FILE_LEN: usize = 64 * 1024 * 1024;

const CIPHER_XCHACHA20_POLY1305: u8 = 1;
const KDF_ARGON2ID_V13: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
pub const HEADER_LEN: usize = MAGIC.len() + 2 + 1 + 1 + 3 * 4 + SALT_LEN + NONCE_LEN;

const TAG_PASSWORD: u8 = 1;
const TAG_SSH_KEY: u8 = 2;
const TAG_KEY_FILE_REF: u8 = 3;

/// A non-empty export passphrase, zeroized on drop. It protects one export file and is
/// unrelated to the vault's master password.
pub struct Passphrase(Secret<String>);

impl Passphrase {
    pub fn new(passphrase: Secret<String>) -> Result<Self> {
        if passphrase.expose_secret().is_empty() {
            return Err(ImportError::EmptyPassphrase);
        }
        Ok(Self(passphrase))
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.expose_secret().as_bytes()
    }
}

/// Argon2id parameters and salt of one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Kdf {
    params: KdfParams,
    salt: [u8; SALT_LEN],
}

impl Kdf {
    // Same ceilings as the vault: a hostile header cannot force an oversized or long-running
    // derivation, and every file this build writes stays importable.
    const MAX_M_COST_KIB: u32 = 256 * 1024;
    const MAX_T_COST: u32 = 10;
    const MAX_P_COST: u32 = 16;

    fn check(params: KdfParams) -> Result<KdfParams> {
        let in_bounds = (1..=Self::MAX_P_COST).contains(&params.p_cost)
            && (1..=Self::MAX_T_COST).contains(&params.t_cost)
            && (8 * params.p_cost..=Self::MAX_M_COST_KIB).contains(&params.m_cost_kib);
        if in_bounds {
            Ok(params)
        } else {
            Err(ImportError::Malformed(
                "key derivation parameters out of bounds",
            ))
        }
    }

    /// The Argon2 block memory holds passphrase-derived state, so it lives in a buffer that
    /// is zeroized on drop rather than in `argon2`'s own allocation.
    fn derive(&self, passphrase: &Passphrase) -> Result<ExportKey> {
        Self::check(self.params)?;
        let kdf_error = |err: argon2::Error| ImportError::Kdf(err.to_string());
        let params = Params::new(
            self.params.m_cost_kib,
            self.params.t_cost,
            self.params.p_cost,
            Some(KEY_LEN),
        )
        .map_err(kdf_error)?;
        let mut blocks = Zeroizing::new(vec![Block::new(); params.block_count()]);
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                passphrase.as_bytes(),
                &self.salt,
                key.as_mut_slice(),
                blocks.as_mut_slice(),
            )
            .map_err(kdf_error)?;
        Ok(ExportKey(key))
    }
}

/// The derived file key, zeroized on drop.
struct ExportKey(Zeroizing<[u8; KEY_LEN]>);

impl ExportKey {
    fn cipher(&self) -> XChaCha20Poly1305 {
        // The cipher zeroizes its own key copy on drop (`zeroize` feature).
        XChaCha20Poly1305::new((&*self.0).into())
    }

    fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        self.cipher()
            .encrypt(&XNonce::from(*nonce), Payload { msg, aad })
            .map_err(|_| ImportError::Encrypt)
    }

    /// Authenticates header and ciphertext before returning any plaintext.
    fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], msg: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.cipher()
            .decrypt(&XNonce::from(*nonce), Payload { msg, aad })
            .map(Zeroizing::new)
            .map_err(|_| ImportError::Decrypt)
    }
}

/// A parsed, not yet decrypted export file. [`Envelope::parse`] is pure and bounded: it
/// rejects oversized, foreign, future-version and hostile-parameter files before any key
/// derivation, which makes it a fuzz entry point.
#[derive(Debug)]
pub struct Envelope<'a> {
    header: &'a [u8],
    kdf: Kdf,
    nonce: [u8; NONCE_LEN],
    ciphertext: &'a [u8],
}

impl<'a> Envelope<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_FILE_LEN {
            return Err(ImportError::TooLarge {
                limit: MAX_FILE_LEN,
            });
        }
        let mut r = Reader::new(bytes);
        if r.take(MAGIC.len()) != Some(&MAGIC[..]) {
            return Err(ImportError::NotAnExport);
        }
        let truncated = || ImportError::Malformed("truncated header");
        let version = r.u16().ok_or_else(truncated)?;
        if version != FORMAT_VERSION {
            return Err(ImportError::UnsupportedVersion(version));
        }
        if r.u8().ok_or_else(truncated)? != CIPHER_XCHACHA20_POLY1305 {
            return Err(ImportError::Malformed("unknown cipher"));
        }
        if r.u8().ok_or_else(truncated)? != KDF_ARGON2ID_V13 {
            return Err(ImportError::Malformed("unknown key derivation"));
        }
        let params = Kdf::check(KdfParams {
            m_cost_kib: r.u32().ok_or_else(truncated)?,
            t_cost: r.u32().ok_or_else(truncated)?,
            p_cost: r.u32().ok_or_else(truncated)?,
        })?;
        let salt = r.array().ok_or_else(truncated)?;
        let nonce = r.array().ok_or_else(truncated)?;
        let (header, ciphertext) = bytes.split_at(HEADER_LEN);
        if ciphertext.len() < TAG_LEN {
            return Err(ImportError::Malformed("truncated ciphertext"));
        }
        Ok(Self {
            header,
            kdf: Kdf { params, salt },
            nonce,
            ciphertext,
        })
    }

    /// Derives the key and decrypts; a wrong passphrase or any modified byte is
    /// [`ImportError::Decrypt`], never partial plaintext.
    pub fn open(&self, passphrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>> {
        self.kdf
            .derive(passphrase)?
            .open(&self.nonce, self.header, self.ciphertext)
    }

    /// Encrypts `payload` into a complete export file with a fresh salt and nonce.
    pub(crate) fn seal(
        payload: &[u8],
        passphrase: &Passphrase,
        params: KdfParams,
    ) -> Result<Vec<u8>> {
        if HEADER_LEN + payload.len() + TAG_LEN > MAX_FILE_LEN {
            return Err(ImportError::TooLarge {
                limit: MAX_FILE_LEN,
            });
        }
        let kdf = Kdf {
            params: Kdf::check(params)?,
            salt: random()?,
        };
        let nonce: [u8; NONCE_LEN] = random()?;
        let mut file = Vec::with_capacity(HEADER_LEN + payload.len() + TAG_LEN);
        file.extend_from_slice(&MAGIC);
        file.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        file.push(CIPHER_XCHACHA20_POLY1305);
        file.push(KDF_ARGON2ID_V13);
        file.extend_from_slice(&kdf.params.m_cost_kib.to_be_bytes());
        file.extend_from_slice(&kdf.params.t_cost.to_be_bytes());
        file.extend_from_slice(&kdf.params.p_cost.to_be_bytes());
        file.extend_from_slice(&kdf.salt);
        file.extend_from_slice(&nonce);
        let ciphertext = kdf.derive(passphrase)?.seal(&nonce, &file, payload)?;
        file.extend_from_slice(&ciphertext);
        Ok(file)
    }
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| ImportError::Rng)?;
    Ok(bytes)
}

impl ImportBundle {
    /// Encodes the bundle as a native payload into one pre-sized, zeroize-on-drop buffer.
    /// `unmapped` is importer diagnostics and is not exported.
    pub(crate) fn to_payload(&self) -> Result<Zeroizing<Vec<u8>>> {
        let entities = serde_json::to_vec(&self.entities)
            .map_err(|err| ImportError::Invalid(format!("cannot encode entities: {err}")))?;
        let credentials = self
            .credentials
            .iter()
            .map(CredentialFields::of)
            .collect::<Result<Vec<_>>>()?;
        let len = 4
            + entities.len()
            + 4
            + credentials
                .iter()
                .map(CredentialFields::encoded_len)
                .sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        put_prefixed(&mut out, &entities)?;
        out.extend_from_slice(&len_u32(credentials.len())?.to_be_bytes());
        for fields in &credentials {
            fields.write(&mut out)?;
        }
        Ok(out)
    }

    /// Decodes and validates a decrypted native payload. Pure and bounded, so it is the
    /// second fuzz entry point next to [`Envelope::parse`].
    pub fn from_payload(bytes: &[u8]) -> Result<Self> {
        let truncated = || ImportError::Malformed("truncated payload");
        let mut r = Reader::new(bytes);
        let json = r.prefixed().ok_or_else(truncated)?;
        let entities: Entities = serde_json::from_slice(json).map_err(|err| {
            ImportError::Invalid(format!(
                "entity data is not valid ({:?} error at line {}, column {})",
                err.classify(),
                err.line(),
                err.column()
            ))
        })?;
        let count = usize::try_from(r.u32().ok_or_else(truncated)?)
            .map_err(|_| ImportError::TooMany(ItemKind::Credential))?;
        if count > MAX_ITEMS_PER_KIND {
            return Err(ImportError::TooMany(ItemKind::Credential));
        }
        let mut credentials = Vec::new();
        for _ in 0..count {
            credentials.push(CredentialFields::read(&mut r)?);
        }
        if !r.is_empty() {
            return Err(ImportError::Malformed("trailing bytes after payload"));
        }
        let bundle = Self {
            entities,
            credentials,
            unmapped: Vec::new(),
        };
        bundle.validate()?;
        Ok(bundle)
    }
}

/// A credential's fields borrowed for encoding, laid out like the vault's own entries.
struct CredentialFields<'a> {
    id: Uuid,
    tag: u8,
    required: &'a [u8],
    /// `Some` only for SSH keys: the optional passphrase.
    optional: Option<Option<&'a [u8]>>,
}

impl<'a> CredentialFields<'a> {
    fn of(entry: &'a VaultEntry) -> Result<Self> {
        let (tag, required, optional) = match &entry.kind {
            EntryKind::Password(password) => {
                (TAG_PASSWORD, password.expose_secret().as_bytes(), None)
            }
            EntryKind::SshKey {
                private_key,
                passphrase,
            } => (
                TAG_SSH_KEY,
                private_key.expose_secret().as_slice(),
                Some(passphrase.as_ref().map(|p| p.expose_secret().as_bytes())),
            ),
            EntryKind::KeyFileRef(path) => {
                let path = path
                    .to_str()
                    .ok_or(ImportError::Malformed("key file path is not UTF-8"))?;
                (TAG_KEY_FILE_REF, path.as_bytes(), None)
            }
        };
        Ok(Self {
            id: entry.id.0,
            tag,
            required,
            optional,
        })
    }

    fn encoded_len(&self) -> usize {
        16 + 1
            + 4
            + self.required.len()
            + self
                .optional
                .map_or(0, |field| 1 + field.map_or(0, |bytes| 4 + bytes.len()))
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(self.id.as_bytes());
        out.push(self.tag);
        put_prefixed(out, self.required)?;
        if let Some(field) = self.optional {
            out.push(u8::from(field.is_some()));
            if let Some(bytes) = field {
                put_prefixed(out, bytes)?;
            }
        }
        Ok(())
    }

    /// Each secret is copied exactly once, from the zeroized payload into its `Secret`.
    fn read(r: &mut Reader<'_>) -> Result<VaultEntry> {
        let truncated = || ImportError::Malformed("truncated credential");
        let id = CredentialRef(Uuid::from_bytes(r.array().ok_or_else(truncated)?));
        let text = |r: &mut Reader<'_>| -> Result<Secret<String>> {
            let raw = r.prefixed().ok_or_else(truncated)?;
            let text = std::str::from_utf8(raw)
                .map_err(|_| ImportError::Malformed("credential text is not UTF-8"))?;
            Ok(Secret::new(text.to_owned()))
        };
        let kind = match r.u8().ok_or_else(truncated)? {
            TAG_PASSWORD => EntryKind::Password(text(r)?),
            TAG_SSH_KEY => {
                let private_key = Secret::new(r.prefixed().ok_or_else(truncated)?.to_vec());
                let passphrase = match r.u8().ok_or_else(truncated)? {
                    0 => None,
                    1 => Some(text(r)?),
                    _ => return Err(ImportError::Malformed("bad passphrase flag")),
                };
                EntryKind::SshKey {
                    private_key,
                    passphrase,
                }
            }
            TAG_KEY_FILE_REF => EntryKind::KeyFileRef(PathBuf::from(text(r)?.expose_secret())),
            _ => return Err(ImportError::Malformed("unknown credential kind")),
        };
        Ok(VaultEntry { id, kind })
    }
}

fn len_u32(len: usize) -> Result<u32> {
    u32::try_from(len).map_err(|_| ImportError::TooLarge {
        limit: MAX_FILE_LEN,
    })
}

fn put_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    out.extend_from_slice(&len_u32(bytes.len())?.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Bounds-checked cursor over untrusted bytes; every read returns `None` instead of
/// panicking on truncated input.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if len > self.bytes.len() {
            return None;
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn prefixed(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        self.take(len)
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every header byte is either checked by [`Envelope::parse`] or feeds the key or nonce,
    /// so tampering with a file cannot isolate the associated data. This swaps in different
    /// header bytes while keeping the same KDF input, nonce and ciphertext: only the AEAD
    /// authenticating the header can reject it.
    #[test]
    fn the_header_bytes_are_the_associated_data() {
        let passphrase = Passphrase::new(Secret::new("pw".into())).expect("passphrase");
        let params = KdfParams {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let file = Envelope::seal(b"payload", &passphrase, params).expect("seal");
        let envelope = Envelope::parse(&file).expect("parse");
        assert_eq!(
            envelope.open(&passphrase).expect("open").as_slice(),
            b"payload"
        );

        let mut other_header = file[..HEADER_LEN].to_vec();
        other_header[HEADER_LEN - 1] ^= 0x01;
        let forged = Envelope {
            header: &other_header,
            kdf: envelope.kdf,
            nonce: envelope.nonce,
            ciphertext: envelope.ciphertext,
        };

        assert!(matches!(
            forged.open(&passphrase),
            Err(ImportError::Decrypt)
        ));
    }
}
