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
//!
//! Labels and usernames: when at least one credential has a label or a username, a label
//! section follows the credentials with, per credential in order, a presence byte u8 and the
//! u32-prefixed label. When at least one credential has a username, a username section of
//! the same shape follows the label section (whose presence bytes may then all be zero).
//! With neither the sections are left out, so such a file is byte for byte what builds
//! without labels write, and files they wrote import without labels or usernames. A build
//! without labels (or usernames) refuses a file that has the section (trailing bytes)
//! instead of dropping them.
//!
//! Tags: when at least one credential has tags, a tags section follows the username section
//! (and forces the label and username sections, whose presence bytes may then all be zero)
//! with, per credential in order, a count u8 and that many u32-prefixed tags. Without tags the
//! section is left out, so such a file is byte for byte what builds without tags write; a build
//! without tags refuses a file that has it instead of dropping the tags.
//!
//! Hosts and custom fields: when at least one credential has a host or custom fields, a
//! details section follows the tags section (and forces the label, username and tags sections,
//! which may then be all empty) with, per credential in order, a presence byte u8 and the
//! u32-prefixed host, then a count u8 and that many pairs of u32-prefixed name and value.
//! Without them the section is left out, so such a file is byte for byte what builds without
//! them write; a build without them refuses a file that has it (an empty tags section, or
//! trailing bytes) instead of dropping them.
//!
//! External credential sources: a link entry is a credential of kind [`TAG_EXTERNAL`] whose
//! field is the source id 16 | item id 16 | expected kind u8, and it takes part in the label,
//! username and tags sections like any credential (links follow the local credentials). The
//! sources the links use are a `credential_sources` array in the entity JSON. A file with
//! either is written with [`FORMAT_VERSION_EXTERNAL`], so builds that cannot read links refuse
//! it by version; every other file keeps [`FORMAT_VERSION`] and its exact bytes.
//!
//! Allowed scripts: the scripts a vault entry allows to use its secret are an `allowed_scripts`
//! array in the entity JSON, one item per entry that lists some, with the identities as the
//! vault stores them. A file with the array is written with [`FORMAT_VERSION_SCRIPTS`]; a file
//! without it imports every entry with no list.

use std::borrow::Cow;
use std::path::PathBuf;

use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_vault::{
    CustomField, EntryFields, EntryHost, EntryKind, EntryLabel, EntryTags, EntryUsername,
    ExternalKind, ExternalLink, KdfParams, LinkEntry, NONCE_LEN, SALT_LEN, SealingKey, SourceId,
    VaultEntry, VaultError, random_nonce, random_salt,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::bundle::{Entities, ImportBundle, ItemKind, MAX_ITEMS_PER_KIND};
use crate::error::{ImportError, Result};
use crate::external::PortableLink;

pub const MAGIC: [u8; 8] = *b"TXEXPORT";
pub const FORMAT_VERSION: u16 = 1;
/// The version of a file that holds link entries or credential sources.
pub const FORMAT_VERSION_EXTERNAL: u16 = 2;
/// The version of a file whose entity data lists the scripts vault entries allow; builds that
/// cannot read the lists refuse it by version instead of importing entries without their limit.
pub const FORMAT_VERSION_SCRIPTS: u16 = 3;
/// Largest export file accepted or produced; checked before anything else is parsed.
pub const MAX_FILE_LEN: usize = 64 * 1024 * 1024;

const CIPHER_XCHACHA20_POLY1305: u8 = 1;
const KDF_ARGON2ID_V13: u8 = 1;
const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = MAGIC.len() + 2 + 1 + 1 + 3 * 4 + SALT_LEN + NONCE_LEN;

const TAG_PASSWORD: u8 = 1;
const TAG_SSH_KEY: u8 = 2;
const TAG_KEY_FILE_REF: u8 = 3;
const TAG_EXTERNAL: u8 = 4;
const LINK_LEN: usize = 16 + 16 + 1;
const LINK_EXPECTS_PASSWORD: u8 = 1;

/// Fewest characters an export passphrase has when the file holds credentials; equals the
/// vault master password minimum.
pub const MIN_CREDENTIAL_PASSPHRASE_CHARS: usize = 12;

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

    /// A passphrase for a new export. A file that includes credentials needs at least
    /// [`MIN_CREDENTIAL_PASSPHRASE_CHARS`] characters; decrypting accepts any non-empty one.
    pub fn new_for_export(passphrase: Secret<String>, includes_credentials: bool) -> Result<Self> {
        if includes_credentials
            && !passphrase.expose_secret().is_empty()
            && passphrase.expose_secret().chars().count() < MIN_CREDENTIAL_PASSPHRASE_CHARS
        {
            return Err(ImportError::PassphraseTooShort {
                min: MIN_CREDENTIAL_PASSPHRASE_CHARS,
            });
        }
        Self::new(passphrase)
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
    /// Applies the vault's own bounds, so a hostile header cannot force an oversized or
    /// long-running derivation and every file this build writes stays importable.
    fn check(params: KdfParams) -> Result<KdfParams> {
        params
            .validate()
            .map_err(|_| ImportError::Malformed("key derivation parameters out of bounds"))?;
        Ok(params)
    }

    fn derive(&self, passphrase: &Passphrase) -> Result<SealingKey> {
        Self::check(self.params)?;
        SealingKey::derive(&self.params, passphrase.as_bytes(), &self.salt)
            .map_err(ImportError::from_crypto)
    }
}

impl ImportError {
    /// Keeps the export-specific variants for failures of the vault's sealing primitives.
    fn from_crypto(err: VaultError) -> Self {
        match err {
            VaultError::Decrypt => Self::Decrypt,
            VaultError::Encrypt => Self::Encrypt,
            VaultError::Rng => Self::Rng,
            VaultError::Kdf(reason) => Self::Kdf(reason),
            other => Self::Vault(other),
        }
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
        if !matches!(
            version,
            FORMAT_VERSION | FORMAT_VERSION_EXTERNAL | FORMAT_VERSION_SCRIPTS
        ) {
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
            .map_err(ImportError::from_crypto)
    }

    /// Encrypts `payload` into a complete export file with a fresh salt and nonce.
    pub(crate) fn seal(
        payload: &[u8],
        passphrase: &Passphrase,
        params: KdfParams,
        version: u16,
    ) -> Result<Vec<u8>> {
        let kdf = Kdf {
            params,
            salt: random_salt().map_err(ImportError::from_crypto)?,
        };
        let nonce = random_nonce().map_err(ImportError::from_crypto)?;
        Self::seal_with(payload, passphrase, kdf, &nonce, version)
    }

    fn seal_with(
        payload: &[u8],
        passphrase: &Passphrase,
        kdf: Kdf,
        nonce: &[u8; NONCE_LEN],
        version: u16,
    ) -> Result<Vec<u8>> {
        if HEADER_LEN + payload.len() + TAG_LEN > MAX_FILE_LEN {
            return Err(ImportError::TooLarge {
                limit: MAX_FILE_LEN,
            });
        }
        Kdf::check(kdf.params)?;
        let mut file = Vec::with_capacity(HEADER_LEN + payload.len() + TAG_LEN);
        file.extend_from_slice(&MAGIC);
        file.extend_from_slice(&version.to_be_bytes());
        file.push(CIPHER_XCHACHA20_POLY1305);
        file.push(KDF_ARGON2ID_V13);
        file.extend_from_slice(&kdf.params.m_cost_kib.to_be_bytes());
        file.extend_from_slice(&kdf.params.t_cost.to_be_bytes());
        file.extend_from_slice(&kdf.params.p_cost.to_be_bytes());
        file.extend_from_slice(&kdf.salt);
        file.extend_from_slice(nonce);
        let ciphertext = kdf
            .derive(passphrase)?
            .seal(nonce, &file, payload)
            .map_err(ImportError::from_crypto)?;
        file.extend_from_slice(&ciphertext);
        Ok(file)
    }
}

impl ImportBundle {
    /// Encrypts the bundle under `passphrase` into a complete export file.
    pub fn seal(&self, passphrase: &Passphrase) -> Result<Vec<u8>> {
        self.seal_with(passphrase, KdfParams::RECOMMENDED)
    }

    pub(crate) fn seal_with(&self, passphrase: &Passphrase, kdf: KdfParams) -> Result<Vec<u8>> {
        let version = if !self.entities.allowed_scripts.is_empty() {
            FORMAT_VERSION_SCRIPTS
        } else if self.has_external_credentials() {
            FORMAT_VERSION_EXTERNAL
        } else {
            FORMAT_VERSION
        };
        Envelope::seal(&self.to_payload()?, passphrase, kdf, version)
    }

    /// Encodes the bundle as a native payload into one pre-sized, zeroize-on-drop buffer.
    /// `unmapped` is importer diagnostics and is not exported.
    pub(crate) fn to_payload(&self) -> Result<Zeroizing<Vec<u8>>> {
        let entities = serde_json::to_vec(&self.entities)
            .map_err(|err| ImportError::Invalid(format!("cannot encode entities: {err}")))?;
        let credentials = self
            .credentials
            .iter()
            .map(CredentialFields::of)
            .chain(self.entities.links.iter().map(CredentialFields::of_link))
            .collect::<Result<Vec<_>>>()?;
        let len = 4
            + entities.len()
            + 4
            + credentials
                .iter()
                .map(CredentialFields::encoded_len)
                .sum::<usize>()
            + TextSection::ALL
                .iter()
                .map(|section| section.encoded_len(&credentials))
                .sum::<usize>()
            + TagsSection::encoded_len(&credentials)
            + DetailsSection::encoded_len(&credentials);
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        put_prefixed(&mut out, &entities)?;
        out.extend_from_slice(&len_u32(credentials.len())?.to_be_bytes());
        for fields in &credentials {
            fields.write(&mut out)?;
        }
        for section in TextSection::ALL {
            section.write(&credentials, &mut out)?;
        }
        TagsSection::write(&credentials, &mut out)?;
        DetailsSection::write(&credentials, &mut out)?;
        Ok(out)
    }

    /// Decodes and validates a decrypted native payload; sessions an older build exported are
    /// brought to the current schema first. Pure and bounded, so it is the second fuzz entry
    /// point next to [`Envelope::parse`].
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
        let mut decoded = Vec::new();
        for _ in 0..count {
            decoded.push(CredentialFields::read(&mut r)?);
        }
        for section in TextSection::ALL {
            section.read(&mut r, &mut decoded)?;
        }
        TagsSection::read(&mut r, &mut decoded)?;
        DetailsSection::read(&mut r, &mut decoded)?;
        if !r.is_empty() {
            return Err(ImportError::Malformed("trailing bytes after payload"));
        }
        let mut entities = entities;
        let mut credentials = Vec::new();
        for item in decoded {
            match item {
                Decoded::Local(entry) => credentials.push(entry),
                Decoded::Link(entry) => entities.links.push(PortableLink { entry }),
            }
        }
        let mut bundle = Self {
            entities,
            credentials,
            unmapped: Vec::new(),
        };
        bundle.upgrade_older_sessions();
        bundle.validate()?;
        Ok(bundle)
    }
}

/// A credential's fields borrowed for encoding, laid out like the vault's own entries.
struct CredentialFields<'a> {
    id: Uuid,
    tag: u8,
    required: Cow<'a, [u8]>,
    /// `Some` only for SSH keys: the optional passphrase.
    optional: Option<Option<&'a [u8]>>,
    /// Not part of the credential's own layout; see [`TextSection`].
    label: Option<&'a str>,
    /// Not part of the credential's own layout; see [`TextSection`].
    username: Option<&'a str>,
    /// Not part of the credential's own layout; see [`TagsSection`].
    tags: &'a [String],
    /// Not part of the credential's own layout; see [`DetailsSection`].
    host: Option<&'a str>,
    /// Not part of the credential's own layout; see [`DetailsSection`].
    fields: &'a [CustomField],
}

impl<'a> CredentialFields<'a> {
    fn of(entry: &'a VaultEntry) -> Result<Self> {
        let (tag, required, optional) = match &entry.kind {
            EntryKind::Password(password) => (
                TAG_PASSWORD,
                Cow::Borrowed(password.expose_secret().as_bytes()),
                None,
            ),
            EntryKind::SshKey {
                private_key,
                passphrase,
            } => (
                TAG_SSH_KEY,
                Cow::Borrowed(private_key.expose_secret().as_slice()),
                Some(passphrase.as_ref().map(|p| p.expose_secret().as_bytes())),
            ),
            EntryKind::KeyFileRef(path) => {
                let path = path
                    .to_str()
                    .ok_or(ImportError::Malformed("key file path is not UTF-8"))?;
                (TAG_KEY_FILE_REF, Cow::Borrowed(path.as_bytes()), None)
            }
        };
        Ok(Self {
            id: entry.id.0,
            tag,
            required,
            optional,
            label: entry.label.as_deref(),
            username: entry
                .username
                .as_ref()
                .map(|username| username.expose_secret().as_str()),
            tags: &entry.tags,
            host: entry.host.as_deref(),
            fields: &entry.fields,
        })
    }

    /// A link carries only where its secret lives, never the secret.
    fn of_link(link: &'a PortableLink) -> Result<Self> {
        let entry = &link.entry;
        let mut required = Vec::with_capacity(LINK_LEN);
        required.extend_from_slice(entry.link.source.0.as_bytes());
        required.extend_from_slice(entry.link.item.as_bytes());
        required.push(match entry.link.expects {
            ExternalKind::Password => LINK_EXPECTS_PASSWORD,
        });
        Ok(Self {
            id: entry.id.0,
            tag: TAG_EXTERNAL,
            required: Cow::Owned(required),
            optional: None,
            label: entry.label.as_deref(),
            username: entry
                .username
                .as_ref()
                .map(|username| username.expose_secret().as_str()),
            tags: &entry.tags,
            host: entry.host.as_deref(),
            fields: &entry.fields,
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
        put_prefixed(out, &self.required)?;
        if let Some(field) = self.optional {
            out.push(u8::from(field.is_some()));
            if let Some(bytes) = field {
                put_prefixed(out, bytes)?;
            }
        }
        Ok(())
    }

    /// Each secret is copied exactly once, from the zeroized payload into its `Secret`.
    fn read(r: &mut Reader<'_>) -> Result<Decoded> {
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
            TAG_EXTERNAL => return Self::read_link(id, r.prefixed().ok_or_else(truncated)?),
            _ => return Err(ImportError::Malformed("unknown credential kind")),
        };
        Ok(Decoded::Local(VaultEntry {
            id,
            kind,
            label: None,
            username: None,
            tags: Vec::new(),
            host: None,
            fields: Vec::new(),
        }))
    }

    fn read_link(id: CredentialRef, field: &[u8]) -> Result<Decoded> {
        let malformed = || ImportError::Malformed("malformed credential link");
        if field.len() != LINK_LEN {
            return Err(malformed());
        }
        let (source, rest) = field.split_at(16);
        let (item, expects) = rest.split_at(16);
        let expects = match expects {
            [LINK_EXPECTS_PASSWORD] => ExternalKind::Password,
            _ => return Err(malformed()),
        };
        let uuid = |bytes: &[u8]| Uuid::from_slice(bytes).map_err(|_| malformed());
        Ok(Decoded::Link(LinkEntry {
            id,
            link: ExternalLink {
                source: SourceId(uuid(source)?),
                item: uuid(item)?,
                expects,
            },
            label: None,
            username: None,
            tags: Vec::new(),
            host: None,
            fields: Vec::new(),
        }))
    }
}

/// One credential read from a payload, before the bundle sorts links from local entries.
enum Decoded {
    Local(VaultEntry),
    Link(LinkEntry),
}

impl Decoded {
    fn set_label(&mut self, label: String) {
        match self {
            Self::Local(entry) => entry.label = Some(label),
            Self::Link(entry) => entry.label = Some(label),
        }
    }

    fn set_username(&mut self, username: Secret<String>) {
        match self {
            Self::Local(entry) => entry.username = Some(username),
            Self::Link(entry) => entry.username = Some(username),
        }
    }

    fn set_tags(&mut self, tags: Vec<String>) {
        match self {
            Self::Local(entry) => entry.tags = tags,
            Self::Link(entry) => entry.tags = tags,
        }
    }

    fn set_details(&mut self, host: Option<String>, fields: Vec<CustomField>) {
        match self {
            Self::Local(entry) => (entry.host, entry.fields) = (host, fields),
            Self::Link(entry) => (entry.host, entry.fields) = (host, fields),
        }
    }
}

/// The optional text sections after the credentials, in this order: per credential, a
/// presence byte u8 and the u32-prefixed UTF-8 text.
#[derive(Clone, Copy)]
enum TextSection {
    Label,
    Username,
}

impl TextSection {
    /// In the order they are written and read.
    const ALL: [Self; 2] = [Self::Label, Self::Username];

    fn text<'a>(self, fields: &CredentialFields<'a>) -> Option<&'a str> {
        match self {
            Self::Label => fields.label,
            Self::Username => fields.username,
        }
    }

    /// The label section is also written when only usernames exist (every presence byte
    /// zero), so builds without usernames see the username section as trailing bytes.
    fn written(self, credentials: &[CredentialFields<'_>]) -> bool {
        let any = |section: Self| {
            credentials
                .iter()
                .any(|fields| section.text(fields).is_some())
        };
        match self {
            Self::Label => {
                any(Self::Label) || any(Self::Username) || TagsSection::written(credentials)
            }
            Self::Username => any(Self::Username) || TagsSection::written(credentials),
        }
    }

    /// Zero when the section is left out.
    fn encoded_len(self, credentials: &[CredentialFields<'_>]) -> usize {
        if !self.written(credentials) {
            return 0;
        }
        credentials
            .iter()
            .map(|fields| 1 + self.text(fields).map_or(0, |text| 4 + text.len()))
            .sum()
    }

    fn write(self, credentials: &[CredentialFields<'_>], out: &mut Vec<u8>) -> Result<()> {
        if !self.written(credentials) {
            return Ok(());
        }
        for fields in credentials {
            let text = self.text(fields);
            out.push(u8::from(text.is_some()));
            if let Some(text) = text {
                put_prefixed(out, text.as_bytes())?;
            }
        }
        Ok(())
    }

    /// Reads the section if bytes remain; the text is checked against the vault's rules.
    fn read(self, r: &mut Reader<'_>, credentials: &mut [Decoded]) -> Result<()> {
        if r.is_empty() {
            return Ok(());
        }
        let (truncated, invalid, bad_flag) = match self {
            Self::Label => (
                "truncated credential label",
                "credential label is not valid",
                "bad credential label flag",
            ),
            Self::Username => (
                "truncated credential username",
                "credential username is not valid",
                "bad credential username flag",
            ),
        };
        let mut present = false;
        for entry in credentials {
            match r.u8().ok_or(ImportError::Malformed(truncated))? {
                0 => {}
                1 => {
                    present = true;
                    let raw = r.prefixed().ok_or(ImportError::Malformed(truncated))?;
                    let text =
                        std::str::from_utf8(raw).map_err(|_| ImportError::Malformed(invalid))?;
                    let invalid = |_| ImportError::Malformed(invalid);
                    match self {
                        Self::Label => entry.set_label(EntryLabel::parse(text).map_err(invalid)?),
                        Self::Username => {
                            entry.set_username(Secret::new(
                                EntryUsername::parse(text).map_err(invalid)?,
                            ));
                        }
                    }
                }
                _ => return Err(ImportError::Malformed(bad_flag)),
            }
        }
        // Written without a username only to make room for the tags section behind it.
        if matches!(self, Self::Username) && !present && r.is_empty() {
            return Err(ImportError::Malformed(
                "credential username section is empty",
            ));
        }
        Ok(())
    }
}

/// The optional tags section after the text sections: per credential, a count u8 and that many
/// u32-prefixed UTF-8 tags.
struct TagsSection;

impl TagsSection {
    /// Also written, with every count zero, to make room for the details section behind it.
    fn written(credentials: &[CredentialFields<'_>]) -> bool {
        credentials.iter().any(|fields| !fields.tags.is_empty())
            || DetailsSection::written(credentials)
    }

    /// Zero when the section is left out.
    fn encoded_len(credentials: &[CredentialFields<'_>]) -> usize {
        if !Self::written(credentials) {
            return 0;
        }
        credentials
            .iter()
            .map(|fields| 1 + fields.tags.iter().map(|tag| 4 + tag.len()).sum::<usize>())
            .sum()
    }

    fn write(credentials: &[CredentialFields<'_>], out: &mut Vec<u8>) -> Result<()> {
        if !Self::written(credentials) {
            return Ok(());
        }
        for fields in credentials {
            let count = u8::try_from(fields.tags.len())
                .map_err(|_| ImportError::Malformed("too many credential tags"))?;
            out.push(count);
            for tag in fields.tags {
                put_prefixed(out, tag.as_bytes())?;
            }
        }
        Ok(())
    }

    /// Reads the section if bytes remain; the tags are checked against the vault's rules.
    fn read(r: &mut Reader<'_>, credentials: &mut [Decoded]) -> Result<()> {
        if r.is_empty() {
            return Ok(());
        }
        let truncated = || ImportError::Malformed("truncated credential tags");
        fn invalid<E>(_: E) -> ImportError {
            ImportError::Malformed("credential tags are not valid")
        }
        let mut present = false;
        for entry in credentials {
            let count = r.u8().ok_or_else(truncated)?;
            let mut tags = Vec::with_capacity(usize::from(count));
            for _ in 0..count {
                let raw = r.prefixed().ok_or_else(truncated)?;
                tags.push(std::str::from_utf8(raw).map_err(invalid)?.to_owned());
            }
            present |= !tags.is_empty();
            entry.set_tags(EntryTags::parse(tags).map_err(invalid)?);
        }
        // Written without tags only to make room for the details section behind it.
        if !present && r.is_empty() {
            return Err(ImportError::Malformed("credential tags section is empty"));
        }
        Ok(())
    }
}

/// The optional details section after the tags section: per credential, a presence byte u8
/// and the u32-prefixed host, then a count u8 and that many u32-prefixed name and value pairs.
struct DetailsSection;

impl DetailsSection {
    fn written(credentials: &[CredentialFields<'_>]) -> bool {
        credentials
            .iter()
            .any(|fields| fields.host.is_some() || !fields.fields.is_empty())
    }

    /// Zero when the section is left out.
    fn encoded_len(credentials: &[CredentialFields<'_>]) -> usize {
        if !Self::written(credentials) {
            return 0;
        }
        credentials
            .iter()
            .map(|fields| {
                1 + fields.host.map_or(0, |host| 4 + host.len())
                    + 1
                    + fields
                        .fields
                        .iter()
                        .map(|field| 8 + field.name.len() + field.value.len())
                        .sum::<usize>()
            })
            .sum()
    }

    fn write(credentials: &[CredentialFields<'_>], out: &mut Vec<u8>) -> Result<()> {
        if !Self::written(credentials) {
            return Ok(());
        }
        for fields in credentials {
            out.push(u8::from(fields.host.is_some()));
            if let Some(host) = fields.host {
                put_prefixed(out, host.as_bytes())?;
            }
            let count = u8::try_from(fields.fields.len())
                .map_err(|_| ImportError::Malformed("too many credential custom fields"))?;
            out.push(count);
            for field in fields.fields {
                put_prefixed(out, field.name.as_bytes())?;
                put_prefixed(out, field.value.as_bytes())?;
            }
        }
        Ok(())
    }

    /// Reads the section if bytes remain; hosts and fields are checked against the vault's
    /// rules.
    fn read(r: &mut Reader<'_>, credentials: &mut [Decoded]) -> Result<()> {
        if r.is_empty() {
            return Ok(());
        }
        let truncated = || ImportError::Malformed("truncated credential details");
        fn invalid<E>(_: E) -> ImportError {
            ImportError::Malformed("credential details are not valid")
        }
        let text = |r: &mut Reader<'_>| -> Result<String> {
            let raw = r.prefixed().ok_or_else(truncated)?;
            Ok(std::str::from_utf8(raw).map_err(invalid)?.to_owned())
        };
        let mut present = false;
        for entry in credentials {
            let host = match r.u8().ok_or_else(truncated)? {
                0 => None,
                1 => Some(EntryHost::parse(&text(r)?).map_err(invalid)?),
                _ => return Err(ImportError::Malformed("bad credential host flag")),
            };
            let count = r.u8().ok_or_else(truncated)?;
            let mut fields = Vec::with_capacity(usize::from(count));
            for _ in 0..count {
                let name = text(r)?;
                fields.push(CustomField::new(name, text(r)?));
            }
            let fields = EntryFields::parse(&fields).map_err(invalid)?;
            present |= host.is_some() || !fields.is_empty();
            entry.set_details(host, fields);
        }
        // Only written when some credential has details, so one without any is not ours.
        if !present {
            return Err(ImportError::Malformed(
                "credential details section is empty",
            ));
        }
        Ok(())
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

    /// A file written by the build before the vault's sealing API: distinct m/t/p values so
    /// the field order and byte order are pinned, fixed salt and nonce so the whole file is
    /// reproducible. Any change to the layout, associated data, KDF or cipher fails here.
    const GOLDEN: &[u8] = include_bytes!("../tests/fixtures/native/golden.txexport");
    const GOLDEN_PAYLOAD: &[u8] = b"golden payload: \x00\x01\xff";

    fn golden_passphrase() -> Passphrase {
        Passphrase::new(Secret::new("golden passphrase".into())).expect("passphrase")
    }

    #[test]
    fn an_export_file_from_the_previous_implementation_still_opens() {
        let envelope = Envelope::parse(GOLDEN).expect("parse");
        assert_eq!(
            envelope.kdf.params,
            KdfParams {
                m_cost_kib: 64,
                t_cost: 2,
                p_cost: 3
            }
        );
        assert_eq!(
            envelope
                .open(&golden_passphrase())
                .expect("open")
                .as_slice(),
            GOLDEN_PAYLOAD
        );

        let wrong = Passphrase::new(Secret::new("golden passphrasf".into())).expect("passphrase");
        assert!(matches!(envelope.open(&wrong), Err(ImportError::Decrypt)));
    }

    #[test]
    fn sealing_with_the_golden_inputs_reproduces_the_golden_bytes() {
        let kdf = Kdf {
            params: KdfParams {
                m_cost_kib: 64,
                t_cost: 2,
                p_cost: 3,
            },
            salt: *b"0123456789abcdef",
        };
        let nonce = *b"nonce-nonce-nonce-nonce!";

        let file = Envelope::seal_with(
            GOLDEN_PAYLOAD,
            &golden_passphrase(),
            kdf,
            &nonce,
            FORMAT_VERSION,
        )
        .expect("seal");

        assert_eq!(file, GOLDEN);
    }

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
        let file = Envelope::seal(b"payload", &passphrase, params, FORMAT_VERSION).expect("seal");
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
