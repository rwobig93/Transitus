use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, Tags};
use transitus_core::storage::{Migrator, StoredEntity, Versioned};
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
    /// A human name such as "prod bastion key", stored encrypted next to the secret and
    /// readable without decrypting it ([`crate::Vault::list_labels`]). Always valid per
    /// [`EntryLabel::parse`]; a stored label that is not valid reads as `None`.
    pub label: Option<String>,
    /// The account name to sign in with, stored encrypted in its own blob next to the secret
    /// and readable without decrypting it ([`crate::Vault::username`]). A [`Secret`] so the
    /// derived `Debug` never prints it. Always valid per [`EntryUsername::parse`]; a stored
    /// username that is not valid reads as `None`.
    pub username: Option<Secret<String>>,
    /// The session tags the entry is applied by: a session that carries one of them and sets
    /// no credential signs in with this entry. Sealed in its own blob like the label and
    /// readable without decrypting the secret; always valid per [`EntryTags::parse`], and a
    /// stored list that is not valid reads as empty.
    pub tags: Vec<String>,
}

impl VaultEntry {
    /// A new unlabelled entry without a username or tags and with a fresh random id.
    pub fn new(kind: EntryKind) -> Self {
        Self {
            id: CredentialRef::random(),
            kind,
            label: None,
            username: None,
            tags: Vec::new(),
        }
    }

    /// Sets the tags; see [`EntryTags::parse`] for the rules.
    pub fn with_tags<I, S>(mut self, tags: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.tags = EntryTags::parse(tags)?;
        Ok(self)
    }

    /// Sets the label, trimmed; see [`EntryLabel::parse`] for the rules.
    pub fn with_label(mut self, label: &str) -> Result<Self> {
        self.label = Some(EntryLabel::parse(label)?);
        Ok(self)
    }

    /// Sets the username, trimmed; see [`EntryUsername::parse`] for the rules.
    pub fn with_username(mut self, username: &str) -> Result<Self> {
        self.username = Some(Secret::new(EntryUsername::parse(username)?));
        Ok(self)
    }
}

/// What a vault listing shows for one entry: its label, username and tags, read without
/// decrypting the secret ([`crate::Vault::list_summaries`]). `Debug` prints the id only.
#[derive(Clone, PartialEq, Eq)]
pub struct EntrySummary {
    pub id: CredentialRef,
    pub label: Option<String>,
    pub username: Option<String>,
    pub tags: Vec<String>,
}

impl std::fmt::Debug for EntrySummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntrySummary")
            .field("id", &self.id)
            .field("has_label", &self.label.is_some())
            .field("has_username", &self.username.is_some())
            .field("tags", &self.tags.len())
            .finish()
    }
}

/// What [`crate::Vault::find_labels`] found for one asked label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelOutcome {
    /// Exactly one entry has the label.
    Found(CredentialRef),
    /// No entry has the label.
    Missing,
    /// Several entries have the label; labels are not unique.
    Ambiguous,
    /// The vault was never unlocked in this process, so no label is known.
    Unavailable,
}

/// One asked label with what [`crate::Vault::find_labels`] found for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelMatch {
    pub label: String,
    pub outcome: LabelOutcome,
}

/// The trimmed text, or which of the shared label and username rules it breaks.
fn checked_text(raw: &str, max_chars: usize) -> Result<String, &'static str> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("empty");
    }
    if text.chars().count() > max_chars {
        return Err("too long");
    }
    if text.chars().any(char::is_control) {
        return Err("control character");
    }
    Ok(text.to_owned())
}

/// The rules for an entry label: not empty, at most [`EntryLabel::MAX_CHARS`] characters
/// and no control characters, so it is safe to show in a list.
pub struct EntryLabel;

impl EntryLabel {
    pub const MAX_CHARS: usize = 128;

    /// The trimmed label, or why it is refused.
    pub fn parse(raw: &str) -> Result<String> {
        checked_text(raw, Self::MAX_CHARS).map_err(VaultError::InvalidLabel)
    }

    /// A label made from an untrusted name (an importer's session name): control characters
    /// become spaces and the rest is cut to the limit. `None` when nothing is left.
    pub fn lossy(raw: &str) -> Option<String> {
        let cleaned: String = raw
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(Self::MAX_CHARS)
            .collect();
        Self::parse(&cleaned).ok()
    }
}

/// The rules for an entry's tags: the session tag rules of [`Tags::normalize`], so a tag on an
/// entry is written exactly as it is on the sessions it applies to.
pub struct EntryTags;

impl EntryTags {
    /// The trimmed, deduplicated and sorted tags, or why they are refused.
    pub fn parse<I, S>(tags: I) -> Result<Vec<String>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Ok(Tags::normalize(tags)?)
    }

    /// The sealed form: one tag per line. A tag never holds a control character, so a line
    /// break cannot occur inside one.
    fn join(tags: &[String]) -> String {
        tags.join("\n")
    }

    fn split(text: &str) -> Result<Vec<String>> {
        Self::parse(text.split('\n'))
    }
}

/// The rules for an entry username: not empty, at most [`EntryUsername::MAX_CHARS`]
/// characters and no control characters.
pub struct EntryUsername;

impl EntryUsername {
    pub const MAX_CHARS: usize = 256;

    /// The trimmed username, or why it is refused.
    pub fn parse(raw: &str) -> Result<String> {
        checked_text(raw, Self::MAX_CHARS).map_err(VaultError::InvalidUsername)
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
    let _ = <EntrySummary as AmbiguousIfSerialize<_>>::some_item;
    let _ = <Dek as AmbiguousIfSerialize<_>>::some_item;
};

/// The on-disk form of one entry (`entries/<id>.toml`): id, header and ciphertext only.
/// There is no field that could hold plaintext, and the only constructor is
/// [`XChaChaEntryCipher`]'s encrypt, so every save path writes ciphertext (the mRemoteNG
/// #1346 "saved decrypted after upgrade" failure is not representable). Unknown fields are
/// rejected on load, so a record carrying anything extra fails loudly.
///
/// `label` and `username` are optional and omitted while unset, so a record without them
/// keeps the exact schema 1 shape older builds read and records written before either
/// existed load unchanged. A record that has a label (or a username) is refused by builds
/// without labels (or usernames) (`deny_unknown_fields`) instead of being read with the
/// field silently dropped and then saved without it.
///
/// `tags` came with schema 2. A record is written at the oldest version that reads it: 1 while
/// it has no tags, so older builds keep reading every untagged entry, and 2 with tags, which
/// older builds refuse as a newer schema instead of dropping the tags. A version 1 record reads
/// as it is.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntryRecord {
    schema_version: u32,
    id: CredentialRef,
    sealed: Sealed,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<Sealed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<Sealed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tags: Option<Sealed>,
}

impl EntryRecord {
    const SCHEMA_VERSION: u32 = 2;

    pub(crate) fn id(&self) -> CredentialRef {
        self.id
    }

    /// This record with the oldest schema version that reads it.
    fn versioned(mut self) -> Self {
        self.schema_version = if self.tags.is_some() { 2 } else { 1 };
        self
    }

    #[cfg(test)]
    pub(crate) fn stored_version(&self) -> u32 {
        self.schema_version
    }

    #[cfg(test)]
    pub(crate) fn tags_mut(&mut self) -> Option<&mut Sealed> {
        self.tags.as_mut()
    }

    #[cfg(test)]
    pub(crate) fn sealed_mut(&mut self) -> &mut Sealed {
        &mut self.sealed
    }

    #[cfg(test)]
    pub(crate) fn label_mut(&mut self) -> Option<&mut Sealed> {
        self.label.as_mut()
    }

    #[cfg(test)]
    pub(crate) fn username_mut(&mut self) -> Option<&mut Sealed> {
        self.username.as_mut()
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

    // Version 2 only added the optional `tags` blob; a version 1 record reads as it is.
    fn migrator() -> Migrator<Self> {
        Migrator::new().register(1, Ok)
    }
}

/// Per-entry encryption seam. Crate-private so no outside implementation can produce an
/// [`EntryRecord`]; it exists so tests can wrap the real cipher in an instrumented double
/// and so a future validated crypto backend can be swapped in behind the header's
/// algorithm tag without a format change.
pub(crate) trait EntryCipher: Send + Sync {
    fn encrypt(&self, dek: &Dek, entry: &VaultEntry) -> Result<EntryRecord>;
    /// Decrypts the whole entry. A label or username that cannot be read does not fail the
    /// entry: it comes back without it.
    fn decrypt(&self, dek: &Dek, record: &EntryRecord) -> Result<VaultEntry>;

    /// A copy of `record` with only the label blob replaced (`None` removes it); the secret
    /// blob is untouched. `dek` must be the key the record's secret is under.
    fn encrypt_label(
        &self,
        dek: &Dek,
        record: &EntryRecord,
        label: Option<&str>,
    ) -> Result<EntryRecord>;

    /// Decrypts only the label blob, never the secret. `None` when the record has no label.
    fn decrypt_label(&self, dek: &Dek, record: &EntryRecord) -> Result<Option<String>>;

    /// [`EntryCipher::encrypt_label`] for the username blob.
    fn encrypt_username(
        &self,
        dek: &Dek,
        record: &EntryRecord,
        username: Option<&str>,
    ) -> Result<EntryRecord>;

    /// Decrypts only the username blob, never the secret. `None` when the record has none.
    fn decrypt_username(&self, dek: &Dek, record: &EntryRecord) -> Result<Option<String>>;

    /// [`EntryCipher::encrypt_label`] for the tags blob; an empty list removes it.
    fn encrypt_tags(&self, dek: &Dek, record: &EntryRecord, tags: &[String])
    -> Result<EntryRecord>;

    /// Decrypts only the tags blob, never the secret. Empty when the record has none.
    fn decrypt_tags(&self, dek: &Dek, record: &EntryRecord) -> Result<Vec<String>>;

    /// [`EntryCipher::decrypt_with_any`] for the tags alone.
    fn decrypt_tags_with_any(&self, deks: &[&Dek], record: &EntryRecord) -> Result<Vec<String>> {
        first_authenticating(deks, |dek| self.decrypt_tags(dek, record))
    }

    /// Decrypts with the first of `deks` that authenticates the record (during a key
    /// rotation an entry is under either DEK). Only a failed authentication moves on to the
    /// next key; any other error is returned as is.
    fn decrypt_with_any(&self, deks: &[&Dek], record: &EntryRecord) -> Result<VaultEntry> {
        first_authenticating(deks, |dek| self.decrypt(dek, record))
    }

    /// [`EntryCipher::decrypt_with_any`] for the label alone.
    fn decrypt_label_with_any(
        &self,
        deks: &[&Dek],
        record: &EntryRecord,
    ) -> Result<Option<String>> {
        first_authenticating(deks, |dek| self.decrypt_label(dek, record))
    }

    /// [`EntryCipher::decrypt_with_any`] for the username alone.
    fn decrypt_username_with_any(
        &self,
        deks: &[&Dek],
        record: &EntryRecord,
    ) -> Result<Option<String>> {
        first_authenticating(deks, |dek| self.decrypt_username(dek, record))
    }
}

pub(crate) fn first_authenticating<T>(
    deks: &[&Dek],
    mut open: impl FnMut(&Dek) -> Result<T>,
) -> Result<T> {
    let mut result = Err(VaultError::Decrypt);
    for dek in deks {
        result = open(dek);
        if !matches!(result, Err(VaultError::Decrypt)) {
            break;
        }
    }
    result
}

/// The optional text blobs sealed next to an entry's secret, each under its own purpose and
/// nonce with the entry id bound in the header, so none can stand in for another blob or
/// be moved to another entry.
#[derive(Clone, Copy)]
enum Metadata {
    Label,
    Username,
    /// The tags, one per line ([`EntryTags`]).
    Tags,
}

impl Metadata {
    fn purpose(self) -> Purpose {
        match self {
            Self::Label => Purpose::EntryLabel,
            Self::Username => Purpose::EntryUsername,
            Self::Tags => Purpose::EntryTags,
        }
    }

    fn parse(self, raw: &str) -> Result<String> {
        match self {
            Self::Label => EntryLabel::parse(raw),
            Self::Username => EntryUsername::parse(raw),
            Self::Tags => EntryTags::split(raw).map(|tags| EntryTags::join(&tags)),
        }
    }

    /// `tags` sealed as one blob; `None` for no tags.
    fn seal_tags(dek: &Dek, id: CredentialRef, tags: &[String]) -> Result<Option<Sealed>> {
        if tags.is_empty() {
            return Ok(None);
        }
        Self::Tags.seal(dek, id, Some(&EntryTags::join(tags)))
    }

    fn open_tags(dek: &Dek, id: CredentialRef, sealed: Option<&Sealed>) -> Result<Vec<String>> {
        Self::Tags
            .open(dek, id, sealed)?
            .map_or_else(|| Ok(Vec::new()), |text| EntryTags::split(&text))
    }

    fn seal(self, dek: &Dek, id: CredentialRef, text: Option<&str>) -> Result<Option<Sealed>> {
        text.map(|text| {
            let text = Zeroizing::new(self.parse(text)?);
            let header = Header::new(self.purpose(), id.0, None)?;
            Sealed::seal(dek.key(), &header, text.as_bytes())
        })
        .transpose()
    }

    fn open(self, dek: &Dek, id: CredentialRef, sealed: Option<&Sealed>) -> Result<Option<String>> {
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let header = sealed.header()?;
        if header.purpose != self.purpose() || header.kdf.is_some() {
            return Err(VaultError::MalformedHeader(match self {
                Self::Label => "not an entry label",
                Self::Username => "not an entry username",
                Self::Tags => "not entry tags",
            }));
        }
        let plaintext = sealed.open(&header, dek.key())?;
        if header.subject != id.0 {
            return Err(VaultError::EntryIdMismatch);
        }
        let text = std::str::from_utf8(&plaintext).map_err(|_| {
            VaultError::MalformedEntry(match self {
                Self::Label => "label is not UTF-8",
                Self::Username => "username is not UTF-8",
                Self::Tags => "tags are not UTF-8",
            })
        })?;
        self.parse(text).map(Some)
    }
}

pub(crate) struct XChaChaEntryCipher;

impl EntryCipher for XChaChaEntryCipher {
    /// Fresh random nonce per entry per save; the header binds the entry id, so a record's
    /// ciphertext cannot be moved to another id.
    fn encrypt(&self, dek: &Dek, entry: &VaultEntry) -> Result<EntryRecord> {
        let plaintext = encode(&entry.kind)?;
        let header = Header::new(Purpose::Entry, entry.id.0, None)?;
        let username = entry
            .username
            .as_ref()
            .map(|username| username.expose_secret().as_str());
        Ok(EntryRecord {
            schema_version: EntryRecord::SCHEMA_VERSION,
            id: entry.id,
            sealed: Sealed::seal(dek.key(), &header, &plaintext)?,
            label: Metadata::Label.seal(dek, entry.id, entry.label.as_deref())?,
            username: Metadata::Username.seal(dek, entry.id, username)?,
            tags: Metadata::seal_tags(dek, entry.id, &entry.tags)?,
        }
        .versioned())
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
        let label = self.decrypt_label(dek, record).unwrap_or_else(|err| {
            tracing::warn!(error = %err, "vault entry label could not be read");
            None
        });
        let username = self.decrypt_username(dek, record).unwrap_or_else(|err| {
            tracing::warn!(error = %err, "vault entry username could not be read");
            None
        });
        let tags = self.decrypt_tags(dek, record).unwrap_or_else(|err| {
            tracing::warn!(error = %err, "vault entry tags could not be read");
            Vec::new()
        });
        Ok(VaultEntry {
            id: record.id,
            kind: decode(&plaintext)?,
            label,
            username: username.map(Secret::new),
            tags,
        })
    }

    fn encrypt_label(
        &self,
        dek: &Dek,
        record: &EntryRecord,
        label: Option<&str>,
    ) -> Result<EntryRecord> {
        Ok(EntryRecord {
            label: Metadata::Label.seal(dek, record.id, label)?,
            ..record.clone()
        })
    }

    fn decrypt_label(&self, dek: &Dek, record: &EntryRecord) -> Result<Option<String>> {
        Metadata::Label.open(dek, record.id, record.label.as_ref())
    }

    fn encrypt_username(
        &self,
        dek: &Dek,
        record: &EntryRecord,
        username: Option<&str>,
    ) -> Result<EntryRecord> {
        Ok(EntryRecord {
            username: Metadata::Username.seal(dek, record.id, username)?,
            ..record.clone()
        })
    }

    fn decrypt_username(&self, dek: &Dek, record: &EntryRecord) -> Result<Option<String>> {
        Metadata::Username.open(dek, record.id, record.username.as_ref())
    }

    fn encrypt_tags(
        &self,
        dek: &Dek,
        record: &EntryRecord,
        tags: &[String],
    ) -> Result<EntryRecord> {
        Ok(EntryRecord {
            tags: Metadata::seal_tags(dek, record.id, tags)?,
            ..record.clone()
        }
        .versioned())
    }

    fn decrypt_tags(&self, dek: &Dek, record: &EntryRecord) -> Result<Vec<String>> {
        Metadata::open_tags(dek, record.id, record.tags.as_ref())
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

    fn labelled(dek: &Dek) -> EntryRecord {
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("a".into())))
            .with_label("prod bastion")
            .expect("label");
        XChaChaEntryCipher.encrypt(dek, &entry).expect("encrypt")
    }

    #[test]
    fn a_label_opens_only_with_the_dek_it_was_sealed_under() {
        let dek = Dek::generate().expect("dek");
        let record = labelled(&dek);

        assert_eq!(
            XChaChaEntryCipher
                .decrypt_label(&dek, &record)
                .expect("label")
                .as_deref(),
            Some("prod bastion")
        );
        assert_eq!(
            XChaChaEntryCipher
                .decrypt(&dek, &record)
                .expect("decrypt")
                .label
                .as_deref(),
            Some("prod bastion")
        );
        let other = Dek::generate().expect("dek");
        assert!(matches!(
            XChaChaEntryCipher.decrypt_label(&other, &record),
            Err(VaultError::Decrypt)
        ));
        assert!(matches!(
            XChaChaEntryCipher.decrypt(&other, &record),
            Err(VaultError::Decrypt)
        ));
    }

    #[test]
    fn tampering_any_label_header_byte_drops_the_label_but_not_the_entry() {
        let dek = Dek::generate().expect("dek");
        let record = labelled(&dek);
        let header_len = record
            .clone()
            .label_mut()
            .expect("label")
            .raw_header_mut()
            .len();

        for position in 0..header_len {
            let mut tampered = record.clone();
            tampered.label_mut().expect("label").raw_header_mut()[position] ^= 1;
            assert!(
                XChaChaEntryCipher.decrypt_label(&dek, &tampered).is_err(),
                "byte {position} was not detected"
            );
            let entry = XChaChaEntryCipher
                .decrypt(&dek, &tampered)
                .expect("the secret still opens");
            assert!(matches!(entry.kind, EntryKind::Password(_)));
            assert_eq!(entry.label, None);
        }
    }

    /// The two blobs are sealed under different purposes, so neither stands in for the other.
    #[test]
    fn the_label_and_secret_blobs_cannot_be_swapped() {
        let dek = Dek::generate().expect("dek");
        let record = labelled(&dek);
        let mut swapped = record.clone();
        let label = swapped.label_mut().expect("label").clone();
        let secret = std::mem::replace(swapped.sealed_mut(), label);
        *swapped.label_mut().expect("label") = secret;

        assert!(XChaChaEntryCipher.decrypt(&dek, &swapped).is_err());
        assert!(XChaChaEntryCipher.decrypt_label(&dek, &swapped).is_err());
    }

    #[test]
    fn debug_output_never_contains_secrets() {
        let entry = VaultEntry::new(EntryKind::SshKey {
            private_key: Secret::new(b"PRIVATE-KEY-SENTINEL".to_vec()),
            passphrase: Some(Secret::new("PASSPHRASE-SENTINEL".into())),
        })
        .with_username("USERNAME-SENTINEL")
        .expect("username");
        let debug = format!("{entry:?}");
        assert!(!debug.contains("SENTINEL"));
        let summary = EntrySummary {
            id: entry.id,
            label: Some("LABEL-SENTINEL".into()),
            username: Some("USERNAME-SENTINEL".into()),
            tags: vec!["TAG-SENTINEL".into()],
        };
        assert!(!format!("{summary:?}").contains("SENTINEL"));
    }

    /// The label and username blobs are sealed under different purposes, so neither opens
    /// as the other, and a username moved to another entry does not open there.
    #[test]
    fn a_username_blob_opens_only_as_its_own_entry_username() {
        let dek = Dek::generate().expect("dek");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("a".into())))
            .with_label("name")
            .expect("label")
            .with_username("alice")
            .expect("username");
        let record = XChaChaEntryCipher.encrypt(&dek, &entry).expect("encrypt");
        assert_eq!(
            XChaChaEntryCipher
                .decrypt_username(&dek, &record)
                .expect("username")
                .as_deref(),
            Some("alice")
        );

        let mut swapped = record.clone();
        let label = swapped.label_mut().expect("label").clone();
        let username = std::mem::replace(swapped.username_mut().expect("username"), label);
        *swapped.label_mut().expect("label") = username;
        assert!(XChaChaEntryCipher.decrypt_username(&dek, &swapped).is_err());
        assert!(XChaChaEntryCipher.decrypt_label(&dek, &swapped).is_err());

        let mut forged = record.clone();
        let header = Header {
            purpose: Purpose::EntryLabel,
            ..forged
                .username_mut()
                .expect("username")
                .header()
                .expect("header")
        };
        *forged.username_mut().expect("username").raw_header_mut() = header.to_bytes();
        *forged.label_mut().expect("label") = forged.username_mut().expect("username").clone();
        assert!(matches!(
            XChaChaEntryCipher.decrypt_label(&dek, &forged),
            Err(VaultError::Decrypt)
        ));

        let other = VaultEntry::new(EntryKind::Password(Secret::new("b".into())));
        let mut recipient = XChaChaEntryCipher.encrypt(&dek, &other).expect("encrypt");
        recipient.username = record.username.clone();
        assert!(matches!(
            XChaChaEntryCipher.decrypt_username(&dek, &recipient),
            Err(VaultError::EntryIdMismatch)
        ));
        let opened = XChaChaEntryCipher
            .decrypt(&dek, &recipient)
            .expect("the secret still opens");
        assert!(opened.username.is_none());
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
