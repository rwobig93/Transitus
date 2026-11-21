//! Script secrets: named values (an API token, say) that scripts read through the local API,
//! kept in their own store (`script-secrets/<id>.toml`) so no credential listing, picker or
//! label lookup ever sees one. A record holds three blobs sealed with the vault DEK, each
//! under its own [`Purpose`] with the record id bound in the header: the name, the value and
//! the allowed list (the [`ScriptIdentity`]s that may use it). Nothing about a script secret
//! is plaintext on disk. The vault operations are in [`store`].

use serde::{Deserialize, Serialize};
use transitus_core::logging::Secret;
use transitus_core::model::{ScriptIdentity, ScriptSecretName, ScriptSecretValueRule};
use transitus_core::storage::{StoredEntity, Versioned};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::dek::Dek;
use crate::entry::first_authenticating;
use crate::error::{Result, VaultError};
use crate::header::{Header, Purpose, Sealed};

mod store;

/// Most script secrets one vault holds.
pub const MAX_SCRIPT_SECRETS: usize = 256;

/// Most scripts one script secret's allowed list names.
pub const MAX_ALLOWED_SCRIPTS: usize = 64;

/// Id of a stored script secret; its own type so it can never be taken for a credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct ScriptSecretId(pub(crate) Uuid);

impl ScriptSecretId {
    fn random() -> Self {
        Self(Uuid::new_v4())
    }
}

/// The scripts allowed to use one script secret: at most [`MAX_ALLOWED_SCRIPTS`], in the
/// order given, duplicates collapsed. Sealed as a JSON array of identity strings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AllowedScripts(Vec<ScriptIdentity>);

impl AllowedScripts {
    pub(crate) fn new(scripts: Vec<ScriptIdentity>) -> Result<Self> {
        let mut unique: Vec<ScriptIdentity> = Vec::with_capacity(scripts.len());
        for script in scripts {
            if !unique.contains(&script) {
                unique.push(script);
            }
        }
        if unique.len() > MAX_ALLOWED_SCRIPTS {
            return Err(VaultError::TooManyAllowedScripts);
        }
        Ok(Self(unique))
    }

    pub(crate) fn contains(&self, script: &ScriptIdentity) -> bool {
        self.0.contains(script)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn into_vec(self) -> Vec<ScriptIdentity> {
        self.0
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&self.0).map_err(|_| VaultError::MalformedEntry("allowed scripts"))
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let scripts: Vec<ScriptIdentity> = serde_json::from_slice(bytes)
            .map_err(|_| VaultError::MalformedEntry("allowed scripts are not a list of scripts"))?;
        Self::new(scripts)
    }
}

/// One sealed part of a [`ScriptSecretRecord`].
#[derive(Clone, Copy)]
enum Blob {
    Name,
    Value,
    Allowed,
}

impl Blob {
    fn purpose(self) -> Purpose {
        match self {
            Self::Name => Purpose::ScriptSecretName,
            Self::Value => Purpose::ScriptSecretValue,
            Self::Allowed => Purpose::ScriptSecretAllowed,
        }
    }

    fn seal(self, dek: &Dek, id: ScriptSecretId, plaintext: &[u8]) -> Result<Sealed> {
        let header = Header::new(self.purpose(), id.0, None)?;
        Sealed::seal(dek.key(), &header, plaintext)
    }

    fn open(self, dek: &Dek, id: ScriptSecretId, sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>> {
        let header = sealed.header()?;
        if header.purpose != self.purpose() || header.kdf.is_some() {
            return Err(VaultError::MalformedHeader(match self {
                Self::Name => "not a script secret name",
                Self::Value => "not a script secret value",
                Self::Allowed => "not a script secret allowed list",
            }));
        }
        let plaintext = sealed.open(&header, dek.key())?;
        if header.subject != id.0 {
            return Err(VaultError::EntryIdMismatch);
        }
        Ok(plaintext)
    }
}

/// The on-disk form of one script secret: id and three sealed blobs, no field that could hold
/// plaintext. Built only by [`ScriptSecretRecord::seal`] and the `with_*` re-seals, so every
/// save writes ciphertext. Unknown fields are rejected on load.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScriptSecretRecord {
    schema_version: u32,
    id: ScriptSecretId,
    name: Sealed,
    value: Sealed,
    allowed: Sealed,
}

impl ScriptSecretRecord {
    const SCHEMA_VERSION: u32 = 1;

    fn seal(
        dek: &Dek,
        id: ScriptSecretId,
        name: &ScriptSecretName,
        value: &Secret<String>,
        allowed: &AllowedScripts,
    ) -> Result<Self> {
        Ok(Self {
            schema_version: Self::SCHEMA_VERSION,
            id,
            name: Blob::Name.seal(dek, id, name.as_str().as_bytes())?,
            value: Self::seal_value(dek, id, value)?,
            allowed: Blob::Allowed.seal(dek, id, &allowed.encode()?)?,
        })
    }

    fn seal_value(dek: &Dek, id: ScriptSecretId, value: &Secret<String>) -> Result<Sealed> {
        ScriptSecretValueRule::check(value.expose_secret())?;
        Blob::Value.seal(dek, id, value.expose_secret().as_bytes())
    }

    pub(crate) fn id(&self) -> ScriptSecretId {
        self.id
    }

    /// A copy with only the name blob re-sealed under `dek`.
    fn with_name(&self, dek: &Dek, name: &ScriptSecretName) -> Result<Self> {
        Ok(Self {
            name: Blob::Name.seal(dek, self.id, name.as_str().as_bytes())?,
            ..self.clone()
        })
    }

    /// A copy with only the value blob re-sealed under `dek`.
    fn with_value(&self, dek: &Dek, value: &Secret<String>) -> Result<Self> {
        Ok(Self {
            value: Self::seal_value(dek, self.id, value)?,
            ..self.clone()
        })
    }

    /// A copy with only the allowed list re-sealed under `dek`.
    fn with_allowed(&self, dek: &Dek, allowed: &AllowedScripts) -> Result<Self> {
        Ok(Self {
            allowed: Blob::Allowed.seal(dek, self.id, &allowed.encode()?)?,
            ..self.clone()
        })
    }

    /// The name, with the first of `deks` that authenticates it.
    pub(crate) fn open_name(&self, deks: &[&Dek]) -> Result<ScriptSecretName> {
        first_authenticating(deks, |dek| {
            let plaintext = Blob::Name.open(dek, self.id, &self.name)?;
            std::str::from_utf8(&plaintext)
                .ok()
                .and_then(|text| ScriptSecretName::parse(text).ok())
                .ok_or(VaultError::MalformedEntry(
                    "script secret name is not valid",
                ))
        })
    }

    /// The value, with the first of `deks` that authenticates it.
    pub(crate) fn open_value(&self, deks: &[&Dek]) -> Result<Secret<String>> {
        first_authenticating(deks, |dek| {
            let plaintext = Blob::Value.open(dek, self.id, &self.value)?;
            let text = std::str::from_utf8(&plaintext)
                .map_err(|_| VaultError::MalformedEntry("script secret value is not UTF-8"))?;
            let value = Secret::new(text.to_owned());
            ScriptSecretValueRule::check(value.expose_secret())
                .map_err(|_| VaultError::MalformedEntry("script secret value is not valid"))?;
            Ok(value)
        })
    }

    /// The allowed list, with the first of `deks` that authenticates it.
    pub(crate) fn open_allowed(&self, deks: &[&Dek]) -> Result<AllowedScripts> {
        first_authenticating(deks, |dek| {
            AllowedScripts::decode(&Blob::Allowed.open(dek, self.id, &self.allowed)?)
        })
    }

    /// Whether every blob opens with `dek` alone.
    pub(crate) fn opens_with(&self, dek: &Dek) -> Result<bool> {
        let opened = Blob::Name
            .open(dek, self.id, &self.name)
            .and_then(|_| Blob::Value.open(dek, self.id, &self.value))
            .and_then(|_| Blob::Allowed.open(dek, self.id, &self.allowed));
        match opened {
            Ok(_) => Ok(true),
            Err(VaultError::Decrypt) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Every blob opened with any of `deks` and sealed again under `dek`, in one record.
    pub(crate) fn resealed(&self, deks: &[&Dek], dek: &Dek) -> Result<Self> {
        let name = self.open_name(deks)?;
        let value = self.open_value(deks)?;
        let allowed = self.open_allowed(deks)?;
        Self::seal(dek, self.id, &name, &value, &allowed)
    }

    #[cfg(test)]
    pub(crate) fn blobs_mut(&mut self) -> [&mut Sealed; 3] {
        [&mut self.name, &mut self.value, &mut self.allowed]
    }
}

impl Versioned for ScriptSecretRecord {
    const SCHEMA_VERSION: u32 = Self::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl StoredEntity for ScriptSecretRecord {
    type Id = ScriptSecretId;
    const KIND_DIR: &'static str = "script-secrets";

    fn id(&self) -> Self::Id {
        self.id
    }

    fn id_uuid(id: Self::Id) -> Uuid {
        id.0
    }

    fn id_from_uuid(uuid: Uuid) -> Self::Id {
        ScriptSecretId(uuid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(text: &str) -> ScriptIdentity {
        ScriptIdentity::parse(text).expect("identity")
    }

    fn sample(dek: &Dek) -> ScriptSecretRecord {
        ScriptSecretRecord::seal(
            dek,
            ScriptSecretId::random(),
            &ScriptSecretName::parse("netbox").expect("name"),
            &Secret::new("token-value".to_owned()),
            &AllowedScripts::new(vec![identity("a.py")]).expect("allowed"),
        )
        .expect("seal")
    }

    #[test]
    fn the_allowed_list_collapses_duplicates_and_caps_at_64() {
        let list = AllowedScripts::new(vec![identity("a.py"), identity("b.py"), identity("a.py")])
            .expect("allowed");
        assert_eq!(
            list.clone().into_vec(),
            [identity("a.py"), identity("b.py")]
        );
        assert_eq!(
            AllowedScripts::decode(&list.encode().expect("encode")).expect("decode"),
            list
        );

        let many = |n: usize| (0..n).map(|i| identity(&format!("s{i}.py"))).collect();
        assert!(AllowedScripts::new(many(MAX_ALLOWED_SCRIPTS)).is_ok());
        assert!(matches!(
            AllowedScripts::new(many(MAX_ALLOWED_SCRIPTS + 1)),
            Err(VaultError::TooManyAllowedScripts)
        ));
    }

    #[test]
    fn a_stored_list_with_an_invalid_identity_is_refused() {
        for bad in [&b"[\"../x.py\"]"[..], b"{}", b"[1]", b"not json"] {
            assert!(matches!(
                AllowedScripts::decode(bad),
                Err(VaultError::MalformedEntry(_))
            ));
        }
    }

    #[test]
    fn every_blob_opens_under_its_own_purpose_only() {
        let dek = Dek::generate().expect("dek");
        let record = sample(&dek);
        assert_eq!(record.open_name(&[&dek]).expect("name").as_str(), "netbox");
        assert_eq!(
            record.open_value(&[&dek]).expect("value").expose_secret(),
            "token-value"
        );
        assert!(
            record
                .open_allowed(&[&dek])
                .expect("allowed")
                .contains(&identity("a.py"))
        );

        for (from, to) in [(0, 1), (1, 0), (2, 1), (1, 2), (0, 2)] {
            let mut swapped = record.clone();
            let source = swapped.blobs_mut()[from].clone();
            *swapped.blobs_mut()[to] = source;
            let opened = [
                swapped.open_name(&[&dek]).is_ok(),
                swapped.open_value(&[&dek]).is_ok(),
                swapped.open_allowed(&[&dek]).is_ok(),
            ];
            assert!(!opened[to], "blob {from} opened in place of blob {to}");
        }
    }

    #[test]
    fn tampering_any_header_byte_of_any_blob_fails() {
        let dek = Dek::generate().expect("dek");
        let record = sample(&dek);
        for blob in 0..3 {
            let header_len = record.clone().blobs_mut()[blob].raw_header_mut().len();
            for position in 0..header_len {
                let mut tampered = record.clone();
                tampered.blobs_mut()[blob].raw_header_mut()[position] ^= 0x01;
                assert!(
                    !tampered.opens_with(&dek).unwrap_or(false),
                    "blob {blob} byte {position}"
                );
            }
        }
        assert!(record.opens_with(&dek).expect("opens"));
    }

    #[test]
    fn a_record_does_not_open_under_another_dek_or_id() {
        let dek = Dek::generate().expect("dek");
        let record = sample(&dek);
        let other = Dek::generate().expect("dek");
        assert!(!record.opens_with(&other).expect("authentication failure"));
        assert!(matches!(
            record.open_value(&[&other]),
            Err(VaultError::Decrypt)
        ));
        assert_eq!(
            record
                .open_value(&[&other, &dek])
                .expect("second key opens")
                .expose_secret(),
            "token-value"
        );

        let mut moved = record.clone();
        moved.id = ScriptSecretId::random();
        assert!(matches!(
            moved.open_value(&[&dek]),
            Err(VaultError::EntryIdMismatch)
        ));
    }
}
