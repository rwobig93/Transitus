//! Parameter defaults read from vault entry fields when a run starts ([`VaultRef`]).
//!
//! [`super::Parameters::with_settings`] only notes which vault fields a parameter may read: no
//! vault is touched while a script is listed or its properties are shown. A run that is about
//! to start asks [`super::Parameters::vault_requests`] what to read, reads those entries in its
//! own way (the window asks to unlock a locked vault, the command line uses the unattended key)
//! into [`VaultValues`], and [`super::Parameters::with_vault`] applies them, with the checks and
//! the stale reporting of any other default.
//!
//! # Security
//!
//! Only non-secret fields exist here: username, host, label, tags and custom fields
//! ([`VaultField`] has no password variant). The value becomes the parameter's default and so
//! reaches the `args` map, logs and run history like a typed default; it is never written back
//! to the settings file. `Debug` of [`VaultFields`] prints which fields are set, not their text.

use std::collections::HashMap;
use std::fmt;

use transitus_core::model::{CredentialRef, VaultField, VaultRef};

/// The non-secret fields of one vault entry, as a run reads them. For a link entry the local
/// value of a field wins over the source's.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct VaultFields {
    pub username: Option<String>,
    pub host: Option<String>,
    pub label: Option<String>,
    /// In their stored order.
    pub tags: Vec<String>,
    /// Custom fields as name and value, in their stored order.
    pub custom: Vec<(String, String)>,
}

impl VaultFields {
    /// The text of `field`; `None` when the entry has no such field or it is empty (blank text,
    /// no tags), which counts as missing.
    pub fn value(&self, field: &VaultField) -> Option<String> {
        let text = match field {
            VaultField::Username => self.username.clone(),
            VaultField::Host => self.host.clone(),
            VaultField::Label => self.label.clone(),
            VaultField::Tags => Some(self.tags.join(", ")),
            VaultField::Custom(name) => self
                .custom
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value.clone()),
        };
        text.filter(|text| !text.trim().is_empty())
    }

    /// Whether `field` has a value here; for a link entry's local fields, whether the source
    /// still has to be asked for it.
    pub fn has(&self, field: &VaultField) -> bool {
        self.value(field).is_some()
    }
}

impl fmt::Debug for VaultFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultFields")
            .field("has_username", &self.username.is_some())
            .field("has_host", &self.host.is_some())
            .field("has_label", &self.label.is_some())
            .field("tags", &self.tags.len())
            .field("custom", &self.custom.len())
            .finish()
    }
}

/// One vault field a parameter of a run may read, with the parameter it is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultRequest {
    pub parameter: String,
    pub vault: VaultRef,
}

/// Reads the fields of a vault entry for [`super::Parameters::with_vault`]; the error says why
/// the entry cannot be read (it no longer exists, its source failed), never a value.
pub trait VaultReader {
    fn fields(&self, entry: CredentialRef) -> Result<VaultFields, String>;
}

/// The fields read for a run, by entry. An entry that was not read is missing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultValues {
    read: HashMap<CredentialRef, Result<VaultFields, String>>,
}

impl VaultValues {
    /// What was read for `entry`: its fields, or why they cannot be.
    pub fn insert(&mut self, entry: CredentialRef, read: Result<VaultFields, String>) {
        self.read.insert(entry, read);
    }

    /// Every entry of `requests` missing for `reason` (no vault at all).
    pub fn missing(requests: &[VaultRequest], reason: &str) -> Self {
        let mut values = Self::default();
        for request in requests {
            values.insert(request.vault.entry, Err(reason.to_owned()));
        }
        values
    }
}

impl VaultReader for VaultValues {
    fn fields(&self, entry: CredentialRef) -> Result<VaultFields, String> {
        self.read
            .get(&entry)
            .cloned()
            .unwrap_or_else(|| Err("the vault entry was not read".to_owned()))
    }
}

impl VaultRequest {
    /// The entries of `requests`, each once, in the order first asked.
    pub fn entries(requests: &[Self]) -> Vec<CredentialRef> {
        let mut entries: Vec<CredentialRef> = Vec::new();
        for request in requests {
            if !entries.contains(&request.vault.entry) {
                entries.push(request.vault.entry);
            }
        }
        entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_field_counts_as_missing_and_tags_are_joined_in_order() {
        let fields = VaultFields {
            username: Some("admin".into()),
            host: Some("  ".into()),
            label: None,
            tags: vec!["web".into(), "prod".into()],
            custom: vec![
                ("Site".into(), "Berlin".into()),
                ("Rack".into(), String::new()),
            ],
        };

        assert_eq!(
            fields.value(&VaultField::Username).as_deref(),
            Some("admin")
        );
        assert_eq!(fields.value(&VaultField::Host), None);
        assert_eq!(fields.value(&VaultField::Label), None);
        assert_eq!(
            fields.value(&VaultField::Tags).as_deref(),
            Some("web, prod")
        );
        assert_eq!(
            fields.value(&VaultField::Custom("Site".into())).as_deref(),
            Some("Berlin")
        );
        assert_eq!(fields.value(&VaultField::Custom("Rack".into())), None);
        assert_eq!(fields.value(&VaultField::Custom("site".into())), None);
        assert_eq!(VaultFields::default().value(&VaultField::Tags), None);
        let debug = format!("{fields:?}");
        assert!(
            !debug.contains("admin") && !debug.contains("Berlin"),
            "{debug}"
        );
    }
}
