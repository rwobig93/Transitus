//! What the window's host and the headless host share about `vault.set_tags` and
//! `vault.clear_tags` ([`VaultTagWrite`]): the vault write that changes only an entry's tags,
//! and its errors as API errors.

use transitus_core::model::CredentialRef;
use transitus_script::api::{ApiError, ErrorKind};
use transitus_vault::{Vault, VaultError};

/// One tag write of a script run on the vault entry `id`, past the API's scope and tag checks.
/// An empty `tags` removes the entry's tags.
#[derive(Clone, Copy, Debug)]
pub struct VaultTagWrite<'a> {
    pub id: CredentialRef,
    pub tags: &'a [String],
}

impl VaultTagWrite<'_> {
    /// Re-seals the entry's tags; its secret, label and user name stay byte for byte the same.
    pub fn apply(&self, vault: &mut Vault) -> Result<(), VaultError> {
        vault.set_tags(self.id, self.tags)
    }

    /// The vault's `err` as the API error the host answers with; the errors a retry can cure
    /// say so.
    pub fn api_error(err: &VaultError) -> ApiError {
        match err {
            VaultError::Locked => ApiError::new(ErrorKind::Unavailable, "the vault is locked"),
            VaultError::NotInitialized => ApiError::new(ErrorKind::Unavailable, "no vault"),
            VaultError::EntryNotFound(_) => ApiError::not_found("the vault entry does not exist"),
            VaultError::KeyChanged | VaultError::RotationPending => {
                ApiError::new(ErrorKind::Unavailable, format!("{err}; try again later"))
            }
            VaultError::InvalidTags(reason) => ApiError::invalid(reason.to_string()),
            other => ApiError::new(
                ErrorKind::Storage,
                format!("the vault entry's tags cannot be changed: {other}"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::logging::Secret;
    use transitus_vault::{EntryKind, MasterPasswordKek, VaultEntry};

    use super::*;

    const PASSWORD: &str = "pw-SENTINEL-41b7";

    fn kek() -> MasterPasswordKek {
        MasterPasswordKek::for_tests(Secret::new("master".to_owned())).expect("kek")
    }

    /// A vault in `dir` holding one labelled password entry with a user name.
    fn vault_with_entry(dir: &std::path::Path) -> (Vault, CredentialRef) {
        let mut vault = Vault::create(dir, &kek()).expect("vault");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new(PASSWORD.to_owned())))
            .with_label("netops")
            .expect("label")
            .with_username("ops")
            .expect("username");
        vault.put_entry(&entry).expect("put");
        (vault, entry.id)
    }

    fn tags(list: &[&str]) -> Vec<String> {
        list.iter().map(|tag| (*tag).to_owned()).collect()
    }

    #[test]
    fn a_write_changes_only_the_tags_and_an_empty_write_clears_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut vault, id) = vault_with_entry(dir.path());
        let core = tags(&["core", "lab"]);

        VaultTagWrite { id, tags: &core }
            .apply(&mut vault)
            .expect("set");

        let entry = vault.get_entry(id).expect("entry").into_value();
        assert_eq!(entry.tags, core);
        assert_eq!(entry.label.as_deref(), Some("netops"));
        assert_eq!(
            entry
                .username
                .as_ref()
                .map(|name| name.expose_secret().as_str()),
            Some("ops")
        );
        match &entry.kind {
            EntryKind::Password(password) => assert_eq!(password.expose_secret(), PASSWORD),
            _ => panic!("not a password entry"),
        }

        VaultTagWrite { id, tags: &[] }
            .apply(&mut vault)
            .expect("clear");

        assert!(
            vault
                .get_entry(id)
                .expect("entry")
                .into_value()
                .tags
                .is_empty()
        );
    }

    #[test]
    fn a_locked_vault_or_an_unknown_id_changes_nothing_and_maps_to_the_api_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut vault, id) = vault_with_entry(dir.path());
        let core = tags(&["core"]);

        let unknown = VaultTagWrite {
            id: CredentialRef::random(),
            tags: &core,
        }
        .apply(&mut vault)
        .expect_err("unknown id");
        vault.lock();
        let locked = VaultTagWrite { id, tags: &core }
            .apply(&mut vault)
            .expect_err("locked");

        assert_eq!(VaultTagWrite::api_error(&unknown).kind, ErrorKind::NotFound);
        let locked = VaultTagWrite::api_error(&locked);
        assert_eq!(locked.kind, ErrorKind::Unavailable);
        assert_eq!(locked.message, "the vault is locked");
        vault.unlock(&kek()).expect("unlock");
        assert!(
            vault
                .get_entry(id)
                .expect("entry")
                .into_value()
                .tags
                .is_empty()
        );
    }
}
