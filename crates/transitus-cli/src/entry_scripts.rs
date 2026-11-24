//! The allowed scripts of a vault entry, checked the same way for a window's run and a
//! headless one.

use transitus_core::model::ScriptIdentity;
use transitus_script::api::{ApiError, ErrorKind};
use transitus_vault::VaultError;

/// Whether the script of a caller may read or type the secret of one vault entry.
pub struct EntryScripts;

impl EntryScripts {
    /// Fails unless the script `script` of a caller may use the entry whose list `allowed` was
    /// read: an entry without a list lets every caller through (its vault grant was checked
    /// before), one with a list only a caller whose script identity it names. A list that cannot be
    /// read refuses the use; a missing entry or a locked vault fails as the read would.
    pub fn check(
        script: Option<&ScriptIdentity>,
        allowed: Result<Vec<ScriptIdentity>, VaultError>,
    ) -> Result<(), ApiError> {
        match allowed {
            Ok(scripts) if scripts.is_empty() => Ok(()),
            Ok(scripts) if script.is_some_and(|script| scripts.contains(script)) => Ok(()),
            Ok(_) => Err(ApiError::denied(
                "the vault entry allows only the scripts it lists, and this script is not one \
                 of them",
            )),
            Err(VaultError::EntryNotFound(_)) => {
                Err(ApiError::not_found("the vault entry does not exist"))
            }
            Err(VaultError::Locked) => Err(ApiError::new(
                ErrorKind::Unavailable,
                "the vault is locked or cannot be read",
            )),
            Err(err) => Err(ApiError::denied(format!(
                "the scripts allowed to read the vault entry cannot be read: {err}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transitus_core::model::CredentialRef;
    use transitus_script::api::CallOrigin;

    fn identity(text: &str) -> ScriptIdentity {
        ScriptIdentity::parse(text).expect("identity")
    }

    fn origin(script: Option<&str>) -> CallOrigin {
        let origin = CallOrigin::new("job.lua", false);
        match script {
            Some(script) => origin.with_script(Some(identity(script))),
            None => origin,
        }
    }

    #[test]
    fn a_script_off_the_list_and_a_caller_without_identity_are_denied() {
        let listed = || Ok(vec![identity("network/sync.lua")]);

        for caller in [origin(Some("network/other.lua")), origin(None)] {
            let err = EntryScripts::check(caller.script(), listed()).expect_err("denied");
            assert_eq!(err.kind, ErrorKind::PermissionDenied);
            assert!(err.message.contains("allows only the scripts"), "{err}");
        }
    }

    #[test]
    fn a_listed_script_and_any_caller_of_an_entry_without_a_list_pass() {
        let listed = Ok(vec![identity("a.lua"), identity("network/sync.lua")]);

        EntryScripts::check(origin(Some("network/sync.lua")).script(), listed).expect("listed");
        EntryScripts::check(None, Ok(Vec::new())).expect("no list");
    }

    #[test]
    fn a_list_that_cannot_be_read_fails_closed_and_other_failures_keep_their_kind() {
        let caller = origin(Some("a.lua"));
        let kind = |err: VaultError| {
            EntryScripts::check(caller.script(), Err(err))
                .expect_err("failed")
                .kind
        };

        assert_eq!(kind(VaultError::KeyChanged), ErrorKind::PermissionDenied);
        assert_eq!(kind(VaultError::Locked), ErrorKind::Unavailable);
        assert_eq!(
            kind(VaultError::EntryNotFound(CredentialRef(uuid::Uuid::nil()))),
            ErrorKind::NotFound
        );
    }
}
