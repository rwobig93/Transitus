//! What the window's host and the headless host share about the script secret calls they pass
//! to the vault ([`ScriptSecretCall`]): the vault's own allowed-list check, its errors as API
//! errors, and which outcomes are recorded (a use, or a refusal of the manifest or the allowed
//! list). The value is never part of a record.

use transitus_core::logging::Secret;
use transitus_core::model::{ScriptIdentity, ScriptSecretName};
use transitus_script::api::{ApiError, ErrorKind, ScriptSecretAccess};
use transitus_vault::{Vault, VaultError};

/// One `secrets.get` or `secrets.set` of the run of `script` on the secret `name`, past the
/// API's checks of the scope, the policy and the manifest.
#[derive(Clone, Copy, Debug)]
pub struct ScriptSecretCall<'a> {
    pub script: &'a ScriptIdentity,
    pub name: &'a ScriptSecretName,
    pub access: ScriptSecretAccess,
}

impl<'a> ScriptSecretCall<'a> {
    pub fn read(script: &'a ScriptIdentity, name: &'a ScriptSecretName) -> Self {
        Self {
            script,
            name,
            access: ScriptSecretAccess::Read,
        }
    }

    pub fn write(script: &'a ScriptIdentity, name: &'a ScriptSecretName) -> Self {
        Self {
            script,
            name,
            access: ScriptSecretAccess::Write,
        }
    }

    /// The value for this script; the vault checks its allowed list.
    pub fn get(&self, vault: &Vault) -> Result<Secret<String>, VaultError> {
        vault.get_script_secret_for(self.name, self.script)
    }

    /// Stores `value` for this script; the vault creates the secret allowing only this script,
    /// or replaces the value of one whose allowed list names it. Returns whether it was created.
    pub fn set(&self, vault: &mut Vault, value: Secret<String>) -> Result<bool, VaultError> {
        vault.set_script_secret_for(self.name, value, self.script)
    }

    /// What `result` of this call is recorded as; `None` for an outcome that is neither a use
    /// nor a refusal of the allowed list (a locked vault, no such secret, a storage error).
    pub fn outcome<T>(&self, result: &Result<T, VaultError>) -> Option<ScriptSecretOutcome> {
        match result {
            Ok(_) => Some(ScriptSecretOutcome::Used),
            Err(VaultError::ScriptNotAllowed) => {
                Some(ScriptSecretOutcome::Denied(ScriptSecretDenial::NotAllowed))
            }
            Err(_) => None,
        }
    }

    /// The vault's `err` as the API error the host answers with. [`transitus_script::api::Api`]
    /// words `NotFound` and `PermissionDenied` itself with the name and the identity; the
    /// errors a retry can cure say so.
    pub fn api_error(err: &VaultError) -> ApiError {
        match err {
            VaultError::Locked => ApiError::new(ErrorKind::Unavailable, "the vault is locked"),
            VaultError::NotInitialized => ApiError::new(ErrorKind::Unavailable, "no vault"),
            VaultError::ScriptSecretNotFound => ApiError::not_found("no such script secret"),
            VaultError::ScriptNotAllowed => {
                ApiError::denied("the script is not on the script secret's allowed list")
            }
            VaultError::KeyChanged
            | VaultError::RotationPending
            | VaultError::ScriptSecretsChanged => {
                ApiError::new(ErrorKind::Unavailable, format!("{err}; try again later"))
            }
            VaultError::InvalidScriptSecret(reason) => ApiError::invalid(reason.to_string()),
            VaultError::TooManyScriptSecrets => {
                ApiError::new(ErrorKind::ResourceLimit, err.to_string())
            }
            other => ApiError::new(
                ErrorKind::Storage,
                format!("the script secret cannot be used: {other}"),
            ),
        }
    }
}

/// A script secret call worth a record: the secret was read or written, or refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptSecretOutcome {
    Used,
    Denied(ScriptSecretDenial),
}

/// Which of the conditions that name a secret refused it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptSecretDenial {
    /// The script's manifest does not list the name (`secrets` key).
    NotListed,
    /// The secret's allowed list does not name the script.
    NotAllowed,
}

impl ScriptSecretDenial {
    /// The condition as a record names it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotListed => "not-in-manifest",
            Self::NotAllowed => "not-on-allowed-list",
        }
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::ScriptSecretError;

    use super::*;

    fn call_parts() -> (ScriptIdentity, ScriptSecretName) {
        (
            ScriptIdentity::parse("network/sync.lua").expect("identity"),
            ScriptSecretName::parse("netbox").expect("name"),
        )
    }

    #[test]
    fn only_a_use_and_an_allowed_list_refusal_are_recorded() {
        let (script, name) = call_parts();
        let call = ScriptSecretCall::read(&script, &name);

        assert_eq!(
            call.outcome(&Ok::<(), VaultError>(())),
            Some(ScriptSecretOutcome::Used)
        );
        assert_eq!(
            call.outcome::<()>(&Err(VaultError::ScriptNotAllowed)),
            Some(ScriptSecretOutcome::Denied(ScriptSecretDenial::NotAllowed))
        );
        for err in [
            VaultError::Locked,
            VaultError::ScriptSecretNotFound,
            VaultError::KeyChanged,
        ] {
            assert_eq!(call.outcome::<()>(&Err(err)), None);
        }
    }

    #[test]
    fn vault_errors_map_to_the_kinds_the_api_words_and_retries_say_so() {
        let kind = |err: VaultError| ScriptSecretCall::api_error(&err).kind;

        assert_eq!(kind(VaultError::Locked), ErrorKind::Unavailable);
        assert_eq!(kind(VaultError::NotInitialized), ErrorKind::Unavailable);
        assert_eq!(kind(VaultError::ScriptSecretNotFound), ErrorKind::NotFound);
        assert_eq!(
            kind(VaultError::ScriptNotAllowed),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            kind(VaultError::InvalidScriptSecret(
                ScriptSecretError::EmptyValue
            )),
            ErrorKind::InvalidRequest
        );
        assert_eq!(
            kind(VaultError::TooManyScriptSecrets),
            ErrorKind::ResourceLimit
        );
        assert_eq!(kind(VaultError::Decrypt), ErrorKind::Storage);
        for err in [
            VaultError::KeyChanged,
            VaultError::RotationPending,
            VaultError::ScriptSecretsChanged,
        ] {
            let mapped = ScriptSecretCall::api_error(&err);
            assert_eq!(mapped.kind, ErrorKind::Unavailable);
            assert!(mapped.message.ends_with("try again later"), "{mapped:?}");
        }
    }
}
