//! Script secrets the user bound to a script's secret parameters ([`BoundSecrets`]): read for
//! the run before it starts and handed to the script as handles, as a typed secret is.
//!
//! # Security
//!
//! A binding is only a name in the user's settings. The value is read through
//! [`Host::script_secret`] as the running script's own identity (the one the host derived from
//! the file, never one the settings name), so the secret's allowed list, the host's audit and
//! its locked-vault handling are those of `secrets.get`; the admin policy that forbids script
//! secrets is checked first. The value goes into the run's [`RunSecrets`] and the script's
//! `args` hold its handle: the plaintext never sits in `args`, a log or the run history, and the
//! run's output masks it. Nothing is cached between runs; the handle dies with the run.

use std::collections::BTreeMap;

use transitus_core::model::ScriptSecretName;

use super::{Parameters, RunSecrets};
use crate::api::{ApiError, CallOrigin, ErrorKind, Host, SecretRules, SecretValue};

/// One secret parameter and the script secret bound to it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    parameter: String,
    secret: ScriptSecretName,
    required: bool,
    rules: SecretRules,
}

/// The script secrets bound to the secret parameters of one script, in declaration order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BoundSecrets {
    bindings: Vec<Binding>,
}

impl BoundSecrets {
    /// The bindings of the effective `parameters` ([`Parameters::with_settings`]).
    pub fn of(parameters: &Parameters) -> Self {
        Self {
            bindings: parameters
                .bindings()
                .map(|(field, secret)| Binding {
                    parameter: field.name.clone(),
                    secret: secret.clone(),
                    required: field.required == Some(true),
                    rules: field.secret_rules(),
                })
                .collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// The script secret bound to the parameter `parameter`.
    pub fn secret_of(&self, parameter: &str) -> Option<&ScriptSecretName> {
        self.bindings
            .iter()
            .find(|binding| binding.parameter == parameter)
            .map(|binding| &binding.secret)
    }

    /// The first binding of a required parameter, as its parameter and secret names.
    pub fn first_required(&self) -> Option<(&str, &ScriptSecretName)> {
        self.bindings
            .iter()
            .find(|binding| binding.required)
            .map(|binding| (binding.parameter.as_str(), &binding.secret))
    }

    /// The bindings whose parameter has no value in `args`: a secret typed for this run wins
    /// over its binding, so only these are read.
    #[must_use]
    pub fn without_values_in(&self, args: &BTreeMap<String, String>) -> Self {
        Self {
            bindings: self
                .bindings
                .iter()
                .filter(|binding| !args.contains_key(&binding.parameter))
                .cloned()
                .collect(),
        }
    }

    /// Reads every bound script secret through `host` as `origin`, a run of a script with an
    /// identity, keeps the values for the run in `secrets` and returns each parameter's handle.
    /// Under the admin policy `forbidden` nothing is read: a required parameter fails and an
    /// optional one is left without a value. All values are kept or none, so a failure leaves
    /// nothing behind for the run.
    pub async fn resolve(
        &self,
        host: &dyn Host,
        secrets: &RunSecrets,
        origin: &CallOrigin,
        forbidden: bool,
    ) -> Result<BTreeMap<String, String>, BoundError> {
        let mut read = Vec::new();
        for binding in &self.bindings {
            if forbidden {
                if binding.required {
                    return Err(binding.error(BoundFailure::Forbidden));
                }
                continue;
            }
            let (Some(script), Some(_)) = (origin.script(), origin.run()) else {
                return Err(binding.error(BoundFailure::NoIdentity));
            };
            let value = host
                .script_secret(origin.clone(), script.clone(), binding.secret.clone())
                .await
                .map_err(|err| binding.error(BoundFailure::from_host(err)))?;
            binding.rules.check(value.expose_secret()).map_err(|err| {
                binding.error(BoundFailure::Unusable {
                    reason: err.message,
                })
            })?;
            read.push((binding.parameter.clone(), SecretValue::new(value)));
        }
        let Some(run) = origin.run().filter(|_| !read.is_empty()) else {
            return Ok(BTreeMap::new());
        };
        let (names, values): (Vec<_>, Vec<_>) = read.into_iter().unzip();
        let handles = secrets.keep(run, values).map_err(|err| {
            self.bindings[0].error(BoundFailure::Unavailable {
                reason: err.message,
            })
        })?;
        Ok(names
            .into_iter()
            .zip(handles)
            .map(|(name, handle)| (name, handle.expose_id().to_owned()))
            .collect())
    }
}

impl Binding {
    fn error(&self, failure: BoundFailure) -> BoundError {
        BoundError {
            parameter: self.parameter.clone(),
            secret: self.secret.clone(),
            failure,
        }
    }
}

/// Why a bound script secret could not be used; the text names the parameter and the secret,
/// never a value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("`{parameter}` is bound to the script secret `{secret}`, {failure}")]
pub struct BoundError {
    pub parameter: String,
    pub secret: ScriptSecretName,
    pub failure: BoundFailure,
}

/// What went wrong with a bound script secret.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BoundFailure {
    #[error("but your administrator does not allow scripts to use script secrets")]
    Forbidden,
    #[error("but the script has no identity to read it as")]
    NoIdentity,
    #[error("which does not exist")]
    Missing,
    #[error("whose allowed scripts do not include this script")]
    NotAllowed,
    #[error("whose value does not fit the parameter: {reason}")]
    Unusable { reason: String },
    #[error("which cannot be read: {reason}")]
    Unavailable { reason: String },
}

impl BoundFailure {
    /// The host's refusal of the read. Its messages never hold the value.
    fn from_host(err: ApiError) -> Self {
        match err.kind {
            ErrorKind::NotFound => Self::Missing,
            ErrorKind::PermissionDenied => Self::NotAllowed,
            _ => Self::Unavailable {
                reason: err.message,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use transitus_core::broadcast::SendTarget;
    use transitus_core::logging::Secret;
    use transitus_core::model::{
        ButtonBarId, CredentialRef, ParamOverride, RunScope, ScriptEntry, ScriptIdentity, SessionId,
    };

    use super::*;
    use crate::api::{
        BroadcastCaller, HostFuture, RunKey, ScreenText, SendResult, TabId, TabInfo, WaitMatch,
        WaitPattern,
    };
    use crate::host::test_support::{Fixture, SCRIPT_SECRET, SCRIPT_SECRET_NAME};

    const VALUE: &str = "nbt_bound-0451-value";
    const SYNC: &str = "network/sync.lua";

    fn identity(text: &str) -> ScriptIdentity {
        ScriptIdentity::parse(text).expect("identity")
    }

    fn lua(parameters: &str) -> String {
        format!(
            "-- transitus:parameters\n{}print('x')\n",
            parameters
                .lines()
                .map(|line| format!("-- {line}\n"))
                .collect::<String>()
        )
    }

    /// The bindings of a script declaring `parameters` (TOML) once each `(parameter, secret)`
    /// is bound.
    fn bound(parameters: &str, bindings: &[(&str, &str)]) -> BoundSecrets {
        let declared = Parameters::parse(&lua(parameters), "--").expect("parameters");
        let entry = ScriptEntry {
            parameters: bindings
                .iter()
                .map(|(name, secret)| ParamOverride {
                    name: (*name).to_owned(),
                    default: None,
                    secret: Some(ScriptSecretName::parse(secret).expect("name")),
                    vault: None,
                })
                .collect(),
            ..ScriptEntry::default()
        };
        BoundSecrets::of(
            &declared
                .with_settings(&entry, &RunScope::default())
                .parameters,
        )
    }

    const TOKEN: &str = "[[parameter]]\nname = \"token\"\ntype = \"secret\"\nrequired = true\n";
    const SPARE: &str = "[[parameter]]\nname = \"spare\"\ntype = \"secret\"\n";

    fn run_of(script: &str) -> CallOrigin {
        CallOrigin::new("sync.lua", true)
            .with_run(RunKey::generate())
            .with_script(Some(identity(script)))
    }

    /// A host whose only working calls are script secret reads: each name holds a value and
    /// the scripts allowed to read it, checked as the vault checks them.
    #[derive(Default)]
    struct ScriptVault {
        locked: bool,
        secrets: HashMap<String, (String, Vec<ScriptIdentity>)>,
        reads: Mutex<Vec<(String, String)>>,
    }

    impl ScriptVault {
        fn holding(name: &str, value: &str, allowed: &str) -> Self {
            let mut vault = Self::default();
            vault
                .secrets
                .insert(name.to_owned(), (value.to_owned(), vec![identity(allowed)]));
            vault
        }

        fn reads(&self) -> usize {
            self.reads.lock().expect("lock").len()
        }
    }

    impl Host for ScriptVault {
        fn script_secret(
            &self,
            _origin: CallOrigin,
            script: ScriptIdentity,
            name: ScriptSecretName,
        ) -> HostFuture<'_, Secret<String>> {
            self.reads
                .lock()
                .expect("lock")
                .push((script.to_string(), name.to_string()));
            let read = if self.locked {
                Err(ApiError::new(ErrorKind::Unavailable, "the vault is locked"))
            } else {
                match self.secrets.get(name.as_str()) {
                    None => Err(ApiError::not_found("no such script secret")),
                    Some((_, allowed)) if !allowed.contains(&script) => {
                        Err(ApiError::denied("not on the allowed list"))
                    }
                    Some((value, _)) => Ok(Secret::new(value.clone())),
                }
            };
            Box::pin(async move { read })
        }

        fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
            unreachable!()
        }
        fn connect(&self, _: SessionId) -> HostFuture<'_, TabInfo> {
            unreachable!()
        }
        fn disconnect(&self, _: TabId) -> HostFuture<'_, ()> {
            unreachable!()
        }
        fn send(&self, _: TabId, _: Vec<u8>) -> HostFuture<'_, SendResult> {
            unreachable!()
        }
        fn read_screen(&self, _: TabId) -> HostFuture<'_, ScreenText> {
            unreachable!()
        }
        fn read_scrollback(&self, _: TabId, _: u32) -> HostFuture<'_, Vec<String>> {
            unreachable!()
        }
        fn wait_for(&self, _: TabId, _: WaitPattern) -> HostFuture<'_, WaitMatch> {
            unreachable!()
        }
        fn broadcast(
            &self,
            _: SendTarget<TabId>,
            _: Vec<u8>,
            _: BroadcastCaller,
        ) -> HostFuture<'_, Vec<TabId>> {
            unreachable!()
        }
        fn invoke_button(&self, _: TabId, _: ButtonBarId, _: u32) -> HostFuture<'_, ()> {
            unreachable!()
        }
        fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
            unreachable!()
        }
        fn vault_usernames(
            &self,
            _: Vec<CredentialRef>,
        ) -> HostFuture<'_, HashMap<CredentialRef, String>> {
            unreachable!()
        }
        fn resolve_password(
            &self,
            _origin: CallOrigin,
            _: CredentialRef,
        ) -> HostFuture<'_, Secret<String>> {
            unreachable!()
        }
    }

    async fn resolve(
        vault: &ScriptVault,
        bound: &BoundSecrets,
        origin: &CallOrigin,
        forbidden: bool,
    ) -> (Result<BTreeMap<String, String>, BoundError>, RunSecrets) {
        let secrets = RunSecrets::new();
        let result = bound.resolve(vault, &secrets, origin, forbidden).await;
        (result, secrets)
    }

    fn failure(result: Result<BTreeMap<String, String>, BoundError>) -> BoundError {
        let err = result.expect_err("refused");
        let text = err.to_string();
        assert!(
            text.contains("`token`") && text.contains("`netbox`"),
            "{text}"
        );
        assert!(!text.contains(VALUE), "{text}");
        err
    }

    #[test]
    fn a_bound_secret_reaches_the_run_as_a_handle_that_types_it_and_no_text_shows_it() {
        let fixture = Fixture::running_commands();
        let run = RunKey::generate();
        let origin = CallOrigin::new("bound.lua", true)
            .with_run(run.clone())
            .with_script(Some(identity("bound.lua")));
        let bound = bound(TOKEN, &[("token", SCRIPT_SECRET_NAME)]);
        let secrets = fixture.api.secrets();

        let args = block_on(bound.resolve(fixture.host.as_ref(), secrets, &origin, false))
            .expect("resolved");

        let handle = &args["token"];
        assert!(crate::api::SecretHandle::parse(handle).is_ok(), "a handle");
        assert_eq!(
            secrets
                .resolve(Some(&run), handle)
                .expect("kept")
                .expose_secret(),
            SCRIPT_SECRET
        );
        assert_eq!(
            secrets.mask(&run, &format!("x {SCRIPT_SECRET} y")),
            "x <secret> y"
        );
        for text in [format!("{args:?}"), format!("{bound:?}")] {
            assert!(!text.contains(SCRIPT_SECRET), "{text}");
        }
        assert_eq!(
            fixture.script_secret_calls(),
            [("bound.lua".to_owned(), SCRIPT_SECRET_NAME.to_owned(), None)],
            "read once, as the script's own identity"
        );

        let source = "-- transitus:capabilities\n\
            -- api = [\"tabs:exec\", \"tabs:write\", \"tabs:any\"]\n\
            print(transitus.args.token)\n\
            local out = transitus.tabs.run_command{ tab = 1, command = 'login', mode = 'shell',\n\
              timeout_ms = 5000, secret_input = { handle = transitus.args.token, prompt = 'word' } }\n\
            print(out.stdout)\n";
        let pairs: Vec<(&str, &str)> = args.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let traced = fixture.run_traced("bound.lua", source, &run, &pairs);

        traced.result.as_ref().expect("ran");
        assert_eq!(&traced.log[0], handle, "the script holds the handle");
        assert_eq!(fixture.typed_secrets(), [Some(SCRIPT_SECRET.to_owned())]);
        for text in traced.log.iter().chain([&traced.trace]) {
            assert!(!text.contains(SCRIPT_SECRET), "{text}");
        }
        assert_eq!(secrets.held(&run), 0, "the handle dies with the run");
    }

    /// Drives `future` on a fresh single-thread runtime.
    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(future)
    }

    #[tokio::test]
    async fn another_script_with_the_same_binding_is_refused_by_the_allowed_list() {
        let vault = ScriptVault::holding("netbox", VALUE, SYNC);
        let bound = bound(TOKEN, &[("token", "netbox")]);
        let origin = run_of("network/copy.lua");

        let (result, secrets) = resolve(&vault, &bound, &origin, false).await;

        assert_eq!(failure(result).failure, BoundFailure::NotAllowed);
        assert_eq!(
            *vault.reads.lock().expect("lock"),
            [("network/copy.lua".to_owned(), "netbox".to_owned())],
            "read as the running script, not the one that saved the binding"
        );
        assert_eq!(secrets.held(origin.run().expect("run")), 0);
    }

    #[tokio::test]
    async fn a_missing_secret_and_a_locked_vault_fail_naming_the_parameter_and_the_secret() {
        let bound = bound(TOKEN, &[("token", "netbox")]);
        let origin = run_of(SYNC);
        let locked = ScriptVault {
            locked: true,
            ..ScriptVault::holding("netbox", VALUE, SYNC)
        };

        let (missing, _) = resolve(&ScriptVault::default(), &bound, &origin, false).await;
        let (locked, _) = resolve(&locked, &bound, &origin, false).await;

        assert_eq!(failure(missing).failure, BoundFailure::Missing);
        let locked = failure(locked);
        assert!(
            locked.to_string().contains("the vault is locked"),
            "{locked}"
        );
    }

    #[tokio::test]
    async fn the_admin_policy_fails_a_required_binding_and_drops_an_optional_one_unread() {
        let vault = ScriptVault::holding("netbox", VALUE, SYNC);
        let origin = run_of(SYNC);
        let required = bound(TOKEN, &[("token", "netbox")]);
        let optional = bound(SPARE, &[("spare", "netbox")]);

        let (refused, _) = resolve(&vault, &required, &origin, true).await;
        let (dropped, _) = resolve(&vault, &optional, &origin, true).await;

        assert_eq!(failure(refused).failure, BoundFailure::Forbidden);
        assert_eq!(dropped, Ok(BTreeMap::new()));
        assert_eq!(vault.reads(), 0, "nothing is read under the policy");
    }

    #[tokio::test]
    async fn a_value_the_parameter_refuses_fails_without_repeating_it() {
        let vault = ScriptVault::holding("netbox", &format!("{VALUE}\u{7}"), SYNC);
        let bound = bound(TOKEN, &[("token", "netbox")]);

        let origin = run_of(SYNC);

        let (result, secrets) = resolve(&vault, &bound, &origin, false).await;

        let err = failure(result);
        assert!(
            matches!(&err.failure, BoundFailure::Unusable { reason } if reason.contains("control")),
            "{err}"
        );
        assert_eq!(secrets.held(origin.run().expect("run")), 0, "nothing kept");
    }

    #[tokio::test]
    async fn a_run_without_an_identity_reads_nothing() {
        let vault = ScriptVault::holding("netbox", VALUE, SYNC);
        let bound = bound(TOKEN, &[("token", "netbox")]);
        let origin = CallOrigin::new("sync.lua", true).with_run(RunKey::generate());

        let (result, _) = resolve(&vault, &bound, &origin, false).await;

        assert_eq!(failure(result).failure, BoundFailure::NoIdentity);
        assert_eq!(vault.reads(), 0);
    }

    #[test]
    fn a_value_given_for_the_run_leaves_its_binding_unread() {
        let bound = bound(
            &format!("{TOKEN}{SPARE}"),
            &[("token", "netbox"), ("spare", "other")],
        );
        let typed = BTreeMap::from([("token".to_owned(), "sec_typed".to_owned())]);

        let pending = bound.without_values_in(&typed);

        assert!(pending.secret_of("token").is_none());
        assert_eq!(
            pending.secret_of("spare").map(ScriptSecretName::as_str),
            Some("other")
        );
        assert!(
            bound
                .without_values_in(&BTreeMap::new())
                .secret_of("token")
                .is_some()
        );
    }

    #[test]
    fn a_binding_on_a_plain_parameter_binds_nothing() {
        let bound = bound(
            "[[parameter]]\nname = \"folder\"\ntype = \"string\"\n",
            &[("folder", "netbox")],
        );

        assert!(bound.is_empty());
    }
}
