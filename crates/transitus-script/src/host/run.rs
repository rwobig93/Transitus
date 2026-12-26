use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use transitus_core::model::ScriptIdentity;

use super::backend::ApiBackend;
use super::capabilities::{Capabilities, Manifest};
use super::consent::{ConsentCheck, ScriptConsents};
use super::engine_trait::{Calls, RunContext, Script, ScriptEngine, classify};
use super::grants::{GrantLookup, ScriptGrants};
use super::identity::ScriptIdentities;
use super::limits::{Budget, Limits};
use super::log::{LogSink, RunLog};
use super::registry::{Dispatch, EngineRegistry, ExternalRun};
use crate::api::{
    Api, CallOrigin, CancelToken, CredentialAccess, EngineId, ErrorKind, LocalShellAccess, RunKey,
    ScriptError, TabAccess, TabId, VaultAccess,
};
use crate::rpc::Scope;

/// Who a run is for: whether a person is there to answer its dialogs, the key that names the
/// run and the tab it was started from. A caller that has to ask the user before the run starts
/// (a form for secret values) sets `run` first and passes the same key on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOrigin {
    pub attended: bool,
    pub run: RunKey,
    /// The tab the run is bound to; `None` binds it to no tab. A run whose manifest holds the
    /// `tabs:any` scope may act on every tab whatever this says.
    pub tab: Option<TabId>,
}

impl RunOrigin {
    /// An unattended run with a new key, bound to no tab: its dialogs are answered from their
    /// defaults or fail.
    pub fn unattended() -> Self {
        Self {
            attended: false,
            ..Self::default()
        }
    }

    /// The same run bound to `tab` (to none for `None`).
    #[must_use]
    pub fn with_tab(mut self, tab: Option<TabId>) -> Self {
        self.tab = tab;
        self
    }

    /// What the API sees of the run of `script`, whose identity is `identity`, granted
    /// `capabilities`: its scopes decide the tabs and local shells it reaches, its `vault`
    /// grant the vault entries a button it invokes may type and, with `credentials:assign`, the
    /// ones it may assign, and its manifest's `secrets` list the script secrets it may name.
    pub fn call_origin(
        &self,
        script: &Script,
        capabilities: &Capabilities,
        identity: Option<ScriptIdentity>,
    ) -> CallOrigin {
        let scopes = capabilities.scopes();
        let access = TabAccess::for_run(scopes.contains(&Scope::TabsAny), self.tab);
        CallOrigin::new(script.name(), self.attended)
            .with_run(self.run.clone())
            .with_tab_access(access)
            .with_local_shells(LocalShellAccess::for_run(
                scopes.contains(&Scope::TabsLocal),
            ))
            .with_vault(VaultAccess::only(capabilities.vault().iter().copied()))
            .with_credential_access(CredentialAccess::limited(
                capabilities.vault().iter().copied(),
                scopes.contains(&Scope::CredentialsAssign),
            ))
            .with_script(identity)
            .with_script_secrets(capabilities.script_secrets().iter().cloned())
    }
}

impl Default for RunOrigin {
    /// An attended run with a new key, bound to no tab.
    fn default() -> Self {
        Self {
            attended: true,
            run: RunKey::generate(),
            tab: None,
        }
    }
}

/// One script to run.
pub struct RunRequest {
    pub path: PathBuf,
    pub args: BTreeMap<String, String>,
    /// Cancelling it stops the run at the engine's next interrupt check or blocking call.
    pub cancel: CancelToken,
    pub log: Arc<dyn LogSink>,
    pub origin: RunOrigin,
}

/// Tells the backend a run ended when dropped, which a panic unwinding the run does too.
struct EndRun<'a> {
    api: &'a dyn ApiBackend,
    run: &'a RunKey,
}

impl Drop for EndRun<'_> {
    fn drop(&mut self) {
        self.api.end_run(self.run);
    }
}

/// Runs scripts against one [`Api`]: picks the engine by extension, grants what the script's
/// manifest lists (or, without one, what the grants file grants it), applies the limits and
/// cancellation, and writes the outcome to the log. The GUI builds one at startup; the CLI
/// builds its own, over its own store or forwarding to a running GUI
/// ([`ScriptHost::with_backend`]).
pub struct ScriptHost {
    api: Arc<dyn ApiBackend>,
    registry: EngineRegistry,
    limits: Limits,
    module_root: Option<PathBuf>,
    grants: Option<ScriptGrants>,
    identities: Option<ScriptIdentities>,
    consents: Option<ScriptConsents>,
}

impl ScriptHost {
    pub fn new(api: Arc<Api>, registry: EngineRegistry) -> Self {
        Self::with_backend(api, registry)
    }

    /// Runs in-process scripts against `backend` instead of an [`Api`] of this process.
    pub fn with_backend(backend: Arc<dyn ApiBackend>, registry: EngineRegistry) -> Self {
        Self {
            api: backend,
            registry,
            limits: Limits::default(),
            module_root: None,
            grants: None,
            identities: None,
            consents: None,
        }
    }

    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The folder tree a script lying inside it may import modules from (the script library);
    /// any other script may import only from its own folder.
    #[must_use]
    pub fn with_module_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.module_root = Some(root.into());
        self
    }

    /// Grants scripts without a manifest what `grants` lists for them; the file is read at the
    /// start of every such run.
    #[must_use]
    pub fn with_grants(mut self, grants: ScriptGrants) -> Self {
        self.grants = Some(grants);
        self
    }

    /// Gives every run the identity `identities` derive from the file it runs, which script
    /// secrets' allowed lists are checked against. A host without it gives runs no identity, so
    /// they reach no script secret.
    #[must_use]
    pub fn with_identities(mut self, identities: ScriptIdentities) -> Self {
        self.identities = Some(identities);
        self
    }

    /// Holds Lua and JavaScript runs whose manifest (or grant) holds risky grants
    /// ([`super::RiskyGrants`]) to the user's consent in `consents`: an attended run without it
    /// asks through the API's `ui.confirm`, an unattended one fails before the script starts.
    /// A host without it starts every run with what its manifest lists.
    #[must_use]
    pub fn with_consents(mut self, consents: ScriptConsents) -> Self {
        self.consents = Some(consents);
        self
    }

    pub fn registry(&self) -> &EngineRegistry {
        &self.registry
    }

    /// Runs the script on the calling thread until it ends; call it from a thread of its own
    /// (it blocks, and drives its API calls on a runtime it creates). A failure is also
    /// written to the run's log. A file no engine runs fails with `InvalidRequest` and the
    /// default engine's id (Lua), since none was chosen; check
    /// [`EngineRegistry::resolve`] first to report it differently. However the run ends (also
    /// by a panic), the backend is told ([`ApiBackend::end_run`]), so the secrets typed for
    /// the run are forgotten. The run's output, the logged failure and the returned error pass
    /// [`ApiBackend::mask`] first, so script secrets the run read or wrote do not show.
    pub fn run(&self, request: RunRequest) -> Result<(), ScriptError> {
        let _ended = EndRun {
            api: self.api.as_ref(),
            run: &request.origin.run,
        };
        let api = self.api.clone();
        let run = request.origin.run.clone();
        let log = RunLog::new(request.log.clone()).with_mask(move |text| api.mask(&run, text));
        let result = self.run_logged(&request, &log).map_err(|mut err| {
            err.message = log.mask(&err.message).into_owned();
            err
        });
        if let Err(err) = &result {
            log.error(&err.to_string());
        }
        result
    }

    fn run_logged(&self, request: &RunRequest, log: &RunLog) -> Result<(), ScriptError> {
        let dispatch = self
            .registry
            .resolve(&request.path)
            .map_err(|err| ScriptError::from_api(EngineId::Lua, err))?;
        let engine = dispatch.engine();
        let identity = self
            .identities
            .as_ref()
            .and_then(|identities| identities.identify(&request.path));
        let script =
            Script::load(&request.path).map_err(|err| ScriptError::from_api(engine, err))?;
        match dispatch {
            Dispatch::External(runner) => runner.run(ExternalRun {
                script: &script,
                args: &request.args,
                limits: &self.limits,
                cancel: &request.cancel,
                log,
                grant: &self.grant(&script),
                origin: &request.origin,
                identity: identity.as_ref(),
            }),
            Dispatch::InProcess(engine) => {
                self.run_in_process(engine, &script, request, log, identity)
            }
        }
    }

    fn run_in_process(
        &self,
        engine: &dyn ScriptEngine,
        script: &Script,
        request: &RunRequest,
        log: &RunLog,
        identity: Option<ScriptIdentity>,
    ) -> Result<(), ScriptError> {
        let id = engine.id();
        let manifest = match Manifest::parse_if_present(script.source(), engine.comment_prefix())
            .map_err(|err| ScriptError::from_api(id, err))?
        {
            Some(manifest) => manifest,
            None => {
                let grant = self.grant(script);
                if let Some(note) = grant.note(script) {
                    log.error(&note);
                }
                grant.into_manifest()
            }
        };
        let capabilities = Capabilities::grant(&manifest, script.folder())
            .map_err(|err| ScriptError::from_api(id, err))?
            .with_protected(
                self.identities.iter().flat_map(ScriptIdentities::roots),
                &self.registry.extensions(),
            );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|err| ScriptError::new(id, ErrorKind::Unavailable, err.to_string()))?;
        let origin = request
            .origin
            .call_origin(script, &capabilities, identity.clone());
        if let Some(consents) = &self.consents {
            let check = ConsentCheck {
                consents,
                script,
                identity: identity.as_ref(),
                manifest: &manifest,
                capabilities: &capabilities,
            };
            runtime
                .block_on(
                    check.admit(self.api.as_ref(), &origin, &request.cancel, |note| {
                        log.error(note)
                    }),
                )
                .map_err(|err| ScriptError::from_api(id, err))?;
        }
        let budget = Budget::start(self.limits, request.cancel.clone());
        let module_root = script.module_root(self.module_root.as_deref());
        let context = RunContext::new(
            script,
            &request.args,
            &capabilities,
            &budget,
            log,
            Calls {
                api: self.api.as_ref(),
                origin: &origin,
            },
            &runtime,
        )
        .with_module_root(&module_root);
        let result = engine.run(&context);
        match (result, budget.stopped()) {
            (Err(err), _) => Err(classify(err, &budget)),
            // A script that caught its stop and returned was still cut short.
            (Ok(()), Some(stop)) => Err(stop.to_error(id)),
            (Ok(()), None) => Ok(()),
        }
    }

    /// What the grants file says about `script`, read now.
    fn grant(&self, script: &Script) -> GrantLookup {
        self.grants
            .as_ref()
            .map_or(GrantLookup::NoEntry, |grants| grants.for_script(script))
    }
}

#[cfg(test)]
mod tests;
