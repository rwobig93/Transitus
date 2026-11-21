use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;
use serde_json::Value;
use transitus_core::broadcast::SendMode;
use transitus_core::button_bar::KeyToken;
use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, ProtocolConfig, ScriptIdentity, ScriptSecretName, SessionId,
};
use transitus_core::profiles::PolicyBaseline;
use transitus_core::settings::{LockedFields, ProvidedProfiles};

use super::cancel::CancelToken;
use super::error::{ApiError, ErrorKind};
use super::events::Events;
use super::export::{ExportJob, ExportWriteRequest, ExportWritten};
use super::host::{
    BroadcastCaller, CallOrigin, Host, HostFuture, RunKey, ScriptSecretAccess, SecretGrant,
    TabAccess,
};
use super::import::{ImportApplyRequest, ImportJob, ImportReport};
use super::model::{
    BroadcastResult, CommandOutput, ScriptSecretAnswer, ScriptSecretSaved, ScriptSecretValue,
    TabId, VaultMatches, VaultRef, VaultTags, WaitMatch,
};
use super::policy::SessionPolicy;
use super::prompt::UiPrompt;
use super::report::{RunProgress, RunResult, RunUpdate};
use super::request::{
    ButtonAnswers, MAX_SCROLLBACK_LINES, Request, RunCommandRequest, SecretTyping, TabTargets,
    WaitForRequest,
};
use super::store::ApiStore;
use super::ui::{SecretHandle, SecretValue};
use super::version::ApiVersion;
use crate::host::RunSecrets;

/// The automation API: one entry point, [`Api::call_as`] ([`Api::call`] for an anonymous
/// caller), that the Lua and JavaScript engines and the JSON-RPC server all
/// dispatch through. Store operations go to [`ApiStore`]; live operations go to the [`Host`],
/// bounded by the caller's [`CancelToken`] (and, for wait-for and prompts, their timeout).
/// Secrets the user types for a run stay in its [`RunSecrets`].
pub struct Api {
    store: ApiStore,
    host: Arc<dyn Host>,
    secrets: Arc<RunSecrets>,
    /// The admin policy forbids scripts to use script secrets; switched while the API serves.
    script_secrets_forbidden: AtomicBool,
}

impl Api {
    /// The API over the stores under `data_root`, enforcing the admin policy's `locked` fields
    /// on session writes.
    pub fn open(
        data_root: &Path,
        locked: LockedFields,
        host: Arc<dyn Host>,
    ) -> Result<Self, ApiError> {
        let store = ApiStore::open(data_root, SessionPolicy::new(locked), Events::new())?
            .with_profile_validators(host.profile_validators());
        Ok(Self {
            store,
            host,
            secrets: Arc::new(RunSecrets::new()),
            script_secrets_forbidden: AtomicBool::new(false),
        })
    }

    /// This API refusing every `secrets.get` and `secrets.set` when `forbidden`, as the admin
    /// policy that keeps scripts from script secrets says.
    #[must_use]
    pub fn with_script_secrets_forbidden(self, forbidden: bool) -> Self {
        self.set_script_secrets_forbidden(forbidden);
        self
    }

    /// Switches the admin policy on script secrets for the calls that start from now on, as
    /// [`Self::with_script_secrets_forbidden`] sets it, on an API that is already shared.
    pub fn set_script_secrets_forbidden(&self, forbidden: bool) {
        self.script_secrets_forbidden
            .store(forbidden, Ordering::SeqCst);
    }

    /// This API reporting no more terminal history lines than the admin policy's `cap` in a
    /// session's effective settings ([`ApiStore::with_scrollback_cap`]).
    #[must_use]
    pub fn with_scrollback_cap(mut self, cap: Option<u32>) -> Self {
        self.store = self.store.with_scrollback_cap(cap);
        self
    }

    /// This API with `provided` as the admin policy's protocol profiles instead of the installed
    /// ones ([`ApiStore::with_provided`]).
    #[must_use]
    pub fn with_provided_profiles(mut self, provided: ProvidedProfiles) -> Self {
        self.store = self.store.with_provided(provided);
        self
    }

    /// This API reporting `baseline` as the admin-managed defaults in `sessions.get_effective`
    /// ([`ApiStore::with_baseline`]).
    #[must_use]
    pub fn with_baseline(mut self, baseline: PolicyBaseline) -> Self {
        self.store = self.store.with_baseline(baseline);
        self
    }

    pub fn store(&self) -> &ApiStore {
        &self.store
    }

    /// The secrets users typed for the runs calling this API; whoever ends a run forgets its
    /// secrets here.
    pub fn secrets(&self) -> &Arc<RunSecrets> {
        &self.secrets
    }

    /// The event stream to subscribe to, and for the host to publish tab events on.
    pub fn events(&self) -> &Events {
        self.store.events()
    }

    /// Runs one request for an anonymous, attended caller and returns its result as JSON
    /// (`null` for methods without one).
    pub async fn call(&self, request: Request, cancel: &CancelToken) -> Result<Value, ApiError> {
        self.call_as(request, &CallOrigin::anonymous(), cancel)
            .await
    }

    /// Runs one request for `origin`, which decides whether a `ui.*` request may show a
    /// dialog (an unattended one gets the request's defaults or fails `Unavailable`) and which
    /// tabs it may act on. Every method passes the tab check before it reaches the host: a
    /// bound run's call on another tab is `TabOutOfScope`, an unbound run's call on any tab
    /// `TabNotBound`, and a call that fails `NotFound` once the bound tab is closed `TabGone`.
    /// A bound run's `ui.*` question without a tab is asked in the bound tab's window.
    pub async fn call_as(
        &self,
        request: Request,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let access = origin.tab_access();
        let request = match access.bound_tab() {
            Some(bound) => request.with_default_tab(bound),
            None => request,
        };
        let reads_tab = matches!(
            request,
            Request::ReadScreen(_)
                | Request::ReadScrollback(_)
                | Request::ReadText(_)
                | Request::WaitFor(_)
        );
        let targets = request.tab_targets();
        access.admit(request.method(), &targets)?;
        let admitted = match self.admit_local_shells(&request, origin, cancel).await {
            Ok(()) => self.admit_text_read(&request, cancel).await,
            Err(err) => Err(err),
        }
        .and_then(|()| self.admit_tab_hold(&request, origin));
        let admitted = match admitted {
            Ok(()) if access == TabAccess::Any => {
                self.acquire_tab_hold(&request, origin, cancel).await
            }
            admitted => admitted,
        };
        let result = match admitted {
            Ok(()) => self.dispatch(request, origin, cancel).await,
            Err(err) => Err(err),
        };
        let result = match (result, origin.run()) {
            (Ok(value), Some(run)) if reads_tab => Ok(self.secrets.mask_json(run, value)),
            (result, _) => result,
        };
        match (result, access.bound_tab()) {
            (Err(err), Some(bound))
                if err.kind == ErrorKind::NotFound && targets != TabTargets::None =>
            {
                Err(self.tab_gone(bound, cancel).await.unwrap_or(err))
            }
            (result, _) => result,
        }
    }

    /// Refuses a caller without `tabs:local` a call that saves, opens, types into or runs a
    /// command in a local shell. A broadcast's targets are resolved by the host, which gets the
    /// caller's access with them.
    async fn admit_local_shells(
        &self,
        request: &Request,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let access = origin.local_shells();
        if access.allowed() {
            return Ok(());
        }
        let method = request.method();
        match LocalShellReach::of(request) {
            LocalShellReach::None | LocalShellReach::Resolved => Ok(()),
            LocalShellReach::Saves(protocol) => match protocol {
                ProtocolConfig::LocalShell(_) => access.admit_session(method),
                _ => Ok(()),
            },
            LocalShellReach::Opens(id) => match self.store.session(id)?.protocol {
                ProtocolConfig::LocalShell(_) => access.admit_session(method),
                _ => Ok(()),
            },
            LocalShellReach::Types(tab) => {
                let tabs = live(cancel, self.host.tabs()).await?;
                let local: Vec<TabId> = tabs
                    .into_iter()
                    .filter(|open| open.id == tab && open.local_shell)
                    .map(|open| open.id)
                    .collect();
                access.admit_tabs(method, &local)
            }
        }
    }

    /// Refuses a call that returns a tab's text (or runs a command in it) when the tab's saved
    /// session blocks scripts from reading it, before the host is asked anything else. The
    /// session is read when the call is made, so a change applies to open tabs at once; a
    /// quick-connect tab has no session and is readable.
    async fn admit_text_read(
        &self,
        request: &Request,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let TextRead::Tab(tab) = TextRead::of(request) else {
            return Ok(());
        };
        let tabs = live(cancel, self.host.tabs()).await?;
        let session = tabs
            .into_iter()
            .find(|open| open.id == tab)
            .and_then(|open| open.session);
        match session {
            Some(id) if self.store.scripts_read_blocked(id)? => Err(ApiError::new(
                ErrorKind::PermissionDenied,
                "this session does not let scripts read its tab",
            )),
            _ => Ok(()),
        }
    }

    /// Refuses a call that writes to a tab another run holds with `TabBusy`, before the host is
    /// asked to write. Reads pass. A broadcast's targets are resolved by the host, which gets the
    /// caller's run with them and leaves a held tab out.
    fn admit_tab_hold(&self, request: &Request, origin: &CallOrigin) -> Result<(), ApiError> {
        let HoldReach::Tab(tab) = HoldReach::of(request) else {
            return Ok(());
        };
        match self.host.tab_holder(tab) {
            Some(holder) if origin.run() != Some(&holder.run) => Err(ApiError::new(
                ErrorKind::TabBusy,
                format!(
                    "tab {} is in use by the script {} until it ends",
                    tab.0, holder.label
                ),
            )),
            _ => Ok(()),
        }
    }

    /// Has the host hold the tab a write of a `tabs:any` run reaches for that run, so the run
    /// holds the tabs it writes to and no others. The host skips a tab it cannot hold; only a
    /// cancel fails the call.
    async fn acquire_tab_hold(
        &self,
        request: &Request,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let (HoldReach::Tab(tab), Some(run)) = (HoldReach::of(request), origin.run()) else {
            return Ok(());
        };
        match live(cancel, self.host.tab_acquire(run, tab)).await {
            Err(err) if err.kind == ErrorKind::Cancelled => Err(err),
            _ => Ok(()),
        }
    }

    /// The checks of a script secret call between its scope (checked where every scope is, before
    /// the call gets here) and the vault, in this order: the admin policy, a caller that is a
    /// script run with an identity, and `name` in the caller's manifest `secrets` list. None of
    /// them asks the vault anything, so a refused caller learns nothing about which secrets
    /// exist; the host only hears of a name the manifest does not list, to audit it.
    fn admit_script_secret<'o>(
        &self,
        origin: &'o CallOrigin,
        name: &ScriptSecretName,
        access: ScriptSecretAccess,
    ) -> Result<ScriptSecretCaller<'o>, ApiError> {
        if self.script_secrets_forbidden.load(Ordering::SeqCst) {
            return Err(ApiError::denied(
                "your administrator does not allow scripts to use script secrets",
            ));
        }
        let (Some(script), Some(run)) = (origin.script(), origin.run()) else {
            return Err(ApiError::denied(format!(
                "only a script run can {} script secrets",
                access.verb()
            )));
        };
        if !origin.lists_script_secret(name) {
            self.host
                .script_secret_unlisted(origin, script, name, access);
            return Err(ApiError::denied(format!(
                "script secret `{name}` is not listed in this script's manifest (`secrets` key)"
            )));
        }
        Ok(ScriptSecretCaller { script, run })
    }

    /// `TabGone` when the host no longer lists `bound`.
    async fn tab_gone(&self, bound: TabId, cancel: &CancelToken) -> Option<ApiError> {
        let tabs = live(cancel, self.host.tabs()).await.ok()?;
        (!tabs.iter().any(|tab| tab.id == bound)).then(|| {
            ApiError::new(
                ErrorKind::TabGone,
                format!(
                    "tab {}, which this run is bound to, is closed or has not connected yet",
                    bound.0
                ),
            )
        })
    }

    /// Hides what must not reach a report: text shaped like a secret handle and, for a run, the
    /// secrets the user typed for it and the script secrets it read or wrote.
    fn masker<'a>(&'a self, run: Option<&'a RunKey>) -> impl Fn(&str) -> String + 'a {
        move |text| {
            let masked = SecretHandle::mask_in(text);
            match run {
                Some(run) => self.secrets.mask(run, &masked),
                None => masked,
            }
        }
    }

    /// Hands `update` to the host for the calling run; a caller that is not a run has nothing to
    /// show it on.
    async fn report(
        &self,
        update: RunUpdate,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        if let Some(run) = origin.run() {
            live(cancel, self.host.run_update(run.clone(), update)).await?;
        }
        Ok(Value::Null)
    }

    async fn dispatch(
        &self,
        request: Request,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        let host = self.host.as_ref();
        match request {
            Request::Version(_) => to_json(ApiVersion::CURRENT),
            Request::RunInfo(_) => to_json(origin.info()),
            Request::SetProgress(p) => {
                let update = RunProgress::from_request(p, self.masker(origin.run()))?;
                self.report(RunUpdate::Progress(update), origin, cancel)
                    .await
            }
            Request::SetResult(p) => {
                let update = RunResult::from_request(p, self.masker(origin.run()))?;
                self.report(RunUpdate::Result(update), origin, cancel).await
            }
            Request::ListSessions(p) => to_json(self.store.sessions(p.folder)?),
            Request::GetSession(p) => to_json(self.store.session(p.id)?),
            Request::GetEffectiveSession(p) => {
                let tagged = host.vault_tag_credentials().await?;
                to_json(self.store.effective_session(p.id, tagged)?)
            }
            Request::CreateSession(p) => to_json(self.store.create_session(p)?),
            Request::UpdateSession(p) => {
                to_json(self.store.update_session(p.session, origin.attended())?)
            }
            Request::MoveSession(p) => to_json(self.store.move_session(p.id, p.folder)?),
            Request::DeleteSession(p) => to_json(self.store.delete_session(p.id)?),
            Request::Connect(p) => {
                self.store.connectable(p.id)?;
                to_json(live(cancel, host.connect(p.id)).await?)
            }
            Request::ListFolders(_) => to_json(self.store.folders()?),
            Request::CreateFolder(p) => to_json(self.store.create_folder(p.name, p.parent)?),
            Request::RenameFolder(p) => to_json(self.store.rename_folder(p.id, p.name)?),
            Request::MoveFolder(p) => to_json(self.store.move_folder(p.id, p.parent)?),
            Request::DeleteFolder(p) => to_json(self.store.delete_folder(p.id)?),
            Request::ListProfiles(p) => to_json(self.store.profiles(p.kind)?),
            Request::GetDefaultProfile(p) => to_json(self.store.default_profile(p.kind)?),
            Request::GetProfile(p) => to_json(self.store.profile(p.kind, p.id)?),
            Request::CreateProfile(p) => to_json(self.store.create_profile(p.kind, p.profile)?),
            Request::UpdateProfile(p) => {
                to_json(self.store.update_profile(p.kind, p.id, p.profile)?)
            }
            Request::DeleteProfile(p) => {
                to_json(
                    self.store
                        .delete_profile(p.kind, p.id, p.replacement, p.use_default)?,
                )
            }
            Request::SetDefaultProfile(p) => to_json(self.store.set_default_profile(p.kind, p.id)?),
            Request::ListTabs(_) => to_json(live(cancel, host.tabs()).await?),
            Request::Disconnect(p) => to_json(live(cancel, host.disconnect(p.tab)).await?),
            Request::Forwards(p) => to_json(live(cancel, host.forwards(p.tab)).await?),
            Request::AddForward(p) => {
                p.forward
                    .validate()
                    .map_err(|err| ApiError::invalid(err.to_string()))?;
                to_json(live(cancel, host.add_forward(p.tab, p.forward)).await?)
            }
            Request::RemoveForward(p) => {
                to_json(live(cancel, host.remove_forward(p.tab, p.id)).await?)
            }
            Request::SendText(p) => {
                refuse_handle(&p.text)?;
                to_json(live(cancel, host.send(p.tab, p.text.into_bytes())).await?)
            }
            Request::SendKeys(p) => {
                let bytes = encode_keys(&p.keys)?;
                to_json(live(cancel, host.send(p.tab, bytes)).await?)
            }
            Request::ReadScreen(p) => to_json(live(cancel, host.read_screen(p.tab)).await?),
            Request::ReadScrollback(p) => {
                if !(1..=MAX_SCROLLBACK_LINES).contains(&p.lines) {
                    return Err(ApiError::invalid(format!(
                        "lines must be between 1 and {MAX_SCROLLBACK_LINES}"
                    )));
                }
                to_json(live(cancel, host.read_scrollback(p.tab, p.lines)).await?)
            }
            Request::ReadText(p) => {
                let spec = p.spec()?;
                to_json(live(cancel, host.read_text(p.tab, spec)).await?)
            }
            Request::WaitFor(p) => to_json(self.wait_for(p, cancel).await?),
            Request::RunCommand(p) => to_json(self.run_command(p, origin, cancel).await?),
            Request::Broadcast(p) => {
                refuse_handle(&p.text)?;
                let bytes = match (p.keys, p.line_ending) {
                    (true, Some(_)) => {
                        return Err(ApiError::invalid("keys and line_ending cannot be combined"));
                    }
                    (true, None) => SendMode::encode_raw(&p.text)
                        .map_err(|error| ApiError::invalid(error.to_string()))?,
                    (false, ending) => ending
                        .map_or(SendMode::Raw, |e| SendMode::Line(e.into()))
                        .encode_verbatim(&p.text),
                };
                let target = p.target.to_send_target();
                let caller = BroadcastCaller {
                    local_shells: origin.local_shells(),
                    run: origin.run().cloned(),
                };
                let sent = host.broadcast(target, bytes, caller);
                let tabs = live(cancel, sent).await?;
                to_json(BroadcastResult { tabs })
            }
            Request::ListButtonBars(_) => to_json(self.store.button_bars()?),
            Request::InvokeButton(p) => {
                let answers = ButtonAnswers::new(p.answers, p.use_defaults)?;
                let vault = origin.vault().clone();
                let call = host.invoke_button_with(p.tab, p.bar, p.button, answers, vault);
                to_json(live(cancel, call).await?)
            }
            Request::ListVault(_) => {
                let ids = live(cancel, host.vault_entries()).await?;
                to_json(ids.into_iter().map(VaultRef::bare).collect::<Vec<_>>())
            }
            Request::FindVault(p) => {
                let labels = p.checked()?;
                let matches = live(cancel, host.vault_find(labels)).await?;
                to_json(VaultMatches { matches })
            }
            Request::SetVaultTags(p) => {
                let (id, tags) = p.checked()?;
                to_json(self.set_vault_tags(id, tags, origin, cancel).await?)
            }
            Request::ClearVaultTags(p) => to_json(
                self.set_vault_tags(p.id, Vec::new(), origin, cancel)
                    .await?,
            ),
            Request::GetScriptSecret(p) => {
                let caller = self.admit_script_secret(origin, &p.name, ScriptSecretAccess::Read)?;
                let read =
                    host.script_secret(origin.clone(), caller.script.clone(), p.name.clone());
                let value = live(cancel, read)
                    .await
                    .map_err(|err| caller.refusal(err, &p.name))?;
                let value = ScriptSecretValue::stored(value);
                self.secrets.watch(caller.run, value.shared())?;
                to_json(ScriptSecretAnswer { value })
            }
            Request::SetScriptSecret(p) => {
                let caller =
                    self.admit_script_secret(origin, &p.name, ScriptSecretAccess::Write)?;
                self.secrets.watch(caller.run, p.value.shared())?;
                let write = host.set_script_secret(
                    origin.clone(),
                    caller.script.clone(),
                    p.name.clone(),
                    p.value.to_secret(),
                );
                let created = live(cancel, write)
                    .await
                    .map_err(|err| caller.refusal(err, &p.name))?;
                to_json(ScriptSecretSaved { created })
            }
            Request::WriteExport(p) => to_json(self.write_export(p, origin, cancel).await?),
            Request::ImportApply(p) => to_json(self.apply_import(p, origin, cancel).await?),
            Request::Confirm(p) => self.ask(UiPrompt::Confirm(p), origin, cancel).await,
            Request::Select(p) => self.ask(UiPrompt::Select(p), origin, cancel).await,
            Request::Choose(p) => self.ask(UiPrompt::Choose(p), origin, cancel).await,
            Request::Checklist(p) => self.ask(UiPrompt::Checklist(p), origin, cancel).await,
            Request::Input(p) => self.ask(UiPrompt::Input(p), origin, cancel).await,
            Request::Form(p) => self.ask(UiPrompt::Form(p), origin, cancel).await,
            Request::Secret(p) => self.ask(UiPrompt::Secret(p), origin, cancel).await,
        }
    }

    /// `vault.list` for a caller holding a grant: the same entries as the plain request, with the
    /// stored user name added for the ids `grant` allows while the vault is unlocked. Not
    /// reachable through [`Request`], which never returns a user name.
    pub async fn list_vault(
        &self,
        grant: &dyn SecretGrant,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        let ids = live(cancel, self.host.vault_entries()).await?;
        let allowed: Vec<_> = ids.iter().copied().filter(|id| grant.allows(*id)).collect();
        let mut names = if allowed.is_empty() {
            HashMap::new()
        } else {
            live(cancel, self.host.vault_usernames(allowed)).await?
        };
        to_json(
            ids.into_iter()
                .map(|id| VaultRef {
                    id,
                    username: grant.allows(id).then(|| names.remove(&id)).flatten(),
                })
                .collect::<Vec<_>>(),
        )
    }

    /// A vault entry's password, for callers holding a capability for it. Not reachable through
    /// [`Request`]: an engine or the RPC server calls this only for a script or token whose
    /// grant it built, and `grant` is asked before the vault is touched.
    pub async fn resolve_secret(
        &self,
        id: CredentialRef,
        grant: &dyn SecretGrant,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Secret<String>, ApiError> {
        if !grant.allows(id) {
            return Err(ApiError::denied("no capability to read this vault entry"));
        }
        let secret = live(cancel, self.host.resolve_password(origin.clone(), id)).await?;
        if let Some(run) = origin.run() {
            let watched = SecretValue::new(Secret::new(secret.expose_secret().clone()));
            self.secrets.watch(run, &watched)?;
        }
        Ok(secret)
    }

    /// A `ui.*` request: validated first, answered from its defaults without a dialog when
    /// nobody attends the caller, otherwise asked through the host until the answer, the
    /// caller's cancel or the request's `timeout_ms`, whichever comes first. A typed secret in
    /// the answer is kept for the caller's run and replaced by its handle; a caller that is not
    /// a run is refused before anything is shown.
    async fn ask(
        &self,
        prompt: UiPrompt,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        prompt.validate()?;
        if !origin.attended() {
            return prompt.unattended_answer();
        }
        let run = match (prompt.asks_secret(), origin.run()) {
            (true, None) => {
                return Err(ApiError::new(
                    ErrorKind::Unavailable,
                    format!(
                        "`{}` keeps a secret for a script run, and this caller is not one",
                        prompt.method()
                    ),
                ));
            }
            (_, run) => run,
        };
        let asked = live(cancel, self.host.ui(origin.clone(), prompt.clone()));
        let answer = match prompt.timeout() {
            None => asked.await?,
            Some(timeout) => tokio::time::timeout(timeout, asked).await.map_err(|_| {
                ApiError::new(
                    ErrorKind::Timeout,
                    format!("no answer within {} ms", timeout.as_millis()),
                )
            })??,
        };
        prompt.answer_keeping(answer, &mut |values| match run {
            Some(run) => self.secrets.keep(run, values),
            None => Err(ApiError::new(
                ErrorKind::Unavailable,
                "a typed secret needs a script run to keep it",
            )),
        })
    }

    async fn wait_for(
        &self,
        request: WaitForRequest,
        cancel: &CancelToken,
    ) -> Result<WaitMatch, ApiError> {
        let wait = self.host.wait_for(request.tab(), request.pattern().clone());
        match tokio::time::timeout(request.timeout(), live(cancel, wait)).await {
            Ok(result) => result,
            Err(_) => Err(ApiError::new(
                ErrorKind::Timeout,
                format!(
                    "the pattern did not appear within {} ms",
                    request.timeout().as_millis()
                ),
            )),
        }
    }

    /// `export.write`: the passphrase handle is resolved for the caller's run first (the host
    /// gets the passphrase, never the handle), then the host writes the file.
    async fn write_export(
        &self,
        request: ExportWriteRequest,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<ExportWritten, ApiError> {
        let path = request.checked_path()?;
        let passphrase = self.secrets.resolve(origin.run(), &request.passphrase)?;
        if passphrase.expose_secret().is_empty() {
            return Err(ApiError::invalid("the export passphrase is empty"));
        }
        let job = ExportJob {
            categories: request.categories,
            path,
            force: request.force,
            passphrase,
        };
        live(cancel, self.host.export_write(origin.clone(), job)).await
    }

    /// `import.apply`: the passphrase handle is resolved for the caller's run first, then the
    /// host previews the file and, for `apply`, asks for its confirmation before it writes.
    async fn apply_import(
        &self,
        request: ImportApplyRequest,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<ImportReport, ApiError> {
        let path = request.checked_path()?;
        let passphrase = self.secrets.resolve(origin.run(), &request.passphrase)?;
        if passphrase.expose_secret().is_empty() {
            return Err(ApiError::invalid("the import passphrase is empty"));
        }
        let job = ImportJob {
            path,
            passphrase,
            mode: request.mode,
            categories: request.categories,
            apply_settings: request.apply_settings,
            conflicts: request.conflicts,
        };
        live(cancel, self.host.import_apply(origin.clone(), job)).await
    }

    /// `vault.set_tags` and `vault.clear_tags` (empty `tags`): the result echoes the tags the
    /// host stored, which are the checked ones, and nothing else of the entry.
    async fn set_vault_tags(
        &self,
        id: CredentialRef,
        tags: Vec<String>,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<VaultTags, ApiError> {
        let write = self.host.set_vault_tags(origin.clone(), id, tags.clone());
        live(cancel, write).await?;
        Ok(VaultTags { id, tags })
    }

    /// `tabs.run_command`: a `secret_input` handle is resolved for the caller's run first (the
    /// host gets the secret in the spec, never the handle), then the host runs the command
    /// until it finishes, the caller's cancel or the timeout.
    async fn run_command(
        &self,
        request: RunCommandRequest,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<CommandOutput, ApiError> {
        let (spec, timeout, secret_input) = request.into_parts();
        let spec = match secret_input {
            Some(input) => {
                let value = self.secrets.resolve(origin.run(), &input.handle)?;
                spec.with_secret(SecretTyping::new(input.prompt, value))
            }
            None => spec,
        };
        let run = self.host.run_command(origin.clone(), spec);
        match tokio::time::timeout(timeout, live(cancel, run)).await {
            Ok(result) => result,
            Err(_) => Err(ApiError::new(
                ErrorKind::Timeout,
                format!(
                    "the command did not finish within {} ms",
                    timeout.as_millis()
                ),
            )),
        }
    }
}

/// What a request does that `tabs:local` guards.
enum LocalShellReach<'a> {
    /// Nothing: reads, closing a tab, other store writes, dialogs.
    None,
    /// Saves a session with these protocol settings.
    Saves(&'a ProtocolConfig),
    /// Opens a tab for this saved session.
    Opens(SessionId),
    /// Types into this tab or runs a command in it.
    Types(TabId),
    /// Types into the tabs the host resolves the target to.
    Resolved,
}

impl<'a> LocalShellReach<'a> {
    /// Exhaustive on purpose, like `Scope::required_for`: a new method does not compile until it
    /// is placed here.
    fn of(request: &'a Request) -> Self {
        use Request as R;
        match request {
            R::CreateSession(p) => Self::Saves(&p.protocol),
            R::UpdateSession(p) => Self::Saves(&p.session.protocol),
            R::Connect(p) => Self::Opens(p.id),
            R::SendText(p) => Self::Types(p.tab),
            R::SendKeys(p) => Self::Types(p.tab),
            R::RunCommand(p) => Self::Types(p.spec().tab()),
            R::InvokeButton(p) => Self::Types(p.tab),
            R::Broadcast(_) => Self::Resolved,
            R::Version(_)
            | R::RunInfo(_)
            | R::SetProgress(_)
            | R::SetResult(_)
            | R::ListSessions(_)
            | R::GetSession(_)
            | R::GetEffectiveSession(_)
            | R::MoveSession(_)
            | R::DeleteSession(_)
            | R::ListFolders(_)
            | R::CreateFolder(_)
            | R::RenameFolder(_)
            | R::MoveFolder(_)
            | R::DeleteFolder(_)
            | R::ListProfiles(_)
            | R::GetDefaultProfile(_)
            | R::GetProfile(_)
            | R::CreateProfile(_)
            | R::UpdateProfile(_)
            | R::DeleteProfile(_)
            | R::SetDefaultProfile(_)
            | R::ListTabs(_)
            | R::Disconnect(_)
            | R::ReadScreen(_)
            | R::ReadScrollback(_)
            | R::ReadText(_)
            | R::WaitFor(_)
            | R::ListButtonBars(_)
            | R::ListVault(_)
            | R::FindVault(_)
            | R::SetVaultTags(_)
            | R::ClearVaultTags(_)
            | R::GetScriptSecret(_)
            | R::SetScriptSecret(_)
            | R::WriteExport(_)
            | R::ImportApply(_)
            | R::Forwards(_)
            | R::AddForward(_)
            | R::RemoveForward(_)
            | R::Confirm(_)
            | R::Select(_)
            | R::Choose(_)
            | R::Checklist(_)
            | R::Input(_)
            | R::Form(_)
            | R::Secret(_) => Self::None,
        }
    }
}

/// What a request writes to a tab, which a run holding the tab keeps from everyone else.
#[derive(Debug, PartialEq, Eq)]
enum HoldReach {
    /// Nothing: reads, the store, dialogs, the tab list.
    None,
    /// Types into, runs a command in, presses a button in or disconnects this tab.
    Tab(TabId),
    /// Types into the tabs the host resolves the target to.
    Resolved,
}

impl HoldReach {
    /// Exhaustive on purpose, like `LocalShellReach::of`: a new method does not compile until it
    /// is placed here.
    fn of(request: &Request) -> Self {
        use Request as R;
        match request {
            R::SendText(p) => Self::Tab(p.tab),
            R::SendKeys(p) => Self::Tab(p.tab),
            R::RunCommand(p) => Self::Tab(p.spec().tab()),
            R::InvokeButton(p) => Self::Tab(p.tab),
            R::Disconnect(p) => Self::Tab(p.tab),
            R::AddForward(p) => Self::Tab(p.tab),
            R::RemoveForward(p) => Self::Tab(p.tab),
            R::Broadcast(_) => Self::Resolved,
            R::Version(_)
            | R::RunInfo(_)
            | R::SetProgress(_)
            | R::SetResult(_)
            | R::ListSessions(_)
            | R::GetSession(_)
            | R::GetEffectiveSession(_)
            | R::CreateSession(_)
            | R::UpdateSession(_)
            | R::MoveSession(_)
            | R::DeleteSession(_)
            | R::Connect(_)
            | R::ListFolders(_)
            | R::CreateFolder(_)
            | R::RenameFolder(_)
            | R::MoveFolder(_)
            | R::DeleteFolder(_)
            | R::ListProfiles(_)
            | R::GetDefaultProfile(_)
            | R::GetProfile(_)
            | R::CreateProfile(_)
            | R::UpdateProfile(_)
            | R::DeleteProfile(_)
            | R::SetDefaultProfile(_)
            | R::ListTabs(_)
            | R::ReadScreen(_)
            | R::ReadScrollback(_)
            | R::ReadText(_)
            | R::WaitFor(_)
            | R::ListButtonBars(_)
            | R::ListVault(_)
            | R::FindVault(_)
            | R::SetVaultTags(_)
            | R::ClearVaultTags(_)
            | R::GetScriptSecret(_)
            | R::SetScriptSecret(_)
            | R::WriteExport(_)
            | R::ImportApply(_)
            | R::Forwards(_)
            | R::Confirm(_)
            | R::Select(_)
            | R::Choose(_)
            | R::Checklist(_)
            | R::Input(_)
            | R::Form(_)
            | R::Secret(_) => Self::None,
        }
    }
}

/// A script run admitted to a script secret call ([`Api::admit_script_secret`]).
struct ScriptSecretCaller<'o> {
    script: &'o ScriptIdentity,
    run: &'o RunKey,
}

impl ScriptSecretCaller<'_> {
    /// The host's error for the call on `name`, with the two refusals the vault itself makes
    /// worded for the user: no secret has the name, or the secret does not allow this script.
    /// Every other error, such as a locked vault, passes as the host said it.
    fn refusal(&self, err: ApiError, name: &ScriptSecretName) -> ApiError {
        match err.kind {
            ErrorKind::NotFound => ApiError::not_found(format!("no script secret `{name}`")),
            ErrorKind::PermissionDenied => ApiError::denied(format!(
                "script `{}` is not allowed to use script secret `{name}`; allow it in \
                 Credentials > Script secrets",
                self.script
            )),
            _ => err,
        }
    }
}

/// What a request reads of a tab's text, which the tab's saved session may keep from scripts.
#[derive(Debug, PartialEq, Eq)]
enum TextRead {
    /// Nothing: writes, the store, dialogs, the tab list.
    None,
    /// Returns this tab's screen, history or command output.
    Tab(TabId),
}

impl TextRead {
    /// Exhaustive on purpose, like `LocalShellReach::of`: a new method does not compile until it
    /// is placed here.
    fn of(request: &Request) -> Self {
        use Request as R;
        match request {
            R::ReadScreen(p) => Self::Tab(p.tab),
            R::ReadScrollback(p) => Self::Tab(p.tab),
            R::ReadText(p) => Self::Tab(p.tab),
            R::WaitFor(p) => Self::Tab(p.tab()),
            R::RunCommand(p) => Self::Tab(p.spec().tab()),
            R::Version(_)
            | R::RunInfo(_)
            | R::SetProgress(_)
            | R::SetResult(_)
            | R::ListSessions(_)
            | R::GetSession(_)
            | R::GetEffectiveSession(_)
            | R::CreateSession(_)
            | R::UpdateSession(_)
            | R::MoveSession(_)
            | R::DeleteSession(_)
            | R::Connect(_)
            | R::ListFolders(_)
            | R::CreateFolder(_)
            | R::RenameFolder(_)
            | R::MoveFolder(_)
            | R::DeleteFolder(_)
            | R::ListProfiles(_)
            | R::GetDefaultProfile(_)
            | R::GetProfile(_)
            | R::CreateProfile(_)
            | R::UpdateProfile(_)
            | R::DeleteProfile(_)
            | R::SetDefaultProfile(_)
            | R::ListTabs(_)
            | R::Disconnect(_)
            | R::SendText(_)
            | R::SendKeys(_)
            | R::Broadcast(_)
            | R::InvokeButton(_)
            | R::ListButtonBars(_)
            | R::ListVault(_)
            | R::FindVault(_)
            | R::SetVaultTags(_)
            | R::ClearVaultTags(_)
            | R::GetScriptSecret(_)
            | R::SetScriptSecret(_)
            | R::WriteExport(_)
            | R::ImportApply(_)
            | R::Forwards(_)
            | R::AddForward(_)
            | R::RemoveForward(_)
            | R::Confirm(_)
            | R::Select(_)
            | R::Choose(_)
            | R::Checklist(_)
            | R::Input(_)
            | R::Form(_)
            | R::Secret(_) => Self::None,
        }
    }
}

/// Runs a host operation until it finishes or `cancel` fires, whichever is first.
async fn live<T>(cancel: &CancelToken, operation: HostFuture<'_, T>) -> Result<T, ApiError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(cancelled()),
        result = operation => result,
    }
}

fn cancelled() -> ApiError {
    ApiError::new(ErrorKind::Cancelled, "cancelled")
}

/// Refuses text holding a secret handle: a handle is typed only by `tabs.run_command`, through
/// its `secret_input`. The message never repeats the text.
fn refuse_handle(text: &str) -> Result<(), ApiError> {
    if SecretHandle::occurs_in(text) {
        return Err(ApiError::invalid(
            "the text holds a secret handle; a secret is typed only as the `secret_input` of \
             tabs.run_command",
        ));
    }
    Ok(())
}

fn encode_keys(names: &[String]) -> Result<Vec<u8>, ApiError> {
    let mut bytes = Vec::new();
    for name in names {
        let key = KeyToken::parse(name)
            .ok_or_else(|| ApiError::invalid(format!("unknown key `{name}`")))?;
        bytes.extend(key.bytes());
    }
    Ok(bytes)
}

fn to_json(value: impl Serialize) -> Result<Value, ApiError> {
    serde_json::to_value(value)
        .map_err(|err| ApiError::invalid(format!("the result could not be encoded: {err}")))
}

#[cfg(test)]
mod tests;
