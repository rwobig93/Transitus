//! The values of a script's declared parameters for a run started in the GUI (the Scripts panel
//! and button hooks): what the script declares, whether to ask, and the form that asks.
//!
//! # One form mechanism
//!
//! The form is a `ui.form` dialog of [`ScriptPrompts`](super::prompt::ScriptPrompts) built from
//! the declared fields, so its drawing, its checks and its masked secret fields are the ones a
//! script's own question has. A typed secret is kept under the run's key by the same
//! [`UiPrompt::answer_keeping`] the API uses and reaches the script as a handle in its `args`,
//! never as text; nothing here sees the plaintext in a message or a map.
//!
//! # Bound secrets
//!
//! A secret parameter the user bound to a script secret has a value without the form: before
//! the run starts, [`Binder`] reads the secret as the script's own identity through the host
//! (allowed list, audit and the unlock dialog of a locked vault are those of `secrets.get`) and
//! keeps it under the run's key, so it too reaches the script as a handle. A form that shows
//! every field shows a bound one empty with a note naming the secret; a value typed there is
//! for that run only and wins over the binding.
//!
//! # Vault fields
//!
//! A parameter that is not a secret may read its default from a vault entry field. Before a run
//! decides, [`Declared::read_vault`] reads the fields through [`GuiHost::vault_fields`] (an
//! attended run asks once to unlock a locked vault, a triggered one never asks), so the form
//! shows them as defaults. A field that cannot be used is stale and the next default applies.
//!
//! # Precedence
//!
//! Per parameter: a value given with the run (button arguments) wins over a form answer, which
//! wins over the user's or the declared default, a vault field included
//! ([`Parameters::resolve`]); the command line's `--arg` takes the same rules.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use tokio::sync::oneshot;
use transitus_core::model::{RunScope, ScriptEntry, ScriptIdentity};
use transitus_script::api::{
    ApiError, CallOrigin, FormAnswer, FormField, FormFieldType, FormRequest, Host, RunKey, TabId,
    UiAnswer, UiPrompt,
};
use transitus_script::host::{
    AskMode, BoundSecrets, Dispatch, EngineRegistry, ParamError, Parameters, ResultWindow,
    RunSecrets, Script, StaleOverride, VaultRequest,
};

use super::GuiHost;
use crate::strings;

/// The comment prefix of scripts an external runner (Python) runs.
const EXTERNAL_COMMENT: &str = "#";

/// How a run asks for the values of its parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asking {
    /// The script's own `ask` mode decides (the panel's Run).
    ByScript,
    /// The form opens whatever the mode says (the panel's Run...).
    Always,
    /// The arguments given are all there is (a button hook).
    Never,
    /// The form opens with the arguments given as its defaults, to be changed (a button marked
    /// to ask); a script without parameters has nothing to ask for.
    Prefilled,
}

/// A run somebody asked for, before its values are known.
#[derive(Clone, Debug)]
pub struct Launch {
    pub name: String,
    /// Values given with the run, as text.
    pub provided: BTreeMap<String, String>,
    /// The tab the run is bound to.
    pub tab: Option<TabId>,
    pub asking: Asking,
    /// Pressed in the Scripts panel, whose drawer may close once the run is attempted.
    pub from_panel: bool,
    /// The saved session the run targets and its protocol profile, which pick the scoped defaults.
    pub scope: RunScope,
}

impl Launch {
    pub fn new(name: String, asking: Asking, tab: Option<TabId>) -> Self {
        Self {
            name,
            provided: BTreeMap::new(),
            tab,
            asking,
            from_panel: false,
            scope: RunScope::default(),
        }
    }

    /// The same run, pressed in the Scripts panel.
    #[must_use]
    pub fn in_panel(mut self) -> Self {
        self.from_panel = true;
        self
    }

    /// The same run targeting `scope`.
    #[must_use]
    pub fn with_scope(mut self, scope: RunScope) -> Self {
        self.scope = scope;
        self
    }

    /// The same run with `values` given with it.
    #[must_use]
    pub fn with_values(mut self, values: BTreeMap<String, String>) -> Self {
        self.provided = values;
        self
    }
}

/// What to do with a [`Launch`].
#[derive(Debug, PartialEq)]
pub enum Decision {
    /// Start with these `args`.
    Run(BTreeMap<String, String>),
    /// Ask for these fields first.
    Ask(Vec<FormField>),
    /// Start nothing; the text says why.
    Refuse(String),
}

/// A value a declared parameter allows and the text that stands for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamChoice {
    pub value: String,
    pub label: String,
}

impl fmt::Display for ParamChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// A declared parameter as the button bar editor offers it as an argument name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamHint {
    pub name: String,
    /// What the value may be, when the parameter lists its choices; empty for free text.
    pub choices: Vec<ParamChoice>,
}

/// The declared parameters of the library scripts, by script name.
#[derive(Clone, Debug, Default)]
pub struct ScriptParams {
    by_script: BTreeMap<String, Vec<ParamHint>>,
}

impl ScriptParams {
    #[cfg(test)]
    pub fn from_hints(scripts: impl IntoIterator<Item = (String, Vec<ParamHint>)>) -> Self {
        Self {
            by_script: scripts.into_iter().collect(),
        }
    }

    /// The parameters script `name` declares; none for an unknown script or one without a block.
    pub fn of(&self, name: &str) -> &[ParamHint] {
        self.by_script.get(name).map_or(&[], Vec::as_slice)
    }
}

/// What was read from a script file and the modification time it was read at.
struct ReadParams {
    modified: Option<SystemTime>,
    hints: Vec<ParamHint>,
}

/// Reads the declared parameters of the library scripts, and reads a file again only when its
/// modification time changed.
#[derive(Default)]
pub struct ParamCache {
    read: HashMap<String, ReadParams>,
}

impl ParamCache {
    /// The parameters of the scripts `files` (name and file); a script that cannot be read or
    /// whose block does not parse declares none here.
    pub fn scan(
        &mut self,
        registry: &EngineRegistry,
        files: impl IntoIterator<Item = (String, PathBuf)>,
    ) -> ScriptParams {
        let mut read = HashMap::new();
        for (name, path) in files {
            let modified = std::fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .ok();
            let kept = self
                .read
                .remove(&name)
                .filter(|known| modified.is_some() && known.modified == modified);
            let entry = kept.unwrap_or_else(|| ReadParams {
                modified,
                hints: Declared::read(registry, &path)
                    .map(|declared| declared.hints())
                    .unwrap_or_default(),
            });
            read.insert(name, entry);
        }
        self.read = read;
        ScriptParams {
            by_script: self
                .read
                .iter()
                .filter(|(_, entry)| !entry.hints.is_empty())
                .map(|(name, entry)| (name.clone(), entry.hints.clone()))
                .collect(),
        }
    }
}

/// The parameters a script declares; none for a script without a block.
#[derive(Clone, Debug, Default)]
pub struct Declared {
    parameters: Parameters,
    /// The user's defaults and bindings that no longer fit the declarations.
    stale: Vec<StaleOverride>,
    /// The identity the host derived from the script file, which the user's choices were looked
    /// up by and bound secrets are read as.
    identity: Option<ScriptIdentity>,
}

impl Declared {
    /// The same parameters with the user's choices in `entry` applied under `scope`
    /// ([`Parameters::with_settings`]): every run path decides and resolves through the result.
    #[must_use]
    pub fn with_settings(self, entry: &ScriptEntry, scope: &RunScope) -> Self {
        let applied = self.parameters.with_settings(entry, scope);
        Self {
            parameters: applied.parameters,
            stale: applied.stale,
            identity: self.identity,
        }
    }

    /// The vault fields a run given `provided` reads before it decides its values; empty when
    /// it reads none.
    pub fn vault_requests(&self, provided: &BTreeMap<String, String>) -> Vec<VaultRequest> {
        self.parameters.vault_requests(provided)
    }

    /// The same parameters with the vault fields `requests` name read through `host` for a run
    /// of `origin` ([`GuiHost::vault_fields`]) as their defaults. A field that cannot be used
    /// is logged and listed as stale, and the next default applies. The reason, naming the
    /// first parameter, when the vault cannot be read at all (locked and not unlocked).
    pub async fn read_vault(
        self,
        requests: Vec<VaultRequest>,
        host: &GuiHost,
        origin: &CallOrigin,
    ) -> Result<Self, String> {
        let parameter = requests
            .first()
            .map(|request| request.parameter.clone())
            .unwrap_or_default();
        let values = host
            .vault_fields(origin, requests)
            .await
            .map_err(|err| strings::scripts_parameter_vault_unread(&parameter, &err.to_string()))?;
        let applied = self.parameters.with_vault(&values);
        for stale in &applied.stale {
            tracing::warn!(
                parameter = %stale.name,
                reason = %stale.reason,
                "a vault field saved as a parameter default is not used"
            );
        }
        let mut stale = self.stale;
        stale.extend(applied.stale);
        Ok(Self {
            parameters: applied.parameters,
            stale,
            identity: self.identity,
        })
    }

    /// The same parameters of the script whose file the host identifies as `identity`.
    #[must_use]
    pub fn with_identity(mut self, identity: Option<ScriptIdentity>) -> Self {
        self.identity = identity;
        self
    }

    /// The user's defaults and bindings dropped because the script no longer accepts them.
    pub fn stale(&self) -> &[StaleOverride] {
        &self.stale
    }

    /// The script secrets bound to the secret parameters.
    pub fn bound(&self) -> BoundSecrets {
        BoundSecrets::of(&self.parameters)
    }

    /// The form fields of the parameters, in declaration order. A bound secret field is shown
    /// only when `show_bound`, empty, optional and with a note naming the secret, so leaving it
    /// empty uses the binding.
    fn form_fields(&self, fields: Vec<FormField>, show_bound: bool) -> Vec<FormField> {
        fields
            .into_iter()
            .filter_map(|field| match self.parameters.binding(&field.name) {
                None => Some(field),
                Some(_) if !show_bound => None,
                Some(secret) => {
                    let note = strings::scripts_parameter_bound(secret.as_str());
                    Some(FormField {
                        required: Some(false),
                        description: Some(match &field.description {
                            Some(own) => format!("{note}\n{own}"),
                            None => note,
                        }),
                        ..field
                    })
                }
            })
            .collect()
    }

    /// Reads the declarations of the script at `path` (blocking, a script is at most a few
    /// hundred KiB). A script that cannot be read declares none: the run reports that itself.
    /// A block that does not parse is an error naming the problem.
    pub fn read(registry: &EngineRegistry, path: &Path) -> Result<Self, String> {
        let Ok(script) = Script::load(path) else {
            return Ok(Self::default());
        };
        let comment = match registry.resolve(path) {
            Ok(Dispatch::InProcess(engine)) => engine.comment_prefix(),
            Ok(Dispatch::External(_)) => EXTERNAL_COMMENT,
            Err(_) => return Ok(Self::default()),
        };
        Parameters::parse(script.source(), comment)
            .map(Self::from)
            .map_err(|err| err.message)
    }

    #[cfg(test)]
    pub fn of(parameters: Parameters) -> Self {
        Self::from(parameters)
    }

    /// The parameters a button argument can name, in declaration order; a secret is typed into
    /// the form and never given as an argument.
    pub fn hints(&self) -> Vec<ParamHint> {
        self.parameters
            .fields()
            .into_iter()
            .filter(|field| field.field_type != FormFieldType::Secret)
            .map(|field| ParamHint {
                choices: field
                    .choices
                    .unwrap_or_default()
                    .into_iter()
                    .map(|choice| ParamChoice {
                        label: choice.label.unwrap_or_else(|| choice.value.clone()),
                        value: choice.value,
                    })
                    .collect(),
                name: field.name,
            })
            .collect()
    }

    /// Whether the script wants its result window opened when a run ends.
    pub fn result_window(&self) -> ResultWindow {
        self.parameters.result_window()
    }

    /// Whether to run now, ask first or refuse; the checks are the command line's.
    pub fn decide(&self, provided: &BTreeMap<String, String>, asking: Asking) -> Decision {
        if asking == Asking::Prefilled {
            return self.prefilled(provided);
        }
        if self.parameters.is_empty() {
            return Decision::Run(provided.clone());
        }
        let ask = match asking {
            Asking::Always => true,
            Asking::ByScript => self.parameters.needs_form(provided),
            Asking::Never | Asking::Prefilled => false,
        };
        if ask {
            // A form opened only for missing values leaves bound fields out.
            let every_field = asking == Asking::Always || self.parameters.ask() == AskMode::Always;
            let mut fields = self.form_fields(self.parameters.fields(), every_field);
            fields.retain(|field| !provided.contains_key(&field.name));
            if !fields.is_empty() {
                return Decision::Ask(fields);
            }
        }
        match self.parameters.resolve(provided, None) {
            Err(err) => Decision::Refuse(reason(err)),
            Ok(resolved) => match resolved.missing.first() {
                Some(name) => Decision::Refuse(strings::scripts_parameter_missing(name)),
                None => Decision::Run(resolved.args),
            },
        }
    }

    /// The form of a button marked to ask: every declared field, a value given for it as its
    /// default. Given values the script does not declare are not asked for and pass through.
    fn prefilled(&self, given: &BTreeMap<String, String>) -> Decision {
        if self.parameters.is_empty() {
            return Decision::Refuse(strings::SCRIPTS_NOTHING_TO_ASK.to_owned());
        }
        match self.parameters.fields_with(given) {
            Ok(fields) => Decision::Ask(self.form_fields(fields, true)),
            Err(err) => Decision::Refuse(reason(err)),
        }
    }

    /// The run of `launch` with `args` once `binder` read the script secrets bound to the
    /// parameters `args` has no value for; `None` when there are none to read, so it starts at
    /// once.
    pub fn bind(
        &self,
        launch: &Launch,
        args: BTreeMap<String, String>,
        binder: &Binder,
    ) -> Option<impl Future<Output = Answered> + Send + 'static> {
        let pending = self.bound().without_values_in(&args);
        if pending.is_empty() {
            return None;
        }
        let run = RunKey::generate();
        let origin = CallOrigin::new(launch.name.as_str(), true)
            .with_run(run.clone())
            .with_script(self.identity.clone());
        let (script, tab, from_panel) = (launch.name.clone(), launch.tab, launch.from_panel);
        let binder = binder.clone();
        Some(async move {
            let result = binder.complete(&pending, &origin, args).await.map(Some);
            Answered {
                script,
                tab,
                from_panel,
                run,
                result,
            }
        })
    }

    /// The values of a run nobody can answer a form for (a trigger): `provided`, the user's
    /// defaults and the declared ones, whatever the script's ask mode says. The reason names a
    /// required parameter left without a value.
    pub fn decide_unattended(
        &self,
        provided: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, String> {
        if self.parameters.is_empty() {
            return Ok(provided.clone());
        }
        match self.parameters.resolve(provided, None) {
            Err(ParamError::Missing { name } | ParamError::MissingSecret { name }) => {
                Err(strings::triggers_parameter_missing(&name))
            }
            Err(err) => Err(reason(err)),
            Ok(resolved) => match resolved.missing.first() {
                Some(name) => Err(strings::triggers_parameter_missing(name)),
                None => Ok(resolved.args),
            },
        }
    }

    /// [`Self::bind`] for the run `run` of script `name`, which nobody attends: the host is
    /// never asked to unlock the vault, so a locked one fails the read at once. The values are
    /// kept under `run`, which the run must start as.
    pub fn bind_unattended(
        &self,
        name: &str,
        run: RunKey,
        args: BTreeMap<String, String>,
        binder: &Binder,
    ) -> Option<impl Future<Output = Result<BTreeMap<String, String>, String>> + Send + 'static>
    {
        let pending = self.bound().without_values_in(&args);
        if pending.is_empty() {
            return None;
        }
        let origin = CallOrigin::new(name, false)
            .with_run(run)
            .with_script(self.identity.clone());
        let binder = binder.clone();
        Some(async move { binder.complete(&pending, &origin, args).await })
    }

    /// The form for `fields` of the script `name`. The values of `launch` stay given, except
    /// for a prefilled form, whose declared ones are its defaults and so are answered.
    pub fn form(&self, launch: &Launch, fields: Vec<FormField>, binder: Binder) -> FormRun {
        let mut provided = launch.provided.clone();
        if launch.asking == Asking::Prefilled {
            provided.retain(|name, _| !self.parameters.names().any(|declared| declared == name));
        }
        FormRun {
            script: launch.name.clone(),
            tab: launch.tab,
            from_panel: launch.from_panel,
            run: RunKey::generate(),
            prompt: UiPrompt::Form(FormRequest {
                title: Some(launch.name.clone()),
                message: None,
                tab: None,
                timeout_ms: None,
                fields,
                submit_label: Some(strings::SCRIPTS_RUN.to_owned()),
            }),
            declared: self.parameters.clone(),
            identity: self.identity.clone(),
            provided,
            binder,
        }
    }
}

impl From<Parameters> for Declared {
    fn from(parameters: Parameters) -> Self {
        Self {
            parameters,
            stale: Vec::new(),
            identity: None,
        }
    }
}

/// What reads the script secrets bound to a run's parameters: the host whose vault holds them,
/// the store that keeps them for the run, and whether the admin policy forbids script secrets.
#[derive(Clone)]
pub struct Binder {
    host: Arc<dyn Host>,
    secrets: Arc<RunSecrets>,
    forbidden: bool,
}

impl Binder {
    pub fn new(host: Arc<dyn Host>, secrets: Arc<RunSecrets>, forbidden: bool) -> Self {
        Self {
            host,
            secrets,
            forbidden,
        }
    }

    /// `args` with a handle for each binding of `pending`, read for the run of `origin`; the
    /// reason, naming the parameter and the secret, when one cannot be used.
    async fn complete(
        &self,
        pending: &BoundSecrets,
        origin: &CallOrigin,
        mut args: BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, String> {
        let handles = pending
            .resolve(self.host.as_ref(), &self.secrets, origin, self.forbidden)
            .await
            .map_err(|err| err.to_string())?;
        args.extend(handles);
        Ok(args)
    }
}

/// The sentence for a parameter problem, without the command line's wording.
fn reason(error: ParamError) -> String {
    match error {
        ParamError::Invalid { message, .. } => message,
        ParamError::Missing { name } | ParamError::MissingSecret { name } => {
            strings::scripts_parameter_missing(&name)
        }
    }
}

/// A parameter form on screen and what to do with its answer.
pub struct FormRun {
    script: String,
    tab: Option<TabId>,
    from_panel: bool,
    /// The key of the run the form is for: a typed secret is kept under it before the run
    /// starts, and the run starts as this key.
    run: RunKey,
    prompt: UiPrompt,
    declared: Parameters,
    identity: Option<ScriptIdentity>,
    provided: BTreeMap<String, String>,
    binder: Binder,
}

impl FormRun {
    /// The dialog's question.
    pub fn prompt(&self) -> UiPrompt {
        self.prompt.clone()
    }

    /// The dialog's asker: the script, under the key its run will have.
    pub fn origin(&self) -> CallOrigin {
        CallOrigin::new(self.script.as_str(), true).with_run(self.run.clone())
    }

    /// Waits for the dialog's answer and turns it into the run's arguments, with a handle for
    /// each bound secret the answer left empty.
    pub async fn answered(self, answer: oneshot::Receiver<Result<UiAnswer, ApiError>>) -> Answered {
        let result = match answer.await {
            Ok(Ok(UiAnswer::Dismissed)) | Err(_) => Ok(None),
            Ok(Ok(answer)) => match self.args(answer) {
                Ok(args) => {
                    let pending = BoundSecrets::of(&self.declared).without_values_in(&args);
                    let origin = self.origin().with_script(self.identity.clone());
                    self.binder
                        .complete(&pending, &origin, args)
                        .await
                        .map(Some)
                }
                Err(err) => Err(err),
            },
            Ok(Err(err)) => Err(err.message),
        };
        Answered {
            script: self.script,
            tab: self.tab,
            from_panel: self.from_panel,
            run: self.run,
            result,
        }
    }

    /// The `args` of the answer: typed secrets are kept for the run and stand as handles.
    fn args(&self, answer: UiAnswer) -> Result<BTreeMap<String, String>, String> {
        let secrets = &self.binder.secrets;
        let checked = self
            .prompt
            .answer_keeping(answer, &mut |values| secrets.keep(&self.run, values))
            .map_err(|err| err.message)?;
        let answer: FormAnswer = serde_json::from_value(checked).map_err(|err| err.to_string())?;
        let values = answer.values.unwrap_or_default();
        let resolved = self
            .declared
            .resolve(&self.provided, Some(&values))
            .map_err(reason)?;
        match resolved.missing.first() {
            Some(name) => Err(strings::scripts_parameter_missing(name)),
            None => Ok(resolved.args),
        }
    }
}

/// What a parameter form came to.
#[derive(Clone, Debug)]
pub struct Answered {
    pub script: String,
    pub tab: Option<TabId>,
    /// The form belongs to a run pressed in the Scripts panel.
    pub from_panel: bool,
    pub run: RunKey,
    /// The arguments to start with; `None` when the form was cancelled; the reason a submitted
    /// form did not give a run.
    pub result: Result<Option<BTreeMap<String, String>>, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declared(ask: &str, parameters: &str) -> Declared {
        let body: String = format!("ask = \"{ask}\"\n{parameters}")
            .lines()
            .map(|line| format!("-- {line}\n"))
            .collect();
        Declared::of(
            Parameters::parse(&format!("-- transitus:parameters\n{body}"), "--").expect("block"),
        )
    }

    fn given(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    const REQUIRED: &str = "[[parameter]]\nname = \"folder\"\ntype = \"string\"\nrequired = true\n";
    const DEFAULTED: &str = "[[parameter]]\nname = \"mode\"\ntype = \"choice\"\n\
        choices = [\"fast\", \"safe\"]\ndefault = \"safe\"\n";

    fn names(decision: &Decision) -> Vec<&str> {
        match decision {
            Decision::Ask(fields) => fields.iter().map(|field| field.name.as_str()).collect(),
            _ => Vec::new(),
        }
    }

    #[test]
    fn a_script_without_parameters_runs_with_what_it_was_given() {
        let none = Declared::default();

        for asking in [Asking::ByScript, Asking::Always, Asking::Never] {
            assert_eq!(
                none.decide(&given(&[("x", "1")]), asking),
                Decision::Run(given(&[("x", "1")])),
                "{asking:?}"
            );
        }
    }

    #[test]
    fn a_required_value_without_a_default_asks_in_the_default_mode() {
        let script = declared("missing", REQUIRED);

        let decision = script.decide(&BTreeMap::new(), Asking::ByScript);

        assert_eq!(names(&decision), ["folder"]);
    }

    #[test]
    fn parameters_that_all_have_defaults_run_at_once_unless_the_script_always_asks() {
        let quiet = declared("missing", DEFAULTED);
        let asking = declared("always", DEFAULTED);

        assert_eq!(
            quiet.decide(&BTreeMap::new(), Asking::ByScript),
            Decision::Run(given(&[("mode", "safe")]))
        );
        assert_eq!(
            names(&asking.decide(&BTreeMap::new(), Asking::ByScript)),
            ["mode"]
        );
    }

    #[test]
    fn the_run_with_a_dialog_asks_even_when_every_value_has_a_default() {
        let quiet = declared("never", DEFAULTED);

        let decision = quiet.decide(&BTreeMap::new(), Asking::Always);

        assert_eq!(names(&decision), ["mode"]);
    }

    #[test]
    fn a_script_that_never_asks_refuses_a_missing_required_value_by_name() {
        let script = declared("never", REQUIRED);

        for asking in [Asking::ByScript, Asking::Never] {
            let Decision::Refuse(reason) = script.decide(&BTreeMap::new(), asking) else {
                panic!("{asking:?} must refuse");
            };
            assert!(reason.contains("`folder`"), "{reason}");
        }
    }

    #[test]
    fn given_values_win_and_are_checked_and_leave_the_form_out() {
        let script = declared("missing", &format!("{REQUIRED}{DEFAULTED}"));

        let run = script.decide(
            &given(&[("folder", "/srv"), ("mode", "fast")]),
            Asking::ByScript,
        );
        let wrong = script.decide(
            &given(&[("folder", "/srv"), ("mode", "slow")]),
            Asking::ByScript,
        );
        let rest = script.decide(&given(&[("folder", "/srv")]), Asking::Always);

        assert_eq!(
            run,
            Decision::Run(given(&[("folder", "/srv"), ("mode", "fast")]))
        );
        let Decision::Refuse(reason) = wrong else {
            panic!("a value that does not fit is refused");
        };
        assert!(reason.contains("`mode`"), "{reason}");
        assert_eq!(names(&rest), ["mode"], "only what was not given is asked");
    }

    #[test]
    fn a_secret_is_never_taken_from_the_given_values() {
        let script = declared(
            "missing",
            "[[parameter]]\nname = \"password\"\ntype = \"secret\"\nrequired = true\n",
        );

        let Decision::Refuse(reason) =
            script.decide(&given(&[("password", "hunter2")]), Asking::Never)
        else {
            panic!("a secret given as text is refused");
        };

        assert!(
            reason.contains("`password`") && !reason.contains("hunter2"),
            "{reason}"
        );
    }

    #[test]
    fn a_prefilled_form_shows_every_field_with_the_given_values_as_defaults() {
        let script = declared("never", &format!("{REQUIRED}{DEFAULTED}"));

        let Decision::Ask(fields) = script.decide(&given(&[("folder", "/srv")]), Asking::Prefilled)
        else {
            panic!("a button that asks always opens the form");
        };

        assert_eq!(
            fields
                .iter()
                .map(|field| field.name.as_str())
                .collect::<Vec<_>>(),
            ["folder", "mode"]
        );
        assert_eq!(
            fields[0].default,
            Some(transitus_script::api::FormValue::Text("/srv".to_owned()))
        );
        assert_eq!(
            fields[1].default,
            Some(transitus_script::api::FormValue::Text("safe".to_owned())),
            "a field without a given value keeps its own default"
        );
    }

    #[test]
    fn a_prefilled_form_refuses_a_value_that_does_not_fit_and_a_script_without_parameters() {
        let script = declared("missing", DEFAULTED);

        let Decision::Refuse(reason) =
            script.decide(&given(&[("mode", "slow")]), Asking::Prefilled)
        else {
            panic!("a wrong value is refused");
        };
        assert!(reason.contains("`mode`"), "{reason}");
        assert_eq!(
            Declared::default().decide(&given(&[("x", "1")]), Asking::Prefilled),
            Decision::Refuse(strings::SCRIPTS_NOTHING_TO_ASK.to_owned())
        );
    }

    fn chosen_default(name: &str, value: &str) -> ScriptEntry {
        use transitus_core::model::{DefaultValue, ParamOverride};
        ScriptEntry {
            parameters: vec![ParamOverride {
                name: name.to_owned(),
                default: Some(DefaultValue::Text(value.to_owned())),
                secret: None,
                vault: None,
            }],
            ..ScriptEntry::default()
        }
    }

    #[test]
    fn a_saved_default_for_a_required_value_runs_instead_of_asking_or_refusing() {
        let script = declared("missing", REQUIRED);
        let saved = declared("missing", REQUIRED)
            .with_settings(&chosen_default("folder", "/srv"), &RunScope::default());

        assert!(matches!(
            script.decide(&BTreeMap::new(), Asking::ByScript),
            Decision::Ask(_)
        ));
        assert!(matches!(
            script.decide(&BTreeMap::new(), Asking::Never),
            Decision::Refuse(_)
        ));
        for asking in [Asking::ByScript, Asking::Never] {
            assert_eq!(
                saved.decide(&BTreeMap::new(), asking),
                Decision::Run(given(&[("folder", "/srv")])),
                "{asking:?}"
            );
        }
        assert_eq!(
            saved.decide(&given(&[("folder", "/given")]), Asking::Never),
            Decision::Run(given(&[("folder", "/given")])),
            "a value given with the run still wins"
        );
    }

    #[test]
    fn a_saved_ask_mode_decides_when_the_form_opens() {
        let always = ScriptEntry {
            ask: Some(transitus_core::model::AskSetting::Always),
            ..ScriptEntry::default()
        };
        let script = declared("missing", DEFAULTED).with_settings(&always, &RunScope::default());

        assert_eq!(
            names(&script.decide(&BTreeMap::new(), Asking::ByScript)),
            ["mode"]
        );
    }

    #[test]
    fn a_saved_default_that_no_longer_fits_is_reported_and_dropped() {
        let script = declared("missing", DEFAULTED)
            .with_settings(&chosen_default("mode", "slow"), &RunScope::default());

        assert_eq!(script.stale().len(), 1);
        assert_eq!(
            script.decide(&BTreeMap::new(), Asking::Never),
            Decision::Run(given(&[("mode", "safe")]))
        );
    }
}
