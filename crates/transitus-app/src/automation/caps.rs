//! What a library script's manifest asks for, shown beside its Run button before it runs; for a
//! script without a manifest, what the grants file grants it.

use transitus_core::model::{RunScope, ScriptEntry, ScriptIdentity, ScriptTriggers};
use transitus_script::api::{ApiError, EngineId, FormField, FormFieldType, FormValue};
use transitus_script::host::{
    AskMode, Capabilities, ConsentSubject, GrantLookup, LibraryScript, LoadedGrants, Manifest,
    Parameters, ResultWindow, Script, ScriptConsents, ScriptGrants, StaleOverride,
};
use transitus_script::python::PythonManifest;
use transitus_script::rpc::Scope;

use super::choices::{LoadedChoices, UserChoices};
use super::consent_review::{ConsentReview, ConsentRevoke};
use super::panel;
use super::tab_needs::ScriptTabNeeds;
use crate::strings;

/// Where a script's capabilities come from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum GrantStatus {
    /// Its own manifest.
    #[default]
    Manifest,
    /// A grant in the grants file.
    Granted,
    /// No manifest and no usable grant: why a grant was not used, if one was meant to apply,
    /// and the script's SHA-256 for writing one.
    Ungranted {
        problem: Option<String>,
        sha256: String,
    },
}

impl GrantStatus {
    fn of(lookup: &GrantLookup, script: &Script) -> Self {
        let problem = match lookup {
            GrantLookup::Granted(_) => return Self::Granted,
            GrantLookup::NoEntry => None,
            GrantLookup::Void => Some(strings::SCRIPTS_GRANT_VOID.to_owned()),
            GrantLookup::FileInvalid(problem) => Some(strings::scripts_grants_invalid(problem)),
        };
        Self::Ungranted {
            problem,
            sha256: script.sha256(),
        }
    }
}

/// Whether a script's manifest holds grants that need the user's consent, and whether the
/// consent is given for the manifest as it is now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConsentState {
    /// The manifest holds nothing that needs consent.
    #[default]
    NotRequired,
    /// It holds risky grants and no consent covers them.
    Needed,
    /// It holds risky grants and the user allowed this manifest.
    Allowed,
}

/// Where consents are recorded and how a script is looked up in them.
#[derive(Clone, Debug)]
pub struct ConsentSource {
    consents: ScriptConsents,
    grants: Option<ScriptGrants>,
}

impl ConsentSource {
    /// The state of `script`, read from the consent file now, with the review that allows its
    /// grants without a run while consent is needed and can be given. A script whose manifest
    /// cannot be worked out needs none, and so does a Python script: the host holds only Lua
    /// and JavaScript runs to consent, so a Python run never asks and never records it.
    fn assess(
        &self,
        engine: EngineId,
        script: &Script,
        choices: &LoadedChoices,
    ) -> (ConsentState, Option<ConsentReview>, Option<ConsentRevoke>) {
        let comment = match engine {
            EngineId::Lua => "--",
            EngineId::JavaScript => "//",
            EngineId::Python => return (ConsentState::NotRequired, None, None),
        };
        match ConsentSubject::of(script, comment, self.grants.as_ref(), choices.identities()) {
            Ok(subject) if !subject.is_required() => (ConsentState::NotRequired, None, None),
            Ok(subject) if subject.is_given(&self.consents) => (
                ConsentState::Allowed,
                None,
                ConsentRevoke::of(script.name(), subject, &self.consents),
            ),
            Ok(subject) => (
                ConsentState::Needed,
                ConsentReview::of(script.name(), subject, &self.consents),
                None,
            ),
            Err(_) => (ConsentState::NotRequired, None, None),
        }
    }
}

/// One declared parameter, as the Properties window lists it.
#[derive(Clone, Debug, PartialEq)]
pub struct ParamSummary {
    pub name: String,
    pub label: Option<String>,
    pub kind: &'static str,
    pub required: bool,
    /// What a run starts with: the user's default where there is one, else the declared one.
    /// Never set for a secret.
    pub default: Option<String>,
    /// The default the script declares. Never set for a secret.
    pub declared_default: Option<String>,
    pub description: Option<String>,
    /// The declaration as the script wrote it.
    pub field: FormField,
}

impl ParamSummary {
    /// `declared` is the script's declaration, `effective` the same parameter with the user's
    /// default applied.
    fn of(declared: &FormField, effective: &FormField) -> Self {
        let secret = declared.field_type == FormFieldType::Secret;
        let shown = |field: &FormField| {
            field
                .default
                .as_ref()
                .filter(|_| !secret)
                .map(FormValue::to_arg)
        };
        Self {
            name: declared.name.clone(),
            label: declared.label.clone(),
            kind: strings::script_props_kind(declared.field_type),
            required: declared.required == Some(true),
            default: shown(effective),
            declared_default: shown(declared),
            description: declared.description.clone(),
            field: declared.clone(),
        }
    }
}

/// One API scope a script asks for, with what it lets the script do when the name alone does
/// not say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permission {
    pub name: String,
    pub hint: Option<&'static str>,
}

/// What the Properties window shows of a script's manifest and parameters.
#[derive(Clone, Debug, PartialEq)]
pub struct CapsDetails {
    /// The API scopes, in the order the row listed them.
    pub permissions: Vec<Permission>,
    /// The grants beyond the API: what they allow and how many entries.
    pub extras: Vec<(&'static str, usize)>,
    pub parameters: Vec<ParamSummary>,
    /// The description the script declares in its parameter block.
    pub description: Option<String>,
    /// What a run uses: the user's choice where there is one, else the declared one.
    pub ask: AskMode,
    pub result_window: ResultWindow,
    /// What the script declares.
    pub declared_ask: AskMode,
    pub declared_result_window: ResultWindow,
    /// The script as the settings file names it; `None` when it cannot be told.
    pub identity: Option<ScriptIdentity>,
    /// The user's defaults the script no longer accepts.
    pub stale: Vec<StaleOverride>,
    /// What the settings file holds for the script, applied or not; names only, no secret.
    pub entry: ScriptEntry,
    /// Why the settings file is ignored, when it is invalid.
    pub settings_problem: Option<String>,
    pub grant: GrantStatus,
    pub consent: ConsentState,
    /// What allows the risky grants without a run, while consent is needed and can be given.
    pub consent_review: Option<ConsentReview>,
    /// What takes the consent back, while it is allowed.
    pub consent_revoke: Option<ConsentRevoke>,
    pub error: Option<String>,
    /// The manifest has not been read yet.
    pub pending: bool,
    /// A run reads the vault ([`ScriptCaps::needs_vault`]).
    pub needs_vault: bool,
}

/// The declared capabilities of one script, or why its manifest could not be read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScriptCaps {
    scopes: Vec<Scope>,
    filesystem: usize,
    exec: usize,
    network: usize,
    vault: usize,
    /// Script secrets the manifest lists.
    secrets: usize,
    /// A secret parameter is bound to a script secret, or a parameter reads a vault field.
    bound: bool,
    /// The declared parameters, in declaration order.
    parameters: Vec<ParamSummary>,
    /// The script's own description from its parameter block.
    description: Option<String>,
    ask: AskMode,
    result_window: ResultWindow,
    declared_ask: AskMode,
    declared_result_window: ResultWindow,
    identity: Option<ScriptIdentity>,
    stale: Vec<StaleOverride>,
    entry: ScriptEntry,
    settings_problem: Option<String>,
    grant: GrantStatus,
    consent: ConsentState,
    consent_review: Option<ConsentReview>,
    consent_revoke: Option<ConsentRevoke>,
    error: Option<String>,
    /// The manifest has not been read yet.
    pending: bool,
}

impl ScriptCaps {
    /// The row before its manifest is read.
    pub fn pending() -> Self {
        Self {
            pending: true,
            ..Self::default()
        }
    }

    /// Reads the script's file (up to the size the host loads); an unreadable file is an error.
    pub fn load(script: &LibraryScript, grants: &LoadedGrants, choices: &LoadedChoices) -> Self {
        Self::load_with_consent(script, grants, choices, None)
    }

    /// [`Self::load`], also telling whether the consent the manifest needs is given in
    /// `consent`.
    pub fn load_with_consent(
        script: &LibraryScript,
        grants: &LoadedGrants,
        choices: &LoadedChoices,
        consent: Option<&ConsentSource>,
    ) -> Self {
        match Script::load(&script.path) {
            Ok(loaded) => {
                let mut caps =
                    Self::of_with(script.engine, &loaded, grants, &choices.entry(&script.path));
                caps.identity = choices.identify(&script.path);
                caps.settings_problem = choices.problem().map(str::to_owned);
                if let (Some(consent), None) = (consent, &caps.error) {
                    (caps.consent, caps.consent_review, caps.consent_revoke) =
                        consent.assess(script.engine, &loaded, choices);
                }
                caps
            }
            Err(err) => Self::failed(err.message),
        }
    }

    /// What a run of `script` would be granted, by its manifest or else by `grants`: a Lua or
    /// JavaScript grant must also pass the check a run applies in the script's folder.
    pub fn of(engine: EngineId, script: &Script, grants: &LoadedGrants) -> Self {
        Self::of_with(engine, script, grants, &ScriptEntry::default())
    }

    /// [`Self::of`] with the user's choices in `entry` applied to the parameters.
    pub fn of_with(
        engine: EngineId,
        script: &Script,
        grants: &LoadedGrants,
        entry: &ScriptEntry,
    ) -> Self {
        let (comment, parsed) = match engine {
            EngineId::Lua => ("--", Self::in_process(script, "--", grants)),
            EngineId::JavaScript => ("//", Self::in_process(script, "//", grants)),
            EngineId::Python => ("#", Self::python(script, grants)),
        };
        let declared = Parameters::parse(script.source(), comment).map_err(|err| err.message);
        match (parsed, declared) {
            (Ok(caps), Ok(declared)) => {
                let applied = declared.with_settings(entry, &RunScope::default());
                let effective = applied.parameters;
                Self {
                    parameters: declared
                        .fields()
                        .iter()
                        .zip(effective.fields().iter())
                        .map(|(declared, effective)| ParamSummary::of(declared, effective))
                        .collect(),
                    description: declared.description().map(str::to_owned),
                    ask: effective.ask(),
                    result_window: effective.result_window(),
                    declared_ask: declared.ask(),
                    declared_result_window: declared.result_window(),
                    bound: effective.bindings().next().is_some() || entry.binds_vault(),
                    stale: applied.stale,
                    entry: entry.clone(),
                    ..caps
                }
            }
            (Err(err), _) => Self::failed(err.message),
            (_, Err(message)) => Self::failed(message),
        }
    }

    fn in_process(script: &Script, comment: &str, grants: &LoadedGrants) -> Result<Self, ApiError> {
        let (manifest, grant) = match Manifest::parse_if_present(script.source(), comment)? {
            Some(manifest) => (manifest, GrantStatus::Manifest),
            None => {
                let lookup = grants.for_script(script);
                let grant = GrantStatus::of(&lookup, script);
                (lookup.into_manifest(), grant)
            }
        };
        Capabilities::grant(&manifest, script.folder())?;
        Ok(Self {
            grant,
            ..Self::from_manifest(manifest)
        })
    }

    fn python(script: &Script, grants: &LoadedGrants) -> Result<Self, ApiError> {
        let (manifest, grant) = match PythonManifest::parse_if_present(script.source())? {
            Some(manifest) => (manifest, GrantStatus::Manifest),
            None => {
                let lookup = grants.for_script(script);
                (
                    PythonManifest::from_grant(&lookup)?,
                    GrantStatus::of(&lookup, script),
                )
            }
        };
        Ok(Self {
            scopes: manifest.scopes,
            secrets: manifest.secrets.len(),
            grant,
            ..Self::default()
        })
    }

    fn from_manifest(manifest: Manifest) -> Self {
        Self {
            scopes: Scope::ALL
                .into_iter()
                .filter(|scope| manifest.api.contains(scope))
                .collect(),
            filesystem: manifest.filesystem.len(),
            exec: manifest.exec.len(),
            network: manifest.network.len(),
            vault: manifest.vault.len(),
            secrets: manifest.secrets.len(),
            ..Self::default()
        }
    }

    fn failed(message: String) -> Self {
        Self {
            error: Some(message),
            ..Self::default()
        }
    }

    /// What the script needs of the tab it is bound to; `None` while its manifest is unread or
    /// unusable, when nothing is known.
    pub fn tab_needs(&self) -> Option<ScriptTabNeeds> {
        (!self.pending && self.error.is_none()).then(|| ScriptTabNeeds::of_scopes(&self.scopes))
    }

    /// Whether a run reads the vault: the manifest lists vault entries or script secrets, a
    /// secret parameter is bound to a script secret or a parameter reads a vault field. Such a run cannot work while the vault is
    /// locked, because an unattended run is never asked to unlock it.
    pub fn needs_vault(&self) -> bool {
        self.vault > 0 || self.secrets > 0 || self.bound
    }

    /// Whether the script's risky grants need consent and whether it is given.
    pub fn consent(&self) -> ConsentState {
        self.consent
    }

    /// What allows the risky grants without a run, while consent is needed and can be given.
    pub fn consent_review(&self) -> Option<&ConsentReview> {
        self.consent_review.as_ref()
    }

    /// The triggers the settings file holds for the script.
    pub fn triggers(&self) -> &ScriptTriggers {
        &self.entry.triggers
    }

    /// The same caps with the consent state `consent`.
    #[cfg(test)]
    pub fn with_consent(mut self, consent: ConsentState) -> Self {
        self.consent = consent;
        self
    }

    /// The same caps with `triggers` in the script's settings entry.
    #[cfg(test)]
    pub fn with_triggers(mut self, triggers: ScriptTriggers) -> Self {
        self.entry.triggers = triggers;
        self
    }

    /// Whether the script declares parameters, so its row offers the form.
    pub fn has_parameters(&self) -> bool {
        !self.parameters.is_empty()
    }

    /// The in-process grants beyond the API scopes, each with how many entries the manifest
    /// declares; only the ones it declares.
    fn extras(&self) -> Vec<(&'static str, usize)> {
        [
            (strings::SCRIPTS_ALSO_EXEC, self.exec),
            (strings::SCRIPTS_ALSO_FILES, self.filesystem),
            (strings::SCRIPTS_ALSO_NETWORK, self.network),
            (strings::SCRIPTS_ALSO_VAULT, self.vault),
        ]
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .collect()
    }

    /// Everything known about the script's permissions and parameters, for the Properties
    /// window.
    pub fn details(&self) -> CapsDetails {
        CapsDetails {
            permissions: self
                .scopes
                .iter()
                .map(|scope| Permission {
                    name: scope.as_str().to_owned(),
                    hint: strings::scripts_scope_hint(*scope),
                })
                .collect(),
            extras: self.extras(),
            parameters: self.parameters.clone(),
            description: self.description.clone(),
            ask: self.ask,
            result_window: self.result_window,
            declared_ask: self.declared_ask,
            declared_result_window: self.declared_result_window,
            identity: self.identity.clone(),
            stale: self.stale.clone(),
            entry: self.entry.clone(),
            settings_problem: self.settings_problem.clone(),
            grant: self.grant.clone(),
            consent: self.consent,
            consent_review: self.consent_review.clone(),
            consent_revoke: self.consent_revoke.clone(),
            error: self.error.clone(),
            pending: self.pending,
            needs_vault: self.needs_vault(),
        }
    }
}

/// The manifests of one generation of the panel's list, to read off the UI thread.
#[must_use]
pub struct CapsRead {
    generation: u64,
    scripts: Vec<LibraryScript>,
    grants: Option<ScriptGrants>,
    choices: Option<UserChoices>,
    consents: Option<ScriptConsents>,
}

impl CapsRead {
    pub fn new(generation: u64, scripts: Vec<LibraryScript>) -> Self {
        Self {
            generation,
            scripts,
            grants: None,
            choices: None,
            consents: None,
        }
    }

    /// Also tells whether the consent each manifest needs is given in `consents`; the grants set
    /// with [`Self::with_grants`] give the manifest of a script without one.
    pub fn with_consents(mut self, consents: Option<ScriptConsents>) -> Self {
        self.consents = consents;
        self
    }

    /// Also looks scripts without a manifest up in `grants`.
    pub fn with_grants(mut self, grants: Option<ScriptGrants>) -> Self {
        self.grants = grants;
        self
    }

    /// Also applies the user's choices in the settings file to the parameters.
    pub fn with_choices(mut self, choices: Option<UserChoices>) -> Self {
        self.choices = choices;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.scripts.is_empty()
    }

    /// Reads every manifest and the grants file once (blocking); the message carries the
    /// capabilities in list order.
    pub fn load(self) -> panel::Message {
        let grants = self
            .grants
            .as_ref()
            .map(ScriptGrants::load)
            .unwrap_or_default();
        let choices = self
            .choices
            .as_ref()
            .map(UserChoices::load)
            .unwrap_or_default();
        let consent = self.consents.map(|consents| ConsentSource {
            consents,
            grants: self.grants,
        });
        panel::Message::CapsLoaded {
            generation: self.generation,
            caps: self
                .scripts
                .iter()
                .map(|script| {
                    ScriptCaps::load_with_consent(script, &grants, &choices, consent.as_ref())
                })
                .collect(),
            grants_problem: grants.problem().map(str::to_owned),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    impl ScriptCaps {
        /// `source` as a script in `folder`, with no grants file.
        fn from_source(engine: EngineId, source: &str, folder: &Path) -> Self {
            let script = Script::new(&folder.join("script"), source);
            Self::of(engine, &script, &LoadedGrants::default())
        }
    }

    fn lua_details(source: &str, folder: &Path) -> CapsDetails {
        ScriptCaps::from_source(EngineId::Lua, source, folder).details()
    }

    /// The scopes of `details` with their hints.
    fn scopes(details: &CapsDetails) -> Vec<(&str, Option<&str>)> {
        details
            .permissions
            .iter()
            .map(|permission| (permission.name.as_str(), permission.hint))
            .collect()
    }

    /// The manifest error of `details`, which carries nothing else.
    fn error_of(details: &CapsDetails) -> &str {
        assert_eq!(scopes(details), [], "{details:?}");
        assert_eq!(details.extras, [], "{details:?}");
        details.error.as_deref().expect("a manifest error")
    }

    #[test]
    fn the_description_of_the_parameter_block_is_exposed_and_absent_without_one() {
        let described = "-- transitus:parameters\n\
            -- description = \"Rotates the logs\"\n\
            print('x')\n";
        let plain = "-- transitus:parameters\n-- ask = \"never\"\nprint('x')\n";

        let with = ScriptCaps::from_source(EngineId::Lua, described, Path::new("."));
        let without = ScriptCaps::from_source(EngineId::Lua, plain, Path::new("."));

        assert_eq!(ScriptCaps::pending().details().description, None);
        assert_eq!(
            with.details().description.as_deref(),
            Some("Rotates the logs")
        );
        assert_eq!(without.details().description, None);
    }

    #[test]
    fn a_lua_manifest_lists_its_scopes_and_in_process_grants() {
        let source = "-- transitus:capabilities\n\
            -- api = [\"tabs:write\", \"sessions:read\"]\n\
            -- exec = [\"ssh\"]\n\
            -- network = [\"10.0.0.1:22\"]\n\
            print('x')\n";

        let details = lua_details(source, Path::new("."));

        assert_eq!(
            scopes(&details),
            [("sessions:read", None), ("tabs:write", None)]
        );
        assert_eq!(
            details.extras,
            [
                (strings::SCRIPTS_ALSO_EXEC, 1),
                (strings::SCRIPTS_ALSO_NETWORK, 1)
            ]
        );
    }

    #[test]
    fn the_scopes_that_run_commands_and_read_output_say_so() {
        let source = "# transitus:capabilities\n\
            # api = [\"tabs:exec\", \"tabs:read\", \"tabs:write\"]\n";

        let details = ScriptCaps::from_source(EngineId::Python, source, Path::new(".")).details();

        assert_eq!(
            scopes(&details),
            [
                ("tabs:read", Some("can read terminal output")),
                ("tabs:write", None),
                ("tabs:exec", Some("can run commands on tabs")),
            ]
        );
    }

    #[test]
    fn a_script_that_reaches_beyond_its_tab_says_so_in_either_language() {
        for (engine, comment) in [(EngineId::Python, "#"), (EngineId::Lua, "--")] {
            let source = format!(
                "{comment} transitus:capabilities\n{comment} api = [\"tabs:any\", \"tabs:write\"]\n"
            );

            let details = ScriptCaps::from_source(engine, &source, Path::new(".")).details();

            assert_eq!(
                scopes(&details),
                [
                    ("tabs:write", None),
                    ("tabs:any", Some("can act on any tab"))
                ],
                "{engine}"
            );
        }
    }

    #[test]
    fn a_script_that_reaches_local_shells_says_so() {
        let source = "-- transitus:capabilities\n-- api = [\"tabs:local\", \"tabs:write\"]\n";

        let details = ScriptCaps::from_source(EngineId::Lua, source, Path::new(".")).details();

        assert_eq!(
            scopes(&details),
            [
                ("tabs:write", None),
                (
                    "tabs:local",
                    Some("can run commands in local shells on this computer")
                )
            ]
        );
    }

    #[test]
    fn a_python_script_without_a_manifest_asks_for_no_api_access() {
        let details =
            ScriptCaps::from_source(EngineId::Python, "print('x')\n", Path::new(".")).details();

        let sha256 = Script::new(Path::new("x.py"), "print('x')\n").sha256();
        assert_eq!(scopes(&details), []);
        assert_eq!(
            details.grant,
            GrantStatus::Ungranted {
                problem: None,
                sha256
            }
        );
    }

    #[test]
    fn a_manifest_with_a_typo_shows_the_error_and_nothing_else() {
        let source = "// transitus:capabilities\n// apy = [\"sessions:read\"]\n";

        let details =
            ScriptCaps::from_source(EngineId::JavaScript, source, Path::new(".")).details();

        assert!(error_of(&details).contains("apy"), "{details:?}");
    }

    #[test]
    fn declared_parameters_are_listed_by_name_after_the_scopes() {
        let source = "-- transitus:capabilities\n\
            -- api = [\"tabs:read\"]\n\
            -- transitus:parameters\n\
            -- [[parameter]]\n\
            -- name = \"folder\"\n\
            -- type = \"string\"\n\
            -- [[parameter]]\n\
            -- name = \"mode\"\n\
            -- type = \"boolean\"\n\
            print('x')\n";

        let details = lua_details(source, Path::new("."));

        assert_eq!(
            scopes(&details),
            [("tabs:read", Some("can read terminal output"))]
        );
        let names: Vec<&str> = details.parameters.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["folder", "mode"]);
    }

    #[test]
    fn a_bad_parameter_block_is_shown_like_a_manifest_error() {
        let source = "# transitus:parameters\n\
            # [[parameter]]\n\
            # name = \"a\"\n\
            # type = \"date\"\n";

        let details = ScriptCaps::from_source(EngineId::Python, source, Path::new(".")).details();

        assert!(error_of(&details).contains("date"), "{details:?}");
    }

    #[test]
    fn a_python_manifest_with_in_process_keys_is_an_error() {
        let source = "# transitus:capabilities\n# exec = [\"ssh\"]\n";

        let details = ScriptCaps::from_source(EngineId::Python, source, Path::new(".")).details();

        assert!(details.error.is_some(), "{details:?}");
    }

    #[test]
    fn a_filesystem_entry_that_does_not_exist_is_a_manifest_error_until_it_does() {
        let dir = tempfile::tempdir().expect("dir");
        let source = "-- transitus:capabilities\n-- filesystem = [\"data\"]\n";

        let missing = lua_details(source, dir.path());
        std::fs::create_dir(dir.path().join("data")).expect("folder");
        let present = lua_details(source, dir.path());

        assert!(error_of(&missing).contains("data"), "{missing:?}");
        assert_eq!(present.error, None);
        assert_eq!(present.extras, [(strings::SCRIPTS_ALSO_FILES, 1)]);
    }

    #[test]
    fn a_javascript_filesystem_entry_is_checked_too() {
        let dir = tempfile::tempdir().expect("dir");
        let source = "// transitus:capabilities\n// filesystem = [\"data\"]\n";

        let details = ScriptCaps::from_source(EngineId::JavaScript, source, dir.path()).details();

        assert!(details.error.is_some(), "{details:?}");
    }

    #[test]
    fn a_bad_network_endpoint_is_a_manifest_error() {
        let source = "-- transitus:capabilities\n-- network = [\"10.0.0.1:99999\"]\n";

        let details = lua_details(source, Path::new("."));

        error_of(&details);
    }

    #[test]
    fn a_python_script_is_not_checked_against_a_folder() {
        let source = "# transitus:capabilities\n# api = [\"sessions:read\"]\n";

        let caps = ScriptCaps::from_source(EngineId::Python, source, Path::new("no-such-folder"));

        assert_eq!(scopes(&caps.details()), [("sessions:read", None)]);
    }

    #[test]
    fn an_unreadable_file_is_a_manifest_error() {
        let dir = tempfile::tempdir().expect("dir");
        let script = LibraryScript {
            name: "gone.lua".to_owned(),
            path: dir.path().join("gone.lua"),
            engine: EngineId::Lua,
        };

        let details =
            ScriptCaps::load(&script, &LoadedGrants::default(), &LoadedChoices::default())
                .details();

        error_of(&details);
    }

    fn details_of(engine: EngineId, source: &str) -> CapsDetails {
        ScriptCaps::from_source(engine, source, Path::new(".")).details()
    }

    #[test]
    fn details_list_the_scopes_with_hints_and_the_counts_of_the_other_grants() {
        let source = "-- transitus:capabilities
            -- api = [\"tabs:any\", \"tabs:exec\", \"sessions:read\", \"vault:list\"]
            -- exec = [\"ssh\", \"ping\"]
            -- vault = [\"6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10\"]
";

        let details = details_of(EngineId::Lua, source);

        let permissions: Vec<(&str, Option<&str>)> = details
            .permissions
            .iter()
            .map(|permission| (permission.name.as_str(), permission.hint))
            .collect();
        assert!(
            permissions.contains(&("tabs:any", Some("can act on any tab"))),
            "{details:?}"
        );
        assert!(permissions.contains(&("tabs:exec", Some("can run commands on tabs"))));
        assert!(permissions.contains(&("sessions:read", None)));
        assert_eq!(permissions.len(), 4);
        assert_eq!(
            details.extras,
            [
                (strings::SCRIPTS_ALSO_EXEC, 2),
                (strings::SCRIPTS_ALSO_VAULT, 1)
            ]
        );
        assert_eq!(details.grant, GrantStatus::Manifest);
        assert_eq!((details.error, details.pending), (None, false));
        assert_eq!(details.parameters, []);
    }

    #[test]
    fn details_keep_every_parameter_and_never_a_secret_default() {
        let source = "-- transitus:parameters
            -- ask = \"always\"
            -- [[parameter]]
            -- name = \"folder\"
            -- type = \"string\"
            -- label = \"Folder\"
            -- description = \"Where to look\"
            -- required = true
            -- [[parameter]]
            -- name = \"mode\"
            -- type = \"choice\"
            -- choices = [\"fast\", \"safe\"]
            -- default = \"safe\"
            -- [[parameter]]
            -- name = \"token\"
            -- type = \"secret\"
            -- required = true
            -- [[parameter]]
            -- name = \"count\"
            -- type = \"integer\"
            -- default = 3
";

        let details = details_of(EngineId::Lua, source);

        assert_eq!(details.ask, AskMode::Always);
        let summary = |index: usize| {
            let p = &details.parameters[index];
            (p.name.as_str(), p.kind, p.required, p.default.as_deref())
        };
        assert_eq!(summary(0), ("folder", "text", true, None));
        assert_eq!(summary(1), ("mode", "one choice", false, Some("safe")));
        assert_eq!(summary(2), ("token", "secret", true, None));
        assert_eq!(summary(3), ("count", "whole number", false, Some("3")));
        assert_eq!(details.parameters[0].label.as_deref(), Some("Folder"));
        assert_eq!(
            details.parameters[0].description.as_deref(),
            Some("Where to look")
        );
        let never = details_of(
            EngineId::Lua,
            "-- transitus:parameters
-- ask = \"never\"
-- [[parameter]]
-- name = \"a\"
-- type = \"string\"
",
        );
        assert_eq!(never.ask, AskMode::Never);
        assert_eq!(
            details_of(
                EngineId::Lua,
                "print(1)
"
            )
            .ask,
            AskMode::Missing
        );
    }

    #[test]
    fn details_carry_the_result_window_the_script_declares() {
        let declared = |value: &str| {
            details_of(
                EngineId::Lua,
                &format!("-- transitus:parameters\n-- result_window = \"{value}\"\n"),
            )
            .result_window
        };

        assert_eq!(declared("auto"), ResultWindow::Auto);
        assert_eq!(declared("never"), ResultWindow::Never);
        assert_eq!(
            details_of(EngineId::Lua, "print(1)\n").result_window,
            ResultWindow::Never
        );
    }

    #[test]
    fn details_of_a_broken_or_unread_manifest_carry_only_that_state() {
        let broken = details_of(
            EngineId::Python,
            "# transitus:parameters
# [[parameter]]
# name = \"a\"
# type = \"date\"
",
        );
        assert!(
            broken.error.as_deref().is_some_and(|e| e.contains("date")),
            "{broken:?}"
        );
        assert_eq!((broken.permissions.len(), broken.parameters.len()), (0, 0));

        let pending = ScriptCaps::pending().details();
        assert!(pending.pending && pending.error.is_none());
        assert!(pending.permissions.is_empty() && pending.extras.is_empty());
    }

    /// A library folder with a grants file beside it.
    struct Granting {
        dir: tempfile::TempDir,
    }

    impl Granting {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("dir");
            std::fs::create_dir(dir.path().join("library")).expect("library");
            Self { dir }
        }

        fn grants(&self) -> ScriptGrants {
            ScriptGrants::in_config_dir(self.dir.path(), &self.dir.path().join("library"))
        }

        fn script(&self, name: &str, engine: EngineId, source: &str) -> LibraryScript {
            let path = self.dir.path().join("library").join(name);
            std::fs::write(&path, source).expect("script");
            LibraryScript {
                name: name.to_owned(),
                path,
                engine,
            }
        }

        fn grant(&self, script: &LibraryScript, source: &str, keys: &str) {
            let sha256 = Script::new(&script.path, source).sha256();
            std::fs::write(
                self.grants().file(),
                format!(
                    "[[grant]]\nscript = \"{}\"\nsha256 = \"{sha256}\"\n{keys}\n",
                    script.name
                ),
            )
            .expect("grants");
        }

        fn details(&self, script: &LibraryScript) -> CapsDetails {
            ScriptCaps::load(script, &self.grants().load(), &LoadedChoices::default()).details()
        }
    }

    impl Granting {
        fn identities(&self) -> transitus_script::host::ScriptIdentities {
            transitus_script::host::ScriptIdentities::new(self.dir.path().join("library"))
        }

        fn consent_of(&self, script: &LibraryScript, consents: &ScriptConsents) -> ConsentState {
            self.consent_details(script, consents).consent
        }

        fn consent_details(
            &self,
            script: &LibraryScript,
            consents: &ScriptConsents,
        ) -> CapsDetails {
            let choices = UserChoices::new(
                transitus_core::model::ScriptSettings::in_config_dir(self.dir.path()),
                self.identities(),
            )
            .load();
            let source = ConsentSource {
                consents: consents.clone(),
                grants: Some(self.grants()),
            };
            ScriptCaps::load_with_consent(script, &self.grants().load(), &choices, Some(&source))
                .details()
        }

        fn allow(&self, script: &LibraryScript, consents: &ScriptConsents) {
            let loaded = Script::load(&script.path).expect("script");
            ConsentSubject::of(&loaded, "--", None, Some(&self.identities()))
                .expect("subject")
                .approve(consents)
                .expect("consent");
        }
    }

    #[test]
    fn a_needed_consent_comes_with_a_review_whose_allow_holds_until_the_manifest_changes() {
        let lab = Granting::new();
        let consents = ScriptConsents::in_config_dir(&lab.dir.path().join("config"));
        let risky = lab.script(
            "risky.lua",
            EngineId::Lua,
            "-- transitus:capabilities\n-- exec = [\"ping\"]\n",
        );

        let needed = lab.consent_details(&risky, &consents);
        assert_eq!(needed.consent, ConsentState::Needed);
        let review = needed.consent_review.expect("a review");
        assert!(!consents.file().exists(), "reviewing records nothing");

        review.allow().expect("allowed");
        let allowed = lab.consent_details(&risky, &consents);
        assert_eq!(allowed.consent, ConsentState::Allowed);
        assert_eq!(allowed.consent_review, None);

        let changed = lab.script(
            "risky.lua",
            EngineId::Lua,
            "-- transitus:capabilities\n-- exec = [\"ping\", \"ssh\"]\n",
        );
        let again = lab.consent_details(&changed, &consents);
        assert_eq!(again.consent, ConsentState::Needed);
        assert!(again.consent_review.is_some());
    }

    /// The host never holds a Python run to consent, so the list must not say it waits for it.
    #[test]
    fn a_python_script_with_risky_scopes_needs_no_consent() {
        let lab = Granting::new();
        let consents = ScriptConsents::in_config_dir(&lab.dir.path().join("config"));
        let python = lab.script(
            "sync.py",
            EngineId::Python,
            "# transitus:capabilities\n# api = [\"tabs:exec\", \"secrets:read\"]\nprint('x')\n",
        );

        let details = lab.consent_details(&python, &consents);

        assert_eq!(details.consent, ConsentState::NotRequired);
        assert_eq!(details.consent_review, None);
    }

    #[test]
    fn consent_is_needed_only_for_risky_grants_until_the_user_allows_that_manifest() {
        let lab = Granting::new();
        let consents = ScriptConsents::in_config_dir(&lab.dir.path().join("config"));
        let safe = lab.script(
            "safe.lua",
            EngineId::Lua,
            "-- transitus:capabilities\n-- api = [\"tabs:read\"]\n",
        );
        let risky = lab.script(
            "risky.lua",
            EngineId::Lua,
            "-- transitus:capabilities\n-- exec = [\"ping\"]\n",
        );

        assert_eq!(lab.consent_of(&safe, &consents), ConsentState::NotRequired);
        assert_eq!(lab.consent_of(&risky, &consents), ConsentState::Needed);

        lab.allow(&risky, &consents);
        assert_eq!(lab.consent_of(&risky, &consents), ConsentState::Allowed);

        let changed = lab.script(
            "risky.lua",
            EngineId::Lua,
            "-- transitus:capabilities\n-- exec = [\"ping\", \"ssh\"]\n",
        );
        assert_eq!(
            lab.consent_of(&changed, &consents),
            ConsentState::Needed,
            "a changed manifest asks again"
        );
    }

    #[test]
    fn details_tell_a_granted_script_from_one_that_needs_its_hash_pinned() {
        let lab = Granting::new();
        let granted = lab.script(
            "list.lua",
            EngineId::Lua,
            "print(1)
",
        );
        lab.grant(
            &granted,
            "print(1)
",
            "api = [\"sessions:read\"]
exec = [\"ping\"]",
        );
        let details = lab.details(&granted);
        assert_eq!(details.grant, GrantStatus::Granted);
        assert_eq!(details.permissions.len(), 1);
        assert_eq!(details.extras, [(strings::SCRIPTS_ALSO_EXEC, 1)]);

        let plain = lab.script(
            "other.lua",
            EngineId::Lua,
            "print(2)
",
        );
        let sha256 = Script::new(
            &plain.path,
            "print(2)
",
        )
        .sha256();
        assert_eq!(
            lab.details(&plain).grant,
            GrantStatus::Ungranted {
                problem: None,
                sha256: sha256.clone()
            }
        );

        let changed = lab.script(
            "list.lua",
            EngineId::Lua,
            "print(3)
",
        );
        assert_eq!(
            lab.details(&changed).grant,
            GrantStatus::Ungranted {
                problem: Some(strings::SCRIPTS_GRANT_VOID.to_owned()),
                sha256: Script::new(
                    &changed.path,
                    "print(3)
"
                )
                .sha256()
            },
            "a changed script voids its grant"
        );
    }

    #[test]
    fn a_granted_script_shows_the_grant_and_its_source() {
        let lab = Granting::new();
        let script = lab.script("list.lua", EngineId::Lua, "print(1)\n");
        lab.grant(
            &script,
            "print(1)\n",
            "api = [\"sessions:read\"]\nexec = [\"ping\"]",
        );

        let details = lab.details(&script);

        assert_eq!(scopes(&details), [("sessions:read", None)]);
        assert_eq!(details.extras, [(strings::SCRIPTS_ALSO_EXEC, 1)]);
        assert_eq!(details.grant, GrantStatus::Granted);
    }

    #[test]
    fn a_changed_script_shows_its_grant_as_void_with_the_new_hash() {
        let lab = Granting::new();
        let script = lab.script("list.py", EngineId::Python, "print(2)\n");
        lab.grant(&script, "print(1)\n", "api = [\"sessions:read\"]");

        let sha256 = Script::new(&script.path, "print(2)\n").sha256();
        let details = lab.details(&script);

        assert_eq!(scopes(&details), []);
        assert_eq!(
            details.grant,
            GrantStatus::Ungranted {
                problem: Some(strings::SCRIPTS_GRANT_VOID.to_owned()),
                sha256
            }
        );
    }

    #[test]
    fn an_invalid_grants_file_is_shown_on_scripts_without_a_manifest() {
        let lab = Granting::new();
        let script = lab.script("list.js", EngineId::JavaScript, "x\n");
        lab.grant(&script, "x\n", "apy = []");

        let details = lab.details(&script);

        assert_eq!(scopes(&details), []);
        let GrantStatus::Ungranted { problem, .. } = details.grant else {
            panic!("{details:?}");
        };
        let problem = problem.expect("why the grant was not used");
        assert!(
            problem.starts_with("Grants file invalid: ") && problem.contains("apy"),
            "{problem}"
        );
    }

    #[test]
    fn a_script_with_a_manifest_shows_the_manifest_and_ignores_its_grant() {
        let lab = Granting::new();
        let source = "-- transitus:capabilities\n-- api = [\"tabs:read\"]\n";
        let script = lab.script("own.lua", EngineId::Lua, source);
        lab.grant(&script, source, "api = [\"sessions:write\"]");

        let details = lab.details(&script);

        assert_eq!(
            scopes(&details),
            [("tabs:read", Some("can read terminal output"))]
        );
        assert_eq!(details.grant, GrantStatus::Manifest);
    }

    #[test]
    fn a_python_grant_with_in_process_keys_is_an_error() {
        let lab = Granting::new();
        let script = lab.script("files.py", EngineId::Python, "x = 1\n");
        lab.grant(&script, "x = 1\n", "filesystem = [\".\"]");

        let details = lab.details(&script);

        assert!(error_of(&details).contains("`filesystem`"), "{details:?}");
    }

    #[test]
    fn details_carry_the_declared_and_the_effective_values_side_by_side() {
        use transitus_core::model::{AskSetting, DefaultValue, ParamOverride, ScriptResultWindow};

        let source = "-- transitus:parameters
-- ask = \"never\"
-- [[parameter]]
-- name = \"mode\"
-- type = \"choice\"
-- choices = [\"fast\", \"safe\"]
-- default = \"safe\"
-- [[parameter]]
-- name = \"gone\"
-- type = \"string\"
";
        let entry = ScriptEntry {
            ask: Some(AskSetting::Always),
            result_window: Some(ScriptResultWindow::Auto),
            parameters: ["mode", "removed", "gone"]
                .into_iter()
                .zip(["fast", "x", "y"])
                .map(|(name, value)| ParamOverride {
                    name: name.to_owned(),
                    default: Some(DefaultValue::Text(value.to_owned())),
                    secret: None,
                    vault: None,
                })
                .collect(),
            ..ScriptEntry::default()
        };
        let script = Script::new(Path::new("script"), source);

        let details =
            ScriptCaps::of_with(EngineId::Lua, &script, &LoadedGrants::default(), &entry).details();

        assert_eq!(
            (details.ask, details.declared_ask),
            (AskMode::Always, AskMode::Never)
        );
        assert_eq!(
            (details.result_window, details.declared_result_window),
            (ResultWindow::Auto, ResultWindow::Never)
        );
        let mode = &details.parameters[0];
        assert_eq!(mode.default.as_deref(), Some("fast"));
        assert_eq!(mode.declared_default.as_deref(), Some("safe"));
        assert_eq!(mode.field.name, "mode");
        let gone = &details.parameters[1];
        assert_eq!(gone.default.as_deref(), Some("y"));
        assert_eq!(gone.declared_default, None);
        assert_eq!(
            details
                .stale
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            ["removed"]
        );
    }
}
