//! What a library script's manifest asks for, shown beside its Run button before it runs; for a
//! script without a manifest, what the grants file grants it.

use transitus_script::api::{ApiError, EngineId, FormField, FormFieldType, FormValue};
use transitus_script::host::{
    AskMode, Capabilities, GrantLookup, LibraryScript, LoadedGrants, Manifest, Parameters, Script,
    ScriptGrants,
};
use transitus_script::python::PythonManifest;
use transitus_script::rpc::Scope;

use super::panel;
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

/// One declared parameter, as the Properties window lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamSummary {
    pub name: String,
    pub label: Option<String>,
    pub kind: &'static str,
    pub required: bool,
    /// Never set for a secret.
    pub default: Option<String>,
    pub description: Option<String>,
}

impl ParamSummary {
    fn of(field: &FormField) -> Self {
        let secret = field.field_type == FormFieldType::Secret;
        Self {
            name: field.name.clone(),
            label: field.label.clone(),
            kind: strings::script_props_kind(field.field_type),
            required: field.required == Some(true),
            default: field
                .default
                .as_ref()
                .filter(|_| !secret)
                .map(FormValue::to_arg),
            description: field.description.clone(),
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsDetails {
    /// The API scopes, in the order the row listed them.
    pub permissions: Vec<Permission>,
    /// The grants beyond the API: what they allow and how many entries.
    pub extras: Vec<(&'static str, usize)>,
    pub parameters: Vec<ParamSummary>,
    pub ask: AskMode,
    pub grant: GrantStatus,
    pub error: Option<String>,
    /// The manifest has not been read yet.
    pub pending: bool,
}

/// The declared capabilities of one script, or why its manifest could not be read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptCaps {
    scopes: Vec<Scope>,
    filesystem: usize,
    exec: usize,
    network: usize,
    vault: usize,
    /// The declared parameters, in declaration order.
    parameters: Vec<ParamSummary>,
    ask: AskMode,
    grant: GrantStatus,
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
    pub fn load(script: &LibraryScript, grants: &LoadedGrants) -> Self {
        match Script::load(&script.path) {
            Ok(loaded) => Self::of(script.engine, &loaded, grants),
            Err(err) => Self::failed(err.message),
        }
    }

    /// What a run of `script` would be granted, by its manifest or else by `grants`: a Lua or
    /// JavaScript grant must also pass the check a run applies in the script's folder.
    pub fn of(engine: EngineId, script: &Script, grants: &LoadedGrants) -> Self {
        let (comment, parsed) = match engine {
            EngineId::Lua => ("--", Self::in_process(script, "--", grants)),
            EngineId::JavaScript => ("//", Self::in_process(script, "//", grants)),
            EngineId::Python => ("#", Self::python(script, grants)),
        };
        let declared = Parameters::parse(script.source(), comment).map_err(|err| err.message);
        match (parsed, declared) {
            (Ok(caps), Ok(declared)) => Self {
                parameters: declared.fields().iter().map(ParamSummary::of).collect(),
                ask: declared.ask(),
                ..caps
            },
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
            ..Self::default()
        }
    }

    fn failed(message: String) -> Self {
        Self {
            error: Some(message),
            ..Self::default()
        }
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
            ask: self.ask,
            grant: self.grant.clone(),
            error: self.error.clone(),
            pending: self.pending,
        }
    }

    /// The lines under the script's name: what it asks for, or the manifest error.
    pub fn lines(&self) -> Vec<String> {
        if self.pending {
            return vec![strings::SCRIPTS_CAPS_READING.to_owned()];
        }
        if let Some(error) = &self.error {
            return vec![strings::scripts_manifest_error(error)];
        }
        let mut lines = vec![strings::scripts_declared(&self.scopes)];
        let extras: Vec<&str> = self.extras().into_iter().map(|(text, _)| text).collect();
        if !extras.is_empty() {
            lines.push(strings::scripts_also(&extras));
        }
        if !self.parameters.is_empty() {
            let names: Vec<String> = self.parameters.iter().map(|p| p.name.clone()).collect();
            lines.push(strings::scripts_prompts_for(&names));
        }
        match &self.grant {
            GrantStatus::Manifest => {}
            GrantStatus::Granted => lines.push(strings::SCRIPTS_GRANTED.to_owned()),
            GrantStatus::Ungranted { problem, sha256 } => {
                lines.extend(problem.clone());
                lines.push(strings::scripts_no_manifest(sha256));
            }
        }
        lines
    }
}

/// The manifests of one generation of the panel's list, to read off the UI thread.
#[must_use]
pub struct CapsRead {
    generation: u64,
    scripts: Vec<LibraryScript>,
    grants: Option<ScriptGrants>,
}

impl CapsRead {
    pub fn new(generation: u64, scripts: Vec<LibraryScript>) -> Self {
        Self {
            generation,
            scripts,
            grants: None,
        }
    }

    /// Also looks scripts without a manifest up in `grants`.
    pub fn with_grants(mut self, grants: Option<ScriptGrants>) -> Self {
        self.grants = grants;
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
        panel::Message::CapsLoaded {
            generation: self.generation,
            caps: self
                .scripts
                .iter()
                .map(|script| ScriptCaps::load(script, &grants))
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

    fn lua_lines(source: &str, folder: &Path) -> Vec<String> {
        ScriptCaps::from_source(EngineId::Lua, source, folder).lines()
    }

    #[test]
    fn a_lua_manifest_lists_its_scopes_and_in_process_grants() {
        let source = "-- transitus:capabilities\n\
            -- api = [\"tabs:write\", \"sessions:read\"]\n\
            -- exec = [\"ssh\"]\n\
            -- network = [\"10.0.0.1:22\"]\n\
            print('x')\n";

        let lines = lua_lines(source, Path::new("."));

        assert_eq!(
            lines,
            [
                "Asks for: sessions:read, tabs:write",
                "Also: runs programs, opens network connections"
            ]
        );
    }

    #[test]
    fn the_scopes_that_run_commands_and_read_output_say_so() {
        let source = "# transitus:capabilities\n\
            # api = [\"tabs:exec\", \"tabs:read\", \"tabs:write\"]\n";

        let caps = ScriptCaps::from_source(EngineId::Python, source, Path::new("."));

        assert_eq!(
            caps.lines(),
            [
                "Asks for: tabs:read (can read terminal output), tabs:write, \
                 tabs:exec (can run commands on tabs)"
            ]
        );
    }

    #[test]
    fn a_script_that_reaches_beyond_its_tab_says_so_in_either_language() {
        for (engine, comment) in [(EngineId::Python, "#"), (EngineId::Lua, "--")] {
            let source = format!(
                "{comment} transitus:capabilities\n{comment} api = [\"tabs:any\", \"tabs:write\"]\n"
            );

            let caps = ScriptCaps::from_source(engine, &source, Path::new("."));

            assert_eq!(
                caps.lines(),
                ["Asks for: tabs:write, tabs:any (can act on any tab)"],
                "{engine}"
            );
        }
    }

    #[test]
    fn a_script_that_reaches_local_shells_says_so() {
        let source = "-- transitus:capabilities\n-- api = [\"tabs:local\", \"tabs:write\"]\n";

        let caps = ScriptCaps::from_source(EngineId::Lua, source, Path::new("."));

        assert_eq!(
            caps.lines(),
            [
                "Asks for: tabs:write, tabs:local (can run commands in local shells on this computer)"
            ]
        );
    }

    #[test]
    fn a_python_script_without_a_manifest_asks_for_no_api_access() {
        let caps = ScriptCaps::from_source(EngineId::Python, "print('x')\n", Path::new("."));

        let sha256 = Script::new(Path::new("x.py"), "print('x')\n").sha256();
        assert_eq!(
            caps.lines(),
            [
                "Asks for no API access".to_owned(),
                format!("No manifest - SHA-256 {sha256}")
            ]
        );
    }

    #[test]
    fn a_manifest_with_a_typo_shows_the_error_and_nothing_else() {
        let source = "// transitus:capabilities\n// apy = [\"sessions:read\"]\n";

        let lines = ScriptCaps::from_source(EngineId::JavaScript, source, Path::new(".")).lines();

        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("Manifest error: "), "{lines:?}");
        assert!(lines[0].contains("apy"), "{lines:?}");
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

        let lines = lua_lines(source, Path::new("."));

        assert_eq!(
            lines,
            [
                "Asks for: tabs:read (can read terminal output)",
                "Prompts for: folder, mode"
            ]
        );
    }

    #[test]
    fn a_bad_parameter_block_is_shown_like_a_manifest_error() {
        let source = "# transitus:parameters\n\
            # [[parameter]]\n\
            # name = \"a\"\n\
            # type = \"date\"\n";

        let lines = ScriptCaps::from_source(EngineId::Python, source, Path::new(".")).lines();

        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("Manifest error: "), "{lines:?}");
        assert!(lines[0].contains("date"), "{lines:?}");
    }

    #[test]
    fn a_python_manifest_with_in_process_keys_is_an_error() {
        let source = "# transitus:capabilities\n# exec = [\"ssh\"]\n";

        let lines = ScriptCaps::from_source(EngineId::Python, source, Path::new(".")).lines();

        assert!(lines[0].starts_with("Manifest error: "), "{lines:?}");
    }

    #[test]
    fn a_filesystem_entry_that_does_not_exist_is_a_manifest_error_until_it_does() {
        let dir = tempfile::tempdir().expect("dir");
        let source = "-- transitus:capabilities\n-- filesystem = [\"data\"]\n";

        let missing = lua_lines(source, dir.path());
        std::fs::create_dir(dir.path().join("data")).expect("folder");
        let present = lua_lines(source, dir.path());

        assert_eq!(missing.len(), 1);
        assert!(missing[0].starts_with("Manifest error: "), "{missing:?}");
        assert!(missing[0].contains("data"), "{missing:?}");
        assert_eq!(present[0], "Asks for no API access");
        assert_eq!(present.len(), 2, "{present:?}");
    }

    #[test]
    fn a_javascript_filesystem_entry_is_checked_too() {
        let dir = tempfile::tempdir().expect("dir");
        let source = "// transitus:capabilities\n// filesystem = [\"data\"]\n";

        let lines = ScriptCaps::from_source(EngineId::JavaScript, source, dir.path()).lines();

        assert!(lines[0].starts_with("Manifest error: "), "{lines:?}");
    }

    #[test]
    fn a_bad_network_endpoint_is_a_manifest_error() {
        let source = "-- transitus:capabilities\n-- network = [\"10.0.0.1:99999\"]\n";

        let lines = lua_lines(source, Path::new("."));

        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("Manifest error: "), "{lines:?}");
    }

    #[test]
    fn a_python_script_is_not_checked_against_a_folder() {
        let source = "# transitus:capabilities\n# api = [\"sessions:read\"]\n";

        let caps = ScriptCaps::from_source(EngineId::Python, source, Path::new("no-such-folder"));

        assert_eq!(caps.lines(), ["Asks for: sessions:read"]);
    }

    #[test]
    fn an_unreadable_file_is_a_manifest_error() {
        let dir = tempfile::tempdir().expect("dir");
        let script = LibraryScript {
            name: "gone.lua".to_owned(),
            path: dir.path().join("gone.lua"),
            engine: EngineId::Lua,
        };

        let lines = ScriptCaps::load(&script, &LoadedGrants::default()).lines();

        assert!(lines[0].starts_with("Manifest error: "), "{lines:?}");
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

        fn lines(&self, script: &LibraryScript) -> Vec<String> {
            ScriptCaps::load(script, &self.grants().load()).lines()
        }

        fn details(&self, script: &LibraryScript) -> CapsDetails {
            ScriptCaps::load(script, &self.grants().load()).details()
        }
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

        assert_eq!(
            lab.lines(&script),
            [
                "Asks for: sessions:read",
                "Also: runs programs",
                "Granted by the grants file"
            ]
        );
    }

    #[test]
    fn a_changed_script_shows_its_grant_as_void_with_the_new_hash() {
        let lab = Granting::new();
        let script = lab.script("list.py", EngineId::Python, "print(2)\n");
        lab.grant(&script, "print(1)\n", "api = [\"sessions:read\"]");

        let sha256 = Script::new(&script.path, "print(2)\n").sha256();
        assert_eq!(
            lab.lines(&script),
            [
                "Asks for no API access".to_owned(),
                "Grant void: the script changed since it was granted".to_owned(),
                format!("No manifest - SHA-256 {sha256}"),
            ]
        );
    }

    #[test]
    fn an_invalid_grants_file_is_shown_on_scripts_without_a_manifest() {
        let lab = Granting::new();
        let script = lab.script("list.js", EngineId::JavaScript, "x\n");
        lab.grant(&script, "x\n", "apy = []");

        let lines = lab.lines(&script);

        assert_eq!(lines[0], "Asks for no API access");
        assert!(
            lines[1].starts_with("Grants file invalid: ") && lines[1].contains("apy"),
            "{lines:?}"
        );
        assert!(lines[2].starts_with("No manifest - SHA-256 "), "{lines:?}");
    }

    #[test]
    fn a_script_with_a_manifest_shows_the_manifest_and_ignores_its_grant() {
        let lab = Granting::new();
        let source = "-- transitus:capabilities\n-- api = [\"tabs:read\"]\n";
        let script = lab.script("own.lua", EngineId::Lua, source);
        lab.grant(&script, source, "api = [\"sessions:write\"]");

        assert_eq!(
            lab.lines(&script),
            ["Asks for: tabs:read (can read terminal output)"]
        );
    }

    #[test]
    fn a_python_grant_with_in_process_keys_is_an_error() {
        let lab = Granting::new();
        let script = lab.script("files.py", EngineId::Python, "x = 1\n");
        lab.grant(&script, "x = 1\n", "filesystem = [\".\"]");

        let lines = lab.lines(&script);

        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("`filesystem`"), "{lines:?}");
    }
}
