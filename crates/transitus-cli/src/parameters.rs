//! A run's script parameters: what the script declares in its `transitus:parameters` block
//! checked against the `--arg` values, and the form `--ask` shows for the rest.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use transitus_core::model::{CredentialRef, RunScope, ScriptEntry};
use transitus_script::api::{FormAnswer, FormField, FormValue};
use transitus_script::host::{
    BoundSecrets, Parameters, Resolved, Script, StaleOverride, StalePart, VaultFields, VaultReader,
    VaultRequest, VaultValues,
};
use transitus_vault::{CustomField, EntrySummary, VaultEntry};

use crate::exit::{Exit, Failure};

/// The declared parameters of one script and the values the command line gave for them.
pub struct RunParameters {
    declared: Parameters,
    provided: BTreeMap<String, String>,
    resolved: Resolved,
    stale: Vec<StaleOverride>,
}

impl RunParameters {
    /// Reads the declarations of `script` (`comment` starts its line comments) and checks every
    /// provided value against them; a parameter that is declared wrongly or given a value that
    /// does not fit is a usage error naming it. Arguments that are not parameters pass through.
    /// The user's choices in `settings` apply first, those for `scope` over the script's own:
    /// their defaults replace the declared ones and are used when a value is not given. A default
    /// the script no longer accepts is reported by [`RunParameters::stale`] and ignored.
    pub fn read(
        script: &Script,
        comment: &str,
        provided: BTreeMap<String, String>,
        settings: &ScriptEntry,
        scope: &RunScope,
    ) -> Result<Self, Failure> {
        let declared = Parameters::parse(script.source(), comment)
            .map_err(|err| Failure::usage(err.message))?;
        let applied = declared.with_settings(settings, scope);
        let (declared, stale) = (applied.parameters, applied.stale);
        let resolved = declared
            .resolve(&provided, None)
            .map_err(|err| Failure::usage(err.to_string()))?;
        Ok(Self {
            declared,
            provided,
            resolved,
            stale,
        })
    }

    /// The vault fields the parameters without a `--arg` value read their default from; read
    /// them and hand them to [`RunParameters::with_vault`] before the values are used.
    pub fn vault_requests(&self) -> Vec<VaultRequest> {
        self.declared.vault_requests(&self.provided)
    }

    /// The same parameters with the vault fields in `values` as defaults; a field that cannot
    /// be used is reported by [`RunParameters::stale`] and the next default applies.
    pub fn with_vault(self, values: &dyn VaultReader) -> Result<Self, Failure> {
        let applied = self.declared.with_vault(values);
        let resolved = applied
            .parameters
            .resolve(&self.provided, None)
            .map_err(|err| Failure::usage(err.to_string()))?;
        let mut stale = self.stale;
        stale.extend(applied.stale);
        Ok(Self {
            declared: applied.parameters,
            provided: self.provided,
            resolved,
            stale,
        })
    }

    /// A note for each saved choice the run does not use: a default the script no longer
    /// accepts, or a vault field that cannot be read or does not fit.
    pub fn stale_notes(&self) -> impl Iterator<Item = String> + '_ {
        self.stale.iter().map(|stale| match stale.part {
            StalePart::Vault => format!(
                "the vault field saved for parameter `{}` is not used: {}",
                stale.name, stale.reason
            ),
            _ => format!(
                "the saved default of parameter `{}` no longer fits the script and is ignored",
                stale.name
            ),
        })
    }

    /// The fields of the form `--ask` shows: every declared parameter the command line did not
    /// give, in declaration order. A secret parameter bound to a script secret is not asked for.
    pub fn form_fields(&self) -> Vec<FormField> {
        let mut fields = self.declared.fields();
        fields.retain(|field| {
            !self.provided.contains_key(&field.name) && self.declared.binding(&field.name).is_none()
        });
        fields
    }

    /// The script secrets bound to the secret parameters, which `args` leave out.
    pub fn bound(&self) -> BoundSecrets {
        BoundSecrets::of(&self.declared)
    }

    /// The `ui.form` call for [`RunParameters::form_fields`], none when there is nothing to ask.
    pub fn form(&self, title: &str) -> Option<Value> {
        let fields = self.form_fields();
        (!fields.is_empty()).then(|| json!({ "title": title, "fields": fields }))
    }

    /// Fails on the first required parameter without a value or default, which a run that
    /// asks nothing cannot go on without.
    pub fn require_values(&self) -> Result<(), Failure> {
        match self.resolved.missing.first() {
            Some(name) => Err(self.missing(name)),
            None => Ok(()),
        }
    }

    /// The `args` of a run that asks nothing.
    pub fn args(self) -> Result<BTreeMap<String, String>, Failure> {
        self.complete(&self.resolved)
    }

    /// The `args` of a run whose form got `answer`. A dismissed form is an interrupted run, and
    /// the values the user typed are checked again, so the form cannot supply what the script
    /// does not accept.
    pub fn answered(self, answer: FormAnswer) -> Result<BTreeMap<String, String>, Failure> {
        if !answer.submitted {
            return Err(Failure::new(
                Exit::Interrupted,
                "the parameter form was cancelled",
            ));
        }
        let values: BTreeMap<String, FormValue> = answer.values.unwrap_or_default();
        let resolved = self
            .declared
            .resolve(&self.provided, Some(&values))
            .map_err(|err| Failure::usage(err.to_string()))?;
        self.complete(&resolved)
    }

    fn complete(&self, resolved: &Resolved) -> Result<BTreeMap<String, String>, Failure> {
        match resolved.missing.first() {
            Some(name) => Err(self.missing(name)),
            None => Ok(resolved.args.clone()),
        }
    }

    /// The usage error of a required parameter without a value; a secret one says it can only
    /// be typed in a Transitus window.
    fn missing(&self, name: &str) -> Failure {
        Failure::usage(self.declared.missing(name).to_string())
    }
}

/// Reads the vault fields of [`VaultRequest`]s from an unlocked vault, the same way for the
/// window and the command line. The listing ([`Vault::list_summaries`]) gives a local entry's
/// fields and a link's local ones without opening any secret; only a link field the listing
/// leaves empty (username, host or a custom field kept in the source) needs the link read
/// through its source, whose result the caller hands to [`VaultFieldRead::fetched`].
pub struct VaultFieldRead {
    requests: Vec<VaultRequest>,
}

impl VaultFieldRead {
    pub fn new(requests: Vec<VaultRequest>) -> Self {
        Self { requests }
    }

    /// The fields of every requested entry `summaries` answers, and the links whose source
    /// has to be read. An entry the listing does not hold no longer exists.
    pub fn listed(&self, summaries: &[EntrySummary]) -> (VaultValues, Vec<CredentialRef>) {
        let mut values = VaultValues::default();
        let mut links = Vec::new();
        for entry in VaultRequest::entries(&self.requests) {
            let Some(summary) = summaries.iter().find(|summary| summary.id == entry) else {
                values.insert(entry, Err("the vault entry no longer exists".to_owned()));
                continue;
            };
            let local = VaultFields {
                username: summary.username.clone(),
                host: summary.host.clone(),
                label: summary.label.clone(),
                tags: summary.tags.clone(),
                custom: Self::custom(&summary.fields),
            };
            let complete = self
                .requests
                .iter()
                .filter(|request| request.vault.entry == entry)
                .all(|request| local.has(&request.vault.field));
            if summary.source.is_some() && !complete {
                links.push(entry);
            } else {
                values.insert(entry, Ok(local));
            }
        }
        (values, links)
    }

    /// Adds what reading the link `entry` through its source came to: the entry with its local
    /// fields over the source's, or why it could not be read.
    pub fn fetched(
        values: &mut VaultValues,
        entry: CredentialRef,
        read: Result<&VaultEntry, String>,
    ) {
        values.insert(
            entry,
            read.map(|read| VaultFields {
                username: read
                    .username
                    .as_ref()
                    .map(|username| username.expose_secret().clone()),
                host: read.host.clone(),
                label: read.label.clone(),
                tags: read.tags.clone(),
                custom: Self::custom(&read.fields),
            }),
        );
    }

    fn custom(fields: &[CustomField]) -> Vec<(String, String)> {
        fields
            .iter()
            .map(|field| (field.name.clone(), field.value.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use transitus_core::model::{DefaultValue, ParamOverride, ScopeTarget, SessionId};

    use super::*;

    fn script(declarations: &str) -> Script {
        let body: String = declarations
            .lines()
            .map(|line| format!("-- {line}\n"))
            .collect();
        Script::new(
            Path::new("job.lua"),
            format!("-- transitus:parameters\n{body}print('x')\n"),
        )
    }

    const BLOCK: &str = "[[parameter]]\nname = \"retries\"\ntype = \"integer\"\ndefault = 2\n\
                         [[parameter]]\nname = \"folder\"\ntype = \"string\"\nrequired = true\n\
                         [[parameter]]\nname = \"mode\"\ntype = \"choice\"\nchoices = [\"fast\", \"safe\"]\n";

    fn given(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn read(pairs: &[(&str, &str)]) -> Result<RunParameters, Failure> {
        RunParameters::read(
            &script(BLOCK),
            "--",
            given(pairs),
            &ScriptEntry::default(),
            &RunScope::default(),
        )
    }

    #[test]
    fn a_value_that_does_not_fit_is_a_usage_error_naming_the_parameter() {
        for (arg, detail) in [("retries=abc", "`retries`"), ("mode=slow", "`mode`")] {
            let (key, value) = arg.split_once('=').expect("pair");
            let failure = read(&[(key, value)]).err().expect(arg);

            assert_eq!(failure.exit, Exit::Usage, "{arg}");
            assert!(failure.message.contains(detail), "{}", failure.message);
        }
    }

    #[test]
    fn a_wrongly_declared_block_is_a_usage_error() {
        let broken = script("[[parameter]]\nname = \"a\"\ntype = \"date\"\n");

        let failure = RunParameters::read(
            &broken,
            "--",
            BTreeMap::new(),
            &ScriptEntry::default(),
            &RunScope::default(),
        )
        .err()
        .expect("unknown type");

        assert_eq!(failure.exit, Exit::Usage);
        assert!(
            failure.message.contains("unknown type"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn defaults_fill_in_and_an_explicit_value_wins() {
        let defaulted = read(&[("folder", "Lab")])
            .expect("read")
            .args()
            .expect("args");
        let explicit = read(&[("folder", "Lab"), ("retries", "5")])
            .expect("read")
            .args()
            .expect("args");

        assert_eq!(defaulted, given(&[("folder", "Lab"), ("retries", "2")]));
        assert_eq!(explicit, given(&[("folder", "Lab"), ("retries", "5")]));
    }

    #[test]
    fn undeclared_arguments_pass_through() {
        let args = read(&[("folder", "Lab"), ("other", " 007 ")])
            .expect("read")
            .args()
            .expect("args");

        assert_eq!(args["other"], " 007 ");
    }

    #[test]
    fn a_missing_required_value_names_the_parameter_and_the_argument_that_gives_it() {
        let failure = read(&[]).expect("read").args().expect_err("missing");

        assert_eq!(failure.exit, Exit::Usage);
        assert!(
            failure.message.contains("`folder`") && failure.message.contains("--arg folder=value"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn the_form_asks_for_the_declared_fields_the_command_line_did_not_give() {
        let parameters = read(&[("retries", "5")]).expect("read");

        let form = parameters.form("job.lua").expect("form");

        assert_eq!(form["title"], "job.lua");
        let names: Vec<_> = form["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .map(|field| field["name"].as_str().expect("name"))
            .collect();
        assert_eq!(names, ["folder", "mode"]);
        assert!(
            read(&[("retries", "5"), ("folder", "x"), ("mode", "fast")])
                .expect("read")
                .form("job.lua")
                .is_none(),
            "nothing is left to ask"
        );
    }

    #[test]
    fn answers_complete_the_arguments_and_are_checked_again() {
        let answers = |folder: FormValue| FormAnswer {
            submitted: true,
            values: Some(BTreeMap::from([("folder".to_owned(), folder)])),
        };

        let args = read(&[])
            .expect("read")
            .answered(answers(FormValue::Text("Lab".into())))
            .expect("answered");
        let wrong = read(&[])
            .expect("read")
            .answered(answers(FormValue::Integer(3)))
            .expect_err("wrong type");

        assert_eq!(args, given(&[("folder", "Lab"), ("retries", "2")]));
        assert_eq!(wrong.exit, Exit::Usage);
        assert!(wrong.message.contains("`folder`"), "{}", wrong.message);
    }

    #[test]
    fn a_secret_parameter_is_never_an_argument_and_a_missing_one_needs_the_form() {
        let secret =
            script("[[parameter]]\nname = \"password\"\ntype = \"secret\"\nrequired = true\n");

        let missing = RunParameters::read(
            &secret,
            "--",
            BTreeMap::new(),
            &ScriptEntry::default(),
            &RunScope::default(),
        )
        .expect("read")
        .require_values()
        .expect_err("missing");
        let given = RunParameters::read(
            &secret,
            "--",
            given(&[("password", "hunter2")]),
            &ScriptEntry::default(),
            &RunScope::default(),
        )
        .err()
        .expect("an argument");

        assert!(
            missing.message.contains("--ask") && !missing.message.contains("--arg"),
            "{}",
            missing.message
        );
        assert_eq!(given.exit, Exit::Usage);
        assert!(!given.message.contains("hunter2"), "{}", given.message);
    }

    #[test]
    fn a_scoped_default_applies_only_to_a_run_with_that_session() {
        let session = SessionId::random();
        let mut entry = ScriptEntry::default();
        entry.parameter_mut("retries").default = Some(DefaultValue::Integer(4));
        entry.scope_mut(ScopeTarget::Session(session)).parameters = vec![ParamOverride {
            name: "retries".to_owned(),
            default: Some(DefaultValue::Integer(9)),
            secret: None,
            vault: None,
        }];
        let retries = |scope: RunScope| {
            RunParameters::read(
                &script(BLOCK),
                "--",
                given(&[("folder", "x")]),
                &entry,
                &scope,
            )
            .expect("read")
            .args()
            .expect("args")["retries"]
                .clone()
        };
        let on = |session| RunScope {
            session,
            profile: None,
        };

        assert_eq!(retries(on(Some(session))), "9");
        assert_eq!(retries(on(Some(SessionId::random()))), "4");
        assert_eq!(retries(RunScope::default()), "4");
    }

    #[test]
    fn a_dismissed_form_interrupts_the_run() {
        let failure = read(&[])
            .expect("read")
            .answered(FormAnswer {
                submitted: false,
                values: None,
            })
            .expect_err("dismissed");

        assert_eq!(failure.exit, Exit::Interrupted);
        assert!(failure.message.contains("form was cancelled"));
    }

    mod vault_bound {
        use transitus_core::logging::Secret;
        use transitus_core::model::{VaultField, VaultRef};
        use transitus_vault::{EntryKind, SourceId};

        use super::*;

        fn summary(id: CredentialRef, link: bool) -> EntrySummary {
            EntrySummary {
                id,
                label: Some("web".into()),
                username: None,
                tags: vec!["prod".into(), "eu".into()],
                host: Some("web.example".into()),
                fields: vec![CustomField::new("Folder", "/srv/web")],
                source: link.then(|| SourceId(uuid::Uuid::new_v4())),
            }
        }

        fn request(parameter: &str, entry: CredentialRef, field: VaultField) -> VaultRequest {
            VaultRequest {
                parameter: parameter.into(),
                vault: VaultRef { entry, field },
            }
        }

        #[test]
        fn a_link_is_read_from_its_source_only_for_a_field_it_does_not_hold_locally() {
            let (local, link, linked_host, gone) = (
                CredentialRef::random(),
                CredentialRef::random(),
                CredentialRef::random(),
                CredentialRef::random(),
            );
            let read = VaultFieldRead::new(vec![
                request("folder", local, VaultField::Username),
                request("folder", link, VaultField::Username),
                request("folder", linked_host, VaultField::Host),
                request("folder", gone, VaultField::Label),
            ]);

            let (mut values, links) = read.listed(&[
                summary(local, false),
                summary(link, true),
                summary(linked_host, true),
            ]);
            let mut fetched = VaultEntry::new(EntryKind::Password(Secret::new("pw".into())));
            fetched.username = Some(Secret::new("admin".into()));
            VaultFieldRead::fetched(&mut values, link, Ok(&fetched));

            assert_eq!(links, [link], "the host of the other link is local");
            assert_eq!(
                values.fields(link).expect("read").username.as_deref(),
                Some("admin")
            );
            assert_eq!(values.fields(local).expect("listed").username, None);
            assert_eq!(
                values
                    .fields(linked_host)
                    .expect("listed")
                    .value(&VaultField::Tags)
                    .as_deref(),
                Some("prod, eu")
            );
            assert!(
                values
                    .fields(gone)
                    .expect_err("gone")
                    .contains("no longer exists")
            );
        }

        #[test]
        fn a_vault_field_becomes_the_default_and_a_missing_one_falls_through() {
            let entry_id = CredentialRef::random();
            let mut entry = ScriptEntry::default();
            entry.parameter_mut("folder").vault = Some(VaultRef {
                entry: entry_id,
                field: VaultField::Custom("Folder".into()),
            });
            let read = || {
                RunParameters::read(
                    &script(BLOCK),
                    "--",
                    BTreeMap::new(),
                    &entry,
                    &RunScope::default(),
                )
                .expect("read")
            };
            let parameters = read();
            let requests = parameters.vault_requests();
            let (values, _) = VaultFieldRead::new(requests).listed(&[summary(entry_id, false)]);

            let args = parameters
                .with_vault(&values)
                .expect("vault")
                .args()
                .expect("args");
            let missing = read().with_vault(&VaultValues::default()).expect("vault");

            assert_eq!(args["folder"], "/srv/web");
            let notes: Vec<String> = missing.stale_notes().collect();
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(notes[0].contains("`folder`"), "{}", notes[0]);
            assert!(
                missing.require_values().is_err(),
                "the required parameter has no value without the vault"
            );
        }
    }
}
