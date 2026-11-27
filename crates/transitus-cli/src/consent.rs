//! Consent to a script's risky manifest grants from the command line: the scope a run checks
//! it in, the question a terminal is asked before a headless run, `script approve` for runs
//! nobody attends (cron, Task Scheduler) and `script revoke` to take a consent back.

use std::path::PathBuf;

use transitus_core::settings;
use transitus_script::host::{
    ConsentSubject, Dispatch, EngineRegistry, Script, ScriptConsents, ScriptGrants,
    ScriptIdentities,
};
use transitus_script::python::PythonRunner;

use crate::args::{ApproveArgs, RevokeArgs};
use crate::builtin::BuiltinScripts;
use crate::environment::{Environment, Paths};
use crate::exit::{Exit, Failure};
use crate::run::library_root;

/// What tells consent apart for the runs of one command: the consent file, the grants file and
/// the identities of the script files, all of one account's config and library folders.
pub struct ConsentScope {
    consents: ScriptConsents,
    grants: ScriptGrants,
    identities: ScriptIdentities,
}

impl ConsentScope {
    /// The scope of `paths` and the script library folder `library`; a refusal of an unattended
    /// run names `transitus-cli script approve` for the script `label`.
    pub fn new(env: &Environment, paths: &Paths, library: PathBuf, label: &str) -> Self {
        Self {
            consents: Self::consents_in(paths, label),
            grants: ScriptGrants::in_config_dir(&paths.config, &library),
            identities: Self::identities_of(env, library),
        }
    }

    /// The consent file of `paths` with the refusal advice for the script `label`.
    pub fn consents_in(paths: &Paths, label: &str) -> ScriptConsents {
        ScriptConsents::in_config_dir(&paths.config).with_approval_hint(format!(
            "run `transitus-cli script approve {}` once to allow them",
            Self::quoted(label)
        ))
    }

    /// The library folder and the installed built-in scripts, as the window has them.
    pub fn identities_of(env: &Environment, library: PathBuf) -> ScriptIdentities {
        let identities = ScriptIdentities::new(library);
        match env.builtin.root() {
            Some(root) => identities.with_builtin_root(root),
            None => identities,
        }
    }

    pub fn consents(&self) -> ScriptConsents {
        self.consents.clone()
    }

    pub fn grants(&self) -> ScriptGrants {
        self.grants.clone()
    }

    pub fn identities(&self) -> ScriptIdentities {
        self.identities.clone()
    }

    /// What `script` needs consent for, its comments starting with `comment`.
    pub fn subject(&self, script: &Script, comment: &str) -> Result<ConsentSubject, Failure> {
        ConsentSubject::of(script, comment, Some(&self.grants), Some(&self.identities))
            .map_err(|err| Failure::usage(err.message))
    }

    /// `label` as one shell word.
    fn quoted(label: &str) -> String {
        if label.contains(char::is_whitespace) {
            format!("\"{label}\"")
        } else {
            label.to_owned()
        }
    }
}

/// `script approve <script>`: records the user's consent to the script's manifest as it is now.
pub struct ScriptApproval<'a> {
    args: &'a ApproveArgs,
    env: &'a Environment,
}

impl<'a> ScriptApproval<'a> {
    pub fn new(args: &'a ApproveArgs, env: &'a Environment) -> Self {
        Self { args, env }
    }

    /// Shows what the script asks for and records the consent after the user confirms it on a
    /// terminal; nothing is recorded without that.
    pub fn run(&self) -> Result<Exit, Failure> {
        let target = ScriptTarget::resolve(self.args, self.env)?;
        let ScriptTarget {
            label,
            script,
            comment,
            scope,
        } = target;
        let consents = scope.consents();
        let console = self.env.console.as_ref();

        let Some(comment) = comment else {
            console.say(&format!(
                "{label} is a Python script; Python scripts are not held to consent"
            ));
            return Ok(Exit::Success);
        };
        let subject = scope.subject(&script, comment)?;
        if !subject.is_required() {
            console.say(&format!(
                "{label} asks for no grant that needs consent; nothing to approve"
            ));
            return Ok(Exit::Success);
        }
        if !console.is_terminal() {
            return Err(Failure::usage(
                "approving a script asks for confirmation on a terminal; run this from one",
            ));
        }
        if !ConsentPrompt::new(self.env).ask(&subject)? {
            return Err(Failure::new(Exit::Refused, "the script was not approved"));
        }
        subject
            .approve(&consents)
            .map_err(|err| Failure::new(Exit::Refused, err.message))?;
        console.say(&format!(
            "approved {label} as it is now; a change to its manifest needs approval again"
        ));
        Ok(Exit::Success)
    }
}

/// `script revoke <script>`: takes back the consent given to the script.
pub struct ScriptRevocation<'a> {
    args: &'a RevokeArgs,
    env: &'a Environment,
}

impl<'a> ScriptRevocation<'a> {
    pub fn new(args: &'a RevokeArgs, env: &'a Environment) -> Self {
        Self { args, env }
    }

    /// Removes the script's consent, whatever its manifest holds now, and says whether there
    /// was one.
    pub fn run(&self) -> Result<Exit, Failure> {
        let ScriptTarget {
            label,
            script,
            comment,
            scope,
        } = ScriptTarget::resolve(self.args, self.env)?;
        let console = self.env.console.as_ref();
        let Some(comment) = comment else {
            console.say(&format!(
                "{label} is a Python script; Python scripts are not held to consent"
            ));
            return Ok(Exit::Success);
        };
        let removed = scope
            .subject(&script, comment)?
            .revoke(&scope.consents())
            .map_err(|err| Failure::new(Exit::Refused, err.message))?;
        console.say(&if removed {
            format!("revoked the consent to {label}; it needs approval again")
        } else {
            format!("{label} had no consent to revoke")
        });
        Ok(Exit::Success)
    }
}

/// The script one consent command names, with what its consent is looked up by.
struct ScriptTarget {
    label: String,
    script: Script,
    comment: Option<&'static str>,
    scope: ConsentScope,
}

impl ScriptTarget {
    fn resolve(args: &ApproveArgs, env: &Environment) -> Result<Self, Failure> {
        let paths = env.paths_for(args.data_dir.as_deref());
        let label = args.label();
        let path = match args.builtin_name() {
            Some(name) => BuiltinScripts::new(&env.builtin).resolve(name)?,
            None => args.script.clone(),
        };
        let script = Script::load(&path).map_err(|err| Failure::usage(err.message))?;
        let comment = Self::comment_prefix(&script)?;
        let effective = paths
            .config
            .join(settings::SETTINGS_FILE_NAME)
            .is_file()
            .then(|| settings::load_effective(&paths.config))
            .transpose()
            .map_err(|err| Failure::internal(format!("the settings cannot be read: {err}")))?
            .map(|(effective, _, _)| effective);
        let library = library_root(&paths, effective.as_ref());
        let scope = ConsentScope::new(env, &paths, library, &label);
        Ok(Self {
            label,
            script,
            comment,
            scope,
        })
    }

    /// The comment prefix of the script's language, or `None` for Python, whose runs consent
    /// does not hold.
    fn comment_prefix(script: &Script) -> Result<Option<&'static str>, Failure> {
        if script.extension().as_deref() == Some(PythonRunner::EXTENSION) {
            return Ok(None);
        }
        match EngineRegistry::builtin()
            .resolve(script.path())
            .map_err(|err| Failure::usage(err.message))?
        {
            Dispatch::InProcess(engine) => Ok(Some(engine.comment_prefix())),
            Dispatch::External(_) => Ok(None),
        }
    }
}

/// The question put to the person at the terminal before a script gets its consent.
pub struct ConsentPrompt<'a> {
    env: &'a Environment,
}

impl<'a> ConsentPrompt<'a> {
    pub fn new(env: &'a Environment) -> Self {
        Self { env }
    }

    /// Shows what `subject` asks for and reads the answer; anything but a yes is a no.
    pub fn ask(&self, subject: &ConsentSubject) -> Result<bool, Failure> {
        let console = self.env.console.as_ref();
        for line in subject.question() {
            console.say(&line);
        }
        console.say("Allow only a script you trust. Allow it? [y/N]");
        let answer = console
            .read_line()
            .map_err(|err| Failure::internal(format!("the answer cannot be read: {err}")))?;
        Ok(Self::yes(answer.expose_secret()))
    }

    /// Whether `answer` is a yes; anything else, an empty line included, is a no.
    pub fn yes(answer: &str) -> bool {
        matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_y_and_yes_are_a_yes() {
        for yes in ["y", "Y", " yes ", "YES"] {
            assert!(ConsentPrompt::yes(yes), "{yes:?}");
        }
        for no in ["", "n", "no", "yep", "ok", "1"] {
            assert!(!ConsentPrompt::yes(no), "{no:?}");
        }
    }

    #[test]
    fn a_label_with_spaces_is_quoted_in_the_advice() {
        let paths = Paths::portable(std::path::Path::new("data"));

        let hint = format!("{:?}", ConsentScope::consents_in(&paths, "my script.lua"));

        assert!(
            hint.contains("script approve \\\"my script.lua\\\""),
            "{hint}"
        );
    }
}
