use std::collections::BTreeMap;

use serde::Serialize;

use crate::api::FormValue;
use crate::host::Parameters;

/// The run's arguments as the child reads them from the run directory: the bootstrap turns
/// `text` into the `name=value` words of `sys.argv`, and the client's `Run.args` reads both
/// maps through [`super::PythonRunner::ARGS_FILE_ENV`].
///
/// `version` names the shape. A change that drops or retypes a key raises it; a new key does
/// not.
#[derive(Serialize)]
pub(super) struct RunArgs<'a> {
    version: u32,
    /// Every argument as the host resolved it: the canonical text of a declared parameter, an
    /// undeclared name as given.
    text: &'a BTreeMap<String, String>,
    /// The same arguments, each typed by its declaration in the script's `transitus:parameters`
    /// block ([`Parameters::typed_arg`]); text where there is none.
    typed: BTreeMap<&'a str, FormValue>,
}

impl<'a> RunArgs<'a> {
    pub(super) const VERSION: u32 = 1;
    /// The file name inside the run directory.
    pub(super) const FILE: &'static str = "args.json";

    /// The arguments of a run of the Python script `source`. Declarations that do not parse
    /// type nothing: every value stays text, as `sys.argv` has it.
    pub(super) fn new(args: &'a BTreeMap<String, String>, source: &str) -> Self {
        let declared = Parameters::parse(source, "#").unwrap_or_default();
        Self {
            version: Self::VERSION,
            text: args,
            typed: args
                .iter()
                .map(|(name, text)| (name.as_str(), declared.typed_arg(name, text)))
                .collect(),
        }
    }

    pub(super) fn to_json(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(self)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const SOURCE: &str = r#"# transitus:parameters
# [[parameter]]
# name = "host"
# type = "string"
# [[parameter]]
# name = "retries"
# type = "integer"
# [[parameter]]
# name = "ratio"
# type = "number"
# [[parameter]]
# name = "dry_run"
# type = "boolean"
# [[parameter]]
# name = "mode"
# type = "choice"
# choices = ["fast", "slow"]
# [[parameter]]
# name = "sections"
# type = "multichoice"
# choices = ["cpu", "disk"]
# [[parameter]]
# name = "none_of"
# type = "multichoice"
# choices = ["a"]
# [[parameter]]
# name = "credential"
# type = "secret"
print("hi")
"#;

    fn args(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn written(args: &BTreeMap<String, String>, source: &str) -> Value {
        serde_json::from_slice(&RunArgs::new(args, source).to_json().expect("json")).expect("parse")
    }

    #[test]
    fn declared_parameters_are_typed_and_the_text_is_kept_as_given() {
        let given = args(&[
            ("host", "core-sw1"),
            ("retries", "3"),
            ("ratio", "0.25"),
            ("dry_run", "true"),
            ("mode", "slow"),
            ("sections", "cpu,disk"),
            ("none_of", ""),
            ("credential", "sec_0123"),
            ("extra", "7"),
        ]);

        let file = written(&given, SOURCE);

        assert_eq!(file["version"], json!(1));
        assert_eq!(file["text"], serde_json::to_value(&given).expect("value"));
        assert_eq!(
            file["typed"],
            json!({
                "host": "core-sw1",
                "retries": 3,
                "ratio": 0.25,
                "dry_run": true,
                "mode": "slow",
                "sections": ["cpu", "disk"],
                "none_of": [],
                "credential": "sec_0123",
                "extra": "7",
            })
        );
    }

    #[test]
    fn a_whole_number_of_a_number_parameter_is_still_a_float() {
        let file = written(&args(&[("ratio", "2")]), SOURCE);

        assert!(file["typed"]["ratio"].is_f64(), "{file}");
    }

    #[test]
    fn a_value_that_does_not_read_as_its_type_stays_text() {
        let file = written(
            &args(&[("retries", "many"), ("dry_run", "yes"), ("ratio", "inf")]),
            SOURCE,
        );

        assert_eq!(
            file["typed"],
            json!({ "retries": "many", "dry_run": "yes", "ratio": "inf" })
        );
    }

    #[test]
    fn without_or_with_broken_declarations_every_value_stays_text() {
        let given = args(&[("retries", "3"), ("dry_run", "true")]);
        let typed = json!({ "retries": "3", "dry_run": "true" });

        assert_eq!(written(&given, "print('hi')\n")["typed"], typed);
        assert_eq!(
            written(
                &given,
                "# transitus:parameters\n# [[parameter]]\n# name = 1\n"
            )["typed"],
            typed
        );
    }
}
