use schemars::generate::SchemaSettings;
use serde_json::{Value, json};

use super::error::{ApiError, ScriptError};
use super::model::Event;
use super::request::Request;
use super::version::ApiVersion;

/// The JSON Schema (draft 2020-12) of the whole API, generated from the Rust model. Types live
/// under `$defs`; the method table, event and error types sit in `x-` keywords, which JSON
/// Schema validators ignore. It is checked in as `schema/api.v<major>.json`, and the typings
/// are generated from it.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiSchema {
    document: Value,
}

impl ApiSchema {
    pub fn generate() -> Self {
        let mut generator = SchemaSettings::draft2020_12().into_generator();
        let methods: Vec<Value> = Request::METHODS
            .iter()
            .map(|info| {
                json!({
                    "name": info.name,
                    "description": info.description(),
                    "params": (info.params)(&mut generator),
                    "result": (info.result)(&mut generator),
                })
            })
            .collect();
        let event = generator.subschema_for::<Event>();
        let api_error = generator.subschema_for::<ApiError>();
        let script_error = generator.subschema_for::<ScriptError>();
        let definitions = generator.take_definitions(true);
        let document = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "Transitus automation API",
            "description": "Methods take one params object and return one result; errors are ApiError, script failures ScriptError.",
            "x-api-version": ApiVersion::CURRENT,
            "x-methods": methods,
            "x-event": event,
            "x-errors": { "api": api_error, "script": script_error },
            "$defs": definitions,
        });
        Self { document }
    }

    pub fn document(&self) -> &Value {
        &self.document
    }

    /// The checked-in form: pretty-printed with a trailing newline.
    pub fn to_file_contents(&self) -> String {
        let mut text = serde_json::to_string_pretty(&self.document)
            .unwrap_or_else(|err| unreachable!("a JSON value always serializes: {err}"));
        text.push('\n');
        text
    }

    pub fn file_name() -> String {
        ApiVersion::CURRENT.schema_file_name()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_method_is_described_with_its_params_and_result() {
        let schema = ApiSchema::generate();

        let methods = schema.document()["x-methods"].as_array().expect("methods");
        assert_eq!(methods.len(), Request::METHODS.len());
        for method in methods {
            assert!(method["params"].is_object(), "{method}");
            assert!(method["result"].is_object(), "{method}");
        }
    }

    #[test]
    fn the_wait_for_schema_requires_a_bounded_timeout() {
        let schema = ApiSchema::generate();

        let wait_for = &schema.document()["$defs"]["WaitForRequest"];
        let required = wait_for["required"].as_array().expect("required");
        assert!(required.contains(&json!("timeout_ms")), "{wait_for}");
        assert_eq!(wait_for["properties"]["timeout_ms"]["minimum"], 1);
    }

    #[test]
    fn the_vault_ref_schema_has_only_an_id_and_an_optional_user_name() {
        let schema = ApiSchema::generate();

        let vault_ref = &schema.document()["$defs"]["VaultRef"];
        let fields: Vec<&String> = vault_ref["properties"]
            .as_object()
            .expect("properties")
            .keys()
            .collect();
        assert_eq!(fields, ["id", "username"]);
        assert_eq!(vault_ref["required"], json!(["id"]));
    }

    #[test]
    fn the_document_carries_the_current_version() {
        let schema = ApiSchema::generate();

        assert_eq!(
            schema.document()["x-api-version"],
            json!({ "major": ApiVersion::CURRENT.major, "minor": ApiVersion::CURRENT.minor })
        );
        assert_eq!(
            ApiSchema::file_name(),
            format!("api.v{}.json", ApiVersion::CURRENT.major)
        );
    }
}
