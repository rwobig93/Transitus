//! What the Lua and JavaScript engines provide beyond the automation API: the capability-gated
//! operations ([`System`]), `vault.resolve`, the run's arguments and the output globals. It is
//! described here, from the same parameter structs the engines parse, so the editor typings
//! follow a change to them. Python scripts do not get these: they run outside the sandbox and
//! use the RPC client.

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde_json::{Value, json};
use transitus_core::model::CredentialRef;

use crate::host::{ExchangeParams, ExecParams, ExecResult, PathParams, WriteParams};

/// The manifest key that grants an engine operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Capability {
    Filesystem,
    Exec,
    Network,
    Vault,
}

impl Capability {
    pub(crate) fn manifest_key(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Exec => "exec",
            Self::Network => "network",
            Self::Vault => "vault",
        }
    }

    pub(crate) fn from_manifest_key(key: &str) -> Option<Self> {
        [Self::Filesystem, Self::Exec, Self::Network, Self::Vault]
            .into_iter()
            .find(|capability| capability.manifest_key() == key)
    }
}

/// The vault entry to read.
#[derive(JsonSchema)]
pub(crate) struct ResolveParams {
    /// Must be listed in the manifest's `vault`.
    #[schemars(with = "CredentialRef")]
    // Only read by the JsonSchema derive.
    #[allow(dead_code)]
    id: String,
}

/// One operation the engines register next to the API methods.
pub(crate) struct EngineMethod {
    /// `<namespace>.<function>`, as scripts call it under `transitus`.
    pub(crate) name: &'static str,
    pub(crate) requires: Capability,
    doc: &'static str,
    params: fn(&mut SchemaGenerator) -> Schema,
    result: fn(&mut SchemaGenerator) -> Schema,
}

/// The result of `vault.resolve`; the typings render the opaque `Secret` type themselves.
fn secret(_: &mut SchemaGenerator) -> Schema {
    json_schema!({ "$ref": "#/$defs/Secret" })
}

macro_rules! engine_methods {
    ($( $name:literal, $requires:ident, $doc:literal, $params:ty => $result:expr; )+) => {
        &[ $( EngineMethod {
            name: $name,
            requires: Capability::$requires,
            doc: $doc,
            params: SchemaGenerator::subschema_for::<$params>,
            result: $result,
        }, )+ ]
    };
}

/// How the typings of one field differ from its schema.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FieldAdjust {
    /// The engines also accept a vault `Secret` here (TypeScript and LuaLS only).
    AcceptsSecret,
    /// An `Option` the engine always sets (as `null`), so it is not optional to read.
    AlwaysPresent,
    /// Plain text is accepted too: a secret parameter's handle comes as a string in `args`.
    AlsoText,
    /// A map whose values may also be secret handles (the `secret` fields of a form).
    ValuesAlsoHandle,
}

/// A field of a generated type whose typing is adjusted.
pub(crate) struct FieldOverride {
    pub(crate) def: &'static str,
    pub(crate) field: &'static str,
    pub(crate) adjust: FieldAdjust,
}

/// Everything the engines add to the `transitus` object and the script's globals.
pub(crate) struct EngineSurface;

impl EngineSurface {
    /// Kept out of the schema, which stays what the API itself accepts and returns.
    pub(crate) const FIELD_OVERRIDES: &'static [FieldOverride] = &[
        FieldOverride {
            def: "SendTextRequest",
            field: "text",
            adjust: FieldAdjust::AcceptsSecret,
        },
        FieldOverride {
            def: "ExecResult",
            field: "status",
            adjust: FieldAdjust::AlwaysPresent,
        },
        FieldOverride {
            def: "SecretInput",
            field: "handle",
            adjust: FieldAdjust::AlsoText,
        },
        FieldOverride {
            def: "FormAnswer",
            field: "values",
            adjust: FieldAdjust::ValuesAlsoHandle,
        },
    ];

    pub(crate) const METHODS: &'static [EngineMethod] = engine_methods! {
        "fs.read", Filesystem, "Reads a UTF-8 text file of up to 4 MiB.",
            PathParams => SchemaGenerator::subschema_for::<String>;
        "fs.write", Filesystem, "Writes text to a file, replacing its content.",
            WriteParams => SchemaGenerator::subschema_for::<()>;
        "fs.list", Filesystem, "The sorted names in a folder; a very large folder is cut off.",
            PathParams => SchemaGenerator::subschema_for::<Vec<String>>;
        "process.exec", Exec, "Runs a program without a shell and waits for it to end; stdout and stderr are each kept up to 4 MiB. The program is killed with every process it started when the run is cancelled or out of time; what it leaves running after it exits is killed too.",
            ExecParams => SchemaGenerator::subschema_for::<ExecResult>;
        "net.tcp_exchange", Network, "Connects over TCP, sends `data`, closes the sending side and returns everything the peer sends until it closes, up to 4 MiB.",
            ExchangeParams => SchemaGenerator::subschema_for::<String>;
        "vault.resolve", Vault, "Reads the secret of a vault entry. The secret is opaque: it prints as `<secret>` and is accepted only as the `text` of `tabs.send_text`.",
            ResolveParams => secret;
    };

    /// The names of the `console` functions JavaScript scripts get.
    pub(crate) const CONSOLE: [&'static str; 5] = ["log", "info", "warn", "error", "debug"];

    pub(crate) const ARGS_DOC: &'static str = "The run's arguments, the `KEY=VALUE` pairs of `transitus-cli run-script --arg`; empty when started from the Scripts panel.";
    pub(crate) const CONSOLE_DOC: &'static str = "Writes the values as one line of the run's log.";
    pub(crate) const PRINT_DOC: &'static str =
        "Writes the values, separated by tabs, as one line of the run's log.";
    pub(crate) const SECRET_DOC: &'static str = "A vault secret from `transitus.vault.resolve`: it prints as `<secret>`, cannot be turned into other text and is accepted only as the `text` of `tabs.send_text`.";
    pub(crate) const HANDLE_DOC: &'static str = "A secret the user typed, held by Transitus for this run only, from `ui.secret` or a `secret` form field: it prints as `<secret>`, has no property that reveals it, cannot be turned into other text and is accepted only as the `secret_input.handle` of `tabs.run_command` and the `passphrase` of `export.write` and `import.apply`.";

    /// The same shape as the API schema: `x-methods` and `$defs`, with each method's capability
    /// under `x-requires`.
    pub(crate) fn schema() -> Value {
        let mut generator = SchemaGenerator::default();
        let methods: Vec<Value> = Self::METHODS
            .iter()
            .map(|method| {
                json!({
                    "name": method.name,
                    "description": method.doc,
                    "x-requires": method.requires.manifest_key(),
                    "params": (method.params)(&mut generator),
                    "result": (method.result)(&mut generator),
                })
            })
            .collect();
        json!({ "x-methods": methods, "$defs": generator.take_definitions(true) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{MAX_TRANSFER_BYTES, RunContext, System};

    #[test]
    fn every_gated_operation_has_an_entry() {
        let names: Vec<&str> = EngineSurface::METHODS.iter().map(|m| m.name).collect();

        for method in System::METHODS {
            assert!(names.contains(method), "{method} has no typings entry");
        }
        assert!(names.contains(&RunContext::RESOLVE_SECRET));
        assert_eq!(names.len(), System::METHODS.len() + 1);
    }

    #[test]
    fn the_documented_transfer_cap_is_the_real_one() {
        assert_eq!(MAX_TRANSFER_BYTES, 4 * 1024 * 1024);
    }

    #[test]
    fn the_schema_carries_each_methods_capability_and_param_types() {
        let schema = EngineSurface::schema();

        let methods = schema["x-methods"].as_array().expect("methods");
        let exec = methods
            .iter()
            .find(|m| m["name"] == "process.exec")
            .expect("process.exec");
        assert_eq!(exec["x-requires"], "exec");
        assert!(schema["$defs"]["ExecParams"]["properties"]["program"].is_object());
    }
}
