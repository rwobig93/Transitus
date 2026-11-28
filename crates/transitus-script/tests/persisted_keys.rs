//! Golden lists of the names scripts and stored files depend on: the RPC methods with their
//! parameter and result fields, the capability scopes, the consent file, and the identities and
//! parameter names of the built-in scripts.
//!
//! The generated typings are compared with the checked-in files in `generated_files.rs`, which
//! accepts any regeneration; these lists are what makes a rename or removal fail. The method
//! lists only the fields the schema gives an object type directly (a field reached through a
//! union is not listed).
//!
//! Set `TRANSITUS_WRITE_PERSISTED_KEYS=1` to rewrite the golden files in `tests/persisted_keys/`
//! after a reviewed addition.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::Value;
use transitus_core::model::ScriptIdentity;
use transitus_script::api::ApiSchema;
use transitus_script::host::{Manifest, ManifestDigest, PARAMETERS_MARKER, ScriptConsents};
use transitus_script::rpc::Scope;

const MESSAGE: &str = "a persisted name changed. From 1.0 an RPC method, a field, a scope, a \
stored key or a built-in script identity may not be renamed or removed (docs/dev/\
compatibility.md): keep the old name working (a serde `alias` for a stored key, a deprecation \
across a minor release for a method or script), add a migrator step and bump the schema version \
where a stored shape changed, then update the golden file in the same commit. An addition is \
allowed once the golden file lists it (rewrite it with TRANSITUS_WRITE_PERSISTED_KEYS=1)";

fn golden_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/persisted_keys")
        .join(name)
}

fn assert_matches_golden(name: &str, live: &BTreeSet<String>) {
    let path = golden_path(name);
    let text: String = live.iter().map(|line| format!("{line}\n")).collect();
    if std::env::var_os("TRANSITUS_WRITE_PERSISTED_KEYS").is_some() {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        std::fs::write(&path, &text).expect("write golden");
        return;
    }
    let golden = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("{}: {err}", path.display()))
        .replace("\r\n", "\n");
    let frozen: BTreeSet<String> = golden.lines().map(str::to_owned).collect();
    let removed: Vec<_> = frozen.difference(live).collect();
    let added: Vec<_> = live.difference(&frozen).collect();
    assert!(
        removed.is_empty() && added.is_empty(),
        "{name}: {MESSAGE}\nremoved or renamed: {removed:#?}\nadded: {added:#?}"
    );
}

/// The property names of an object schema, following one `$ref` into `$defs`.
fn fields<'a>(schema: &'a Value, defs: &'a Value) -> Vec<&'a str> {
    let target = match schema["$ref"]
        .as_str()
        .and_then(|r| r.strip_prefix("#/$defs/"))
    {
        Some(name) => &defs[name],
        None => schema,
    };
    target["properties"]
        .as_object()
        .map(|properties| properties.keys().map(String::as_str).collect())
        .unwrap_or_default()
}

#[test]
fn the_rpc_method_names_and_their_fields_are_frozen() {
    let schema = ApiSchema::generate();
    let document = schema.document();
    let defs = &document["$defs"];
    let mut keys = BTreeSet::new();
    for method in document["x-methods"].as_array().expect("methods") {
        let name = method["name"].as_str().expect("method name");
        keys.insert(name.to_owned());
        for field in fields(&method["params"], defs) {
            keys.insert(format!("{name} params.{field}"));
        }
        for field in fields(&method["result"], defs) {
            keys.insert(format!("{name} result.{field}"));
        }
    }
    assert_matches_golden("rpc_methods.keys", &keys);
}

#[test]
fn the_capability_scope_identifiers_are_frozen() {
    let keys: BTreeSet<String> = Scope::ALL
        .iter()
        .map(|scope| {
            serde_json::to_value(scope)
                .expect("a scope serialises")
                .as_str()
                .expect("a scope is a string")
                .to_owned()
        })
        .collect();
    assert_eq!(keys.len(), Scope::ALL.len(), "two scopes share a name");
    assert_matches_golden("scopes.keys", &keys);
}

/// The consent file as written: its name, and its keys and identity prefixes.
#[test]
fn the_consent_file_keys_are_frozen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let consents = ScriptConsents::in_config_dir(dir.path());
    let digest = ManifestDigest::of(&Manifest::default());
    let identity = ScriptIdentity::parse("builtin:linux/01-lvm-expand.py").expect("identity");
    consents.allow(&identity, &digest).expect("allow");

    let text = std::fs::read_to_string(consents.file()).expect("the consent file");
    let value: toml::Value = toml::from_str(&text).expect("toml");
    let mut keys = BTreeSet::new();
    keys.insert(format!("file {}", ScriptConsents::FILE_NAME));
    keys.insert(format!(
        "identity prefix {}",
        ScriptIdentity::BUILTIN_PREFIX
    ));
    keys.insert(format!("identity prefix {}", ScriptIdentity::FILE_PREFIX));
    let toml::Value::Table(root) = &value else {
        panic!("the consent file is a table: {text}");
    };
    for (key, child) in root {
        keys.insert(key.clone());
        for record in child.as_array().into_iter().flatten() {
            for field in record.as_table().into_iter().flat_map(|table| table.keys()) {
                keys.insert(format!("{key}[].{field}"));
            }
        }
    }
    assert_matches_golden("consent_file.keys", &keys);
}

/// `builtin:<path>` for every built-in script and `builtin:<path> param <name>` for every
/// declared parameter, from the manifests in `builtin-scripts/`.
#[test]
fn the_builtin_script_identities_and_parameter_names_are_frozen() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../builtin-scripts");
    let mut keys = BTreeSet::new();
    for folder in ["linux", "inventory"] {
        for entry in std::fs::read_dir(root.join(folder)).expect("a built-in folder") {
            let path = entry.expect("entry").path();
            if path.extension().is_none_or(|extension| extension != "py") {
                continue;
            }
            let file = path
                .file_name()
                .and_then(|name| name.to_str())
                .expect("name");
            let identity = ScriptIdentity::builtin(Path::new(&format!("{folder}/{file}")))
                .expect("a built-in identity");
            let source = std::fs::read_to_string(&path).expect("script");
            keys.insert(identity.to_string());
            for name in parameter_names(&source) {
                keys.insert(format!("{identity} param {name}"));
            }
        }
    }
    assert!(
        keys.contains("builtin:inventory/inventory_netbox.py")
            && keys.contains("builtin:inventory/inventory_nautobot.py"),
        "the inventory scripts were not found under {}",
        root.display()
    );
    assert_matches_golden("builtin_scripts.keys", &keys);
}

/// The names the `transitus:parameters` comment block of a script declares. Read from the text
/// so that a description the host would refuse does not hide a script from the list.
fn parameter_names(source: &str) -> Vec<String> {
    let mut block = String::new();
    let mut inside = false;
    for line in source.lines() {
        let Some(comment) = line.strip_prefix('#') else {
            if inside {
                break;
            }
            continue;
        };
        let comment = comment.strip_prefix(' ').unwrap_or(comment);
        if comment.trim() == PARAMETERS_MARKER {
            inside = true;
        } else if inside && comment.starts_with("transitus:") {
            break;
        } else if inside {
            block.push_str(comment);
            block.push('\n');
        }
    }
    let value: toml::Value = toml::from_str(&block).unwrap_or_else(|err| panic!("{err}\n{block}"));
    value
        .get("parameter")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .map(|parameter| {
            parameter["name"]
                .as_str()
                .expect("a parameter name")
                .to_owned()
        })
        .collect()
}
