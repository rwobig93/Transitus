//! Keeps the registry and TOML mapping, the ADMX/ADML templates and the admin reference naming the
//! same values.

use super::*;
use std::cell::RefCell;
use std::collections::BTreeSet;

const ADMX: &str = include_str!("../../../../../../docs/admin/templates/transitus.admx");
const ADML: &str = include_str!("../../../../../../docs/admin/templates/en-US/transitus.adml");
const REFERENCE: &str = include_str!("../../../../../../docs/admin/policy-reference.md");
const PROFILES_PAGE: &str =
    include_str!("../../../../../../docs/admin/protocol-profiles-policy.md");

/// The bodies of the fenced blocks tagged `lang` in `text`.
fn fenced<'a>(text: &'a str, lang: &str) -> Vec<&'a str> {
    let marker = format!("```{lang}\n");
    text.split(marker.as_str())
        .skip(1)
        .filter_map(|rest| rest.split("```").next())
        .collect()
}

#[test]
fn the_protocol_profile_examples_of_the_admin_page_are_provided_without_problems() {
    let files = fenced(PROFILES_PAGE, "toml");
    assert_eq!(files.len(), 1);
    let (policy, issues) = parse_policy_toml(files[0], "example.toml").expect("toml");
    assert!(issues.is_empty(), "{issues:#?}");
    let protocols: BTreeSet<&str> = policy
        .protocol_profiles
        .iter()
        .map(|profile| profile.protocol().slug())
        .collect();
    assert_eq!(protocols.len(), crate::model::ProfileProtocol::ALL.len());

    let values = fenced(PROFILES_PAGE, "text");
    assert_eq!(values.len(), 1);
    let (profile, unknown) = ProvidedProfile::from_text(values[0]).expect("registry example");
    assert!(unknown.is_empty());
    let mut provided = ProvidedProfiles::default();
    provided
        .admit(profile)
        .expect("the registry example is admitted");
}

/// Windows ignores a template that is not well-formed XML, and the text searches below do not
/// notice a missing space or a control character.
#[test]
fn the_templates_are_well_formed_xml() {
    for (name, text) in [("transitus.admx", ADMX), ("transitus.adml", ADML)] {
        if let Err(error) = roxmltree::Document::parse(text) {
            panic!("{name}: {error}");
        }
    }
}

/// Every value of `attr="..."` in `text`, in document order.
fn attribute_values<'a>(text: &'a str, attr: &str) -> Vec<&'a str> {
    let marker = format!(" {attr}=\"");
    text.split(marker.as_str())
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect()
}

/// The `id` of every `<element ...>` in `text`.
fn element_ids<'a>(text: &'a str, element: &str) -> BTreeSet<&'a str> {
    let marker = format!("<{element}");
    text.split(marker.as_str())
        .skip(1)
        .filter_map(|rest| attribute_values(rest.split('>').next()?, "id").pop())
        .collect()
}

/// Every `X` of a `$(prefix.X)` reference in `text`.
fn references<'a>(text: &'a str, prefix: &str) -> BTreeSet<&'a str> {
    let marker = format!("$({prefix}.");
    text.split(marker.as_str())
        .skip(1)
        .filter_map(|rest| rest.split(')').next())
        .collect()
}

/// Answers the values that unlock dependent reads (a custom proxy, an automatic update
/// window) and records every name `map_registry_policy` asks about.
#[derive(Default)]
struct Recorder {
    asked: RefCell<BTreeSet<String>>,
    subkeys: RefCell<BTreeSet<String>>,
}

impl PolicySource for Recorder {
    fn kind(&self, name: &str) -> ValueKind {
        self.asked.borrow_mut().insert(name.to_string());
        match name {
            "ProxyMode" | "ProxyHost" | "UpdateMode" => ValueKind::String,
            "ProxyPort" => ValueKind::Dword,
            _ => ValueKind::Missing,
        }
    }

    fn string(&self, name: &str) -> Option<String> {
        match name {
            "ProxyMode" => Some("Custom".to_string()),
            "ProxyHost" => Some("proxy.example".to_string()),
            "UpdateMode" => Some("Auto".to_string()),
            _ => None,
        }
    }

    fn dword(&self, _name: &str) -> Option<u32> {
        Some(3128)
    }

    fn subkey_strings(&self, name: &str) -> Result<Vec<SubkeyValue>, String> {
        self.subkeys.borrow_mut().insert(name.to_string());
        Ok(Vec::new())
    }
}

fn registry_value_names() -> BTreeSet<String> {
    let recorder = Recorder::default();
    map_registry_policy(&recorder);
    recorder.asked.into_inner()
}

fn registry_subkey_names() -> BTreeSet<String> {
    let recorder = Recorder::default();
    map_registry_policy(&recorder);
    recorder.subkeys.into_inner()
}

#[test]
fn the_admx_lists_write_exactly_the_subkeys_policy_rs_reads() {
    let declared: BTreeSet<String> = attribute_values(ADMX, "key")
        .into_iter()
        .filter_map(|key| key.strip_prefix(r"Software\Policies\Transitus\"))
        .map(str::to_string)
        .collect();
    assert_eq!(declared, registry_subkey_names());
    assert!(!declared.is_empty());
}

#[test]
fn the_admx_declares_exactly_the_registry_values_policy_rs_reads() {
    let declared: BTreeSet<String> = attribute_values(ADMX, "valueName")
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_eq!(declared, registry_value_names());
}

#[test]
fn every_admx_string_and_presentation_reference_resolves_in_the_adml() {
    for prefix in ["string", "presentation"] {
        let defined = element_ids(ADML, prefix);
        let referenced = references(ADMX, prefix);
        assert!(!referenced.is_empty(), "no $({prefix}.*) references found");
        for id in referenced {
            assert!(
                defined.contains(id),
                "the ADMX references $({prefix}.{id}) but the ADML does not define it"
            );
        }
    }
}

#[test]
fn the_admin_reference_names_every_toml_key_and_registry_value() {
    for key in KNOWN_TOML_KEYS {
        assert!(
            REFERENCE.contains(&format!("`{key}`")),
            "policy-reference.md does not mention the TOML key `{key}`"
        );
    }
    for name in registry_value_names()
        .into_iter()
        .chain(registry_subkey_names())
    {
        assert!(
            REFERENCE.contains(&format!("`{name}`")),
            "policy-reference.md does not mention the registry value `{name}`"
        );
    }
}
