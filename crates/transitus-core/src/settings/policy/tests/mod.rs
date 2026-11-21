use std::collections::HashMap;

use uuid::Uuid;

#[cfg(windows)]
use super::registry::windows_io;
use super::registry::{
    PROTOCOL_PROFILES_SUBKEY, PolicySource, SSH_KNOWN_HOSTS_SUBKEY, SubkeyValue, ValueKind,
    map_registry_policy, registry_open_issues,
};
use super::toml::{KNOWN_TOML_KEYS, merge_policy_files_checked, parse_policy_toml};
use super::*;
use crate::model::{ProfileProtocol, ProtocolProfileId, SCROLLBACK_MAX_LINES, SocksVersion};
use crate::settings::provided_profiles::ProvidedProfile;
use crate::settings::user_settings::{ProxyConfig, ProxyKind, TimeWindow, Weekday, Weekdays};

mod provided;
mod registry_values;
mod switches;
mod templates_in_step;
mod toml_files;
#[cfg(unix)]
mod trust;

struct MockSource {
    strings: HashMap<&'static str, String>,
    dwords: HashMap<&'static str, u32>,
}

impl PolicySource for MockSource {
    fn kind(&self, name: &str) -> ValueKind {
        if self.strings.contains_key(name) {
            ValueKind::String
        } else if self.dwords.contains_key(name) {
            ValueKind::Dword
        } else {
            ValueKind::Missing
        }
    }

    fn string(&self, name: &str) -> Option<String> {
        self.strings.get(name).cloned()
    }

    fn dword(&self, name: &str) -> Option<u32> {
        self.dwords.get(name).copied()
    }
}

const PROVIDED_A: &str = "0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01";
const PROVIDED_B: &str = "5d2f0c11-8c0a-4f55-8a43-7d6e3c2b1a00";
const PROVIDED_C: &str = "9e3a7b55-1c2d-4e6f-8a9b-0c1d2e3f4a5b";

/// One `[[protocol_profiles]]` table of `protocol` with `id` and `name` that sets nothing.
fn provided_entry(protocol: &str, id: &str, name: &str) -> String {
    format!("[[protocol_profiles]]\nprotocol = \"{protocol}\"\nid = \"{id}\"\nname = \"{name}\"\n")
}
