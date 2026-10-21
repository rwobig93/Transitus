//! Helpers shared by the importer test files.

use std::collections::BTreeSet;

use serde_json::Value;
use transitus_core::model::Session;

/// The keys a saved session writes for its protocol, as dotted paths such as `options.forwards`.
/// A unit the session leaves to inherit has no key.
pub struct ProtocolKeys(BTreeSet<String>);

impl ProtocolKeys {
    pub fn of(session: &Session) -> Self {
        let value = serde_json::to_value(&session.protocol).expect("a protocol serialises");
        let mut keys = BTreeSet::new();
        Self::collect("", &value, &mut keys);
        Self(keys)
    }

    fn collect(prefix: &str, value: &Value, keys: &mut BTreeSet<String>) {
        let Value::Object(map) = value else { return };
        for (name, value) in map {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            match value {
                // A TOML file omits an absent value.
                Value::Null => {}
                Value::Object(_) => Self::collect(&path, value, keys),
                _ => {
                    keys.insert(path);
                }
            }
        }
    }

    /// Asserts the session writes exactly `expected`: the host or device, the tag and the units
    /// it sets itself.
    pub fn assert_exactly(&self, expected: &[&str]) {
        let expected: BTreeSet<String> = expected.iter().map(|key| (*key).to_owned()).collect();
        assert_eq!(self.0, expected);
    }
}
