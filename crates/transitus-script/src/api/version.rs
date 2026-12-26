use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The version of the automation API. Adding a method, an optional parameter or an event bumps
/// `minor`, and so does a result that was empty (null) gaining fields, since no client could
/// read anything from it; removing or changing anything else that exists bumps `major`, which
/// also renames the checked-in schema file (`api.v<major>.json`). The number counts releases:
/// any number of additions between two releases share one minor bump. A security fix is the
/// exception: it may refuse a call that an earlier minor accepted, without a major bump.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApiVersion {
    pub major: u16,
    pub minor: u16,
}

impl ApiVersion {
    /// The version this build serves.
    pub const CURRENT: Self = Self { major: 1, minor: 8 };

    /// Whether a client written against `required` can use this version: same major, and
    /// nothing newer than this version's minor.
    pub fn supports(self, required: ApiVersion) -> bool {
        self.major == required.major && required.minor <= self.minor
    }

    /// File name of the JSON Schema for this major version.
    pub fn schema_file_name(self) -> String {
        format!("api.v{}.json", self.major)
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1_0: ApiVersion = ApiVersion { major: 1, minor: 0 };
    const V1_3: ApiVersion = ApiVersion { major: 1, minor: 3 };
    const V2_0: ApiVersion = ApiVersion { major: 2, minor: 0 };

    #[test]
    fn a_newer_minor_serves_clients_of_an_older_minor_but_not_the_reverse() {
        assert!(V1_3.supports(V1_0));
        assert!(V1_3.supports(V1_3));
        assert!(!V1_0.supports(V1_3));
    }

    #[test]
    fn a_different_major_is_never_supported() {
        assert!(!V2_0.supports(V1_0));
        assert!(!V1_3.supports(V2_0));
    }

    #[test]
    fn only_the_major_names_the_schema_file() {
        assert_eq!(V1_0.schema_file_name(), "api.v1.json");
        assert_eq!(V1_3.schema_file_name(), "api.v1.json");
        assert_eq!(V2_0.schema_file_name(), "api.v2.json");
    }

    #[test]
    fn serializes_as_major_and_minor_numbers() {
        let json = serde_json::to_value(V1_3).expect("serialize");

        assert_eq!(json, serde_json::json!({ "major": 1, "minor": 3 }));
        assert_eq!(V1_3.to_string(), "1.3");
    }
}
