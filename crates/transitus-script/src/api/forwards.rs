//! `tabs.forwards`, `tabs.add_forward` and `tabs.remove_forward`: the port forwards of a
//! connected SSH tab. A change applies to the tab's current connection only; it is not saved to
//! the session, and a reconnect starts the saved forwards again. A forward is started under the
//! same administrator policy and SOCKS login rules as a saved one.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use transitus_core::model::PortForwardSpec;

use super::model::TabId;

/// Which kind of forward is running.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ForwardType {
    /// Listens on this computer and connects onward from the server (`-L`).
    Local,
    /// Listens on the server and connects onward from this computer (`-R`).
    Remote,
    /// A SOCKS proxy on this computer (`-D`).
    Dynamic,
}

/// A port forward running on a tab's connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForwardInfo {
    /// Names the forward for `tabs.remove_forward` for as long as the tab lives; a reconnect
    /// starts the saved forwards under new ids.
    pub id: u64,
    pub kind: ForwardType,
    /// The address the forward listens on; for a remote forward, on the server.
    pub listen: String,
    /// The port it listens on, as chosen by the system or the server when the forward asked
    /// for port 0.
    pub port: u16,
    /// Where connections go, as `host:port`; null for a SOCKS proxy.
    pub destination: Option<String>,
}

/// Starts a port forward on a connected SSH tab.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddForwardRequest {
    pub tab: TabId,
    /// The forward, as a saved session stores it. A SOCKS forward that asks for a login names
    /// the vault password entry it reads it from (`credential`); a login is never typed into
    /// the call.
    pub forward: PortForwardSpec,
}

/// Stops a port forward of a connected SSH tab.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveForwardRequest {
    pub tab: TabId,
    /// The `id` of a forward `tabs.forwards` or `tabs.add_forward` returned.
    pub id: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forward_is_added_by_the_stored_shape_of_a_forward() {
        let request: AddForwardRequest = serde_json::from_value(serde_json::json!({
            "tab": 3,
            "forward": { "kind": "local", "remote_host": "db", "remote_port": 5432 },
        }))
        .expect("parsed");

        assert_eq!(request.tab, TabId(3));
        assert!(matches!(
            request.forward,
            PortForwardSpec::Local {
                bind_port: 0,
                remote_port: 5432,
                ..
            }
        ));
    }

    #[test]
    fn a_misspelled_field_is_refused() {
        let typo = serde_json::from_value::<RemoveForwardRequest>(
            serde_json::json!({ "tab": 1, "ids": 2 }),
        );

        assert!(typo.is_err());
    }
}
