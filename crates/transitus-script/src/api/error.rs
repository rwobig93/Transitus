use std::fmt;
use std::io;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use transitus_core::storage::{LoadError, StoreError};

/// What went wrong, shared by API errors and script errors so callers branch on one set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Parameters are missing, malformed or out of range.
    InvalidRequest,
    /// No method has the requested name.
    UnknownMethod,
    /// The session, folder, tab or other entity does not exist.
    NotFound,
    /// A capability, admin policy or token scope forbids the operation.
    PermissionDenied,
    /// A wait or other bounded operation ran out of time.
    Timeout,
    /// The caller's cancellation token fired.
    Cancelled,
    /// A script exceeded its memory, instruction or wall-clock limit.
    ResourceLimit,
    /// The operation needs something that is not there right now (no GUI, tab not connected).
    Unavailable,
    /// Reading or writing the session store failed.
    Storage,
    /// The script itself failed: syntax error, uncaught exception, non-zero exit.
    Script,
    /// The run is bound to no tab, so it may not act on one: start it from a tab, pass
    /// `--tab` to the CLI, or declare the `tabs:any` scope.
    TabNotBound,
    /// The run is bound to one tab and the call acts on another, or on tabs it cannot name in
    /// advance; acting on other tabs needs the `tabs:any` scope. Also a call that types into or
    /// runs a command in a local shell tab without the `tabs:local` scope.
    TabOutOfScope,
    /// The tab the run is bound to is closed, or is a restored tab that has not connected yet.
    TabGone,
    /// Another script run holds the tab until it ends: Transitus started that run from the tab,
    /// and only it may type into, run commands in, press buttons in or disconnect the tab.
    TabBusy,
}

/// An error from one API operation, the same for every language and transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, thiserror::Error)]
#[error("{message}")]
pub struct ApiError {
    pub kind: ErrorKind,
    pub message: String,
}

impl ApiError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidRequest, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, message)
    }

    pub fn denied(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::PermissionDenied, message)
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        Self::new(ErrorKind::Storage, err.to_string())
    }
}

impl From<LoadError> for ApiError {
    fn from(err: LoadError) -> Self {
        match err {
            LoadError::NotFound(id) => Self::not_found(format!("`{id}` does not exist")),
            other => Self::new(ErrorKind::Storage, other.to_string()),
        }
    }
}

impl From<io::Error> for ApiError {
    fn from(err: io::Error) -> Self {
        Self::new(ErrorKind::Storage, err.to_string())
    }
}

/// The language a script ran in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum EngineId {
    Lua,
    JavaScript,
    Python,
}

impl fmt::Display for EngineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Lua => "Lua",
            Self::JavaScript => "JavaScript",
            Self::Python => "Python",
        })
    }
}

/// One stack frame of a script error, as far as the engine reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Frame {
    pub function: Option<String>,
    pub source: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u32>,
}

/// The one error shape every engine adapter and the out-of-process runner return, so the GUI
/// log panel and the CLI handle a failure the same way whichever language raised it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, thiserror::Error)]
#[error("{engine}: {message}")]
pub struct ScriptError {
    pub engine: EngineId,
    pub kind: ErrorKind,
    pub message: String,
    /// Innermost frame first; empty when the engine has no stack to report.
    pub frames: Vec<Frame>,
    /// The user declined the script's plan or confirmation, so nothing was changed. Not part
    /// of the API schema: only a built-in script's own exit reports it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(skip)]
    pub declined: bool,
}

impl ScriptError {
    pub fn new(engine: EngineId, kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            engine,
            kind,
            message: message.into(),
            frames: Vec::new(),
            declined: false,
        }
    }

    /// A built-in script's end after the user declined it.
    pub fn declined(engine: EngineId, message: impl Into<String>) -> Self {
        Self {
            declined: true,
            ..Self::new(engine, ErrorKind::Script, message)
        }
    }

    /// An API error that surfaced inside a script run.
    pub fn from_api(engine: EngineId, err: ApiError) -> Self {
        Self::new(engine, err.kind, err.message)
    }

    #[must_use]
    pub fn with_frames(mut self, frames: Vec<Frame>) -> Self {
        self.frames = frames;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_api_error_keeps_its_kind_and_message_when_raised_in_a_script() {
        let api = ApiError::denied("no vault capability");

        let script = ScriptError::from_api(EngineId::Lua, api);

        assert_eq!(script.kind, ErrorKind::PermissionDenied);
        assert_eq!(script.message, "no vault capability");
        assert_eq!(script.to_string(), "Lua: no vault capability");
    }

    #[test]
    fn script_errors_round_trip_through_json_with_snake_case_tags() {
        let error = ScriptError::new(EngineId::JavaScript, ErrorKind::ResourceLimit, "memory")
            .with_frames(vec![Frame {
                function: Some("main".into()),
                source: Some("deploy.js".into()),
                line: Some(3),
                column: None,
            }]);

        let json = serde_json::to_value(&error).expect("serialize");

        assert_eq!(json["engine"], "javascript");
        assert_eq!(json["kind"], "resource_limit");
        let back: ScriptError = serde_json::from_value(json).expect("deserialize");
        assert_eq!(back, error);
    }

    #[test]
    fn a_missing_entity_maps_to_not_found_and_other_load_failures_to_storage() {
        let missing = ApiError::from(LoadError::NotFound("abc".into()));
        let corrupt = ApiError::from(LoadError::CorruptNoBackup {
            path: "x.toml".into(),
            last_error: "bad".into(),
        });

        assert_eq!(missing.kind, ErrorKind::NotFound);
        assert_eq!(corrupt.kind, ErrorKind::Storage);
    }

    #[test]
    fn the_tab_binding_kinds_have_their_wire_names() {
        for (kind, wire) in [
            (ErrorKind::TabNotBound, "tab_not_bound"),
            (ErrorKind::TabOutOfScope, "tab_out_of_scope"),
            (ErrorKind::TabGone, "tab_gone"),
            (ErrorKind::TabBusy, "tab_busy"),
        ] {
            assert_eq!(serde_json::to_value(kind).expect("json"), wire);
        }
    }
}
