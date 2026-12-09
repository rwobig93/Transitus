//! `export.write`: an encrypted export file of the saved configuration, written for a script.
//! The file is the one the Export window and `transitus-cli export` write, and it holds no
//! credentials: a script never receives a secret value and never hands one to a file.

use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::error::ApiError;
use super::ui::{SecretHandle, SecretValue};

/// A group of items an export file holds, which `export.write` and `import.apply` can be limited
/// to. Items an exported item uses come along, so a file with only `folders_and_sessions` still
/// holds the profiles those sessions name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExportCategory {
    /// Folders and the sessions in them.
    FoldersAndSessions,
    ColorProfiles,
    HighlightProfiles,
    KeepaliveProfiles,
    KeyMappingProfiles,
    SshConfigProfiles,
    ProtocolProfiles,
    ButtonBars,
    BroadcastGroups,
    /// Which button bars the sessions and protocols use.
    BarAssignments,
    /// The settings that move between computers.
    Settings,
}

/// Writes an encrypted export file. Credentials are never included.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportWriteRequest {
    /// What to export; everything but credentials when empty or left out.
    #[serde(default)]
    pub categories: Vec<ExportCategory>,
    /// The file to write: an absolute path to a file in an existing folder (conventionally
    /// ending in `.txexport`). A Lua or JavaScript script needs it inside its `filesystem`
    /// capability.
    pub path: String,
    /// Replace the file when it exists; without it an existing file is an error.
    #[serde(default)]
    pub force: bool,
    /// The passphrase that encrypts the file: a handle from `ui.secret`, a `secret` form field
    /// or a secret parameter of this run, never the text. It is checked when the file is
    /// written, so a malformed, unknown or another run's handle fails the same way.
    #[schemars(with = "SecretHandle")]
    pub passphrase: String,
}

/// The passphrase handle is shown as `<secret>`, like a [`SecretHandle`].
impl std::fmt::Debug for ExportWriteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportWriteRequest")
            .field("categories", &self.categories)
            .field("path", &self.path)
            .field("force", &self.force)
            .field("passphrase", &"<secret>")
            .finish()
    }
}

impl ExportWriteRequest {
    /// The longest path, in bytes.
    pub const MAX_PATH_BYTES: usize = ScriptFile::MAX_PATH_BYTES;

    /// The path to write, or why the request is refused before the host sees it. The folder
    /// and an existing file are the host's to check.
    pub fn checked_path(&self) -> Result<PathBuf, ApiError> {
        ScriptFile::checked(&self.path, "the export is written")
    }
}

/// The file of `export.write` or `import.apply`, which Transitus itself opens.
pub(super) struct ScriptFile;

impl ScriptFile {
    /// The longest path, in bytes.
    pub const MAX_PATH_BYTES: usize = 4096;

    /// `path` when it is absolute and of sane size; `opened` says what Transitus does with the
    /// file, for the refusal of a relative path.
    pub fn checked(path: &str, opened: &str) -> Result<PathBuf, ApiError> {
        if path.is_empty() || path.len() > Self::MAX_PATH_BYTES || path.contains('\0') {
            return Err(ApiError::invalid(format!(
                "path must be 1 to {} bytes without NUL",
                Self::MAX_PATH_BYTES
            )));
        }
        let path = Path::new(path);
        if !path.is_absolute() {
            return Err(ApiError::invalid(format!(
                "path must be absolute: {opened} by Transitus, not from the script's folder"
            )));
        }
        Ok(path.to_owned())
    }
}

/// What a host writes: the request with its passphrase resolved for the calling run. `Debug`
/// never shows the passphrase.
#[derive(Clone, Debug)]
pub struct ExportJob {
    /// The categories to export; empty means all of them.
    pub categories: Vec<ExportCategory>,
    pub path: PathBuf,
    pub force: bool,
    pub passphrase: SecretValue,
}

impl ExportJob {
    /// Whether the file is to hold `category`.
    pub fn includes(&self, category: ExportCategory) -> bool {
        self.categories.is_empty() || self.categories.contains(&category)
    }
}

/// How many items of one kind a written export holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportCount {
    /// The kind of item, such as `session` or `button bar`.
    pub kind: String,
    pub count: u32,
}

/// The answer to `export.write`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportWritten {
    /// The file written.
    pub path: String,
    /// The items in it, a line per kind that has any.
    pub counts: Vec<ExportCount>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &str) -> ExportWriteRequest {
        ExportWriteRequest {
            categories: Vec::new(),
            path: path.to_owned(),
            force: false,
            passphrase: "sec_00000000000000000000000000000000".to_owned(),
        }
    }

    #[test]
    fn only_an_absolute_path_of_sane_size_reaches_the_host() {
        let absolute = std::env::temp_dir().join("backup.txexport");
        let absolute = absolute.to_str().expect("utf-8 temp dir");

        assert!(request(absolute).checked_path().is_ok());
        for refused in ["", "backup.txexport", "../backup.txexport", "a\0b"] {
            assert!(request(refused).checked_path().is_err(), "{refused:?}");
        }
        let long = format!(
            "{absolute}{}",
            "x".repeat(ExportWriteRequest::MAX_PATH_BYTES)
        );
        assert!(request(&long).checked_path().is_err());
    }

    #[test]
    fn the_request_never_prints_its_passphrase_handle() {
        let shown = format!("{:?}", request("/x"));

        assert!(shown.contains("<secret>"), "{shown}");
        assert!(!shown.contains("sec_0"), "{shown}");
    }

    #[test]
    fn no_categories_means_all_of_them() {
        let job = |categories| ExportJob {
            categories,
            path: PathBuf::from("/x"),
            force: false,
            passphrase: SecretValue::new(transitus_core::logging::Secret::new("p".into())),
        };

        assert!(job(Vec::new()).includes(ExportCategory::Settings));
        let only = job(vec![ExportCategory::ButtonBars]);
        assert!(only.includes(ExportCategory::ButtonBars));
        assert!(!only.includes(ExportCategory::Settings));
        assert!(!format!("{only:?}").contains("\"p\""));
    }
}
