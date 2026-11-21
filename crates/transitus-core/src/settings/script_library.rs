//! Where the script library lives: the user's `script_library_dir` setting when it is usable,
//! else the default folder. One place decides, so the GUI's panels, the vault reference check
//! and the import check all use the same folder.

use std::path::{Path, PathBuf};

use super::PolicyIssue;

/// Why the configured library folder is not used as typed or deserves a look.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScriptLibraryProblem {
    /// A relative path would follow the working directory; the default folder is used instead.
    #[error("`{}` is not an absolute path; the default script folder is used", .0.display())]
    NotAbsolute(PathBuf),
    /// Another user could add a script that runs with this user's permissions. Only a warning.
    #[error("other users can write to `{}`; scripts there run with your permissions", .0.display())]
    WritableByOthers(PathBuf),
}

/// The user's `script_library_dir` setting. An empty path counts as not set.
#[derive(Clone, Copy, Debug)]
pub struct ScriptLibrarySetting<'a>(Option<&'a Path>);

impl<'a> ScriptLibrarySetting<'a> {
    /// The settings key, as the settings issues line names it.
    pub const KEY: &'static str = "script_library_dir";

    pub fn new(configured: Option<&'a Path>) -> Self {
        Self(configured.filter(|path| !path.as_os_str().is_empty()))
    }

    /// The library folder: the setting when it is an absolute path, else `default`.
    pub fn root_or(&self, default: PathBuf) -> PathBuf {
        self.0
            .filter(|path| path.is_absolute())
            .map_or(default, Path::to_path_buf)
    }

    /// What is wrong with the configured folder; empty when it is unset or fine. Write access
    /// for others is [`crate::storage::writable_by_others`]: the group and other write bits on
    /// Unix, the owner and DACL on Windows.
    pub fn problems(&self) -> Vec<ScriptLibraryProblem> {
        let Some(path) = self.0 else {
            return Vec::new();
        };
        if !path.is_absolute() {
            return vec![ScriptLibraryProblem::NotAbsolute(path.to_owned())];
        }
        if crate::storage::writable_by_others(path) {
            return vec![ScriptLibraryProblem::WritableByOthers(path.to_owned())];
        }
        Vec::new()
    }

    /// [`Self::problems`] as entries of the settings issues line.
    pub(super) fn issues(&self) -> Vec<PolicyIssue> {
        self.problems()
            .into_iter()
            .map(|problem| PolicyIssue::user_setting(Self::KEY, problem.to_string()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_dir() -> PathBuf {
        std::env::temp_dir().join("default-scripts")
    }

    #[test]
    fn an_unset_or_empty_setting_uses_the_default_folder_without_a_problem() {
        for configured in [None, Some(Path::new(""))] {
            let setting = ScriptLibrarySetting::new(configured);
            assert_eq!(setting.root_or(default_dir()), default_dir());
            assert!(setting.problems().is_empty());
        }
    }

    #[test]
    fn an_absolute_path_is_the_library_folder() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("library");
        let setting = ScriptLibrarySetting::new(Some(&path));
        assert_eq!(setting.root_or(default_dir()), path);
        assert!(
            !setting
                .problems()
                .contains(&ScriptLibraryProblem::NotAbsolute(path))
        );
    }

    #[test]
    fn a_relative_path_is_refused_with_a_problem_and_the_default_folder_is_used() {
        let path = Path::new("scripts/mine");
        let setting = ScriptLibrarySetting::new(Some(path));
        assert_eq!(setting.root_or(default_dir()), default_dir());
        assert_eq!(
            setting.problems(),
            vec![ScriptLibraryProblem::NotAbsolute(path.to_owned())]
        );
        let issues = setting.issues();
        assert_eq!(issues.len(), 1);
        assert!(issues[0].is_user_setting());
        assert_eq!(issues[0].key, "script_library_dir");
        assert!(
            issues[0].reason.contains("not an absolute path"),
            "{issues:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_writable_by_group_or_others_warns_and_an_owner_only_folder_does_not() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        for (mode, warns) in [(0o700, false), (0o755, false), (0o770, true), (0o707, true)] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode))
                .expect("chmod");
            let setting = ScriptLibrarySetting::new(Some(dir.path()));
            assert_eq!(setting.problems().is_empty(), !warns, "mode {mode:o}");
            assert_eq!(
                setting.root_or(default_dir()),
                dir.path(),
                "a warning never blocks use"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_users_can_modify_warns_and_an_owner_only_folder_does_not() {
        use crate::storage::windows_acl::{ProtectedDescriptor, current_user_sid};
        let dir = tempfile::tempdir().expect("tempdir");
        let me = current_user_sid().expect("sid");
        for (sddl, warns) in [
            (format!("D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)"), false),
            (
                format!("D:P(A;OICI;FA;;;{me})(A;OICI;0x1200a9;;;BU)"),
                false,
            ),
            (format!("D:P(A;OICI;FA;;;{me})(A;OICI;0x1301bf;;;BU)"), true),
        ] {
            ProtectedDescriptor::from_sddl(&sddl)
                .expect("descriptor")
                .apply(dir.path())
                .expect("apply");
            let setting = ScriptLibrarySetting::new(Some(dir.path()));
            assert_eq!(setting.problems().is_empty(), !warns, "{sddl}");
            assert_eq!(
                setting.root_or(default_dir()),
                dir.path(),
                "a warning never blocks use"
            );
        }
    }
}
