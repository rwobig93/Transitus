//! The rule for a PKCS#11 module path the user sets: an absolute path to a local file. The OS
//! loader looks a bare or relative name up in its search order (the working folder, `PATH`), where
//! a planted library would run inside the client. A network (UNC) path is left to the
//! administrator's policy, which may name one.

use std::path::{Component, Path, PathBuf, Prefix};

use super::PolicyIssue;

/// Why a user's PKCS#11 module path is not used; auto-discovery stands in for it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Pkcs11PathProblem {
    #[error("`{}` is not an absolute path; enter the full path of the module file", .0.display())]
    NotAbsolute(PathBuf),
    #[error("`{}` is a network path; only an administrator policy may name one", .0.display())]
    Network(PathBuf),
}

/// The user's `pkcs11_module_path` setting.
#[derive(Clone, Copy, Debug)]
pub struct Pkcs11ModuleSetting<'a>(Option<&'a Path>);

impl<'a> Pkcs11ModuleSetting<'a> {
    /// The settings key, as the settings issues line names it.
    pub const KEY: &'static str = "pkcs11_module_path";

    pub fn new(configured: Option<&'a Path>) -> Self {
        Self(configured)
    }

    /// What is wrong with the configured path; `None` when it is unset or fine.
    pub fn problem(&self) -> Option<Pkcs11PathProblem> {
        let path = self.0?;
        if !path.is_absolute() {
            return Some(Pkcs11PathProblem::NotAbsolute(path.to_owned()));
        }
        let network = matches!(
            path.components().next(),
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..))
        );
        network.then(|| Pkcs11PathProblem::Network(path.to_owned()))
    }

    /// The configured path when it is usable.
    pub fn usable(&self) -> Option<&'a Path> {
        self.0.filter(|_| self.problem().is_none())
    }

    /// [`Self::problem`] as an entry of the settings issues line.
    pub(super) fn issue(&self) -> Option<PolicyIssue> {
        self.problem()
            .map(|problem| PolicyIssue::user_setting(Self::KEY, problem.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem(path: &str) -> Option<Pkcs11PathProblem> {
        Pkcs11ModuleSetting::new(Some(Path::new(path))).problem()
    }

    #[test]
    fn bare_and_relative_names_are_refused() {
        for path in ["opensc-pkcs11.dll", "lib/x.so", "./x.so", r"..\x.dll"] {
            assert_eq!(
                problem(path),
                Some(Pkcs11PathProblem::NotAbsolute(PathBuf::from(path))),
                "{path}"
            );
            assert!(
                Pkcs11ModuleSetting::new(Some(Path::new(path)))
                    .usable()
                    .is_none()
            );
        }
        assert_eq!(Pkcs11ModuleSetting::new(None).problem(), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn an_absolute_path_is_used() {
        let path = Path::new("/usr/lib/opensc-pkcs11.so");
        assert_eq!(problem("/usr/lib/opensc-pkcs11.so"), None);
        assert_eq!(Pkcs11ModuleSetting::new(Some(path)).usable(), Some(path));
    }

    #[cfg(windows)]
    #[test]
    fn a_local_absolute_path_is_used_and_a_network_path_is_refused() {
        let local = r"C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll";
        assert_eq!(problem(local), None);
        for relative in [r"C:x.dll", r"\x.dll"] {
            assert!(
                matches!(problem(relative), Some(Pkcs11PathProblem::NotAbsolute(_))),
                "{relative}"
            );
        }
        for network in [r"\\server\share\x.dll", r"\\?\UNC\server\share\x.dll"] {
            assert_eq!(
                problem(network),
                Some(Pkcs11PathProblem::Network(PathBuf::from(network))),
                "{network}"
            );
        }
    }
}
