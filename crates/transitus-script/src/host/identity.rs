use std::fs;
use std::path::{Path, PathBuf};

use transitus_core::model::ScriptIdentity;

/// Where a host's scripts live, to tell which script a file is: the identity a script secret's
/// allowed list names ([`ScriptIdentity`]). The host derives it from the real path of the file
/// it is about to run, never from anything the script says, so every engine gets the same
/// identity for the same file:
///
/// - a file inside the script library is its `/`-separated path below the library root
///   (`network/netbox_sync.py`), the name the library, button bars and the grants file use;
/// - a file inside the built-in scripts folder is `builtin:<path>`;
/// - any other file is `file:<canonical absolute path>`.
///
/// Both the file and the roots are canonicalised when asked, so a symlink leading out of the
/// library does not keep the library identity, a library file given by its absolute path keeps
/// it, and a library folder moved together with its setting keeps every identity.
#[derive(Clone, Debug)]
pub struct ScriptIdentities {
    library_root: PathBuf,
    builtin_root: Option<PathBuf>,
}

impl ScriptIdentities {
    /// The identities of a host whose script library is `library_root`, without built-ins.
    pub fn new(library_root: impl Into<PathBuf>) -> Self {
        Self {
            library_root: library_root.into(),
            builtin_root: None,
        }
    }

    /// The same identities with `root` as the built-in scripts folder.
    #[must_use]
    pub fn with_builtin_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.builtin_root = Some(root.into());
        self
    }

    /// The script library and, when the host has one, the built-in scripts folder.
    pub fn roots(&self) -> impl Iterator<Item = &Path> {
        std::iter::once(&self.library_root)
            .chain(&self.builtin_root)
            .map(PathBuf::as_path)
    }

    /// The identity of the script at `path`, or `None` when the file cannot be resolved or its
    /// path cannot be an identity (not UTF-8, too long). A file inside both roots takes the
    /// identity of the deeper one.
    pub fn identify(&self, path: &Path) -> Option<ScriptIdentity> {
        let real = fs::canonicalize(path).ok()?;
        let roots = [
            (Some(&self.library_root), Shape::Library),
            (self.builtin_root.as_ref(), Shape::Builtin),
        ];
        let inside = roots
            .into_iter()
            .filter_map(|(root, shape)| {
                let root = fs::canonicalize(root?).ok()?;
                let relative = real.strip_prefix(&root).ok()?;
                (!relative.as_os_str().is_empty())
                    .then(|| (root.components().count(), shape, relative.to_owned()))
            })
            .max_by_key(|(depth, _, _)| *depth);
        match inside {
            Some((_, Shape::Library, relative)) => ScriptIdentity::library(&relative).ok(),
            Some((_, Shape::Builtin, relative)) => ScriptIdentity::builtin(&relative).ok(),
            None => ScriptIdentity::file(&real).ok(),
        }
    }
}

#[derive(Clone, Copy)]
enum Shape {
    Library,
    Builtin,
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Roots {
        dir: tempfile::TempDir,
    }

    impl Roots {
        fn new() -> Self {
            let roots = Self {
                dir: tempfile::tempdir().expect("tempdir"),
            };
            for folder in ["library/network", "builtin/sysadmin", "elsewhere"] {
                fs::create_dir_all(roots.dir.path().join(folder)).expect("folder");
            }
            roots
        }

        fn file(&self, relative: &str) -> PathBuf {
            let path = self.dir.path().join(relative);
            fs::write(&path, "print('x')\n").expect("script");
            path
        }

        fn identities(&self) -> ScriptIdentities {
            ScriptIdentities::new(self.dir.path().join("library"))
                .with_builtin_root(self.dir.path().join("builtin"))
        }

        fn identify(&self, path: &Path) -> String {
            self.identities()
                .identify(path)
                .expect("identity")
                .to_string()
        }
    }

    #[test]
    fn a_library_file_is_its_slash_path_below_the_library_root() {
        let roots = Roots::new();
        let top = roots.file("library/job.lua");
        let nested = roots.file("library/network/netbox_sync.py");

        assert_eq!(roots.identify(&top), "job.lua");
        assert_eq!(roots.identify(&nested), "network/netbox_sync.py");
    }

    #[test]
    fn a_library_file_reached_another_way_keeps_its_library_identity() {
        let roots = Roots::new();
        let nested = roots.file("library/network/netbox_sync.py");
        let roundabout = roots
            .dir
            .path()
            .join("elsewhere/../library/network/./netbox_sync.py");

        assert_eq!(roots.identify(&roundabout), "network/netbox_sync.py");
        let absolute = fs::canonicalize(&nested).expect("canonical");
        assert_eq!(roots.identify(&absolute), "network/netbox_sync.py");
    }

    #[test]
    fn a_builtin_file_is_builtin_and_its_path() {
        let roots = Roots::new();
        let disk = roots.file("builtin/sysadmin/disk.lua");

        assert_eq!(roots.identify(&disk), "builtin:sysadmin/disk.lua");
    }

    #[test]
    fn any_other_file_is_its_canonical_path_without_a_verbatim_prefix() {
        let roots = Roots::new();
        let outside = roots.file("elsewhere/x.py");

        let identity = roots.identities().identify(&outside).expect("identity");

        assert!(identity.is_file(), "{identity}");
        let canonical = fs::canonicalize(&outside).expect("canonical");
        let expected = ScriptIdentity::file(&canonical).expect("file identity");
        assert_eq!(identity, expected);
        assert!(!identity.as_str().contains(r"\\?\"), "{identity}");
        assert!(identity.as_str().ends_with("x.py"), "{identity}");
    }

    #[test]
    fn a_missing_file_has_no_identity_and_a_host_without_builtins_has_no_builtin_identity() {
        let roots = Roots::new();
        let builtin = roots.file("builtin/sysadmin/disk.lua");

        assert_eq!(
            roots
                .identities()
                .identify(&roots.dir.path().join("library/gone.lua")),
            None
        );
        let library_only = ScriptIdentities::new(roots.dir.path().join("library"));
        assert!(library_only.identify(&builtin).expect("identity").is_file());
    }

    #[test]
    fn the_deeper_root_wins_when_one_lies_inside_the_other() {
        let roots = Roots::new();
        fs::create_dir_all(roots.dir.path().join("library/bundled")).expect("folder");
        let inner = roots.file("library/bundled/disk.lua");
        let identities = ScriptIdentities::new(roots.dir.path().join("library"))
            .with_builtin_root(roots.dir.path().join("library/bundled"));

        let identity = identities.identify(&inner).expect("identity");

        assert_eq!(identity.as_str(), "builtin:disk.lua");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_in_the_library_to_a_file_outside_is_that_file() {
        let roots = Roots::new();
        let target = roots.file("elsewhere/real.py");
        let link = roots.dir.path().join("library/link.py");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let identity = roots.identities().identify(&link).expect("identity");

        let canonical = fs::canonicalize(&target).expect("canonical");
        assert_eq!(identity, ScriptIdentity::file(&canonical).expect("file"));
    }
}
