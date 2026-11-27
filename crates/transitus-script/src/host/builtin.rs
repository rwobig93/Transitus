use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::library::{LibraryScript, ScriptLibrary, write_numbered};
use super::registry::EngineRegistry;
use crate::api::ApiError;

/// Folders of the built-in folder that hold helper code and test material, not scripts.
const EXCLUDED: &[&str] = &["lib", "tests", "fixtures", "e2e"];

/// The read-only folder of built-in scripts the installed package carries. Its scripts are
/// named `builtin:<path below the folder>` wherever a script is named (button hooks, the Scripts
/// panel); a missing folder is an empty library.
#[derive(Clone, Debug, Default)]
pub struct BuiltinLibrary {
    library: Option<ScriptLibrary>,
}

impl BuiltinLibrary {
    /// The folder's name in every package kind.
    pub const DIR_NAME: &'static str = "builtin-scripts";
    /// Starts the name of a built-in script.
    pub const PREFIX: &'static str = "builtin:";
    /// The folder of the user's library a copy lands in.
    pub const COPY_DIR: &'static str = "sysadmin";

    /// The built-in scripts below `root`.
    pub fn new(root: PathBuf) -> Self {
        Self {
            library: Some(ScriptLibrary::new(root).with_excluded_dirs(EXCLUDED)),
        }
    }

    /// The installed layout, found from the directory of the running binary: the folder next to
    /// the binary (Windows installer, portable zip, tarball) or in `../lib/transitus` (deb,
    /// AppImage). With neither, the library is empty.
    pub fn installed(exe_dir: &Path) -> Self {
        let lib = exe_dir
            .parent()
            .map(|prefix| prefix.join("lib").join("transitus"));
        std::iter::once(exe_dir.to_owned())
            .chain(lib)
            .map(|root| root.join(Self::DIR_NAME))
            .find(|folder| folder.is_dir())
            .map_or_else(Self::default, Self::new)
    }

    pub fn root(&self) -> Option<&Path> {
        self.library.as_ref().map(ScriptLibrary::root)
    }

    /// Whether `name` names a built-in script, whether or not it exists.
    pub fn owns(name: &str) -> bool {
        name.starts_with(Self::PREFIX)
    }

    /// The runnable scripts, sorted, each named with [`Self::PREFIX`].
    pub fn list(&self, registry: &EngineRegistry) -> io::Result<Vec<LibraryScript>> {
        let Some(library) = &self.library else {
            return Ok(Vec::new());
        };
        let mut scripts = library.list(registry)?;
        for script in &mut scripts {
            script.name.insert_str(0, Self::PREFIX);
        }
        Ok(scripts)
    }

    /// The file of built-in script `name` (with its prefix); it must exist inside the folder,
    /// as [`ScriptLibrary::resolve`] requires.
    pub fn resolve(&self, name: &str) -> Result<PathBuf, ApiError> {
        let missing = || ApiError::not_found(format!("no built-in script `{name}`"));
        let relative = name.strip_prefix(Self::PREFIX).ok_or_else(missing)?;
        self.library
            .as_ref()
            .ok_or_else(missing)?
            .resolve(relative)
            .map_err(|_| missing())
    }

    /// The file of script `name` as a button hook or a panel row names it: a built-in script
    /// when it carries the prefix, else one of `user`'s library, which never reaches into this
    /// folder.
    pub fn resolve_in(&self, user: &ScriptLibrary, name: &str) -> Result<PathBuf, ApiError> {
        if Self::owns(name) {
            self.resolve(name)
        } else {
            user.resolve(name)
        }
    }

    /// Copies built-in script `name` to `<user library>/sysadmin/` under its own file name; an
    /// existing file is never touched, the copy takes `<stem>-copy`, then `<stem>-copy-2` up to
    /// `-99`. Returns the new file.
    pub fn copy_into(&self, name: &str, user: &ScriptLibrary) -> io::Result<PathBuf> {
        let source = self
            .resolve(name)
            .map_err(|err| io::Error::new(io::ErrorKind::NotFound, err.message))?;
        let bytes = fs::read(&source)?;
        let folder = user.root().join(Self::COPY_DIR);
        fs::create_dir_all(&folder)?;
        write_numbered(
            &folder,
            source.file_stem().unwrap_or_default(),
            source.extension(),
            &bytes,
        )
    }
}

/// A built-in script run was refused because the user turned built-in script runs off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "built-in scripts are not allowed to run: turn on \"Allow running built-in scripts\" in Settings > Automation"
)]
pub struct BuiltinRunsOff;

/// The one rule for the entry points that may be forbidden to run a built-in script (button bar
/// hooks and the command line): a built-in name runs only while runs are allowed; every other
/// name always passes.
#[derive(Clone, Copy, Debug)]
pub struct BuiltinRunGate {
    allowed: bool,
}

impl BuiltinRunGate {
    pub fn new(allowed: bool) -> Self {
        Self { allowed }
    }

    /// `Ok` when script `name` may run through a gated entry point.
    pub fn check(&self, name: &str) -> Result<(), BuiltinRunsOff> {
        if self.allowed || !BuiltinLibrary::owns(name) {
            Ok(())
        } else {
            Err(BuiltinRunsOff)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::library::MAX_COPY;
    use super::*;

    #[test]
    fn the_run_gate_refuses_only_built_in_names_and_only_while_off() {
        assert_eq!(
            BuiltinRunGate::new(true).check("builtin:linux/a.py"),
            Ok(())
        );
        let err = BuiltinRunGate::new(false)
            .check("builtin:linux/a.py")
            .expect_err("a built-in run is refused");
        assert!(
            err.to_string().contains("Allow running built-in scripts"),
            "{err}"
        );
        for name in ["backup.lua", r"C:\x\builtin.py", "sub/builtin:a.lua", ""] {
            assert_eq!(BuiltinRunGate::new(false).check(name), Ok(()), "{name}");
        }
    }

    fn tree() -> (tempfile::TempDir, BuiltinLibrary) {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("builtin-scripts");
        for (path, source) in [
            ("linux/a.lua", "print('a')\n"),
            ("lib/x.lua", ""),
            ("tests/t.lua", ""),
            ("fixtures/f.lua", ""),
            ("e2e/e.lua", ""),
            ("linux/_h.lua", ""),
            ("linux/n.txt", ""),
            ("linux/tests/deep.lua", ""),
        ] {
            let file = root.join(path);
            fs::create_dir_all(file.parent().expect("parent")).expect("folder");
            fs::write(file, source).expect("file");
        }
        (dir, BuiltinLibrary::new(root))
    }

    fn names(library: &BuiltinLibrary) -> Vec<String> {
        library
            .list(&EngineRegistry::builtin())
            .expect("list")
            .into_iter()
            .map(|script| script.name)
            .collect()
    }

    #[test]
    fn only_the_scripts_are_listed_each_named_with_the_prefix() {
        let (_dir, library) = tree();

        assert_eq!(names(&library), ["builtin:linux/a.lua"]);
    }

    #[test]
    fn the_inventory_scripts_of_the_repository_resolve_by_their_identity() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../builtin-scripts");
        let library = BuiltinLibrary::new(root);

        for name in [
            "builtin:inventory/inventory_netbox.py",
            "builtin:inventory/inventory_nautobot.py",
        ] {
            assert!(library.resolve(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn helper_and_test_folders_and_underscore_files_do_not_resolve() {
        let (_dir, library) = tree();

        assert!(library.resolve("builtin:linux/a.lua").is_ok());
        for name in [
            "builtin:lib/x.lua",
            "builtin:tests/t.lua",
            "builtin:linux/_h.lua",
            "builtin:linux/tests/deep.lua",
        ] {
            assert!(library.resolve(name).is_err(), "{name}");
        }
    }

    #[test]
    fn a_name_outside_the_folder_or_without_the_prefix_is_refused() {
        let (dir, library) = tree();
        fs::write(dir.path().join("x.lua"), "").expect("outside");
        let user = ScriptLibrary::in_data_dir(dir.path());
        user.ensure().expect("user library");
        fs::write(user.root().join("mine.lua"), "").expect("mine");

        for name in [
            "builtin:../x.lua",
            "builtin:/etc/passwd",
            "builtin:../../x.lua",
            "linux/a.lua",
            "",
        ] {
            assert!(library.resolve(name).is_err(), "{name}");
        }
        assert!(library.resolve_in(&user, "builtin:linux/a.lua").is_ok());
        assert!(library.resolve_in(&user, "mine.lua").is_ok());
        assert!(library.resolve_in(&user, "linux/a.lua").is_err());
        assert!(library.resolve_in(&user, "builtin:mine.lua").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_out_of_the_folder_is_refused() {
        let (dir, library) = tree();
        let outside = dir.path().join("outside.lua");
        fs::write(&outside, "").expect("outside");
        let root = dir.path().join("builtin-scripts");
        std::os::unix::fs::symlink(&outside, root.join("linux/link.lua")).expect("link");

        assert!(library.resolve("builtin:linux/link.lua").is_err());
        assert_eq!(names(&library), ["builtin:linux/a.lua"]);
    }

    #[test]
    fn the_folder_is_found_next_to_the_binary_and_under_lib_transitus() {
        let prefix = tempfile::tempdir().expect("tempdir");
        let portable = tempfile::tempdir().expect("portable");
        let bin = prefix.path().join("bin");
        let lib = prefix.path().join("lib").join("transitus");
        fs::create_dir_all(&bin).expect("bin");
        fs::create_dir_all(lib.join(BuiltinLibrary::DIR_NAME)).expect("lib");
        fs::create_dir_all(portable.path().join(BuiltinLibrary::DIR_NAME)).expect("next to");

        let next_to = BuiltinLibrary::installed(portable.path());
        let under_lib = BuiltinLibrary::installed(&bin);

        assert_eq!(
            next_to.root(),
            Some(portable.path().join(BuiltinLibrary::DIR_NAME).as_path())
        );
        assert_eq!(
            under_lib.root(),
            Some(lib.join(BuiltinLibrary::DIR_NAME).as_path())
        );
    }

    #[test]
    fn without_the_folder_the_library_is_empty_and_resolves_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");

        let library = BuiltinLibrary::installed(dir.path());

        assert_eq!(library.root(), None);
        assert!(names(&library).is_empty());
        assert!(library.resolve("builtin:linux/a.lua").is_err());
        let gone = BuiltinLibrary::new(dir.path().join("missing"));
        assert!(names(&gone).is_empty(), "a missing folder lists nothing");
    }

    #[test]
    fn a_copy_never_overwrites_and_numbers_its_name() {
        let (dir, library) = tree();
        let user = ScriptLibrary::in_data_dir(dir.path());
        let target = |name: &str| user.root().join("sysadmin").join(name);

        let first = library.copy_into("builtin:linux/a.lua", &user).expect("1");
        fs::write(&first, "edited").expect("user edit");
        let second = library.copy_into("builtin:linux/a.lua", &user).expect("2");
        let third = library.copy_into("builtin:linux/a.lua", &user).expect("3");

        assert_eq!(first, target("a.lua"));
        assert_eq!(second, target("a-copy.lua"));
        assert_eq!(third, target("a-copy-2.lua"));
        assert_eq!(fs::read(&first).expect("read"), b"edited");
        assert_eq!(fs::read(&second).expect("read"), b"print('a')\n");
        assert_eq!(fs::read(&third).expect("read"), b"print('a')\n");
    }

    #[test]
    fn a_copy_gives_up_after_the_last_number_and_refuses_hidden_files() {
        let (dir, library) = tree();
        let user = ScriptLibrary::in_data_dir(dir.path());
        for _ in 0..=MAX_COPY {
            library
                .copy_into("builtin:linux/a.lua", &user)
                .expect("copy");
        }

        let full = library
            .copy_into("builtin:linux/a.lua", &user)
            .expect_err("no free name");
        let hidden = library
            .copy_into("builtin:lib/x.lua", &user)
            .expect_err("not a script");

        assert_eq!(full.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(hidden.kind(), io::ErrorKind::NotFound);
        assert!(user.root().join("sysadmin/a-copy-99.lua").is_file());
        assert!(!user.root().join("sysadmin/a-copy-100.lua").exists());
    }
}
