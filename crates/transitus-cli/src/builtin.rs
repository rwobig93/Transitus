use std::path::PathBuf;

use transitus_script::api::{EngineId, ScriptError};
use transitus_script::host::{BuiltinLibrary, EngineRegistry, ExternalRun, ExternalRunner};
use transitus_script::python::PythonRunner;

use crate::exit::Failure;

/// How many available names an unknown-name message lists.
const LISTED: usize = 10;

/// Finds the file of a `builtin:<name>` script argument in the installed library.
pub struct BuiltinScripts<'a> {
    library: &'a BuiltinLibrary,
}

impl<'a> BuiltinScripts<'a> {
    pub fn new(library: &'a BuiltinLibrary) -> Self {
        Self { library }
    }

    /// The file of `name` (with its prefix), or a usage failure that says why there is none.
    pub fn resolve(&self, name: &str) -> Result<PathBuf, Failure> {
        if self.library.root().is_none() {
            return Err(Failure::usage(
                "no built-in scripts are installed with this transitus-cli",
            ));
        }
        self.library.resolve(name).map_err(|_| {
            Failure::usage(format!(
                "no built-in script named `{name}`{}",
                self.available()
            ))
        })
    }

    /// The sorted names to choose from, capped, as the tail of a message.
    fn available(&self) -> String {
        let mut registry = EngineRegistry::builtin();
        registry.register_external(PythonRunner::EXTENSION, std::sync::Arc::new(NameOnly));
        let names: Vec<String> = self
            .library
            .list(&registry)
            .unwrap_or_default()
            .into_iter()
            .map(|script| script.name)
            .collect();
        match names.len() {
            0 => "; none are available".to_owned(),
            total if total > LISTED => format!(
                "; available: {} (and {} more)",
                names[..LISTED].join(", "),
                total - LISTED
            ),
            _ => format!("; available: {}", names.join(", ")),
        }
    }
}

/// A Python runner that only lets the library list `.py` files; it never runs one.
struct NameOnly;

impl ExternalRunner for NameOnly {
    fn engine(&self) -> EngineId {
        EngineId::Python
    }

    fn run(&self, _run: ExternalRun<'_>) -> Result<(), ScriptError> {
        unreachable!("only used to list the built-in scripts")
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn library(names: &[&str]) -> (tempfile::TempDir, BuiltinLibrary) {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join(BuiltinLibrary::DIR_NAME);
        for name in names {
            let file = root.join(name);
            fs::create_dir_all(file.parent().expect("parent")).expect("folder");
            fs::write(file, "").expect("script");
        }
        fs::create_dir_all(&root).expect("root");
        (dir, BuiltinLibrary::new(root))
    }

    fn message(failure: Failure) -> String {
        assert_eq!(failure.exit, crate::exit::Exit::Usage);
        failure.message
    }

    #[test]
    fn a_name_in_the_library_resolves_to_its_file() {
        let (_dir, library) = library(&["linux/a.py"]);

        let path = BuiltinScripts::new(&library)
            .resolve("builtin:linux/a.py")
            .expect("resolves");

        assert!(path.is_file() && path.ends_with("a.py"), "{path:?}");
    }

    #[test]
    fn a_missing_folder_says_nothing_is_installed() {
        let text = message(
            BuiltinScripts::new(&BuiltinLibrary::default())
                .resolve("builtin:linux/a.py")
                .expect_err("none installed"),
        );

        assert!(text.contains("no built-in scripts are installed"), "{text}");
    }

    #[test]
    fn an_unknown_name_lists_up_to_ten_sorted_names() {
        let names: Vec<String> = (0..12).rev().map(|n| format!("linux/{n:02}.py")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let (_dir, library) = library(&refs);

        let text = message(
            BuiltinScripts::new(&library)
                .resolve("builtin:nope.py")
                .expect_err("unknown"),
        );

        assert!(text.contains("no built-in script named `builtin:nope.py`"));
        assert!(
            text.contains("builtin:linux/00.py, builtin:linux/01.py,"),
            "{text}"
        );
        assert!(text.contains("builtin:linux/09.py (and 2 more)"), "{text}");
        assert!(!text.contains("builtin:linux/10.py"), "{text}");
    }

    #[test]
    fn an_empty_folder_lists_no_names() {
        let (_dir, library) = library(&[]);

        let text = message(
            BuiltinScripts::new(&library)
                .resolve("builtin:a.py")
                .expect_err("unknown"),
        );

        assert!(text.ends_with("; none are available"), "{text}");
    }

    #[test]
    fn paths_that_leave_the_folder_are_usage_errors() {
        let (dir, library) = library(&["linux/a.py"]);
        fs::write(dir.path().join("escape.py"), "").expect("outside");

        for name in [
            "builtin:../escape.py",
            "builtin:/etc/passwd",
            "builtin:..\\x",
        ] {
            message(BuiltinScripts::new(&library).resolve(name).expect_err(name));
        }
    }
}
