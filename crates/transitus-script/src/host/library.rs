use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use transitus_core::button_bar::{HookArgs, HookError, HookTab, ScriptHookId, ScriptHooks};

use super::registry::EngineRegistry;
use crate::api::{ApiError, EngineId};
use crate::python::PythonRunner;

/// Folder levels below the library root that are listed.
const MAX_DEPTH: usize = 8;
/// The most scripts one listing returns.
const MAX_SCRIPTS: usize = 2_000;

/// One script of the library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryScript {
    /// The path below the library root with `/` separators, e.g. `network/backup.lua`; button
    /// bars name scripts by it.
    pub name: String,
    pub path: PathBuf,
    pub engine: EngineId,
}

/// The script library: a folder whose scripts the GUI offers to run. It defaults to
/// `<data dir>/scripts`, so it follows 2-1's portable mode with the rest of the data.
#[derive(Clone, Debug)]
pub struct ScriptLibrary {
    root: PathBuf,
    /// Folder names never listed or resolved, and with them every file whose name starts with
    /// `_`; `None` (the user's library) leaves every folder and file in.
    excluded: Option<&'static [&'static str]>,
}

impl ScriptLibrary {
    pub const DIR_NAME: &'static str = transitus_core::paths::SCRIPTS_DIR_NAME;

    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            excluded: None,
        }
    }

    /// Leaves out folders named in `dirs` (at any depth) and files whose name starts with `_`:
    /// helper code and test material that sits beside the scripts.
    #[must_use]
    pub fn with_excluded_dirs(mut self, dirs: &'static [&'static str]) -> Self {
        self.excluded = Some(dirs);
        self
    }

    /// The default library of a data directory (`AppPaths::data_dir`).
    pub fn in_data_dir(data_dir: &Path) -> Self {
        Self::new(data_dir.join(Self::DIR_NAME))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Creates the folder if it is missing.
    pub fn ensure(&self) -> io::Result<()> {
        fs::create_dir_all(&self.root)
    }

    /// The scripts some engine of `registry` runs, sorted by name. Symlinks are not followed,
    /// so the listing stays inside the folder; a missing folder is an empty library.
    pub fn list(&self, registry: &EngineRegistry) -> io::Result<Vec<LibraryScript>> {
        let mut scripts = Vec::new();
        match self.collect(&self.root, "", 0, registry, &mut scripts) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            other => other?,
        }
        scripts.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(scripts)
    }

    fn collect(
        &self,
        dir: &Path,
        prefix: &str,
        depth: usize,
        registry: &EngineRegistry,
        out: &mut Vec<LibraryScript>,
    ) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            if out.len() >= MAX_SCRIPTS {
                return Ok(());
            }
            let entry = entry?;
            let kind = entry.file_type()?;
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let name = format!("{prefix}{file_name}");
            if self.excludes(&file_name, kind.is_dir()) {
                continue;
            }
            if kind.is_dir() && depth < MAX_DEPTH {
                self.collect(&entry.path(), &format!("{name}/"), depth + 1, registry, out)?;
            } else if kind.is_file()
                && let Ok(dispatch) = registry.resolve(&entry.path())
            {
                out.push(LibraryScript {
                    name,
                    path: entry.path(),
                    engine: dispatch.engine(),
                });
            }
        }
        Ok(())
    }

    fn excludes(&self, file_name: &str, is_dir: bool) -> bool {
        self.excluded.is_some_and(|dirs| {
            if is_dir {
                dirs.contains(&file_name)
            } else {
                file_name.starts_with('_')
            }
        })
    }

    /// The file of library script `name`; it must exist inside the library and outside the
    /// excluded folders.
    pub fn resolve(&self, name: &str) -> Result<PathBuf, ApiError> {
        let missing = || ApiError::not_found(format!("no script `{name}` in the library"));
        let root = fs::canonicalize(&self.root).map_err(|_| missing())?;
        let path = fs::canonicalize(root.join(name)).map_err(|_| missing())?;
        let Ok(inside) = path.strip_prefix(&root) else {
            return Err(missing());
        };
        let parts: Vec<_> = inside.components().collect();
        let hidden = parts.split_last().is_some_and(|(file, folders)| {
            self.excludes(&file.as_os_str().to_string_lossy(), false)
                || folders
                    .iter()
                    .any(|folder| self.excludes(&folder.as_os_str().to_string_lossy(), true))
        });
        if path.is_file() && !hidden {
            Ok(path)
        } else {
            Err(missing())
        }
    }
}

/// The script hooks an imported button bar may name: library scripts some engine runs, as the
/// button bars resolve them. It never runs anything, so an import cannot start a script.
pub struct ImportHooks {
    library: ScriptLibrary,
    registry: EngineRegistry,
}

impl ImportHooks {
    pub fn new(library: ScriptLibrary) -> Self {
        Self {
            library,
            registry: EngineRegistry::builtin(),
        }
    }
}

impl ScriptHooks for ImportHooks {
    fn is_registered(&self, hook: &ScriptHookId) -> bool {
        self.library.resolve(&hook.0).is_ok_and(|path| {
            self.registry.resolve(&path).is_ok()
                || path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case(PythonRunner::EXTENSION))
        })
    }

    fn run(
        &self,
        _hook: &ScriptHookId,
        _args: &HookArgs,
        _ask: bool,
        _tab: Option<HookTab>,
    ) -> Result<(), HookError> {
        Err(HookError::EngineUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_hooks_register_only_library_scripts_some_engine_runs_and_never_run_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let library = ScriptLibrary::in_data_dir(dir.path());
        library.ensure().expect("ensure");
        for name in ["a.py", "b.lua", "notes.txt"] {
            fs::write(library.root().join(name), "").expect("file");
        }
        let hooks = ImportHooks::new(library);
        let id = |name: &str| ScriptHookId(name.to_owned());

        assert!(hooks.is_registered(&id("a.py")));
        assert!(hooks.is_registered(&id("b.lua")));
        assert!(!hooks.is_registered(&id("notes.txt")));
        assert!(!hooks.is_registered(&id("missing.lua")));
        assert!(matches!(
            hooks.run(&id("b.lua"), &HookArgs::default(), false, None),
            Err(HookError::EngineUnavailable)
        ));
    }

    #[test]
    fn only_a_library_with_exclusions_hides_folders_and_underscore_files() {
        const HIDDEN: &[&str] = &["lib"];
        let dir = tempfile::tempdir().expect("tempdir");
        let library = ScriptLibrary::in_data_dir(dir.path());
        fs::create_dir_all(library.root().join("lib")).expect("folder");
        fs::write(library.root().join("lib/x.lua"), "").expect("script");
        fs::write(library.root().join("_h.lua"), "").expect("script");
        fs::write(library.root().join("a.lua"), "").expect("script");
        let names = |library: &ScriptLibrary| -> Vec<String> {
            library
                .list(&EngineRegistry::builtin())
                .expect("list")
                .into_iter()
                .map(|script| script.name)
                .collect()
        };

        assert_eq!(names(&library), ["_h.lua", "a.lua", "lib/x.lua"]);
        let narrowed = library.clone().with_excluded_dirs(HIDDEN);

        assert_eq!(names(&narrowed), ["a.lua"]);
        assert!(library.resolve("lib/x.lua").is_ok());
        assert!(narrowed.resolve("lib/x.lua").is_err());
        assert!(narrowed.resolve("_h.lua").is_err());
        assert!(narrowed.resolve("a.lua").is_ok());
    }

    #[test]
    fn the_default_library_is_the_app_paths_scripts_folder() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("portable"), b"").expect("marker");
        let paths = transitus_core::paths::AppPaths::resolve_from(dir.path()).expect("resolve");
        assert_eq!(
            ScriptLibrary::in_data_dir(paths.data_dir()).root(),
            paths.scripts_dir()
        );
    }

    #[test]
    fn the_library_lists_runnable_scripts_and_resolves_names_inside_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let library = ScriptLibrary::in_data_dir(dir.path());
        assert!(
            library
                .list(&EngineRegistry::builtin())
                .expect("missing folder")
                .is_empty()
        );
        library.ensure().expect("ensure");
        fs::create_dir(library.root().join("net")).expect("subfolder");
        fs::write(library.root().join("net/backup.lua"), "").expect("script");
        fs::write(library.root().join("a.lua"), "").expect("script");
        fs::write(library.root().join("net/tools.MJS"), "").expect("module");
        fs::write(library.root().join("readme.txt"), "").expect("text");
        fs::write(dir.path().join("outside.lua"), "").expect("outside");

        let names: Vec<String> = library
            .list(&EngineRegistry::builtin())
            .expect("list")
            .into_iter()
            .map(|script| script.name)
            .collect();

        assert_eq!(names, ["a.lua", "net/backup.lua", "net/tools.MJS"]);
        assert!(library.resolve("net/backup.lua").is_ok());
        assert!(library.resolve("net/tools.MJS").is_ok());
        for name in ["../outside.lua", "net", "missing.lua"] {
            assert!(library.resolve(name).is_err(), "{name}");
        }
    }
}
