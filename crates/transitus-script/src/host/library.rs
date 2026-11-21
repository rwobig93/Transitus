use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use transitus_core::button_bar::{HookArgs, HookError, HookTab, ScriptHookId, ScriptHooks};

use super::MAX_SCRIPT_BYTES;
use super::registry::EngineRegistry;
use crate::api::{ApiError, EngineId};
use crate::python::PythonRunner;

/// Folder levels below the library root that are listed.
const MAX_DEPTH: usize = 8;
/// The most scripts one listing returns.
const MAX_SCRIPTS: usize = 2_000;
/// The highest `-copy-N` suffix tried before a copy gives up.
pub(crate) const MAX_COPY: u32 = 99;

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
/// `<data dir>/scripts`, so it follows the portable mode with the rest of the data.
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

    /// Creates the folder if it is missing. On Windows a new folder is owner-only
    /// (`ensure_private_dir`); an existing one, and the folder on Unix, keep their permissions.
    pub fn ensure(&self) -> io::Result<()> {
        #[cfg(windows)]
        {
            transitus_core::storage::ensure_private_dir(&self.root)
        }
        #[cfg(not(windows))]
        {
            fs::create_dir_all(&self.root)
        }
    }

    /// Copies `source`, one script file, into the library folder under its own file name. A file
    /// that is already there is never touched: the copy takes `<stem>-copy`, then `<stem>-copy-2`
    /// up to `-99`. A failed write leaves no file. Returns the new file.
    pub fn import_file(
        &self,
        source: &Path,
        registry: &EngineRegistry,
    ) -> Result<PathBuf, ImportError> {
        let name = source.file_name().unwrap_or(source.as_os_str());
        let shown = name.to_string_lossy().into_owned();
        let metadata = fs::metadata(source).map_err(|err| match err.kind() {
            io::ErrorKind::NotFound => ImportError::NotAFile(shown.clone()),
            _ => ImportError::Io(err),
        })?;
        if !metadata.is_file() {
            return Err(ImportError::NotAFile(shown));
        }
        if registry.resolve(source).is_err() {
            let accepted = registry
                .extensions()
                .iter()
                .map(|extension| format!(".{extension}"))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(ImportError::UnsupportedKind {
                name: shown,
                accepted,
            });
        }
        if self.holds(source) {
            return Err(ImportError::AlreadyInLibrary(shown));
        }
        let mut bytes = Vec::new();
        File::open(source)?
            .take(MAX_SCRIPT_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_SCRIPT_BYTES {
            return Err(ImportError::TooLarge(shown));
        }
        self.ensure()?;
        let path = Path::new(name);
        Ok(write_numbered(
            &self.root,
            path.file_stem().unwrap_or_default(),
            path.extension(),
            &bytes,
        )?)
    }

    /// Whether `file` sits directly in the library folder.
    fn holds(&self, file: &Path) -> bool {
        let parent = file
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
        match (
            fs::canonicalize(parent.unwrap_or(Path::new("."))),
            fs::canonicalize(&self.root),
        ) {
            (Ok(parent), Ok(root)) => parent == root,
            _ => false,
        }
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

/// Why [`ScriptLibrary::import_file`] added nothing; the messages are fit to show.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("`{0}` is not a file")]
    NotAFile(String),
    #[error("`{name}` is not a kind of script that can run here (accepted: {accepted})")]
    UnsupportedKind { name: String, accepted: String },
    #[error("`{0}` is larger than {MAX_SCRIPT_BYTES} bytes")]
    TooLarge(String),
    #[error("`{0}` is already in the library")]
    AlreadyInLibrary(String),
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// The file name of copy `attempt` (0 is the original name, 1 `-copy`, then `-copy-2`).
fn numbered_name(stem: &OsStr, extension: Option<&OsStr>, attempt: u32) -> OsString {
    let mut name = stem.to_owned();
    match attempt {
        0 => {}
        1 => name.push("-copy"),
        n => name.push(format!("-copy-{n}")),
    }
    if let Some(extension) = extension {
        name.push(".");
        name.push(extension);
    }
    name
}

/// Writes `bytes` to a new file in `folder` named after `stem` and `extension`, the first of
/// the numbered names that is free (an existing file is never touched). A failed write removes
/// its file.
pub(crate) fn write_numbered(
    folder: &Path,
    stem: &OsStr,
    extension: Option<&OsStr>,
    bytes: &[u8],
) -> io::Result<PathBuf> {
    for attempt in 0..=MAX_COPY {
        let path = folder.join(numbered_name(stem, extension, attempt));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                return file
                    .write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .map(|()| path.clone())
                    .inspect_err(|_| {
                        // Best effort: the write error is the one to report.
                        let _ = fs::remove_file(&path);
                    });
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "`{}` and its copies up to -{MAX_COPY} already exist",
            numbered_name(stem, extension, 0).to_string_lossy()
        ),
    ))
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

    /// A library under a scratch folder that also holds the files to import.
    fn import_setup() -> (tempfile::TempDir, ScriptLibrary, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).expect("outside");
        let library = ScriptLibrary::new(dir.path().join("library"));
        (dir, library, outside)
    }

    fn listing(library: &ScriptLibrary) -> Vec<String> {
        library
            .list(&EngineRegistry::builtin())
            .expect("list")
            .into_iter()
            .map(|script| script.name)
            .collect()
    }

    #[test]
    fn importing_copies_the_file_and_numbers_a_name_that_is_taken() {
        let (_dir, library, outside) = import_setup();
        let registry = EngineRegistry::builtin();
        let source = outside.join("a.lua");
        fs::write(&source, "print('a')\n").expect("source");

        let first = library.import_file(&source, &registry).expect("first");
        let second = library.import_file(&source, &registry).expect("second");
        let third = library.import_file(&source, &registry).expect("third");

        assert_eq!(first, library.root().join("a.lua"));
        assert_eq!(second, library.root().join("a-copy.lua"));
        assert_eq!(third, library.root().join("a-copy-2.lua"));
        for path in [first, second, third] {
            assert_eq!(fs::read(path).expect("read"), b"print('a')\n");
        }
        assert!(source.is_file(), "the source stays");
    }

    #[test]
    fn importing_creates_a_missing_library_folder_and_accepts_upper_case_extensions() {
        let (_dir, library, outside) = import_setup();
        let registry = EngineRegistry::builtin();
        assert!(!library.root().exists());
        let source = outside.join("B.LUA");
        fs::write(&source, "").expect("source");

        let path = library.import_file(&source, &registry).expect("import");

        assert_eq!(path, library.root().join("B.LUA"));
        assert_eq!(listing(&library), ["B.LUA"]);
    }

    #[test]
    fn importing_refuses_what_is_not_a_script_file_and_adds_nothing() {
        let (_dir, library, outside) = import_setup();
        let registry = EngineRegistry::builtin();
        for name in ["notes.txt", "noextension"] {
            fs::write(outside.join(name), "x").expect("file");
        }
        fs::create_dir(outside.join("folder.lua")).expect("folder");

        let accepted = "accepted: .js, .lua, .luau, .mjs)";
        assert_eq!(registry.extensions(), ["js", "lua", "luau", "mjs"]);
        for (name, expected) in [
            ("notes.txt", accepted),
            ("noextension", accepted),
            ("folder.lua", "is not a file"),
            ("missing.lua", "is not a file"),
        ] {
            let err = library
                .import_file(&outside.join(name), &registry)
                .expect_err(name)
                .to_string();
            assert!(err.contains(expected), "{name}: {err}");
            assert!(err.contains(name), "{name}: {err}");
        }
        assert!(!library.root().exists(), "a refusal creates nothing");
    }

    #[test]
    fn importing_refuses_a_file_over_the_script_size_cap() {
        let (_dir, library, outside) = import_setup();
        let registry = EngineRegistry::builtin();
        let at_cap = outside.join("cap.lua");
        let over = outside.join("over.lua");
        fs::write(&at_cap, vec![b'-'; MAX_SCRIPT_BYTES as usize]).expect("cap");
        fs::write(&over, vec![b'-'; MAX_SCRIPT_BYTES as usize + 1]).expect("over");

        assert!(library.import_file(&at_cap, &registry).is_ok());
        let err = library.import_file(&over, &registry).expect_err("too big");

        assert!(matches!(err, ImportError::TooLarge(_)), "{err}");
        assert_eq!(listing(&library), ["cap.lua"], "the big file left nothing");
    }

    #[test]
    fn importing_a_file_that_is_already_in_the_library_is_refused() {
        let (_dir, library, _outside) = import_setup();
        let registry = EngineRegistry::builtin();
        library.ensure().expect("ensure");
        let inside = library.root().join("a.lua");
        fs::write(&inside, "").expect("script");

        let err = library.import_file(&inside, &registry).expect_err("inside");

        assert!(matches!(err, ImportError::AlreadyInLibrary(_)), "{err}");
        assert_eq!(listing(&library), ["a.lua"]);
    }

    #[test]
    fn importing_a_file_from_a_subfolder_of_the_library_copies_it_to_the_top() {
        let (_dir, library, _outside) = import_setup();
        let registry = EngineRegistry::builtin();
        fs::create_dir_all(library.root().join("net")).expect("subfolder");
        let nested = library.root().join("net/a.lua");
        fs::write(&nested, "").expect("script");

        let path = library.import_file(&nested, &registry).expect("import");

        assert_eq!(path, library.root().join("a.lua"));
    }
}
