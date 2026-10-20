//! Module loading for `.mjs` scripts, confined to one folder tree: a specifier must be a
//! relative path (`./` or `../`) to an `.mjs` file whose real path (after `..` and symbolic
//! links) lies inside the root. Anything else - absolute paths, URLs, bare names, other
//! extensions - fails with an exception that names the specifier.
//!
//! Modules are named by their path below the root with `/` separators, so errors and stack
//! frames never show where the library lives.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rquickjs::loader::{ImportAttributes, Loader, Resolver};
use rquickjs::{Ctx, Error, Module, Result, Runtime, module::Declared};

use crate::host::Script;

/// The most modules one run loads, the entry script excluded.
pub const MAX_MODULES: usize = 64;

const EXTENSION: &str = "mjs";

/// The folder tree a run may load modules from.
#[derive(Clone, Debug)]
pub struct ModuleFiles {
    root: PathBuf,
}

impl ModuleFiles {
    pub fn new(root: &Path) -> io::Result<Self> {
        Ok(Self {
            root: fs::canonicalize(root)?,
        })
    }

    /// Makes `runtime` load imports from this tree.
    pub fn install(&self, runtime: &Runtime) {
        runtime.set_loader(
            FileResolver(self.clone()),
            FileLoader {
                files: self.clone(),
                loaded: 0,
            },
        );
    }

    /// The module name of the entry script at `path`, if it lies inside the root.
    pub fn entry_name(&self, path: &Path) -> Option<String> {
        self.name_of(&fs::canonicalize(path).ok()?)
    }

    fn name_of(&self, real: &Path) -> Option<String> {
        let parts = real
            .strip_prefix(&self.root)
            .ok()?
            .components()
            .map(|part| part.as_os_str().to_str())
            .collect::<Option<Vec<_>>>()?;
        Some(parts.join("/"))
    }

    /// The real file at the root-relative `parts`, if it is an `.mjs` file inside the root.
    /// The path is built part by part: a verbatim Windows path takes no `/`, `.` or `..`.
    fn real_file(&self, parts: &[&str]) -> std::result::Result<PathBuf, &'static str> {
        let is_module = parts
            .last()
            .and_then(|name| Path::new(name).extension())
            .is_some_and(|ext| ext.eq_ignore_ascii_case(EXTENSION));
        if !is_module {
            return Err("only .mjs files can be imported");
        }
        let joined = parts
            .iter()
            .fold(self.root.clone(), |path, part| path.join(part));
        let real =
            fs::canonicalize(joined).map_err(|_| "the file does not exist or cannot be read")?;
        if !real.starts_with(&self.root) {
            return Err("the file is outside the scripts folder");
        }
        if !real.is_file() {
            return Err("it is not a file");
        }
        Ok(real)
    }

    fn resolve(&self, base: &str, specifier: &str) -> std::result::Result<String, &'static str> {
        let relative = specifier.starts_with("./") || specifier.starts_with("../");
        if !relative || specifier.contains(['\\', ':', '\0']) {
            return Err("only relative paths to .mjs files can be imported");
        }
        let folder = base.rsplit_once('/').map_or("", |(folder, _)| folder);
        let mut parts: Vec<&str> = Vec::new();
        for part in folder.split('/').chain(specifier.split('/')) {
            match part {
                "" | "." => {}
                ".." => {
                    parts
                        .pop()
                        .ok_or("the file is outside the scripts folder")?;
                }
                name => parts.push(name),
            }
        }
        let real = self.real_file(&parts)?;
        self.name_of(&real)
            .ok_or("the file is outside the scripts folder")
    }
}

struct FileResolver(ModuleFiles);

impl Resolver for FileResolver {
    fn resolve<'js>(
        &mut self,
        _ctx: &Ctx<'js>,
        base: &str,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> Result<String> {
        self.0
            .resolve(base, name)
            .map_err(|reason| Error::new_resolving_message(base, name, reason))
    }
}

struct FileLoader {
    files: ModuleFiles,
    loaded: usize,
}

impl Loader for FileLoader {
    fn load<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> Result<Module<'js, Declared>> {
        let failed = |reason: &str| Error::new_loading_message(name, reason);
        self.loaded += 1;
        if self.loaded > MAX_MODULES {
            return Err(failed(&format!(
                "a run can load at most {MAX_MODULES} modules"
            )));
        }
        let parts: Vec<&str> = name.split('/').collect();
        let path = self.files.real_file(&parts).map_err(failed)?;
        let script = Script::load(&path).map_err(|err| failed(&err.message))?;
        Module::declare(ctx.clone(), name, script.source())
    }
}
