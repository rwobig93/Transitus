use std::io::Read;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::error::{ImportError, Result};

use super::lexer::{Directive, Lexer};
use super::pattern::{Budget, HostPatterns, Pattern};

/// Largest `ssh_config` file read, in bytes.
pub(super) const MAX_FILE_LEN: usize = 1024 * 1024;
/// Most directives across a file and everything it includes.
pub(super) const MAX_DIRECTIVES: usize = 50_000;
const MAX_INCLUDE_DEPTH: usize = 8;
const MAX_FILES: usize = 64;
const MAX_GLOB_ENTRIES: usize = 4096;
const MAX_GLOB_WORK: u64 = 2_000_000;

const INCLUDE: &str = "Include";
const INCLUDE_PATTERN: &str = "Include (pattern not supported)";
const INCLUDE_OUTSIDE: &str = "Include (outside the SSH folder)";
const INCLUDE_LOOP: &str = "Include (loop)";
const INCLUDE_DEEP: &str = "Include (nested too deeply)";
const INCLUDE_LARGE: &str = "Include (folder too large)";

/// Whether `text` names an absolute path on Windows or Unix, whichever system this runs on, so
/// an import gives the same result everywhere.
pub(super) fn is_absolute_text(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.starts_with(['/', '\\'])
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\'))
}

/// Which hosts the directives of a block apply to.
#[derive(Debug)]
pub(super) enum Context {
    /// Before any `Host` line: every host.
    All,
    Hosts(HostPatterns),
    /// A `Match` block, which is never evaluated: its directives apply to no host.
    Never,
}

impl Context {
    pub(super) fn applies(&self, host: &str, budget: &mut Budget) -> Result<bool> {
        match self {
            Self::All => Ok(true),
            Self::Hosts(patterns) => patterns.matches(host, budget),
            Self::Never => Ok(false),
        }
    }
}

/// Consecutive directives that share a context, in file order.
#[derive(Debug)]
pub(super) struct Block {
    pub(super) context: Rc<Context>,
    pub(super) directives: Vec<Directive>,
}

/// A configuration read to the end, with every included file spliced in where its `Include`
/// stood: the blocks in the order `ssh` would see them, and the parts it could not read.
#[derive(Debug, Default)]
pub(super) struct Config {
    pub(super) blocks: Vec<Block>,
    /// Report fields for things that belong to the file rather than to a host.
    pub(super) notes: Vec<String>,
}

/// Reads a configuration into [`Config`]. `Include` is followed only when reading a file, and
/// only to files inside the folder of the main one (`~/.ssh` for a user's config).
pub(super) struct Reader<'a> {
    home: Option<&'a Path>,
    root: Option<PathBuf>,
    directives_left: usize,
    files: usize,
    stack: Vec<PathBuf>,
    config: Config,
}

impl<'a> Reader<'a> {
    fn new(home: Option<&'a Path>, root: Option<PathBuf>) -> Self {
        Self {
            home,
            root,
            directives_left: MAX_DIRECTIVES,
            files: 1,
            stack: Vec::new(),
            config: Config::default(),
        }
    }

    /// Reads one buffer. An `Include` in it is reported and not followed.
    pub(super) fn text(home: Option<&'a Path>, bytes: &[u8]) -> Result<Config> {
        let mut reader = Self::new(home, None);
        reader.read(bytes, 0, Rc::new(Context::All))?;
        Ok(reader.config)
    }

    /// Reads a file and the files it includes.
    pub(super) fn file(home: Option<&'a Path>, path: &Path) -> Result<Config> {
        let bytes = Self::load(path)?;
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let mut reader = Self::new(home, Some(std::fs::canonicalize(dir)?));
        reader.stack.push(std::fs::canonicalize(path)?);
        reader.read(&bytes, 0, Rc::new(Context::All))?;
        Ok(reader.config)
    }

    fn load(path: &Path) -> Result<Vec<u8>> {
        if !std::fs::metadata(path)?.is_file() {
            return Err(ImportError::Invalid("not a regular file".to_owned()));
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(MAX_FILE_LEN as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE_LEN {
            return Err(ImportError::TooLarge {
                limit: MAX_FILE_LEN,
            });
        }
        Ok(bytes)
    }

    fn note(&mut self, field: &str) {
        self.config.notes.push(field.to_owned());
    }

    fn open(&mut self, context: &Rc<Context>) -> usize {
        self.config.blocks.push(Block {
            context: Rc::clone(context),
            directives: Vec::new(),
        });
        self.config.blocks.len() - 1
    }

    /// Reads `bytes` starting in `outer`'s context. A `Host` or `Match` line in the text ends
    /// at the end of the text, so the including file goes on in the context it was in.
    fn read(&mut self, bytes: &[u8], depth: usize, outer: Rc<Context>) -> Result<()> {
        let directives = Lexer::directives(bytes, &mut self.directives_left)?;
        let mut context = outer;
        let mut current = self.open(&context);
        for directive in directives {
            match directive.keyword.as_str() {
                "host" => {
                    context = Rc::new(Context::Hosts(HostPatterns::parse(&directive.args)));
                    current = self.open(&context);
                }
                "match" => {
                    self.note("Match");
                    context = Rc::new(Context::Never);
                    current = self.open(&context);
                }
                "include" => {
                    self.include(&directive, depth, &context)?;
                    current = self.open(&context);
                }
                _ => self.config.blocks[current].directives.push(directive),
            }
        }
        Ok(())
    }

    fn include(
        &mut self,
        directive: &Directive,
        depth: usize,
        context: &Rc<Context>,
    ) -> Result<()> {
        let Some(root) = self.root.clone() else {
            self.note(INCLUDE);
            return Ok(());
        };
        if directive.args.is_empty() {
            self.note(INCLUDE);
        }
        for argument in &directive.args {
            match self.expand(argument, &root)? {
                Ok(paths) => {
                    for path in paths {
                        self.include_file(&path, depth, context, &root)?;
                    }
                }
                Err(field) => self.note(field),
            }
        }
        Ok(())
    }

    /// The files an `Include` argument names: a path, or a path whose last part has `*` or `?`.
    /// Relative paths start in the folder of the main file, as `ssh` starts in `~/.ssh`. The
    /// inner `Err` is a report field for an argument that cannot be followed.
    fn expand(
        &mut self,
        argument: &str,
        root: &Path,
    ) -> Result<std::result::Result<Vec<PathBuf>, &'static str>> {
        if argument.contains(['%', '$', '[']) {
            return Ok(Err(INCLUDE_PATTERN));
        }
        let path = if let Some(rest) = argument.strip_prefix("~/") {
            match self.home {
                Some(home) => home.join(rest),
                None => return Ok(Err(INCLUDE_PATTERN)),
            }
        } else if is_absolute_text(argument) {
            PathBuf::from(argument)
        } else {
            root.join(argument)
        };
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return Ok(Ok(Vec::new()));
        };
        if !name.contains(['*', '?']) {
            return Ok(Ok(vec![path]));
        }
        let wild_folder = argument
            .rsplit_once(['/', '\\'])
            .is_some_and(|(folder, _)| folder.contains(['*', '?']));
        if wild_folder {
            return Ok(Err(INCLUDE_PATTERN));
        }
        let dir = path.parent().unwrap_or(root);
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Ok(Ok(Vec::new()));
        };
        let pattern = Pattern::exact(name);
        let mut budget = Budget::new(MAX_GLOB_WORK);
        let mut found = Vec::new();
        for (index, entry) in entries.enumerate() {
            if index >= MAX_GLOB_ENTRIES {
                self.note(INCLUDE_LARGE);
                break;
            }
            let Ok(entry) = entry else { continue };
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            let hidden = file_name.starts_with('.') && !name.starts_with('.');
            if !hidden && pattern.matches(file_name, &mut budget)? {
                found.push(file_name.to_owned());
            }
        }
        found.sort();
        Ok(Ok(found.into_iter().map(|file| dir.join(file)).collect()))
    }

    fn include_file(
        &mut self,
        path: &Path,
        depth: usize,
        context: &Rc<Context>,
        root: &Path,
    ) -> Result<()> {
        let Ok(canonical) = std::fs::canonicalize(path) else {
            return Ok(());
        };
        if !canonical.starts_with(root) {
            self.note(INCLUDE_OUTSIDE);
            return Ok(());
        }
        if !std::fs::metadata(&canonical).is_ok_and(|meta| meta.is_file()) {
            return Ok(());
        }
        if depth >= MAX_INCLUDE_DEPTH {
            self.note(INCLUDE_DEEP);
            return Ok(());
        }
        if self.stack.contains(&canonical) {
            self.note(INCLUDE_LOOP);
            return Ok(());
        }
        if self.files >= MAX_FILES {
            return Err(ImportError::Invalid(format!(
                "more than {MAX_FILES} files are included"
            )));
        }
        self.files += 1;
        let name = canonical
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let named = |error: ImportError| match error {
            ImportError::Invalid(message) => ImportError::Invalid(format!("{name}: {message}")),
            other => other,
        };
        let bytes = Self::load(&canonical).map_err(named)?;
        self.stack.push(canonical);
        self.read(&bytes, depth + 1, Rc::clone(context))
            .map_err(named)?;
        self.stack.pop();
        Ok(())
    }
}
