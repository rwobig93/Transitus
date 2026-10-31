//! The folder structure of the script lists: each script sits in the folder its name says
//! (`network/backup.lua`), built-in ones below one Built-in folder, and the user can fold
//! folders away.

use std::collections::{BTreeMap, BTreeSet};

use transitus_script::host::{BuiltinLibrary, LibraryScript};

use super::library::displayed;
use crate::automation::caps::ScriptCaps;

/// Where a folder is: the list it belongs to and its path from the top, `/` separated.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct FolderPath {
    builtin: bool,
    dir: String,
}

impl FolderPath {
    /// The Built-in folder, the top of the built-in scripts.
    pub fn builtin_root() -> Self {
        Self {
            builtin: true,
            dir: String::new(),
        }
    }

    /// The folder `dir` of the library, or of the built-in scripts.
    #[cfg(test)]
    pub fn at(builtin: bool, dir: &str) -> Self {
        Self {
            builtin,
            dir: dir.to_owned(),
        }
    }

    fn child(&self, name: &str) -> Self {
        let dir = if self.dir.is_empty() {
            name.to_owned()
        } else {
            format!("{}/{name}", self.dir)
        };
        Self {
            builtin: self.builtin,
            dir,
        }
    }

    /// The folders that hold script `name`, outermost first; the Built-in folder leads for a
    /// built-in script.
    fn holding(name: &str) -> Vec<Self> {
        let builtin = name.starts_with(BuiltinLibrary::PREFIX);
        let top = Self {
            builtin,
            dir: String::new(),
        };
        let mut folders = Vec::new();
        if builtin {
            folders.push(top.clone());
        }
        let mut path = top;
        let mut segments = displayed(name).split('/').peekable();
        while let Some(segment) = segments.next() {
            if segments.peek().is_none() {
                break;
            }
            path = path.child(segment);
            folders.push(path.clone());
        }
        folders
    }
}

/// One folder of a [`ScriptTree`]: its subfolders by name and the scripts directly in it, as
/// positions in the list the tree was built from.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Folder {
    pub name: String,
    pub path: FolderPath,
    pub folders: BTreeMap<String, Folder>,
    pub scripts: Vec<usize>,
}

impl Folder {
    /// How many scripts this folder holds, subfolders included.
    pub fn count(&self) -> usize {
        self.scripts.len() + self.folders.values().map(Self::count).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.scripts.is_empty() && self.folders.is_empty()
    }
}

/// The scripts of one list laid out by folder. Folders come before scripts and are sorted by
/// name; a script keeps the order of the list.
pub struct ScriptTree;

impl ScriptTree {
    /// The tree of the scripts of `list` that `keep` lets through. The top folder has no name.
    pub fn of(
        list: &[(LibraryScript, ScriptCaps)],
        keep: impl Fn(&LibraryScript) -> bool,
    ) -> Folder {
        let mut top = Folder::default();
        for (at, (script, _)) in list.iter().enumerate() {
            if !keep(script) {
                continue;
            }
            let mut folder = &mut top;
            let mut path = FolderPath {
                builtin: script.name.starts_with(BuiltinLibrary::PREFIX),
                dir: String::new(),
            };
            let mut segments = displayed(&script.name).split('/').peekable();
            while let Some(segment) = segments.next() {
                if segments.peek().is_none() {
                    break;
                }
                path = path.child(segment);
                folder = folder
                    .folders
                    .entry(segment.to_owned())
                    .or_insert_with(|| Folder {
                        name: segment.to_owned(),
                        path: path.clone(),
                        ..Folder::default()
                    });
            }
            folder.scripts.push(at);
        }
        top
    }
}

/// Which folders the user folded away. The Built-in folder starts folded; the rest start open.
#[derive(Debug)]
pub struct Folds {
    folded: BTreeSet<FolderPath>,
}

impl Default for Folds {
    fn default() -> Self {
        Self {
            folded: BTreeSet::from([FolderPath::builtin_root()]),
        }
    }
}

impl Folds {
    /// Whether `path` shows its contents; while a filter is typed every folder with a match is
    /// open.
    pub fn is_open(&self, path: &FolderPath, filtering: bool) -> bool {
        filtering || !self.folded.contains(path)
    }

    pub fn toggle(&mut self, path: FolderPath) {
        if !self.folded.remove(&path) {
            self.folded.insert(path);
        }
    }

    /// Opens every folder that holds script `name`.
    pub fn reveal(&mut self, name: &str) {
        for folder in FolderPath::holding(name) {
            self.folded.remove(&folder);
        }
    }

    /// Forgets folders that no script of `lists` is in any more. The Built-in folder is kept
    /// because its list may simply not be set yet.
    pub fn retain_existing<'a>(
        &mut self,
        lists: impl IntoIterator<Item = &'a [(LibraryScript, ScriptCaps)]>,
    ) {
        let existing: BTreeSet<FolderPath> = lists
            .into_iter()
            .flatten()
            .flat_map(|(script, _)| FolderPath::holding(&script.name))
            .collect();
        self.folded
            .retain(|path| *path == FolderPath::builtin_root() || existing.contains(path));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use transitus_script::api::EngineId;

    use super::*;

    fn listed(names: &[&str]) -> Vec<(LibraryScript, ScriptCaps)> {
        names
            .iter()
            .map(|name| {
                (
                    LibraryScript {
                        name: (*name).to_owned(),
                        path: PathBuf::from(name),
                        engine: EngineId::Lua,
                    },
                    ScriptCaps::pending(),
                )
            })
            .collect()
    }

    #[test]
    fn scripts_nest_by_the_folders_in_their_names() {
        let list = listed(&["a.lua", "net/b.lua", "net/deep/c.lua", "net/d.lua"]);

        let tree = ScriptTree::of(&list, |_| true);

        assert_eq!(tree.scripts, [0], "a root script has no folder");
        let net = &tree.folders["net"];
        assert_eq!(net.path, FolderPath::at(false, "net"));
        assert_eq!(net.scripts, [1, 3]);
        let deep = &net.folders["deep"];
        assert_eq!(deep.path, FolderPath::at(false, "net/deep"));
        assert_eq!(deep.scripts, [2]);
        assert_eq!(tree.count(), 4);
        assert_eq!(net.count(), 3);
    }

    #[test]
    fn built_in_names_nest_without_their_prefix() {
        let list = listed(&["builtin:linux/01-x.py", "builtin:top.py"]);

        let tree = ScriptTree::of(&list, |_| true);

        assert_eq!(tree.scripts, [1]);
        let linux = &tree.folders["linux"];
        assert_eq!(linux.path, FolderPath::at(true, "linux"));
        assert_eq!(linux.scripts, [0]);
    }

    #[test]
    fn folders_are_sorted_by_name_and_the_same_file_name_stays_apart() {
        let list = listed(&["z/x.lua", "a/x.lua", "m.lua", "a/b/x.lua"]);

        let tree = ScriptTree::of(&list, |_| true);

        assert_eq!(tree.folders.keys().collect::<Vec<_>>(), ["a", "z"]);
        assert_eq!(tree.folders["a"].scripts, [1]);
        assert_eq!(tree.folders["z"].scripts, [0]);
        assert_eq!(tree.folders["a"].folders["b"].scripts, [3]);
    }

    #[test]
    fn the_tree_holds_only_what_the_filter_keeps_and_drops_folders_left_empty() {
        let list = listed(&["a.lua", "net/b.lua", "other/c.lua"]);

        let tree = ScriptTree::of(&list, |script| script.name.starts_with("net/"));

        assert!(tree.scripts.is_empty());
        assert_eq!(tree.folders.keys().collect::<Vec<_>>(), ["net"]);
        assert!(ScriptTree::of(&list, |_| false).is_empty());
    }

    #[test]
    fn only_the_built_in_folder_starts_folded() {
        let folds = Folds::default();

        assert!(!folds.is_open(&FolderPath::builtin_root(), false));
        assert!(folds.is_open(&FolderPath::at(true, "linux"), false));
        assert!(folds.is_open(&FolderPath::at(false, "net"), false));
        assert!(
            folds.is_open(&FolderPath::builtin_root(), true),
            "a filter opens it"
        );
    }

    #[test]
    fn toggling_folds_and_opens_a_folder() {
        let mut folds = Folds::default();

        folds.toggle(FolderPath::at(false, "net"));
        assert!(!folds.is_open(&FolderPath::at(false, "net"), false));
        assert!(folds.is_open(&FolderPath::at(false, "net"), true));
        folds.toggle(FolderPath::at(false, "net"));
        assert!(folds.is_open(&FolderPath::at(false, "net"), false));
    }

    #[test]
    fn revealing_a_script_opens_every_folder_around_it() {
        let mut folds = Folds::default();
        folds.toggle(FolderPath::at(false, "net"));
        folds.toggle(FolderPath::at(false, "net/deep"));
        folds.toggle(FolderPath::at(true, "linux"));

        folds.reveal("net/deep/c.lua");
        folds.reveal("builtin:linux/01-x.py");

        for folded in [
            FolderPath::at(false, "net"),
            FolderPath::at(false, "net/deep"),
            FolderPath::at(true, "linux"),
            FolderPath::builtin_root(),
        ] {
            assert!(folds.is_open(&folded, false), "{folded:?}");
        }
    }

    #[test]
    fn folders_that_no_longer_exist_are_forgotten_but_the_built_in_folder_is_kept() {
        let mut folds = Folds::default();
        folds.toggle(FolderPath::at(false, "net"));
        folds.toggle(FolderPath::at(false, "gone"));
        let list = listed(&["net/b.lua"]);

        folds.retain_existing([list.as_slice(), &[]]);

        assert!(!folds.is_open(&FolderPath::at(false, "net"), false));
        assert!(
            folds.is_open(&FolderPath::at(false, "gone"), false),
            "forgotten means open again"
        );
        assert!(!folds.is_open(&FolderPath::builtin_root(), false));
    }
}
