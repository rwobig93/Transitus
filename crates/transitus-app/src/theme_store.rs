//! Writing and deleting user theme files.
//!
//! A theme the editor creates lives in `<config dir>/themes/<id>.toml`. The id is made once from
//! the first name ([`ThemeStore::new_id`]) and never changes, so a stored selection of the theme
//! stays valid when the theme is renamed. A hand-made file whose name differs from its id is
//! rewritten in place. The store only touches files directly inside the themes directory.

use std::fs;
use std::path::{Path, PathBuf};

use transitus_core::storage::{AtomicWriteError, AtomicWriter};

use crate::theme::{ThemeCatalog, ThemeError, ThemeSpec};

/// The longest theme id the loader accepts.
const MAX_ID_LEN: usize = 64;

/// Why a theme could not be saved or deleted. Deliberately has no `Display`: the wording shown to
/// the user lives in `strings::theme_store_error`.
#[derive(Debug)]
pub enum ThemeStoreError {
    /// The spec fails the rules the loader applies.
    Invalid(ThemeError),
    /// The id belongs to another theme, or its file name is taken.
    IdInUse(String),
    /// The path is not a theme file inside the themes directory.
    OutsideThemesDir(PathBuf),
    /// The file no longer holds what the editor opened.
    ChangedOnDisk,
    Write(AtomicWriteError),
    Io(std::io::Error),
}

/// What a theme file held when an editor opened it, to notice a change made by hand meanwhile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThemeFileStamp(Vec<u8>);

impl ThemeFileStamp {
    /// The current contents of `path`; `None` when it cannot be read.
    pub fn read(path: &Path) -> Option<Self> {
        fs::read(path).ok().map(Self)
    }

    /// Whether `path` is readable and holds something else now. A missing file is not changed.
    fn differs_from(&self, path: &Path) -> bool {
        fs::read(path).is_ok_and(|now| now != self.0)
    }
}

/// The user themes directory and the writes into it.
#[derive(Clone, Debug)]
pub struct ThemeStore {
    dir: PathBuf,
}

impl ThemeStore {
    pub fn new(config_dir: &Path) -> Self {
        Self {
            dir: ThemeCatalog::user_dir(config_dir),
        }
    }

    /// Writes `spec` and returns the file. A new theme goes to `<id>.toml`; `existing` (the file
    /// of the theme being edited) is rewritten where it is. The id may not belong to another
    /// theme of `catalog`, built-in or custom. When `existing` is rewritten and `opened` is the
    /// file as the editor read it, a file that has changed since is left alone.
    pub fn save(
        &self,
        spec: &ThemeSpec,
        existing: Option<&Path>,
        opened: Option<&ThemeFileStamp>,
        catalog: &ThemeCatalog,
    ) -> Result<PathBuf, ThemeStoreError> {
        spec.validate().map_err(ThemeStoreError::Invalid)?;
        if let Some(path) = existing {
            self.check_inside(path)?;
        }
        let taken = catalog
            .get(&spec.id)
            .is_some_and(|theme| existing.is_none() || theme.path.as_deref() != existing);
        if taken {
            return Err(ThemeStoreError::IdInUse(spec.id.clone()));
        }
        let target = match existing {
            Some(path) => path.to_path_buf(),
            None => {
                let target = self.dir.join(format!("{}.toml", spec.id));
                if target.exists() {
                    return Err(ThemeStoreError::IdInUse(spec.id.clone()));
                }
                target
            }
        };
        if existing.is_some() && opened.is_some_and(|stamp| stamp.differs_from(&target)) {
            return Err(ThemeStoreError::ChangedOnDisk);
        }
        fs::create_dir_all(&self.dir).map_err(ThemeStoreError::Io)?;
        AtomicWriter::write(&target, spec.to_toml().as_bytes()).map_err(ThemeStoreError::Write)?;
        Ok(target)
    }

    /// Removes a theme file. Refuses any path that is not a theme file in the themes directory.
    pub fn delete(&self, path: &Path) -> Result<(), ThemeStoreError> {
        self.check_inside(path)?;
        fs::remove_file(path).map_err(ThemeStoreError::Io)
    }

    /// A theme id for a new theme called `name`: its lowercase ascii letters and digits with any
    /// other run of characters as one `-`, made unique among `catalog`'s ids with `-2`, `-3`...
    pub fn new_id(name: &str, catalog: &ThemeCatalog) -> String {
        let mut slug = String::new();
        for c in name.chars() {
            if c.is_ascii_alphanumeric() {
                slug.push(c.to_ascii_lowercase());
            } else if !slug.ends_with('-') {
                slug.push('-');
            }
        }
        let slug = slug.trim_matches('-');
        let base = if slug.is_empty() { "theme" } else { slug };
        let fits = |suffix: &str| {
            let room = MAX_ID_LEN - suffix.len();
            format!(
                "{}{suffix}",
                base[..base.len().min(room)].trim_end_matches('-')
            )
        };
        let mut id = fits("");
        let mut n = 2;
        while catalog.get(&id).is_some() {
            id = fits(&format!("-{n}"));
            n += 1;
        }
        id
    }

    fn check_inside(&self, path: &Path) -> Result<(), ThemeStoreError> {
        let is_theme_file = path.parent() == Some(self.dir.as_path())
            && path.file_name().is_some()
            && path.extension().is_some_and(|ext| ext == "toml");
        if is_theme_file {
            Ok(())
        } else {
            Err(ThemeStoreError::OutsideThemesDir(path.to_path_buf()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{PaletteSpec, TerminalSpec};

    fn spec(id: &str, name: &str) -> ThemeSpec {
        ThemeSpec {
            id: id.to_owned(),
            name: name.to_owned(),
            palette: PaletteSpec {
                background: "#102030".to_owned(),
                text: "#f0e0d0".to_owned(),
                primary: "#ff8800".to_owned(),
                success: "#00cc66".to_owned(),
                warning: "#ffcc00".to_owned(),
                danger: "#ee2244".to_owned(),
                inactive: None,
                running: None,
            },
            terminal: None,
        }
    }

    fn setup() -> (tempfile::TempDir, ThemeStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ThemeStore::new(dir.path());
        (dir, store)
    }

    #[test]
    fn save_writes_a_file_the_catalog_loads() {
        let (dir, store) = setup();
        let catalog = ThemeCatalog::load(dir.path());

        let path = store
            .save(&spec("sunset", "Sunset"), None, None, &catalog)
            .expect("save");

        assert_eq!(path, dir.path().join("themes").join("sunset.toml"));
        let loaded = ThemeCatalog::load(dir.path());
        assert!(loaded.errors.is_empty(), "{:?}", loaded.errors);
        let theme = loaded.get("sunset").expect("loaded");
        assert_eq!(theme.name, "Sunset");
        assert_eq!(theme.path.as_deref(), Some(path.as_path()));
        assert_eq!(theme.spec(), spec("sunset", "Sunset"));
        assert_eq!(loaded.custom().count(), 1);
    }

    #[test]
    fn editing_keeps_the_id_and_the_file() {
        let (dir, store) = setup();
        let themes = dir.path().join("themes");
        fs::create_dir_all(&themes).expect("mkdir");
        let hand_made = themes.join("my-colors.toml");
        fs::write(&hand_made, spec("sunset", "Sunset").to_toml()).expect("write");
        let catalog = ThemeCatalog::load(dir.path());
        let mut edited = catalog.get("sunset").expect("loaded").spec();
        edited.name = "Sunrise".to_owned();
        edited.terminal = Some(TerminalSpec {
            ansi: vec!["#010203".to_owned(); 16],
        });

        let path = store
            .save(&edited, Some(hand_made.as_path()), None, &catalog)
            .expect("an own id is allowed");

        assert_eq!(path, hand_made);
        assert!(!themes.join("sunset.toml").exists(), "no second file");
        let loaded = ThemeCatalog::load(dir.path());
        assert!(loaded.errors.is_empty(), "{:?}", loaded.errors);
        assert_eq!(loaded.custom().count(), 1);
        assert_eq!(loaded.get("sunset").expect("kept").spec(), edited);
    }

    #[test]
    fn a_duplicate_id_of_another_theme_is_refused() {
        let (dir, store) = setup();
        let catalog = ThemeCatalog::load(dir.path());
        let first = store
            .save(&spec("sunset", "Sunset"), None, None, &catalog)
            .expect("save");
        let other = store
            .save(&spec("dusk", "Dusk"), None, None, &catalog)
            .expect("save");
        let catalog = ThemeCatalog::load(dir.path());
        let before = fs::read_to_string(&first).expect("read");

        for (spec, existing) in [
            (spec("sunset", "Copy"), None),
            (spec("dark", "Copy"), None),
            (spec("sunset", "Dusk"), Some(other.as_path())),
            (spec("dark", "Dusk"), Some(other.as_path())),
        ] {
            assert!(
                matches!(
                    store.save(&spec, existing, None, &catalog),
                    Err(ThemeStoreError::IdInUse(_))
                ),
                "{} over {existing:?}",
                spec.id
            );
        }
        assert_eq!(fs::read_to_string(&first).expect("read"), before);
    }

    #[test]
    fn an_unloaded_file_with_the_name_of_a_new_theme_is_not_overwritten() {
        let (dir, store) = setup();
        let themes = dir.path().join("themes");
        fs::create_dir_all(&themes).expect("mkdir");
        fs::write(themes.join("sunset.toml"), "not a theme").expect("write");
        let catalog = ThemeCatalog::load(dir.path());

        let result = store.save(&spec("sunset", "Sunset"), None, None, &catalog);

        assert!(matches!(result, Err(ThemeStoreError::IdInUse(_))));
        assert_eq!(
            fs::read_to_string(themes.join("sunset.toml")).expect("read"),
            "not a theme"
        );
    }

    #[test]
    fn an_invalid_spec_writes_nothing() {
        let (dir, store) = setup();
        let catalog = ThemeCatalog::load(dir.path());
        let mut bad = spec("sunset", "Sunset");
        bad.palette.text = "white".to_owned();

        let result = store.save(&bad, None, None, &catalog);

        assert!(matches!(
            result,
            Err(ThemeStoreError::Invalid(ThemeError::InvalidColor { .. }))
        ));
        assert!(!dir.path().join("themes").exists());
    }

    #[test]
    fn new_id_slugs_and_makes_unique_against_builtins_and_customs() {
        let (dir, store) = setup();
        let mut catalog = ThemeCatalog::load(dir.path());
        assert_eq!(ThemeStore::new_id("Sunset Glow!", &catalog), "sunset-glow");
        assert_eq!(
            ThemeStore::new_id("  --My  Theme_2-- ", &catalog),
            "my-theme-2"
        );
        assert_eq!(ThemeStore::new_id("", &catalog), "theme");
        assert_eq!(ThemeStore::new_id("!!!", &catalog), "theme");
        assert_eq!(ThemeStore::new_id("Dark", &catalog), "dark-2");
        assert_eq!(ThemeStore::new_id("Caf\u{e9} 1", &catalog), "caf-1");

        store
            .save(&spec("dark-2", "Dark two"), None, None, &catalog)
            .expect("save");
        catalog.reload(dir.path());
        assert_eq!(ThemeStore::new_id("Dark", &catalog), "dark-3");

        let long = ThemeStore::new_id(&"a".repeat(100), &catalog);
        assert_eq!(long.len(), MAX_ID_LEN);
        store
            .save(&spec(&long, "Long"), None, None, &catalog)
            .expect("save");
        catalog.reload(dir.path());
        let next = ThemeStore::new_id(&"a".repeat(100), &catalog);
        assert_eq!(next.len(), MAX_ID_LEN);
        assert!(next.ends_with("-2") && next != long, "{next}");
        assert!(spec(&next, "Long").validate().is_ok());
    }

    #[test]
    fn delete_refuses_a_path_outside_the_themes_directory() {
        let (dir, store) = setup();
        let catalog = ThemeCatalog::load(dir.path());
        let theme = store
            .save(&spec("sunset", "Sunset"), None, None, &catalog)
            .expect("save");
        let outside = dir.path().join("settings.toml");
        fs::write(&outside, "keep").expect("write");
        let nested = dir.path().join("themes").join("sub").join("x.toml");
        let escaping = dir.path().join("themes").join("..").join("settings.toml");
        let not_a_theme = dir.path().join("themes").join("notes.txt");

        for path in [&outside, &nested, &escaping, &not_a_theme] {
            assert!(
                matches!(
                    store.delete(path),
                    Err(ThemeStoreError::OutsideThemesDir(_))
                ),
                "{path:?}"
            );
        }
        assert!(outside.exists());

        store.delete(&theme).expect("delete");
        assert!(!theme.exists());
        assert!(ThemeCatalog::load(dir.path()).get("sunset").is_none());
    }

    #[test]
    fn saving_over_a_path_outside_the_themes_directory_is_refused() {
        let (dir, store) = setup();
        let catalog = ThemeCatalog::load(dir.path());
        let outside = dir.path().join("settings.toml");
        fs::write(&outside, "keep").expect("write");

        let result = store.save(&spec("sunset", "Sunset"), Some(&outside), None, &catalog);

        assert!(matches!(result, Err(ThemeStoreError::OutsideThemesDir(_))));
        assert_eq!(fs::read_to_string(&outside).expect("read"), "keep");
    }

    fn stored_with_stamp(
        store: &ThemeStore,
        dir: &Path,
    ) -> (PathBuf, ThemeFileStamp, ThemeCatalog) {
        let path = store
            .save(
                &spec("sunset", "Sunset"),
                None,
                None,
                &ThemeCatalog::load(dir),
            )
            .expect("save");
        let stamp = ThemeFileStamp::read(&path).expect("stamp");
        (path, stamp, ThemeCatalog::load(dir))
    }

    #[test]
    fn a_file_edited_by_hand_since_it_was_opened_is_not_overwritten() {
        let (dir, store) = setup();
        let (path, stamp, catalog) = stored_with_stamp(&store, dir.path());
        let by_hand = fs::read_to_string(&path).expect("read") + "# my note\n";
        fs::write(&path, &by_hand).expect("edit");

        let result = store.save(
            &spec("sunset", "Sunrise"),
            Some(&path),
            Some(&stamp),
            &catalog,
        );

        assert!(matches!(result, Err(ThemeStoreError::ChangedOnDisk)));
        assert_eq!(fs::read_to_string(&path).expect("read"), by_hand);
    }

    #[test]
    fn an_unchanged_file_saves_with_its_stamp() {
        let (dir, store) = setup();
        let (path, stamp, catalog) = stored_with_stamp(&store, dir.path());

        store
            .save(
                &spec("sunset", "Sunrise"),
                Some(&path),
                Some(&stamp),
                &catalog,
            )
            .expect("an unchanged file saves");

        let loaded = ThemeCatalog::load(dir.path());
        assert_eq!(loaded.get("sunset").expect("kept").name, "Sunrise");
    }

    #[test]
    fn a_deleted_file_is_recreated_even_with_a_stamp() {
        let (dir, store) = setup();
        let (path, stamp, catalog) = stored_with_stamp(&store, dir.path());
        fs::remove_file(&path).expect("remove");

        store
            .save(
                &spec("sunset", "Sunset"),
                Some(&path),
                Some(&stamp),
                &catalog,
            )
            .expect("a missing file is not a conflict");

        assert!(path.exists());
    }

    #[test]
    fn without_a_stamp_nothing_is_checked() {
        let (dir, store) = setup();
        let (path, _, catalog) = stored_with_stamp(&store, dir.path());
        fs::write(&path, "changed").expect("edit");

        assert!(ThemeFileStamp::read(&dir.path().join("themes").join("none.toml")).is_none());
        store
            .save(&spec("sunset", "Sunset"), Some(&path), None, &catalog)
            .expect("no stamp, no check");
    }
}
