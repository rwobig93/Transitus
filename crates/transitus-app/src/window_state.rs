//! Window geometry remembered across runs: the size of each kind of window (and, for the main
//! window, its position and maximized state), keyed by [`WindowKey`].
//!
//! [`WindowStates`] is plain data with no iced state. [`WindowStateStore`] saves it as
//! `window-state.toml` in the config directory through [`SingletonStore`] (atomic write,
//! rotating backups) and never fails startup: a missing, corrupt or unreadable file yields no
//! remembered geometry plus a notice for the caller to report. The file holds no secrets.
//!
//! A save writes every key, so one owner per process loads and saves the file
//! (`child_window::ChildWindows`); a second owner would overwrite the first one's entries.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use iced::{Point, Size, Vector};
use serde::{Deserialize, Serialize};
use transitus_core::storage::{LoadError, SingletonStore, StoreError, Versioned};

use crate::strings;

/// File name inside the config directory.
const FILE_NAME: &str = "window-state.toml";
/// Rotating backups kept for the file; the data is cheap to recreate.
const MAX_BACKUPS: usize = 3;
/// Logical sizes above this are taken as corrupt: no monitor is that large.
const MAX_EXTENT: f32 = 32_768.0;

/// A kind of window whose geometry is remembered. Its [`WindowKey::name`] is written to the
/// file.
#[allow(
    dead_code,
    reason = "the main window and the dialogs that are not windows yet keep their names reserved"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WindowKey {
    Main,
    Settings,
    SessionProperties,
    Profiles,
    Credentials,
    ThemeEditor,
}

impl WindowKey {
    /// The key in the file; never changes once released.
    pub fn name(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Settings => "settings",
            Self::SessionProperties => "session-properties",
            Self::Profiles => "profiles",
            Self::Credentials => "credentials",
            Self::ThemeEditor => "theme-editor",
        }
    }
}

/// Where a window is and how big, in logical pixels.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(from = "StoredGeometry", into = "StoredGeometry")]
pub struct Geometry {
    /// For a maximized window, the size it restores to.
    pub size: Size,
    /// The top-left corner; `None` where the platform reports no position (Wayland).
    pub position: Option<Point>,
    pub maximized: bool,
}

impl Geometry {
    /// A window of `size` at no known position, not maximized.
    pub fn sized(size: Size) -> Self {
        Self {
            size,
            position: None,
            maximized: false,
        }
    }

    /// The window's center; `None` without a position or with no area (a minimized window).
    pub fn center(&self) -> Option<Point> {
        let has_area = self.size.width > 0.0 && self.size.height > 0.0;
        let position = self.position.filter(|_| has_area)?;
        Some(position + Vector::from(self.size / 2.0))
    }

    /// `None` when the size is not a positive finite number up to [`MAX_EXTENT`]; a position
    /// that is not finite is dropped.
    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        let usable = |value: f32| value.is_finite() && value > 0.0 && value <= MAX_EXTENT;
        if !(usable(self.size.width) && usable(self.size.height)) {
            return None;
        }
        let position = self
            .position
            .filter(|point| point.x.is_finite() && point.y.is_finite());
        Some(Self { position, ..self })
    }
}

/// How a [`Geometry`] is written: plain numbers, the position and flag only when set.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct StoredGeometry {
    width: f32,
    height: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    x: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    y: Option<f32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    maximized: bool,
}

impl From<StoredGeometry> for Geometry {
    fn from(stored: StoredGeometry) -> Self {
        Self {
            size: Size::new(stored.width, stored.height),
            position: stored.x.zip(stored.y).map(|(x, y)| Point::new(x, y)),
            maximized: stored.maximized,
        }
    }
}

impl From<Geometry> for StoredGeometry {
    fn from(geometry: Geometry) -> Self {
        Self {
            width: geometry.size.width,
            height: geometry.size.height,
            x: geometry.position.map(|point| point.x),
            y: geometry.position.map(|point| point.y),
            maximized: geometry.maximized,
        }
    }
}

/// Every remembered window geometry. Entries under names this version does not know are kept,
/// so a newer version's entries survive a run of an older one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowStates {
    pub schema_version: u32,
    windows: BTreeMap<String, Geometry>,
}

impl WindowStates {
    pub const STATES_SCHEMA_VERSION: u32 = 1;

    pub fn get(&self, key: WindowKey) -> Option<Geometry> {
        self.windows.get(key.name()).copied()
    }

    /// Remembers `geometry` for `key`; false (and nothing kept) when it is unchanged or not
    /// usable (see [`Geometry::sanitized`]).
    pub fn remember(&mut self, key: WindowKey, geometry: Geometry) -> bool {
        let Some(geometry) = geometry.sanitized() else {
            return false;
        };
        self.windows.insert(key.name().to_owned(), geometry) != Some(geometry)
    }

    /// Drops the entries a hand edit or corruption made unusable.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.windows = std::mem::take(&mut self.windows)
            .into_iter()
            .filter_map(|(name, geometry)| geometry.sanitized().map(|geometry| (name, geometry)))
            .collect();
        self
    }
}

impl Default for WindowStates {
    fn default() -> Self {
        Self {
            schema_version: Self::STATES_SCHEMA_VERSION,
            windows: BTreeMap::new(),
        }
    }
}

impl Versioned for WindowStates {
    const SCHEMA_VERSION: u32 = Self::STATES_SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// The result of reading the file at startup.
#[derive(Debug)]
pub struct LoadOutcome {
    pub states: WindowStates,
    /// Set when the saved file could not be used as it was; shown to the user and logged.
    pub notice: Option<String>,
}

/// The saved window geometry file in the config directory.
pub struct WindowStateStore {
    store: SingletonStore<WindowStates>,
}

impl WindowStateStore {
    pub fn open(config_dir: &Path) -> io::Result<Self> {
        Ok(Self {
            store: SingletonStore::open(config_dir, FILE_NAME, MAX_BACKUPS)?,
        })
    }

    /// Loads the saved geometry. A missing file is normal (first run) and gives no notice; a
    /// corrupt file with no usable backup gives empty states and a notice.
    pub fn load(&self) -> LoadOutcome {
        match self.store.load() {
            Ok(loaded) => {
                let notice = loaded.used_backup().then(|| {
                    tracing::warn!("window sizes restored from a backup");
                    strings::WINDOW_SIZES_FROM_BACKUP.to_owned()
                });
                LoadOutcome {
                    states: loaded.into_value().sanitized(),
                    notice,
                }
            }
            Err(LoadError::NotFound(_)) => LoadOutcome {
                states: WindowStates::default(),
                notice: None,
            },
            Err(err) => {
                tracing::warn!(error = %err, "window sizes could not be loaded, using defaults");
                LoadOutcome {
                    states: WindowStates::default(),
                    notice: Some(strings::window_sizes_unreadable(&err.to_string())),
                }
            }
        }
    }

    pub fn save(&self, states: &WindowStates) -> Result<(), StoreError> {
        self.store.save(states)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &tempfile::TempDir) -> WindowStateStore {
        WindowStateStore::open(dir.path()).expect("open store")
    }

    fn main_geometry() -> Geometry {
        Geometry {
            size: Size::new(1280.0, 800.0),
            position: Some(Point::new(-1900.0, 40.0)),
            maximized: true,
        }
    }

    #[test]
    fn remembered_geometry_round_trips_through_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut states = WindowStates::default();
        assert!(states.remember(WindowKey::Main, main_geometry()));
        assert!(states.remember(
            WindowKey::Settings,
            Geometry::sized(Size::new(900.0, 700.0))
        ));

        store(&dir).save(&states).expect("save");
        let outcome = store(&dir).load();

        assert_eq!(outcome.states, states);
        assert!(outcome.notice.is_none());
        assert_eq!(outcome.states.get(WindowKey::Main), Some(main_geometry()));
        let text = std::fs::read_to_string(dir.path().join(FILE_NAME)).expect("read");
        assert!(text.contains("[windows.settings]"), "{text}");
        assert!(!text.contains("maximized = false"), "{text}");
    }

    #[test]
    fn a_missing_file_gives_nothing_remembered_and_no_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outcome = store(&dir).load();
        assert_eq!(outcome.states, WindowStates::default());
        assert!(outcome.notice.is_none());
    }

    #[test]
    fn a_corrupt_file_gives_nothing_remembered_and_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(FILE_NAME), "windows = [not toml").expect("write");

        let outcome = store(&dir).load();

        assert_eq!(outcome.states, WindowStates::default());
        let notice = outcome.notice.expect("a notice");
        assert!(
            notice.starts_with(&strings::window_sizes_unreadable("")),
            "{notice}"
        );
    }

    #[test]
    fn each_key_keeps_its_own_geometry() {
        let mut states = WindowStates::default();
        let credentials = Geometry::sized(Size::new(640.0, 480.0));
        assert!(states.remember(WindowKey::Credentials, credentials));

        assert!(states.remember(
            WindowKey::Settings,
            Geometry::sized(Size::new(1000.0, 900.0))
        ));

        assert_eq!(states.get(WindowKey::Credentials), Some(credentials));
        assert_eq!(states.get(WindowKey::Profiles), None);
        assert!(
            !states.remember(WindowKey::Credentials, credentials),
            "unchanged"
        );
    }

    #[test]
    fn unusable_geometry_is_never_kept_and_is_dropped_on_load() {
        let mut states = WindowStates::default();
        for size in [
            Size::new(0.0, 600.0),
            Size::new(800.0, -1.0),
            Size::new(f32::NAN, 600.0),
            Size::new(800.0, f32::INFINITY),
            Size::new(1.0e9, 600.0),
        ] {
            assert!(
                !states.remember(WindowKey::Settings, Geometry::sized(size)),
                "{size:?}"
            );
        }
        assert_eq!(states.get(WindowKey::Settings), None);

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(FILE_NAME),
            "schema_version = 1\n\
             [windows.settings]\nwidth = 0.0\nheight = 600.0\n\
             [windows.main]\nwidth = 800.0\nheight = 600.0\nx = nan\ny = 10.0\n\
             [windows.future-kind]\nwidth = 500.0\nheight = 400.0\n",
        )
        .expect("write");
        let states = store(&dir).load().states;
        assert_eq!(states.get(WindowKey::Settings), None);
        assert_eq!(
            states.get(WindowKey::Main),
            Some(Geometry::sized(Size::new(800.0, 600.0))),
            "the size stays, the broken position goes"
        );
        assert!(
            states.windows.contains_key("future-kind"),
            "kept for newer versions"
        );
    }

    #[test]
    fn the_center_needs_a_position_and_an_area() {
        let at = |size| Geometry {
            size,
            position: Some(Point::new(100.0, 50.0)),
            maximized: false,
        };
        assert_eq!(
            at(Size::new(800.0, 600.0)).center(),
            Some(Point::new(500.0, 350.0))
        );
        assert_eq!(at(Size::ZERO).center(), None, "minimized");
        assert_eq!(Geometry::sized(Size::new(800.0, 600.0)).center(), None);
    }
}
