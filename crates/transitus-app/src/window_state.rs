//! Window geometry remembered across runs: the size and position of each kind of window (and,
//! for the main window, its maximized state), keyed by [`WindowKey`].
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
use transitus_display::Monitor;

use crate::{monitors, strings};

/// File name inside the config directory.
const FILE_NAME: &str = "window-state.toml";
/// Rotating backups kept for the file; the data is cheap to recreate.
const MAX_BACKUPS: usize = 3;
/// Logical sizes above this are taken as corrupt: no monitor is that large.
const MAX_EXTENT: f32 = 32_768.0;
/// Scale factors above this are taken as corrupt.
const MAX_SCALE: f32 = 16.0;
/// A window corner at or beyond this physical coordinate is where Windows parks a minimized
/// window (-32000), not a place the user put it.
const MINIMIZED_CORNER: f32 = -30_000.0;
/// Physical pixels a window may overhang a monitor and still count as on it: Windows gives a
/// window an invisible border of about this width.
const BORDER_TOLERANCE: f64 = 8.0;
/// Logical pixels kept free around a window that is made to fit the primary monitor, for the
/// taskbar and the title bar, whose work area is not known.
const FIT_MARGIN: f32 = 48.0;

/// A kind of window whose geometry is remembered. Its [`WindowKey::name`] is written to the
/// file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WindowKey {
    Main,
    Settings,
    ImportExport,
    SessionProperties,
    Profiles,
    Credentials,
    ThemeEditor,
    BulkProperties,
    FileViewer,
    Update,
    FailureDetail,
    ScriptProperties,
    ScriptRun,
    ScriptBulk,
    SessionWarnings,
    SessionDetails,
    LiveForwards,
    LogFormatHelp,
    Keymaps,
    SendOptions,
    TriggerFailures,
}

impl WindowKey {
    /// The key in the file; never changes once released.
    pub fn name(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Settings => "settings",
            Self::ImportExport => "import-export",
            Self::SessionProperties => "session-properties",
            Self::Profiles => "profiles",
            Self::Credentials => "credentials",
            Self::ThemeEditor => "theme-editor",
            Self::BulkProperties => "bulk-properties",
            Self::FileViewer => "file-viewer",
            Self::Update => "update",
            Self::FailureDetail => "failure-detail",
            Self::ScriptProperties => "script-properties",
            Self::ScriptRun => "script-run",
            Self::ScriptBulk => "script-bulk",
            Self::SessionWarnings => "session-warnings",
            Self::SessionDetails => "session-details",
            Self::LiveForwards => "live-forwards",
            Self::LogFormatHelp => "log-format-help",
            Self::Keymaps => "keymaps",
            Self::SendOptions => "send-options",
            Self::TriggerFailures => "trigger-failures",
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
    /// The scale factor of the window's monitor when this was recorded: logical times this is
    /// physical pixels, which is what monitors are measured in. Unknown in a size-only entry.
    pub scale: Option<f32>,
}

impl Geometry {
    /// A window of `size` at no known position, not maximized.
    #[cfg(test)]
    pub fn sized(size: Size) -> Self {
        Self {
            size,
            position: None,
            maximized: false,
            scale: None,
        }
    }

    /// Whether this is what a minimized Windows window reports: no area, or a corner parked far
    /// off the desktop.
    pub fn minimized(&self) -> bool {
        let scale = self.scale.unwrap_or(1.0);
        let parked = self
            .position
            .is_some_and(|at| at.x * scale <= MINIMIZED_CORNER || at.y * scale <= MINIMIZED_CORNER);
        let has_area = self.size.width > 0.0 && self.size.height > 0.0;
        parked || !has_area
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
        let scale = self
            .scale
            .filter(|scale| scale.is_finite() && *scale > 0.0 && *scale <= MAX_SCALE);
        Some(Self {
            position,
            scale,
            ..self
        })
    }

    /// The logical position to open this window at when it lies fully inside one of `monitors`
    /// (physical pixels), measured with the scale it was recorded at; `None` without a position,
    /// without monitors or when no single monitor holds it.
    pub fn on_screen(&self, monitors: &[Monitor]) -> Option<Point> {
        let position = self.position?;
        let placement_scale = monitors::placement_scale(monitors);
        let scale = f64::from(self.scale.unwrap_or(placement_scale));
        let bounds = PhysicalBounds::of(position, self.size, scale);
        monitors
            .iter()
            .any(|monitor| bounds.fits_within(monitor))
            .then(|| {
                Point::new(
                    (bounds.left / f64::from(placement_scale)) as f32,
                    (bounds.top / f64::from(placement_scale)) as f32,
                )
            })
    }

    /// Where a window with this remembered geometry opens on `monitors` (physical pixels; empty
    /// where the platform cannot list them), and at what size.
    ///
    /// A window fully inside one monitor opens as it was. Any other (a monitor was unplugged, a
    /// resolution dropped, the window straddled two monitors) opens centered on the primary
    /// monitor, made small enough to fit it. Without monitors only the size is kept and the OS
    /// places the window. Data that cannot be a real window (below `min_size`, a minimized
    /// corner, not a number) opens at `default_size`.
    pub fn resolve(&self, monitors: &[Monitor], default_size: Size, min_size: Size) -> Placement {
        let usable = self.sanitized().filter(|saved| {
            !saved.minimized()
                && saved.size.width >= min_size.width
                && saved.size.height >= min_size.height
        });
        let Some(saved) = usable else {
            return Placement::opening(default_size);
        };
        let kept = Placement {
            size: saved.size,
            position: None,
            maximized: saved.maximized,
        };
        let Some(primary) = primary_monitor(monitors).filter(|_| saved.position.is_some()) else {
            tracing::debug!(
                position = ?saved.position,
                monitors = monitors.len(),
                "window placement: no position or no monitors, the OS places it"
            );
            return kept;
        };
        if let Some(at) = saved.on_screen(monitors) {
            tracing::debug!(position = ?at, "window placement: kept on screen");
            return Placement {
                position: Some(at),
                ..kept
            };
        }
        let placement_scale = monitors::placement_scale(monitors);
        let monitor_scale = Some(primary.scale)
            .filter(|scale| scale.is_finite() && *scale > 0.0)
            .unwrap_or(1.0);
        let available = Size::new(
            primary.width as f32 / monitor_scale - FIT_MARGIN,
            primary.height as f32 / monitor_scale - FIT_MARGIN,
        );
        let size = saved.size.min(available).max(min_size);
        let center = monitors::window_point(primary, placement_scale);
        tracing::debug!(
            position = ?saved.position,
            scale = ?saved.scale,
            "window placement: on no single monitor, centered on the primary"
        );
        Placement {
            size,
            position: Some(center - Vector::from(size / 2.0)),
            maximized: saved.maximized,
        }
    }
}

/// The monitor a window that fits nowhere goes to: the primary, else the first.
fn primary_monitor(monitors: &[Monitor]) -> Option<&Monitor> {
    monitors
        .iter()
        .find(|monitor| monitor.primary)
        .or_else(|| monitors.first())
}

/// A window rectangle in the physical pixels of the virtual screen.
struct PhysicalBounds {
    left: f64,
    top: f64,
    right: f64,
    bottom: f64,
}

impl PhysicalBounds {
    fn of(position: Point, size: Size, scale: f64) -> Self {
        let left = f64::from(position.x) * scale;
        let top = f64::from(position.y) * scale;
        Self {
            left,
            top,
            right: left + f64::from(size.width) * scale,
            bottom: top + f64::from(size.height) * scale,
        }
    }

    /// Whether the rectangle lies inside `monitor`, give or take the invisible window border.
    fn fits_within(&self, monitor: &Monitor) -> bool {
        let (x, y) = (f64::from(monitor.x), f64::from(monitor.y));
        self.left >= x - BORDER_TOLERANCE
            && self.top >= y - BORDER_TOLERANCE
            && self.right <= x + f64::from(monitor.width) + BORDER_TOLERANCE
            && self.bottom <= y + f64::from(monitor.height) + BORDER_TOLERANCE
    }
}

/// How the main window opens: what [`Geometry::resolve`] decided.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Placement {
    pub size: Size,
    /// The top-left corner in logical coordinates; `None` leaves it to the OS.
    pub position: Option<Point>,
    pub maximized: bool,
}

impl Placement {
    /// A window of `size` wherever the OS puts it, not maximized.
    pub fn opening(size: Size) -> Self {
        Self {
            size,
            position: None,
            maximized: false,
        }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scale: Option<f32>,
}

impl From<StoredGeometry> for Geometry {
    fn from(stored: StoredGeometry) -> Self {
        Self {
            size: Size::new(stored.width, stored.height),
            position: stored.x.zip(stored.y).map(|(x, y)| Point::new(x, y)),
            maximized: stored.maximized,
            scale: stored.scale,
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
            scale: geometry.scale,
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
    /// usable (see [`Geometry::sanitized`]). A geometry without a position (the platform reports
    /// none) keeps the position, and the scale it was measured with, that was remembered before.
    pub fn remember(&mut self, key: WindowKey, geometry: Geometry) -> bool {
        let Some(mut geometry) = geometry.sanitized() else {
            return false;
        };
        if geometry.position.is_none()
            && let Some(before) = self
                .windows
                .get(key.name())
                .filter(|b| b.position.is_some())
        {
            geometry.position = before.position;
            geometry.scale = before.scale;
        }
        tracing::debug!(
            window = key.name(),
            position = ?geometry.position,
            size = ?geometry.size,
            scale = ?geometry.scale,
            maximized = geometry.maximized,
            "window geometry remembered"
        );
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
            store: SingletonStore::open(config_dir, FILE_NAME, MAX_BACKUPS)?.replacing_newer(),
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
            scale: Some(1.5),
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
            scale: None,
        };
        assert_eq!(
            at(Size::new(800.0, 600.0)).center(),
            Some(Point::new(500.0, 350.0))
        );
        assert_eq!(at(Size::ZERO).center(), None, "minimized");
        assert_eq!(Geometry::sized(Size::new(800.0, 600.0)).center(), None);
    }

    const DEFAULT: Size = Size::new(1280.0, 800.0);
    const MIN: Size = Size::new(640.0, 400.0);

    fn monitor(x: i32, y: i32, width: u32, height: u32, scale: f32, primary: bool) -> Monitor {
        Monitor {
            name: String::new(),
            x,
            y,
            width,
            height,
            scale,
            primary,
        }
    }

    /// A 1080p primary with a second 1080p monitor to its left.
    fn two_monitors() -> [Monitor; 2] {
        [
            monitor(0, 0, 1920, 1080, 1.0, true),
            monitor(-1920, 0, 1920, 1080, 1.0, false),
        ]
    }

    fn saved(x: f32, y: f32, width: f32, height: f32, scale: f32) -> Geometry {
        Geometry {
            size: Size::new(width, height),
            position: Some(Point::new(x, y)),
            maximized: false,
            scale: Some(scale),
        }
    }

    fn resolve(geometry: Geometry, monitors: &[Monitor]) -> Placement {
        geometry.resolve(monitors, DEFAULT, MIN)
    }

    #[test]
    fn a_window_inside_a_monitor_opens_where_it_was_including_left_of_the_primary() {
        let monitors = two_monitors();
        for (x, y) in [(100.0, 50.0), (-1500.0, 100.0), (920.0, 380.0)] {
            let placement = resolve(saved(x, y, 1000.0, 700.0, 1.0), &monitors);
            assert_eq!(placement.size, Size::new(1000.0, 700.0));
            assert_eq!(placement.position, Some(Point::new(x, y)), "{x},{y}");
        }
    }

    #[test]
    fn an_x11_style_window_keeps_its_position_on_one_or_two_monitors_at_each_scale() {
        let one = |scale| [monitor(0, 0, 2560, 1440, scale, true)];
        let two = |scale| {
            [
                monitor(0, 0, 2560, 1440, scale, true),
                monitor(2560, 0, 1920, 1080, scale, false),
            ]
        };
        for scale in [1.0, 1.25] {
            for (x, y) in [(0.0, 0.0), (40.0, 30.0), (900.0, 300.0)] {
                let geometry = saved(x, y, 1000.0, 700.0, scale);
                for monitors in [&one(scale)[..], &two(scale)[..]] {
                    let placement = resolve(geometry, monitors);
                    assert_eq!(
                        placement.position,
                        Some(Point::new(x, y)),
                        "{scale} {x},{y}"
                    );
                }
            }
        }
        // Saved at 1.25 while the Xft scale reads 1.0: the rectangle is measured with the saved
        // scale and the position is converted, not dropped.
        let placement = resolve(saved(800.0, 400.0, 1000.0, 700.0, 1.25), &one(1.0));
        assert_eq!(placement.position, Some(Point::new(1000.0, 500.0)));
    }

    #[test]
    fn without_monitors_the_position_is_left_to_the_os_and_the_size_is_kept() {
        let placement = resolve(saved(100.0, 50.0, 1000.0, 700.0, 1.0), &[]);
        assert_eq!(placement.position, None);
        assert_eq!(placement.size, Size::new(1000.0, 700.0));
    }

    #[test]
    fn a_save_without_a_position_keeps_the_remembered_position_and_scale() {
        let mut states = WindowStates::default();
        assert!(states.remember(WindowKey::Main, saved(100.0, 50.0, 1000.0, 700.0, 1.25)));
        let mut wayland = saved(0.0, 0.0, 1100.0, 750.0, 2.0);
        wayland.position = None;
        assert!(states.remember(WindowKey::Main, wayland));
        let kept = states.get(WindowKey::Main).expect("remembered");
        assert_eq!(kept.size, Size::new(1100.0, 750.0));
        assert_eq!(kept.position, Some(Point::new(100.0, 50.0)));
        assert_eq!(kept.scale, Some(1.25));
    }

    #[test]
    fn a_window_on_a_monitor_with_another_scale_than_the_primary_is_converted_to_the_placement_scale()
     {
        // A 150 % primary with a 100 % monitor to its left, lower.
        let monitors = [
            monitor(0, 0, 2880, 1800, 1.5, true),
            monitor(-1920, 400, 1920, 1080, 1.0, false),
        ];
        let placement = resolve(saved(-1800.0, 450.0, 1280.0, 800.0, 1.0), &monitors);
        assert_eq!(placement.position, Some(Point::new(-1200.0, 300.0)));
        assert_eq!(
            placement.size,
            Size::new(1280.0, 800.0),
            "logical size unchanged"
        );
    }

    #[test]
    fn the_size_is_checked_in_physical_pixels_with_the_saved_scale() {
        let monitors = [monitor(0, 0, 2880, 1800, 1.5, true)];
        // 1800 x 1000 logical is 2700 x 1500 physical: fits. 2000 wide is 3000 physical: not.
        let fits = resolve(saved(100.0, 100.0, 1800.0, 1000.0, 1.5), &monitors);
        assert_eq!(fits.position, Some(Point::new(100.0, 100.0)));
        let too_wide = resolve(saved(100.0, 100.0, 2000.0, 1000.0, 1.5), &monitors);
        assert_eq!(too_wide.size, Size::new(1872.0, 1000.0), "1920 - 48 margin");
        assert_eq!(too_wide.position, Some(Point::new(24.0, 100.0)));
    }

    #[test]
    fn a_window_on_a_monitor_that_is_gone_opens_centered_on_the_primary() {
        let only_primary = [monitor(0, 0, 1920, 1080, 1.0, true)];
        let placement = resolve(saved(-1500.0, 100.0, 1280.0, 800.0, 1.0), &only_primary);
        assert_eq!(placement.size, Size::new(1280.0, 800.0));
        assert_eq!(placement.position, Some(Point::new(320.0, 140.0)));
    }

    #[test]
    fn centering_uses_the_primary_even_when_it_is_not_first_and_has_its_own_scale() {
        let monitors = [
            monitor(-1920, 0, 1920, 1080, 1.0, false),
            monitor(0, 0, 2880, 1800, 1.5, true),
        ];
        let placement = resolve(saved(5000.0, 5000.0, 1280.0, 800.0, 1.0), &monitors);
        // The primary is 1920 x 1200 logical, so its centre is (960, 600).
        assert_eq!(placement.position, Some(Point::new(320.0, 200.0)));
    }

    #[test]
    fn a_window_larger_than_the_primary_is_shrunk_to_fit_it() {
        let monitors = two_monitors();
        let placement = resolve(saved(0.0, 0.0, 3000.0, 2000.0, 1.0), &monitors);
        assert_eq!(placement.size, Size::new(1872.0, 1032.0));
        assert_eq!(placement.position, Some(Point::new(24.0, 24.0)));
    }

    #[test]
    fn a_monitor_smaller_than_the_minimum_size_keeps_the_minimum() {
        let monitors = [monitor(0, 0, 680, 440, 1.0, true)];
        let placement = resolve(saved(5000.0, 0.0, 1280.0, 800.0, 1.0), &monitors);
        assert_eq!(placement.size, MIN);
    }

    #[test]
    fn a_window_straddling_two_monitors_is_reset_to_the_primary() {
        let monitors = [
            monitor(0, 0, 1920, 1080, 1.0, true),
            monitor(1920, 0, 1920, 1080, 1.0, false),
        ];
        let placement = resolve(saved(1500.0, 100.0, 1000.0, 700.0, 1.0), &monitors);
        assert_eq!(placement.position, Some(Point::new(460.0, 190.0)));
    }

    #[test]
    fn the_invisible_window_border_is_tolerated_but_no_more() {
        let monitors = [monitor(0, 0, 1920, 1080, 1.0, true)];
        let at = |x| resolve(saved(x, 0.0, 1000.0, 700.0, 1.0), &monitors).position;
        assert_eq!(at(-8.0), Some(Point::new(-8.0, 0.0)));
        assert_eq!(at(-9.0), Some(Point::new(460.0, 190.0)));
    }

    #[test]
    fn maximized_is_kept_whether_or_not_the_bounds_moved() {
        let monitors = two_monitors();
        for x in [100.0, -9000.0] {
            let geometry = Geometry {
                maximized: true,
                ..saved(x, 0.0, 1000.0, 700.0, 1.0)
            };
            assert!(resolve(geometry, &monitors).maximized, "{x}");
        }
    }

    #[test]
    fn without_monitors_only_the_size_and_maximized_are_kept() {
        let geometry = Geometry {
            maximized: true,
            ..saved(-9000.0, 40.0, 1000.0, 700.0, 2.0)
        };
        assert_eq!(
            resolve(geometry, &[]),
            Placement {
                size: Size::new(1000.0, 700.0),
                position: None,
                maximized: true,
            }
        );
    }

    #[test]
    fn implausible_data_opens_at_the_default_size() {
        let monitors = two_monitors();
        let bad = [
            saved(0.0, 0.0, f32::NAN, 700.0, 1.0),
            saved(0.0, 0.0, 600.0, 700.0, 1.0),
            saved(0.0, 0.0, 1000.0, 399.0, 1.0),
            saved(0.0, 0.0, 0.0, 0.0, 1.0),
            saved(-32_000.0, -32_000.0, 1000.0, 700.0, 1.0),
            saved(-16_000.0, 100.0, 1000.0, 700.0, 2.0),
        ];
        for geometry in bad {
            let placement = resolve(
                Geometry {
                    maximized: true,
                    ..geometry
                },
                &monitors,
            );
            assert_eq!(placement, Placement::opening(DEFAULT), "{geometry:?}");
        }
    }

    #[test]
    fn a_window_without_a_scale_is_measured_at_the_placement_scale() {
        let monitors = [monitor(0, 0, 2880, 1800, 1.5, true)];
        let geometry = Geometry {
            scale: None,
            ..saved(1000.0, 100.0, 1000.0, 700.0, 1.0)
        };
        // 1000 logical at 150 % is 1500 physical wide from x = 1500: ends at 3000 > 2880.
        assert_eq!(
            resolve(geometry, &monitors).position,
            Some(Point::new(460.0, 250.0))
        );
    }

    #[test]
    fn on_screen_needs_a_position_and_one_monitor_holding_the_whole_window() {
        let monitors = two_monitors();
        let at = |geometry: Geometry, monitors: &[Monitor]| geometry.on_screen(monitors);
        assert_eq!(
            at(saved(-1500.0, 100.0, 1000.0, 700.0, 1.0), &monitors),
            Some(Point::new(-1500.0, 100.0))
        );
        assert_eq!(
            at(saved(-500.0, 100.0, 1000.0, 700.0, 1.0), &monitors),
            None
        );
        assert_eq!(at(saved(100.0, 100.0, 1000.0, 700.0, 1.0), &[]), None);
        assert_eq!(
            at(Geometry::sized(Size::new(1000.0, 700.0)), &monitors),
            None
        );
    }

    #[test]
    fn only_no_area_or_a_parked_corner_is_minimized() {
        assert!(saved(-32_000.0, -32_000.0, 800.0, 600.0, 1.0).minimized());
        assert!(saved(-16_000.0, 0.0, 800.0, 600.0, 2.0).minimized());
        assert!(Geometry::sized(Size::ZERO).minimized());
        assert!(!saved(-1900.0, 40.0, 800.0, 600.0, 1.0).minimized());
        assert!(!Geometry::sized(Size::new(800.0, 600.0)).minimized());
    }
}
