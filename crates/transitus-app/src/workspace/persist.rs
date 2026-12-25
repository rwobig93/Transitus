//! The saved workspace layout: which tiles exist, how they are split and which
//! tabs (kind, title, session key) each holds.
//!
//! [`SavedLayout`] is plain data with no iced types; [`SavedLayout::capture`] reads it from a
//! [`Tiling`] and [`SavedLayout::into_tiling`] builds a tiling from it. [`WorkspaceStore`]
//! saves it through the `SingletonStore` (atomic write, rotating backups, cross-process lock)
//! and never fails startup: a missing, corrupt or unreadable file means "nothing to restore"
//! plus a notice for the caller to report.
//!
//! The file holds no secrets and no terminal content: only titles and opaque session
//! keys; a one-time connect's tab is left out ([`Tab::is_transient`]). It is untrusted input
//! (hand edited, or from another version), so [`sanitized`] bounds the tree depth, tile count
//! and tab count (a file must not be able to open thousands of terminals), clamps ratios and
//! strips control characters from every string.
//!
//! [`sanitized`]: SavedLayout::sanitized

use std::fmt;
use std::io;
use std::path::Path;

use iced::widget::pane_grid::{Axis, Configuration, Node};
use serde::{Deserialize, Serialize};
use transitus_core::storage::{LoadError, SingletonStore, StoreError, Versioned};

use super::content::{MAX_TITLE_CHARS, Tab, sanitize_text};
use super::tabs::Tile;
use super::tiling::{MAX_RATIO, MIN_RATIO, Tiling};
use crate::strings;
use crate::window_state::Geometry;

/// File name inside the config directory.
const LAYOUT_FILE_NAME: &str = "workspace-layout.toml";
/// File name of the secondary windows inside the config directory.
const WINDOWS_FILE_NAME: &str = "workspace-windows.toml";
/// Rotating backups kept; the layout is cheap to recreate.
const MAX_LAYOUT_BACKUPS: usize = 3;
/// Most secondary windows accepted from a file.
pub const MAX_WINDOWS: usize = 16;

/// Deepest split nesting accepted from a file.
pub const MAX_DEPTH: usize = 16;
/// Most tiles accepted from a file.
pub const MAX_TILES: usize = 32;
/// Most tabs accepted from a file, across all tiles.
pub const MAX_TABS: usize = 128;

/// The index the active tab of `tabs` has among the tabs saved (transient tabs are left out); a
/// transient active tab gives way to the saved tab before it, else the first.
fn saved_active(tabs: &[Tab], active: usize) -> usize {
    let before = tabs
        .iter()
        .take(active)
        .filter(|tab| !tab.is_transient())
        .count();
    match tabs.get(active) {
        Some(tab) if tab.is_transient() => before.saturating_sub(1),
        _ => before,
    }
}

const MAX_KIND_CHARS: usize = 32;
const MAX_SESSION_CHARS: usize = 256;
/// Most split monitors accepted for one tab (the remote desktop screen limit).
const MAX_SPLIT_MONITORS: usize = 16;
/// Kind used for a saved tab whose kind is empty after cleaning.
const UNKNOWN_KIND: &str = "unknown";

/// The direction of a saved split.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavedAxis {
    /// Two tiles side by side.
    Vertical,
    /// Two tiles one above the other.
    Horizontal,
}

impl From<Axis> for SavedAxis {
    fn from(axis: Axis) -> Self {
        match axis {
            Axis::Vertical => Self::Vertical,
            Axis::Horizontal => Self::Horizontal,
        }
    }
}

impl From<SavedAxis> for Axis {
    fn from(axis: SavedAxis) -> Self {
        match axis {
            SavedAxis::Vertical => Self::Vertical,
            SavedAxis::Horizontal => Self::Horizontal,
        }
    }
}

/// One saved tab.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedTab {
    pub title: String,
    /// What the tab hosts (`terminal`, later `rdp`, ...). A kind this build does not know
    /// becomes a placeholder tab and is saved again unchanged.
    pub kind: String,
    /// The opaque session key the tab was bound to, if any.
    pub session: Option<String>,
    /// Position and size (x, y, width, height) of each local monitor a remote desktop tab was
    /// split over; empty when it is not split. A restore splits it again over the same
    /// monitors only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub split_monitors: Vec<[i32; 4]>,
}

impl Default for SavedTab {
    fn default() -> Self {
        Self {
            title: String::new(),
            kind: UNKNOWN_KIND.to_owned(),
            session: None,
            split_monitors: Vec::new(),
        }
    }
}

/// One saved tile.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedTile {
    pub active: usize,
    pub tabs: Vec<SavedTab>,
}

/// A saved split or tile.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "node", rename_all = "snake_case")]
pub enum SavedNode {
    Split {
        axis: SavedAxis,
        ratio: f32,
        a: Box<SavedNode>,
        b: Box<SavedNode>,
    },
    Tile(SavedTile),
}

/// Why a saved layout was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    NestedTooDeeply,
    TilesOverLimit,
    TabsOverLimit,
    WindowsOverLimit,
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WindowsOverLimit => write!(f, "more than {MAX_WINDOWS} windows"),
            Self::NestedTooDeeply => write!(f, "splits are nested deeper than {MAX_DEPTH}"),
            Self::TilesOverLimit => write!(f, "more than {MAX_TILES} tiles"),
            Self::TabsOverLimit => write!(f, "more than {MAX_TABS} tabs"),
        }
    }
}

impl std::error::Error for LayoutError {}

/// Everything the workspace persists.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SavedLayout {
    pub schema_version: u32,
    pub root: SavedNode,
}

impl SavedLayout {
    /// The current schema version of the file.
    pub const LAYOUT_SCHEMA_VERSION: u32 = 1;

    /// Reads the layout of `tiling`.
    pub fn capture(tiling: &Tiling) -> Self {
        fn node(tiling: &Tiling, layout: &Node) -> SavedNode {
            match layout {
                Node::Split {
                    axis, ratio, a, b, ..
                } => SavedNode::Split {
                    axis: (*axis).into(),
                    ratio: *ratio,
                    a: Box::new(node(tiling, a)),
                    b: Box::new(node(tiling, b)),
                },
                Node::Pane(pane) => SavedNode::Tile(
                    tiling
                        .tile(*pane)
                        .map(|tile| SavedTile {
                            active: saved_active(tile.tabs(), tile.active_index()),
                            tabs: tile
                                .tabs()
                                .iter()
                                .filter(|tab| !tab.is_transient())
                                .map(|tab| SavedTab {
                                    title: tab.title().to_owned(),
                                    kind: tab.kind().to_owned(),
                                    session: tab.session().map(str::to_owned),
                                    split_monitors: tab.split_monitors().to_vec(),
                                })
                                .collect(),
                        })
                        .unwrap_or_default(),
                ),
            }
        }
        Self {
            schema_version: Self::LAYOUT_SCHEMA_VERSION,
            root: node(tiling, tiling.grid().layout()),
        }
    }

    /// Checks the bounds and cleans every value. See the module docs.
    pub fn sanitized(mut self) -> Result<Self, LayoutError> {
        let mut counts = Counts::default();
        sanitize_node(&mut self.root, 0, &mut counts)?;
        Ok(self)
    }

    pub fn tile_count(&self) -> usize {
        fn count(node: &SavedNode) -> usize {
            match node {
                SavedNode::Split { a, b, .. } => count(a) + count(b),
                SavedNode::Tile(_) => 1,
            }
        }
        count(&self.root)
    }

    /// Tiles that hold at least one tab; a restore drops the others.
    fn populated_tile_count(&self) -> usize {
        fn count(node: &SavedNode) -> usize {
            match node {
                SavedNode::Split { a, b, .. } => count(a) + count(b),
                SavedNode::Tile(tile) => usize::from(!tile.tabs.is_empty()),
            }
        }
        count(&self.root)
    }

    pub fn tab_count(&self) -> usize {
        fn count(node: &SavedNode) -> usize {
            match node {
                SavedNode::Split { a, b, .. } => count(a) + count(b),
                SavedNode::Tile(tile) => tile.tabs.len(),
            }
        }
        count(&self.root)
    }

    /// True when restoring would give the user something a fresh start does not: more than one
    /// tab or tile that holds tabs, or a tab bound to a session. A single unbound tab and empty
    /// tiles are not worth offering, since a restore drops the empty tiles.
    pub fn is_worth_restoring(&self) -> bool {
        fn special(node: &SavedNode) -> bool {
            match node {
                SavedNode::Split { a, b, .. } => special(a) || special(b),
                SavedNode::Tile(tile) => tile.tabs.iter().any(|tab| tab.session.is_some()),
            }
        }
        self.populated_tile_count() > 1 || self.tab_count() > 1 || special(&self.root)
    }

    /// Builds a tiling with this layout. `make_tab` creates the tab for each saved one (a new
    /// terminal for `terminal`, a placeholder for a kind this build does not know). Tiles that
    /// hold no tabs are dropped, except when nothing else is left.
    pub fn into_tiling(self, make_tab: &mut dyn FnMut(&SavedTab) -> Tab) -> Tiling {
        fn build(
            node: SavedNode,
            make_tab: &mut dyn FnMut(&SavedTab) -> Tab,
        ) -> Configuration<Tile> {
            match node {
                SavedNode::Split { axis, ratio, a, b } => Configuration::Split {
                    axis: axis.into(),
                    ratio,
                    a: Box::new(build(*a, make_tab)),
                    b: Box::new(build(*b, make_tab)),
                },
                SavedNode::Tile(saved) => {
                    let mut tile = Tile::new();
                    for tab in &saved.tabs {
                        tile.push(make_tab(tab));
                    }
                    tile.set_active_index(saved.active);
                    Configuration::Pane(tile)
                }
            }
        }
        let mut tiling = Tiling::from_configuration(build(self.root, make_tab));
        tiling.prune_empty();
        tiling
    }
}

impl Versioned for SavedLayout {
    const SCHEMA_VERSION: u32 = SavedLayout::LAYOUT_SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// One saved secondary window: where it was and the tiles and tabs it held.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SavedWindow {
    /// Where the window was; `None` when it was never confirmed on screen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geometry: Option<Geometry>,
    pub root: SavedNode,
}

impl SavedWindow {
    /// The layout this window reopens with.
    pub fn layout(&self) -> SavedLayout {
        SavedLayout {
            schema_version: SavedLayout::LAYOUT_SCHEMA_VERSION,
            root: self.root.clone(),
        }
    }

    fn tab_count(&self) -> usize {
        self.layout().tab_count()
    }
}

/// The secondary windows of a run, in the order they were opened. The main window's layout is
/// not part of this: it lives in `workspace-layout.toml`, so a build that predates this file
/// reads that file unchanged.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedWindows {
    pub schema_version: u32,
    pub windows: Vec<SavedWindow>,
}

impl Default for SavedWindows {
    fn default() -> Self {
        Self {
            schema_version: Self::WINDOWS_SCHEMA_VERSION,
            windows: Vec::new(),
        }
    }
}

impl SavedWindows {
    /// The current schema version of the file.
    pub const WINDOWS_SCHEMA_VERSION: u32 = 1;

    /// Whether `other` holds the same windows with the same tiles and tabs, whatever their
    /// geometry: moving or resizing a window is not worth a save of its own.
    pub fn same_layouts(&self, other: &Self) -> bool {
        self.windows.len() == other.windows.len()
            && self
                .windows
                .iter()
                .zip(&other.windows)
                .all(|(a, b)| a.root == b.root)
    }

    /// Checks the bounds (windows and tabs together) and cleans every value. Windows with no
    /// tab are dropped and a geometry that cannot be a real window is forgotten.
    pub fn sanitized(mut self) -> Result<Self, LayoutError> {
        self.windows.retain(|window| window.tab_count() > 0);
        if self.windows.len() > MAX_WINDOWS {
            return Err(LayoutError::WindowsOverLimit);
        }
        let mut counts = Counts::default();
        for window in &mut self.windows {
            sanitize_node(&mut window.root, 0, &mut counts)?;
            window.geometry = window.geometry.and_then(Geometry::sanitized);
        }
        Ok(self)
    }
}

impl Versioned for SavedWindows {
    const SCHEMA_VERSION: u32 = SavedWindows::WINDOWS_SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// The saved secondary windows in the config directory.
pub struct WindowsStore {
    store: SingletonStore<SavedWindows>,
}

impl WindowsStore {
    pub fn open(config_dir: &Path) -> io::Result<Self> {
        Ok(Self {
            store: SingletonStore::open(config_dir, WINDOWS_FILE_NAME, MAX_LAYOUT_BACKUPS)?
                .replacing_newer(),
        })
    }

    /// Loads the saved windows. A missing, unreadable or out-of-bounds file means no windows to
    /// reopen; the main window's own layout notice covers what the user needs to hear.
    pub fn load(&self) -> SavedWindows {
        match self.store.load() {
            Ok(loaded) => match loaded.into_value().sanitized() {
                Ok(windows) => windows,
                Err(err) => {
                    tracing::warn!(error = %err, "saved workspace windows rejected");
                    SavedWindows::default()
                }
            },
            Err(LoadError::NotFound(_)) => SavedWindows::default(),
            Err(err) => {
                tracing::warn!(error = %err, "saved workspace windows could not be loaded");
                SavedWindows::default()
            }
        }
    }

    pub fn save(&self, windows: &SavedWindows) -> Result<(), StoreError> {
        self.store.save(windows)
    }
}

#[derive(Default)]
struct Counts {
    tiles: usize,
    tabs: usize,
}

fn sanitize_node(
    node: &mut SavedNode,
    depth: usize,
    counts: &mut Counts,
) -> Result<(), LayoutError> {
    if depth > MAX_DEPTH {
        return Err(LayoutError::NestedTooDeeply);
    }
    match node {
        SavedNode::Split { ratio, a, b, .. } => {
            *ratio = if ratio.is_finite() {
                ratio.clamp(MIN_RATIO, MAX_RATIO)
            } else {
                0.5
            };
            sanitize_node(a, depth + 1, counts)?;
            sanitize_node(b, depth + 1, counts)?;
        }
        SavedNode::Tile(tile) => {
            counts.tiles += 1;
            if counts.tiles > MAX_TILES {
                return Err(LayoutError::TilesOverLimit);
            }
            counts.tabs += tile.tabs.len();
            if counts.tabs > MAX_TABS {
                return Err(LayoutError::TabsOverLimit);
            }
            for tab in &mut tile.tabs {
                tab.title = sanitize_text(&tab.title, MAX_TITLE_CHARS);
                let kind = sanitize_text(&tab.kind, MAX_KIND_CHARS);
                tab.kind = if kind.is_empty() {
                    UNKNOWN_KIND.to_owned()
                } else {
                    kind
                };
                tab.session = tab
                    .session
                    .take()
                    .map(|session| sanitize_text(&session, MAX_SESSION_CHARS))
                    .filter(|session| !session.is_empty());
                tab.split_monitors.truncate(MAX_SPLIT_MONITORS);
            }
            tile.active = tile.active.min(tile.tabs.len().saturating_sub(1));
        }
    }
    Ok(())
}

/// The result of reading the layout at startup.
#[derive(Debug)]
pub struct LoadOutcome {
    /// The saved layout, checked and cleaned; `None` when there is none or it is unusable.
    pub layout: Option<SavedLayout>,
    /// Set when the saved layout could not be used as it was; shown to the user and logged.
    pub notice: Option<String>,
}

/// The saved layout file in the config directory.
pub struct WorkspaceStore {
    store: SingletonStore<SavedLayout>,
}

impl WorkspaceStore {
    pub fn open(config_dir: &Path) -> io::Result<Self> {
        Ok(Self {
            store: SingletonStore::open(config_dir, LAYOUT_FILE_NAME, MAX_LAYOUT_BACKUPS)?
                .replacing_newer(),
        })
    }

    /// Loads the saved layout. A missing file is normal (first run) and gives no layout and no
    /// notice; a corrupt file with no usable backup, or one that breaks the bounds, gives no
    /// layout and a notice.
    pub fn load(&self) -> LoadOutcome {
        match self.store.load() {
            Ok(loaded) => {
                let from_backup = loaded.used_backup();
                match loaded.into_value().sanitized() {
                    Ok(layout) => LoadOutcome {
                        layout: Some(layout),
                        notice: from_backup.then(|| {
                            tracing::warn!("workspace layout restored from a backup");
                            strings::WORKSPACE_LAYOUT_FROM_BACKUP.to_owned()
                        }),
                    },
                    Err(err) => {
                        tracing::warn!(error = %err, "workspace layout rejected");
                        LoadOutcome {
                            layout: None,
                            notice: Some(strings::workspace_layout_unreadable(&err.to_string())),
                        }
                    }
                }
            }
            Err(LoadError::NotFound(_)) => LoadOutcome {
                layout: None,
                notice: None,
            },
            Err(err) => {
                tracing::warn!(error = %err, "workspace layout could not be loaded");
                LoadOutcome {
                    layout: None,
                    notice: Some(strings::workspace_layout_unreadable(&err.to_string())),
                }
            }
        }
    }

    pub fn save(&self, layout: &SavedLayout) -> Result<(), StoreError> {
        self.store.save(layout)
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::pane_grid::Axis;

    use super::super::content::{Content, LiveTracker};
    use super::*;

    fn store(dir: &tempfile::TempDir) -> WorkspaceStore {
        WorkspaceStore::open(dir.path()).expect("open store")
    }

    fn saved_tab(title: &str, kind: &str, session: Option<&str>) -> SavedTab {
        SavedTab {
            title: title.to_owned(),
            kind: kind.to_owned(),
            session: session.map(str::to_owned),
            split_monitors: Vec::new(),
        }
    }

    fn tile(tabs: Vec<SavedTab>) -> SavedNode {
        SavedNode::Tile(SavedTile { active: 0, tabs })
    }

    fn layout(root: SavedNode) -> SavedLayout {
        SavedLayout {
            schema_version: SavedLayout::LAYOUT_SCHEMA_VERSION,
            root,
        }
    }

    /// Two tiles side by side; the right one is split again. Active tabs, session keys
    /// and a kind this build does not know are all present.
    fn sample() -> SavedLayout {
        layout(SavedNode::Split {
            axis: SavedAxis::Vertical,
            ratio: 0.3,
            a: Box::new(SavedNode::Tile(SavedTile {
                active: 1,
                tabs: vec![
                    saved_tab("router", "terminal", Some("session-1")),
                    saved_tab("switch", "terminal", Some("session-2")),
                ],
            })),
            b: Box::new(SavedNode::Split {
                axis: SavedAxis::Horizontal,
                ratio: 0.65,
                a: Box::new(tile(vec![saved_tab("desk", "rdp", Some("session-3"))])),
                b: Box::new(tile(vec![saved_tab("scratch", "terminal", None)])),
            }),
        })
    }

    fn placeholder_tab(tracker: &LiveTracker, saved: &SavedTab) -> Tab {
        let mut tab = Tab::new(
            tracker,
            saved.title.clone(),
            saved.session.clone(),
            Content::Placeholder {
                kind: saved.kind.clone(),
            },
        );
        tab.set_split_monitors(saved.split_monitors.clone());
        tab
    }

    #[test]
    fn a_saved_layout_round_trips_through_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layout = sample();

        store(&dir).save(&layout).expect("save");
        let outcome = store(&dir).load();

        assert_eq!(outcome.layout, Some(layout));
        assert!(outcome.notice.is_none());
    }

    #[test]
    fn a_missing_file_gives_no_layout_and_no_notice() {
        let dir = tempfile::tempdir().expect("tempdir");

        let outcome = store(&dir).load();

        assert!(outcome.layout.is_none());
        assert!(outcome.notice.is_none());
    }

    #[test]
    fn a_corrupt_file_gives_no_layout_and_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(dir.path().join(LAYOUT_FILE_NAME), "not [ toml").expect("write");

        let outcome = store.load();

        assert!(outcome.layout.is_none());
        assert!(outcome.notice.is_some());
    }

    #[test]
    fn a_corrupt_file_falls_back_to_the_newest_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        let layout = sample();
        store.save(&layout).expect("first save");
        store.save(&layout).expect("second save");
        std::fs::write(dir.path().join(LAYOUT_FILE_NAME), "\0\0 garbage").expect("corrupt");

        let outcome = store.load();

        assert_eq!(outcome.layout, Some(layout));
        assert!(outcome.notice.is_some(), "restoring a backup is reported");
    }

    #[test]
    fn a_file_with_wrong_types_is_unreadable_not_a_crash() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 1\n[root]\nnode = \"tile\"\ntabs = 7\n",
        )
        .expect("write");

        let outcome = store.load();

        assert!(outcome.layout.is_none());
        assert!(outcome.notice.is_some());
    }

    #[test]
    fn capturing_and_rebuilding_reproduces_structure_and_bindings() {
        let tracker = LiveTracker::default();
        let saved = sample().sanitized().expect("within bounds");

        let tiling = saved
            .clone()
            .into_tiling(&mut |tab| placeholder_tab(&tracker, tab));

        assert_eq!(tiling.len(), 3);
        assert_eq!(tracker.live(), 4);
        assert_eq!(SavedLayout::capture(&tiling), saved);
    }

    #[test]
    fn rebuilding_keeps_the_active_tab_and_the_split_ratios() {
        let tracker = LiveTracker::default();
        let tiling = sample()
            .sanitized()
            .expect("within bounds")
            .into_tiling(&mut |tab| placeholder_tab(&tracker, tab));

        let ratios: Vec<(Axis, f32)> = tiling.splits().iter().map(|s| (s.axis, s.ratio)).collect();
        assert!(ratios.contains(&(Axis::Vertical, 0.3)));
        assert!(ratios.contains(&(Axis::Horizontal, 0.65)));
        let active = tiling
            .tiles()
            .find(|(_, tile)| tile.len() == 2)
            .expect("the tile with two tabs");
        assert_eq!(active.1.active_tab().map(Tab::title), Some("switch"));
    }

    #[test]
    fn an_unknown_kind_survives_a_round_trip() {
        let tracker = LiveTracker::default();
        let tiling = sample()
            .sanitized()
            .expect("within bounds")
            .into_tiling(&mut |tab| placeholder_tab(&tracker, tab));

        let captured = SavedLayout::capture(&tiling);

        let kinds: Vec<&str> = tiling.tabs().map(|tab| tab.content().kind()).collect();
        assert!(kinds.contains(&"rdp"));
        assert_eq!(captured, sample().sanitized().expect("within bounds"));
    }

    #[test]
    fn emptied_tiles_in_a_file_are_dropped_on_rebuild() {
        let tracker = LiveTracker::default();
        let saved = layout(SavedNode::Split {
            axis: SavedAxis::Vertical,
            ratio: 0.5,
            a: Box::new(tile(vec![])),
            b: Box::new(tile(vec![saved_tab("only", "terminal", None)])),
        });

        let tiling = saved.into_tiling(&mut |tab| placeholder_tab(&tracker, tab));

        assert_eq!(tiling.len(), 1);
        assert_eq!(tracker.live(), 1);
    }

    #[test]
    fn ratios_are_clamped_and_non_finite_ones_reset() {
        let node = |ratio| SavedNode::Split {
            axis: SavedAxis::Vertical,
            ratio,
            a: Box::new(tile(vec![])),
            b: Box::new(tile(vec![])),
        };
        let ratio_of = |layout: SavedLayout| match layout.root {
            SavedNode::Split { ratio, .. } => ratio,
            SavedNode::Tile(_) => unreachable!("a split"),
        };

        assert_eq!(
            ratio_of(layout(node(0.0)).sanitized().expect("ok")),
            MIN_RATIO
        );
        assert_eq!(
            ratio_of(layout(node(9.0)).sanitized().expect("ok")),
            MAX_RATIO
        );
        assert_eq!(
            ratio_of(layout(node(f32::NAN)).sanitized().expect("ok")),
            0.5
        );
        assert_eq!(
            ratio_of(layout(node(f32::INFINITY)).sanitized().expect("ok")),
            0.5
        );
    }

    #[test]
    fn strings_lose_control_characters_and_an_empty_kind_becomes_unknown() {
        let mut tile = SavedTile {
            active: 99,
            tabs: vec![saved_tab("a\r\nb", "", Some("\u{7}"))],
        };
        tile.tabs.push(saved_tab("ok", "terminal", Some("key")));

        let clean = layout(SavedNode::Tile(tile)).sanitized().expect("ok");

        let SavedNode::Tile(tile) = clean.root else {
            unreachable!("a tile")
        };
        assert_eq!(tile.active, 1, "clamped to the last tab");
        assert_eq!(tile.tabs[0].title, "ab");
        assert_eq!(tile.tabs[0].kind, UNKNOWN_KIND);
        assert_eq!(tile.tabs[0].session, None);
        assert_eq!(tile.tabs[1].session.as_deref(), Some("key"));
    }

    #[test]
    fn titles_lose_direction_overrides_and_invisible_characters() {
        let tile = SavedTile {
            active: 0,
            tabs: vec![saved_tab(
                "\u{feff}ti\u{200e}tle\u{061c}",
                "ter\u{202e}minal",
                Some("k\u{200f}ey"),
            )],
        };

        let clean = layout(SavedNode::Tile(tile)).sanitized().expect("ok");

        let SavedNode::Tile(tile) = clean.root else {
            unreachable!("a tile")
        };
        assert_eq!(tile.tabs[0].title, "title");
        assert_eq!(tile.tabs[0].kind, "terminal");
        assert_eq!(tile.tabs[0].session.as_deref(), Some("key"));
    }

    fn chain(depth: usize) -> SavedNode {
        let mut node = tile(vec![]);
        for _ in 0..depth {
            node = SavedNode::Split {
                axis: SavedAxis::Vertical,
                ratio: 0.5,
                a: Box::new(node),
                b: Box::new(tile(vec![])),
            };
        }
        node
    }

    #[test]
    fn a_layout_nested_too_deeply_is_rejected() {
        assert!(layout(chain(MAX_DEPTH)).sanitized().is_ok());
        assert_eq!(
            layout(chain(MAX_DEPTH + 1)).sanitized().err(),
            Some(LayoutError::NestedTooDeeply)
        );
    }

    #[test]
    fn a_layout_with_too_many_tiles_or_tabs_is_rejected() {
        // Balanced trees stay within the depth bound, so only the tile count can reject them.
        fn balanced(tiles: usize) -> SavedNode {
            if tiles <= 1 {
                return tile(vec![]);
            }
            SavedNode::Split {
                axis: SavedAxis::Vertical,
                ratio: 0.5,
                a: Box::new(balanced(tiles / 2)),
                b: Box::new(balanced(tiles - tiles / 2)),
            }
        }
        assert!(layout(balanced(MAX_TILES)).sanitized().is_ok());
        assert_eq!(
            layout(balanced(MAX_TILES + 1)).sanitized().err(),
            Some(LayoutError::TilesOverLimit)
        );

        let many = |n| {
            tile(
                (0..n)
                    .map(|i| saved_tab(&format!("t{i}"), "terminal", None))
                    .collect(),
            )
        };
        assert!(layout(many(MAX_TABS)).sanitized().is_ok());
        assert_eq!(
            layout(many(MAX_TABS + 1)).sanitized().err(),
            Some(LayoutError::TabsOverLimit)
        );
    }

    #[test]
    fn a_rejected_file_gives_no_layout_and_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        store.save(&layout(chain(MAX_DEPTH + 4))).expect("save");

        let outcome = store.load();

        assert!(outcome.layout.is_none());
        assert!(outcome.notice.is_some());
    }

    #[test]
    fn only_a_layout_with_something_to_restore_is_worth_offering() {
        let single = layout(tile(vec![saved_tab("Terminal 1", "terminal", None)]));
        assert!(!single.is_worth_restoring());
        assert!(!layout(tile(vec![])).is_worth_restoring());

        let two_tabs = layout(tile(vec![
            saved_tab("a", "terminal", None),
            saved_tab("b", "terminal", None),
        ]));
        assert!(two_tabs.is_worth_restoring());

        let bound = layout(tile(vec![saved_tab("a", "terminal", Some("s"))]));
        assert!(bound.is_worth_restoring());

        assert!(sample().is_worth_restoring());
        assert!(
            layout(SavedNode::Split {
                axis: SavedAxis::Vertical,
                ratio: 0.5,
                a: Box::new(tile(vec![saved_tab("a", "terminal", None)])),
                b: Box::new(tile(vec![saved_tab("b", "terminal", None)])),
            })
            .is_worth_restoring()
        );
    }

    #[test]
    fn empty_tiles_alone_are_not_worth_offering() {
        assert!(!layout(chain(1)).is_worth_restoring());
        assert!(!layout(chain(3)).is_worth_restoring());

        let one_tab_and_an_empty_tile = layout(SavedNode::Split {
            axis: SavedAxis::Vertical,
            ratio: 0.5,
            a: Box::new(tile(vec![saved_tab("Terminal 1", "terminal", None)])),
            b: Box::new(tile(vec![])),
        });
        assert!(!one_tab_and_an_empty_tile.is_worth_restoring());
    }
    #[test]
    fn a_layout_file_from_a_build_that_saved_tile_names_still_loads_without_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 1\n[root]\nnode = \"tile\"\nlabel = \"core\"\nactive = 1\n\
             [[root.tabs]]\ntitle = \"router\"\nkind = \"terminal\"\n\
             [[root.tabs]]\ntitle = \"switch\"\nkind = \"terminal\"\n",
        )
        .expect("write");

        let outcome = store(&dir).load();

        let layout = outcome.layout.expect("the file loads");
        assert!(outcome.notice.is_none());
        let SavedNode::Tile(tile) = &layout.root else {
            unreachable!("a tile")
        };
        assert_eq!((tile.active, tile.tabs.len()), (1, 2));
        assert_eq!(tile.tabs[1].title, "switch");
    }

    #[test]
    fn a_tile_name_in_an_old_file_does_not_make_a_single_unbound_tab_worth_restoring() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 1\n[root]\nnode = \"tile\"\nlabel = \"core\"\n\
             [[root.tabs]]\ntitle = \"router\"\nkind = \"terminal\"\n",
        )
        .expect("write");

        let layout = store(&dir).load().layout.expect("the file loads");

        assert!(!layout.is_worth_restoring());
    }

    #[test]
    fn a_saved_file_holds_no_tile_name_key() {
        let dir = tempfile::tempdir().expect("tempdir");

        store(&dir).save(&sample()).expect("save");

        let written = std::fs::read_to_string(dir.path().join(LAYOUT_FILE_NAME)).expect("read");
        assert!(!written.contains("label"), "{written}");
    }

    fn split_tab() -> SavedTab {
        SavedTab {
            split_monitors: vec![[0, 0, 1920, 1080], [1920, 0, 2560, 1440]],
            ..saved_tab("desk", "vnc", Some("session-4"))
        }
    }

    #[test]
    fn the_monitors_a_tab_was_split_over_round_trip_through_the_file_and_the_tiling() {
        let dir = tempfile::tempdir().expect("tempdir");
        let saved = layout(tile(vec![
            split_tab(),
            saved_tab("shell", "terminal", None),
        ]));

        store(&dir).save(&saved).expect("save");
        let loaded = store(&dir).load().layout.expect("loads");
        assert_eq!(loaded, saved);

        let tracker = LiveTracker::default();
        let tiling = loaded.into_tiling(&mut |tab| placeholder_tab(&tracker, tab));
        assert_eq!(SavedLayout::capture(&tiling), saved);
    }

    #[test]
    fn a_file_without_split_monitors_loads_and_an_unsplit_layout_writes_no_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 1\n[root]\nnode = \"tile\"\n\
             [[root.tabs]]\ntitle = \"desk\"\nkind = \"vnc\"\n",
        )
        .expect("write");
        let layout = store(&dir).load().layout.expect("the file loads");
        let SavedNode::Tile(tile) = &layout.root else {
            unreachable!("a tile")
        };
        assert!(tile.tabs[0].split_monitors.is_empty());

        store(&dir).save(&sample()).expect("save");
        let written = std::fs::read_to_string(dir.path().join(LAYOUT_FILE_NAME)).expect("read");
        assert!(!written.contains("split_monitors"), "{written}");
    }

    #[test]
    fn more_split_monitors_than_the_screen_limit_are_cut() {
        let many = SavedTab {
            split_monitors: vec![[0, 0, 8, 8]; MAX_SPLIT_MONITORS + 5],
            ..split_tab()
        };

        let cleaned = layout(tile(vec![many])).sanitized().expect("within bounds");

        let SavedNode::Tile(tile) = &cleaned.root else {
            unreachable!("a tile")
        };
        assert_eq!(tile.tabs[0].split_monitors.len(), MAX_SPLIT_MONITORS);
    }

    fn saved_window(x: f32, tabs: Vec<SavedTab>) -> SavedWindow {
        SavedWindow {
            geometry: Some(Geometry {
                size: iced::Size::new(900.0, 600.0),
                position: Some(iced::Point::new(x, 80.0)),
                maximized: false,
                scale: Some(1.0),
            }),
            root: tile(tabs),
        }
    }

    fn windows_store(dir: &tempfile::TempDir) -> WindowsStore {
        WindowsStore::open(dir.path()).expect("open store")
    }

    #[test]
    fn two_secondary_windows_round_trip_with_their_placement_and_tabs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let saved = SavedWindows {
            windows: vec![
                saved_window(10.0, vec![saved_tab("a", "terminal", Some("s1"))]),
                SavedWindow {
                    geometry: None,
                    root: sample().root,
                },
            ],
            ..SavedWindows::default()
        };

        windows_store(&dir).save(&saved).expect("save");

        assert_eq!(windows_store(&dir).load(), saved);
    }

    #[test]
    fn a_single_layout_file_from_before_secondary_windows_were_saved_still_loads() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 1\n[root]\nnode = \"split\"\naxis = \"vertical\"\nratio = 0.4\n\
             [root.a]\nnode = \"tile\"\nactive = 0\n\
             [[root.a.tabs]]\ntitle = \"router\"\nkind = \"terminal\"\nsession = \"s1\"\n\
             [root.b]\nnode = \"tile\"\nactive = 0\n\
             [[root.b.tabs]]\ntitle = \"switch\"\nkind = \"ssh\"\n",
        )
        .expect("write");

        let outcome = store(&dir).load();

        let layout = outcome.layout.expect("the old file loads");
        assert!(outcome.notice.is_none());
        assert_eq!((layout.tile_count(), layout.tab_count()), (2, 2));
        assert!(
            windows_store(&dir).load().windows.is_empty(),
            "no secondary windows were saved"
        );
    }

    #[test]
    fn saved_windows_without_tabs_are_dropped_and_a_bad_geometry_is_forgotten() {
        let mut bad = saved_window(0.0, vec![saved_tab("a", "terminal", None)]);
        bad.geometry = Some(Geometry::sized(iced::Size::new(f32::NAN, 600.0)));
        let windows = SavedWindows {
            windows: vec![saved_window(0.0, vec![]), bad],
            ..SavedWindows::default()
        };

        let clean = windows.sanitized().expect("within bounds");

        assert_eq!(clean.windows.len(), 1);
        assert_eq!(clean.windows[0].geometry, None);
    }

    #[test]
    fn too_many_saved_windows_or_tabs_across_them_are_rejected() {
        let one = |n| saved_window(0.0, vec![saved_tab("t", "terminal", None); n]);
        let windows = |count, tabs| SavedWindows {
            windows: (0..count).map(|_| one(tabs)).collect(),
            ..SavedWindows::default()
        };

        assert!(windows(MAX_WINDOWS, 1).sanitized().is_ok());
        assert_eq!(
            windows(MAX_WINDOWS + 1, 1).sanitized().err(),
            Some(LayoutError::WindowsOverLimit)
        );
        assert_eq!(
            windows(2, MAX_TABS / 2 + 1).sanitized().err(),
            Some(LayoutError::TabsOverLimit)
        );
    }

    #[test]
    fn moving_a_window_is_not_a_layout_change() {
        let at = |x| SavedWindows {
            windows: vec![saved_window(x, vec![saved_tab("a", "terminal", None)])],
            ..SavedWindows::default()
        };
        let other = SavedWindows {
            windows: vec![saved_window(0.0, vec![saved_tab("b", "terminal", None)])],
            ..SavedWindows::default()
        };

        assert!(at(0.0).same_layouts(&at(500.0)));
        assert!(!at(0.0).same_layouts(&other));
        assert!(!at(0.0).same_layouts(&SavedWindows::default()));
    }
}
