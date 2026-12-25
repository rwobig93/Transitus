//! The persisted panel layout: which panels are pinned or collapsed and how big each slot is.
//! An open overlay, the bottom drawer included, is transient and not saved.
//!
//! [`PanelLayout`] is plain data with no iced types, so [`super::dock::Dock`] can own and test
//! the behaviour around it. [`LayoutStore`] saves it through the [`SingletonStore`] (atomic
//! write, rotating backups, cross-process lock) and never fails startup: a missing, corrupt or
//! unreadable file yields the defaults plus a notice for the caller to report.
//!
//! The file holds no secrets. Preferences are keyed by panel id and kept for panels that are
//! not registered in the current run, so a panel that is absent for one session keeps its
//! state. [`PanelLayout::prune_unregistered`] bounds that at load, and a per-session panel's
//! entry is dropped when the panel closes ([`PanelLayout::forget`]).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use transitus_core::storage::{LoadError, Migrator, SingletonStore, StoreError, Versioned};

use super::{PanelId, Slot};
use crate::strings;

/// File name inside the config directory.
const LAYOUT_FILE_NAME: &str = "panel-layout.toml";
/// Rotating backups kept for the layout file; the data is cheap to recreate.
const MAX_LAYOUT_BACKUPS: usize = 3;
/// Customised preferences kept for panels that are not registered at load.
const MAX_UNREGISTERED_PREFS: usize = 64;
/// The connect bar's width until the user resizes it; the toolbar shrinks it to the room left.
pub const CONNECT_WIDTH_DEFAULT: f32 = 900.0;
/// The narrowest and widest the user can make the connect bar.
pub const CONNECT_WIDTH_MIN: f32 = 320.0;
pub const CONNECT_WIDTH_MAX: f32 = 2000.0;
/// The profile list's share of the profiles window's width until the user drags its divider
/// (260 px at the 1120 px default window).
pub const PROFILE_LIST_SPLIT_DEFAULT: f32 = 260.0 / 1120.0;
/// The smallest and largest share the saved layout keeps for the profile list; the pane
/// minimums apply on top when the window is drawn.
pub const PROFILE_LIST_SPLIT_MIN: f32 = 0.1;
pub const PROFILE_LIST_SPLIT_MAX: f32 = 0.6;
/// The session history's share of the session list's height until the user drags its divider.
pub const HISTORY_SPLIT_DEFAULT: f32 = 0.25;
/// The smallest share either the tree or the history keeps in the saved layout; the row
/// minimums apply on top when the list is drawn.
const HISTORY_SPLIT_MIN: f32 = 0.05;
/// Ids of the bottom panels in schema version 1 files, whose pin and collapse flags the
/// drawer replaced.
const V1_BOTTOM_PANELS: [&str; 3] = ["command-panel", "button-bars", "scripts"];
/// Id prefix of the per-session SFTP panels in schema version 1 files.
const V1_SFTP_PANEL_PREFIX: &str = "sftp:";

/// The persisted preferences of one slot.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SlotPref {
    /// Whether the slot's docked area is shown; the edge strip stays either way.
    pub visible: bool,
    /// Width (left, right) or height (bottom) of the docked area in logical pixels. A value
    /// that is not a positive finite number means "unset" and becomes the slot's default in
    /// [`PanelLayout::sanitized`].
    pub size: f32,
}

impl Default for SlotPref {
    fn default() -> Self {
        Self {
            visible: true,
            size: 0.0,
        }
    }
}

/// The persisted preferences of one panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelPref {
    /// Pinned panels occupy layout space; unpinned ones auto-hide to an edge tab.
    pub pinned: bool,
    /// A collapsed pinned panel is reduced to an edge tab until expanded.
    pub collapsed: bool,
    /// A drawer panel that closes the drawer once an action in it was attempted.
    pub close_on_action: bool,
}

impl Default for PanelPref {
    fn default() -> Self {
        Self {
            pinned: true,
            collapsed: false,
            close_on_action: false,
        }
    }
}

/// A part of the main window the View menu shows or hides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewItem {
    SessionList,
    Drawer,
    StatusBar,
    /// The recently connected sessions at the bottom of the session list.
    SessionHistory,
}

/// Which parts of the window are shown, one app-wide setting. A value that is not a boolean
/// counts as shown, so a damaged entry never hides part of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ViewPrefs {
    #[serde(deserialize_with = "shown_unless_false")]
    session_list: bool,
    #[serde(deserialize_with = "shown_unless_false")]
    drawer: bool,
    #[serde(deserialize_with = "shown_unless_false")]
    status_bar: bool,
    #[serde(deserialize_with = "shown_unless_false")]
    session_history: bool,
}

impl Default for ViewPrefs {
    fn default() -> Self {
        Self {
            session_list: true,
            drawer: true,
            status_bar: true,
            session_history: true,
        }
    }
}

impl ViewPrefs {
    pub fn shows(self, item: ViewItem) -> bool {
        match item {
            ViewItem::SessionList => self.session_list,
            ViewItem::Drawer => self.drawer,
            ViewItem::StatusBar => self.status_bar,
            ViewItem::SessionHistory => self.session_history,
        }
    }

    /// These preferences with `item` flipped.
    #[must_use]
    pub fn toggled(mut self, item: ViewItem) -> Self {
        let shown = match item {
            ViewItem::SessionList => &mut self.session_list,
            ViewItem::Drawer => &mut self.drawer,
            ViewItem::StatusBar => &mut self.status_bar,
            ViewItem::SessionHistory => &mut self.session_history,
        };
        *shown = !*shown;
        self
    }

    /// Whether the panels of `slot` are shown: the session list is the left slot, the
    /// Extensibility drawer the bottom one.
    pub fn shows_slot(self, slot: Slot) -> bool {
        match slot {
            Slot::Left => self.shows(ViewItem::SessionList),
            Slot::Bottom => self.shows(ViewItem::Drawer),
        }
    }
}

fn shown_unless_false<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(bool::deserialize(deserializer).unwrap_or(true))
}

/// What opens an auto-hiding panel: the pointer reaching its edge tab, or a click on it. F6 and
/// the keyboard shortcuts open it either way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OpenOn {
    #[default]
    Hover,
    Click,
}

/// How the session list's folders start: as the last run left them, all open or all closed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FolderMode {
    #[default]
    Remember,
    Expanded,
    Collapsed,
}

/// The smallest share of the browser one file browser area keeps in the saved layout. The
/// browser's pixel minimums apply on top when it is drawn.
const FILE_SPLIT_MIN: f32 = 0.05;

/// How the file browsers divide their room, as fractions of it: the last sizes the user gave,
/// one value for every browser of an arrangement, not per session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileSplitPrefs {
    /// The SFTP drawer: This computer, Server and Transfers side by side.
    pub drawer: DrawerSplit,
    /// The SFTP, SCP and FTP tabs: This computer and Server over a full-width Transfers row.
    pub tab: TabSplit,
}

/// The column widths of the SFTP drawer, as fractions of its width; Transfers takes the rest.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DrawerSplit {
    pub local: f32,
    pub server: f32,
}

impl DrawerSplit {
    /// This computer, Server and Transfers at 3:3:4.
    pub const DEFAULT: Self = Self {
        local: 0.3,
        server: 0.3,
    };

    /// The Transfers column's share.
    pub fn transfers(&self) -> f32 {
        1.0 - self.local - self.server
    }

    /// Each share at least [`FILE_SPLIT_MIN`], Transfers' included; a value that is not a
    /// number becomes its default.
    #[must_use]
    fn sanitized(self) -> Self {
        let share = |value: f32, default: f32| {
            if value.is_finite() {
                value.clamp(FILE_SPLIT_MIN, 1.0 - 2.0 * FILE_SPLIT_MIN)
            } else {
                default
            }
        };
        let split = Self {
            local: share(self.local, Self::DEFAULT.local),
            server: share(self.server, Self::DEFAULT.server),
        };
        // A rounding error below the share is not worth a rescale, which keeps this idempotent.
        if split.transfers() >= FILE_SPLIT_MIN - 1e-6 {
            return split;
        }
        // Both columns shrink alike when they leave Transfers less than its share.
        let scale = (1.0 - FILE_SPLIT_MIN) / (split.local + split.server);
        Self {
            local: split.local * scale,
            server: split.server * scale,
        }
    }
}

impl Default for DrawerSplit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The sizes of an SFTP, SCP or FTP tab, as fractions: This computer's share of the top row's
/// width (Server takes the rest) and the Transfers row's share of the height.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TabSplit {
    pub top_columns: f32,
    pub transfers_height: f32,
}

impl TabSplit {
    /// Even columns over a Transfers row a quarter of the height.
    pub const DEFAULT: Self = Self {
        top_columns: 0.5,
        transfers_height: 0.25,
    };

    /// Each share within [`FILE_SPLIT_MIN`] of either end; a value that is not a number becomes
    /// its default.
    #[must_use]
    fn sanitized(self) -> Self {
        let share = |value: f32, default: f32| {
            if value.is_finite() {
                value.clamp(FILE_SPLIT_MIN, 1.0 - FILE_SPLIT_MIN)
            } else {
                default
            }
        };
        Self {
            top_columns: share(self.top_columns, Self::DEFAULT.top_columns),
            transfers_height: share(self.transfers_height, Self::DEFAULT.transfers_height),
        }
    }
}

impl Default for TabSplit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl FileSplitPrefs {
    /// Every share in its bounds (see [`PanelLayout::sanitized`]).
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            drawer: self.drawer.sanitized(),
            tab: self.tab.sanitized(),
        }
    }
}

/// Everything the panel framework persists.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelLayout {
    pub schema_version: u32,
    /// What opens the unpinned left panel, the session list. A plain value, so also declared
    /// before the tables.
    pub left_open_on: OpenOn,
    /// What opens the bottom drawer, the Extensibility drawer. A plain value, so also declared
    /// before the tables.
    pub bottom_open_on: OpenOn,
    /// How the session list's folders start. A plain value, so also declared before the tables.
    pub folder_mode: FolderMode,
    /// The on/off switch an older version saved as `remember_folders`. Read so old files load,
    /// then folded into [`PanelLayout::folder_mode`] by [`PanelLayout::sanitized`] and never
    /// written. A plain value, so also declared before the tables.
    #[serde(rename = "remember_folders", skip_serializing)]
    legacy_remember_folders: Option<bool>,
    /// The bottom panel an older version saved as the open drawer. Read so old files load, then
    /// dropped by [`PanelLayout::sanitized`]: the drawer is an overlay and is not restored.
    /// A plain value, so also declared before the tables.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drawer: Option<PanelId>,
    /// The bottom panel last selected as the drawer's tab. Only the tab is restored, never the
    /// open drawer. Saved as `drawer_tab` so the key never reads as the legacy `drawer` one. A
    /// plain value, so also declared before the tables.
    #[serde(rename = "drawer_tab", skip_serializing_if = "Option::is_none")]
    pub active_drawer: Option<PanelId>,
    /// The width the user gave the toolbar's connect bar, in logical pixels; absent until the
    /// user resizes it ([`PanelLayout::connect_width`] then gives the default). A plain value,
    /// so also declared before the tables.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_width: Option<f32>,
    /// The share of the profiles window's width the user gave the profile list, shared by every
    /// protocol tab; absent until the user resizes it ([`PanelLayout::profile_list_split`] then
    /// gives the default). A plain value, so also declared before the tables.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_list_split: Option<f32>,
    /// The session history's share of the session list's height, below the tree. A plain value,
    /// so also declared before the tables.
    pub history_split: f32,
    /// The file browsers' area sizes; absent until the user resizes one
    /// ([`PanelLayout::files_split`] then gives the defaults). A table, so declared after the
    /// plain values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_split: Option<FileSplitPrefs>,
    pub left: SlotPref,
    pub bottom: SlotPref,
    /// Which parts of the window the View menu shows.
    pub view: ViewPrefs,
    /// Preferences by panel id.
    pub panels: BTreeMap<String, PanelPref>,
    /// The height the user gave each kind of bottom drawer, by size key (see
    /// `PanelHost::size_key`). A drawer without an entry uses [`PanelLayout::bottom`]'s size.
    pub drawer_sizes: BTreeMap<String, f32>,
}

impl PanelLayout {
    /// The current schema version of the file. Version 2 added the bottom drawer.
    pub const LAYOUT_SCHEMA_VERSION: u32 = 2;

    pub fn slot(&self, slot: Slot) -> &SlotPref {
        match slot {
            Slot::Left => &self.left,
            Slot::Bottom => &self.bottom,
        }
    }

    pub fn slot_mut(&mut self, slot: Slot) -> &mut SlotPref {
        match slot {
            Slot::Left => &mut self.left,
            Slot::Bottom => &mut self.bottom,
        }
    }

    /// What opens the auto-hiding panels of `slot`.
    pub fn open_on(&self, slot: Slot) -> OpenOn {
        match slot {
            Slot::Left => self.left_open_on,
            Slot::Bottom => self.bottom_open_on,
        }
    }

    pub fn set_open_on(&mut self, slot: Slot, open_on: OpenOn) {
        match slot {
            Slot::Left => self.left_open_on = open_on,
            Slot::Bottom => self.bottom_open_on = open_on,
        }
    }

    /// The preferences of `id`, or the defaults for a panel never seen before.
    pub fn panel(&self, id: &PanelId) -> PanelPref {
        self.panels.get(id.as_str()).copied().unwrap_or_default()
    }

    /// Edits the preferences of `id`, creating them from the defaults if needed.
    pub fn panel_mut(&mut self, id: &PanelId) -> &mut PanelPref {
        self.panels.entry(id.as_str().to_owned()).or_default()
    }

    /// The height of the drawer kind `key`: the saved one, else the bottom slot's size.
    pub fn drawer_size(&self, key: &str) -> f32 {
        let size = self.drawer_sizes.get(key).copied();
        Slot::Bottom.clamp_size(size.unwrap_or(self.bottom.size))
    }

    pub fn set_drawer_size(&mut self, key: &str, size: f32) {
        self.drawer_sizes.insert(key.to_owned(), size);
    }

    /// Drops the preferences of `id`, for a panel that is gone for good (a closed per-session
    /// panel), so the file does not grow with every session.
    pub fn forget(&mut self, id: &PanelId) {
        self.panels.remove(id.as_str());
    }

    /// Drops what the file keeps for panels that are not registered: entries equal to the
    /// defaults say nothing, and at most [`MAX_UNREGISTERED_PREFS`] customised ones stay, the
    /// first in id order. Entries of registered panels are never touched.
    pub fn prune_unregistered(&mut self, registered: &BTreeSet<PanelId>) {
        let mut kept = 0;
        self.panels.retain(|id, pref| {
            if registered.contains(&PanelId::new(id.as_str())) {
                return true;
            }
            let keep = *pref != PanelPref::default() && kept < MAX_UNREGISTERED_PREFS;
            kept += usize::from(keep);
            keep
        });
    }

    /// Puts every size into its slot's bounds so a hand-edited or corrupt value cannot make a
    /// panel invisible or larger than any window, and drops the saved drawer.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.drawer = None;
        // Off used to mean every folder open at each start; an explicit mode wins.
        if self.legacy_remember_folders.take() == Some(false)
            && self.folder_mode == FolderMode::Remember
        {
            self.folder_mode = FolderMode::Expanded;
        }
        for slot in Slot::ALL {
            let pref = self.slot_mut(slot);
            pref.size = slot.clamp_size(pref.size);
        }
        for size in self.drawer_sizes.values_mut() {
            *size = Slot::Bottom.clamp_size(*size);
        }
        while self.drawer_sizes.len() > MAX_UNREGISTERED_PREFS {
            self.drawer_sizes.pop_last();
        }
        self.connect_width = self.connect_width.map(Self::clamp_connect_width);
        self.profile_list_split = self.profile_list_split.map(Self::clamp_profile_list_split);
        self.history_split = Self::clamp_history_split(self.history_split);
        self.files_split = self.files_split.map(FileSplitPrefs::sanitized);
        self
    }

    /// The file browsers' area sizes: the user's, or the defaults.
    pub fn files_split(&self) -> FileSplitPrefs {
        self.files_split.unwrap_or_default()
    }

    /// The connect bar's width: the user's, or [`CONNECT_WIDTH_DEFAULT`].
    pub fn connect_width(&self) -> f32 {
        self.connect_width.unwrap_or(CONNECT_WIDTH_DEFAULT)
    }

    /// `width` within [`CONNECT_WIDTH_MIN`] and [`CONNECT_WIDTH_MAX`]; a value that is not a
    /// positive finite number becomes the default.
    pub fn clamp_connect_width(width: f32) -> f32 {
        if width.is_finite() && width > 0.0 {
            width.clamp(CONNECT_WIDTH_MIN, CONNECT_WIDTH_MAX)
        } else {
            CONNECT_WIDTH_DEFAULT
        }
    }

    /// The profile list's share of the profiles window: the user's, or
    /// [`PROFILE_LIST_SPLIT_DEFAULT`].
    pub fn profile_list_split(&self) -> f32 {
        self.profile_list_split
            .unwrap_or(PROFILE_LIST_SPLIT_DEFAULT)
    }

    /// `share` within [`PROFILE_LIST_SPLIT_MIN`] and [`PROFILE_LIST_SPLIT_MAX`]; a value that is
    /// not a number becomes the default.
    pub fn clamp_profile_list_split(share: f32) -> f32 {
        if share.is_finite() {
            share.clamp(PROFILE_LIST_SPLIT_MIN, PROFILE_LIST_SPLIT_MAX)
        } else {
            PROFILE_LIST_SPLIT_DEFAULT
        }
    }

    /// `share` kept [`HISTORY_SPLIT_MIN`] away from either end; a value that is not a number
    /// becomes [`HISTORY_SPLIT_DEFAULT`].
    pub fn clamp_history_split(share: f32) -> f32 {
        if share.is_finite() {
            share.clamp(HISTORY_SPLIT_MIN, 1.0 - HISTORY_SPLIT_MIN)
        } else {
            HISTORY_SPLIT_DEFAULT
        }
    }
}

impl Default for PanelLayout {
    fn default() -> Self {
        Self {
            schema_version: Self::LAYOUT_SCHEMA_VERSION,
            left: SlotPref {
                visible: true,
                size: Slot::Left.default_size(),
            },
            bottom: SlotPref {
                visible: true,
                size: Slot::Bottom.default_size(),
            },
            view: ViewPrefs::default(),
            left_open_on: OpenOn::Hover,
            bottom_open_on: OpenOn::Click,
            folder_mode: FolderMode::default(),
            legacy_remember_folders: None,
            drawer: None,
            active_drawer: None,
            connect_width: None,
            profile_list_split: None,
            history_split: HISTORY_SPLIT_DEFAULT,
            files_split: None,
            panels: BTreeMap::new(),
            drawer_sizes: BTreeMap::new(),
        }
    }
}

/// Version 1 to 2: the bottom panels became drawer tabs. The drawer starts closed and the
/// bottom panels' pin and collapse flags, which no longer mean anything, are dropped.
fn migrate_v1_to_v2(mut value: toml::Value) -> Result<toml::Value, String> {
    let table = value
        .as_table_mut()
        .ok_or_else(|| "the layout is not a table".to_owned())?;
    table.insert("schema_version".to_owned(), toml::Value::Integer(2));
    table.remove("drawer");
    if let Some(toml::Value::Table(panels)) = table.get_mut("panels") {
        panels.retain(|id, _| {
            !(V1_BOTTOM_PANELS.contains(&id) || id.starts_with(V1_SFTP_PANEL_PREFIX))
        });
    }
    Ok(value)
}

impl Versioned for PanelLayout {
    const SCHEMA_VERSION: u32 = PanelLayout::LAYOUT_SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// The result of reading the layout at startup.
#[derive(Debug)]
pub struct LoadOutcome {
    pub layout: PanelLayout,
    /// Set when the saved layout could not be used as it was; shown to the user and logged.
    pub notice: Option<String>,
}

/// The saved layout file in the config directory.
pub struct LayoutStore {
    store: SingletonStore<PanelLayout>,
}

impl LayoutStore {
    pub fn open(config_dir: &Path) -> io::Result<Self> {
        let migrator = Migrator::new().register(1, migrate_v1_to_v2);
        Ok(Self {
            store: SingletonStore::open(config_dir, LAYOUT_FILE_NAME, MAX_LAYOUT_BACKUPS)?
                .with_migrator(migrator)
                .replacing_newer(),
        })
    }

    /// Loads the saved layout. A missing file is normal (first run) and gives the defaults with
    /// no notice; a corrupt file with no usable backup gives the defaults and a notice.
    pub fn load(&self) -> LoadOutcome {
        match self.store.load() {
            Ok(loaded) => {
                let notice = loaded.used_backup().then(|| {
                    tracing::warn!("panel layout restored from a backup");
                    strings::PANEL_LAYOUT_FROM_BACKUP.to_owned()
                });
                LoadOutcome {
                    layout: loaded.into_value().sanitized(),
                    notice,
                }
            }
            Err(LoadError::NotFound(_)) => LoadOutcome {
                layout: PanelLayout::default(),
                notice: None,
            },
            Err(err) => {
                tracing::warn!(error = %err, "panel layout could not be loaded, using defaults");
                LoadOutcome {
                    layout: PanelLayout::default(),
                    notice: Some(strings::panel_layout_unreadable(&err.to_string())),
                }
            }
        }
    }

    pub fn save(&self, layout: &PanelLayout) -> Result<(), StoreError> {
        self.store.save(layout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &tempfile::TempDir) -> LayoutStore {
        LayoutStore::open(dir.path()).expect("open store")
    }

    fn sample() -> PanelLayout {
        let mut layout = PanelLayout::default();
        layout.left.size = 300.0;
        layout.bottom.visible = false;
        *layout.panel_mut(&PanelId::new("tree")) = PanelPref {
            pinned: false,
            collapsed: true,
            ..PanelPref::default()
        };
        layout
    }

    #[test]
    fn a_saved_layout_round_trips_through_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layout = sample();

        store(&dir).save(&layout).expect("save");
        let outcome = store(&dir).load();

        assert_eq!(outcome.layout, layout);
        assert!(outcome.notice.is_none());
    }

    #[test]
    fn the_connect_width_defaults_round_trips_and_an_old_file_loads_without_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            PanelLayout::default().connect_width(),
            CONNECT_WIDTH_DEFAULT
        );

        let mut layout = sample();
        layout.connect_width = Some(777.0);
        store(&dir).save(&layout).expect("save");
        let loaded = store(&dir).load().layout;
        assert_eq!(loaded.connect_width(), 777.0);
        assert_eq!(loaded, layout);

        let old = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            old.path().join(LAYOUT_FILE_NAME),
            "schema_version = 2\nleft_open_on = \"click\"\n",
        )
        .expect("write");
        let outcome = store(&old).load();
        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        assert_eq!(outcome.layout.left_open_on, OpenOn::Click);
        assert_eq!(outcome.layout.connect_width, None);
        assert_eq!(outcome.layout.connect_width(), CONNECT_WIDTH_DEFAULT);
    }

    #[test]
    fn drawer_sizes_round_trip_and_an_old_file_gives_every_drawer_the_bottom_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut layout = sample();
        layout.set_drawer_size("command-panel", 200.0);
        layout.set_drawer_size("sftp", 321.0);
        store(&dir).save(&layout).expect("save");
        let loaded = store(&dir).load();
        assert!(loaded.notice.is_none(), "{:?}", loaded.notice);
        assert_eq!(loaded.layout, layout);
        assert_eq!(loaded.layout.drawer_size("sftp"), 321.0);

        let old = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            old.path().join(LAYOUT_FILE_NAME),
            "schema_version = 2\n[bottom]\nvisible = true\nsize = 260.0\n",
        )
        .expect("write");
        let outcome = store(&old).load();
        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        assert!(outcome.layout.drawer_sizes.is_empty());
        for key in ["command-panel", "scripts", "sftp"] {
            assert_eq!(outcome.layout.drawer_size(key), 260.0, "{key}");
        }
    }

    #[test]
    fn out_of_range_and_non_finite_drawer_sizes_are_clamped_on_load() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 2\n[drawer_sizes]\nhuge = 9000.0\ntiny = 1.0\nbad = nan\nneg = -5.0\nfine = 200.0\n",
        )
        .expect("write");
        let sizes = store(&dir).load().layout.drawer_sizes;
        assert_eq!(sizes["huge"], Slot::Bottom.max_size());
        assert_eq!(sizes["tiny"], Slot::Bottom.min_size());
        assert_eq!(sizes["bad"], Slot::Bottom.default_size());
        assert_eq!(sizes["neg"], Slot::Bottom.default_size());
        assert_eq!(sizes["fine"], 200.0);
    }

    #[test]
    fn the_saved_drawer_sizes_are_capped_on_load() {
        let mut layout = PanelLayout::default();
        for n in 0..(MAX_UNREGISTERED_PREFS + 10) {
            layout.set_drawer_size(&format!("drawer-{n:03}"), 200.0);
        }
        let layout = layout.sanitized();
        assert_eq!(layout.drawer_sizes.len(), MAX_UNREGISTERED_PREFS);
        assert!(layout.drawer_sizes.contains_key("drawer-000"));
    }

    #[test]
    fn close_on_action_is_off_by_default_round_trips_and_an_old_file_loads_without_it() {
        assert!(!PanelPref::default().close_on_action);
        let id = PanelId::new("cmd");

        let dir = tempfile::tempdir().expect("tempdir");
        let mut layout = sample();
        layout.panel_mut(&id).close_on_action = true;
        store(&dir).save(&layout).expect("save");
        assert!(store(&dir).load().layout.panel(&id).close_on_action);

        let old = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            old.path().join(LAYOUT_FILE_NAME),
            "schema_version = 2
[panels.cmd]
pinned = false
",
        )
        .expect("write");
        let outcome = store(&old).load();
        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        let pref = outcome.layout.panel(&id);
        assert!(!pref.pinned && !pref.close_on_action);
    }

    #[test]
    fn the_open_triggers_and_folder_memory_default_save_and_load_from_an_old_file() {
        let defaults = PanelLayout::default();
        assert_eq!(defaults.open_on(Slot::Left), OpenOn::Hover);
        assert_eq!(defaults.open_on(Slot::Bottom), OpenOn::Click);
        assert_eq!(defaults.folder_mode, FolderMode::Remember);

        let old = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            old.path().join(LAYOUT_FILE_NAME),
            "schema_version = 2\n\n[left]\nsize = 300.0\n",
        )
        .expect("write");
        let loaded = store(&old).load().layout;
        assert_eq!(loaded.open_on(Slot::Left), OpenOn::Hover);
        assert_eq!(loaded.open_on(Slot::Bottom), OpenOn::Click);
        assert_eq!(loaded.folder_mode, FolderMode::Remember);

        let dir = tempfile::tempdir().expect("tempdir");
        let mut layout = sample();
        layout.set_open_on(Slot::Left, OpenOn::Click);
        layout.set_open_on(Slot::Bottom, OpenOn::Hover);
        layout.folder_mode = FolderMode::Collapsed;
        store(&dir).save(&layout).expect("save");
        let text = std::fs::read_to_string(dir.path().join(LAYOUT_FILE_NAME)).expect("read");
        assert!(text.contains("left_open_on = \"click\""), "{text}");
        assert!(text.contains("bottom_open_on = \"hover\""), "{text}");
        assert!(text.contains("folder_mode = \"collapsed\""), "{text}");
        assert!(!text.contains("remember_folders"), "{text}");
        assert_eq!(store(&dir).load().layout, layout);
    }

    #[test]
    fn the_folder_mode_comes_from_the_new_key_or_the_retired_switch() {
        let mode_of = |text: &str| {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(
                dir.path().join(LAYOUT_FILE_NAME),
                format!("schema_version = 2\n{text}"),
            )
            .expect("write");
            let loaded = store(&dir).load();
            assert!(loaded.notice.is_none(), "{:?}", loaded.notice);
            store(&dir).save(&loaded.layout).expect("save");
            let text = std::fs::read_to_string(dir.path().join(LAYOUT_FILE_NAME)).expect("read");
            assert!(!text.contains("remember_folders"), "{text}");
            loaded.layout.folder_mode
        };

        for (file, expected) in [
            ("", FolderMode::Remember),
            ("remember_folders = true", FolderMode::Remember),
            ("remember_folders = false", FolderMode::Expanded),
            ("folder_mode = \"collapsed\"", FolderMode::Collapsed),
            ("folder_mode = \"expanded\"", FolderMode::Expanded),
            (
                "remember_folders = false\nfolder_mode = \"collapsed\"",
                FolderMode::Collapsed,
            ),
        ] {
            assert_eq!(mode_of(file), expected, "{file}");
        }
    }

    fn loaded_from(text: &str) -> LoadOutcome {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(LAYOUT_FILE_NAME), text).expect("write");
        store(&dir).load()
    }

    #[test]
    fn every_part_of_the_window_is_shown_by_default_and_a_file_without_view_keeps_it_so() {
        let all = [
            ViewItem::SessionList,
            ViewItem::Drawer,
            ViewItem::StatusBar,
            ViewItem::SessionHistory,
        ];
        let view = PanelLayout::default().view;
        assert!(all.iter().all(|item| view.shows(*item)));
        assert!(Slot::ALL.iter().all(|slot| view.shows_slot(*slot)));

        let outcome = loaded_from("schema_version = 2\nleft_open_on = \"click\"\n");
        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        assert_eq!(outcome.layout.view, ViewPrefs::default());

        let partial = loaded_from("schema_version = 2\n\n[view]\ndrawer = false\n");
        assert!(partial.notice.is_none(), "{:?}", partial.notice);
        assert!(!partial.layout.view.shows(ViewItem::Drawer));
        assert!(partial.layout.view.shows(ViewItem::SessionList));
        assert!(partial.layout.view.shows(ViewItem::StatusBar));
        assert!(partial.layout.view.shows(ViewItem::SessionHistory));
    }

    #[test]
    fn the_session_history_view_key_and_split_round_trip_and_an_old_file_gets_the_defaults() {
        let old =
            loaded_from("schema_version = 2\nleft_open_on = \"click\"\n\n[view]\ndrawer = false\n");
        assert!(old.notice.is_none(), "{:?}", old.notice);
        assert!(old.layout.view.shows(ViewItem::SessionHistory));
        assert_eq!(old.layout.history_split, HISTORY_SPLIT_DEFAULT);
        assert_eq!(HISTORY_SPLIT_DEFAULT, 0.25);

        let dir = tempfile::tempdir().expect("tempdir");
        let mut layout = sample();
        layout.view = layout.view.toggled(ViewItem::SessionHistory);
        layout.history_split = 0.4;
        store(&dir).save(&layout).expect("save");
        let text = std::fs::read_to_string(dir.path().join(LAYOUT_FILE_NAME)).expect("read");
        assert!(text.contains("session_history = false"), "{text}");
        assert!(text.contains("history_split = 0.4"), "{text}");
        let loaded = store(&dir).load().layout;
        assert_eq!(loaded, layout);
        assert!(!loaded.view.shows(ViewItem::SessionHistory));
        assert!(loaded.view.shows(ViewItem::SessionList), "only that item");
    }

    #[test]
    fn a_hand_edited_history_split_is_clamped_or_reset_on_load() {
        let load = |value: &str| {
            loaded_from(&format!("schema_version = 2\nhistory_split = {value}\n"))
                .layout
                .history_split
        };

        assert_eq!(load("0.0"), 0.05);
        assert_eq!(load("1.5"), 0.95);
        assert_eq!(load("nan"), HISTORY_SPLIT_DEFAULT);
        assert_eq!(load("0.6"), 0.6);
    }

    #[test]
    fn the_view_preferences_round_trip_through_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut layout = sample();
        layout.view = ViewPrefs::default()
            .toggled(ViewItem::SessionList)
            .toggled(ViewItem::StatusBar);

        store(&dir).save(&layout).expect("save");
        let loaded = store(&dir).load().layout;

        assert_eq!(loaded, layout);
        assert!(!loaded.view.shows_slot(Slot::Left));
        assert!(loaded.view.shows_slot(Slot::Bottom));
        assert!(!loaded.view.shows(ViewItem::StatusBar));
        assert_eq!(
            loaded
                .view
                .toggled(ViewItem::StatusBar)
                .toggled(ViewItem::StatusBar),
            loaded.view
        );
    }

    #[test]
    fn a_value_that_is_not_a_boolean_counts_as_shown_without_a_load_failure() {
        let outcome = loaded_from(
            "schema_version = 2\n\n[view]\nsession_list = \"no\"\ndrawer = false\nstatus_bar = 3\n",
        );

        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        assert!(outcome.layout.view.shows(ViewItem::SessionList));
        assert!(!outcome.layout.view.shows(ViewItem::Drawer));
        assert!(outcome.layout.view.shows(ViewItem::StatusBar));
    }

    #[test]
    fn an_unset_connect_width_is_not_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        store(&dir).save(&PanelLayout::default()).expect("save");

        let text = std::fs::read_to_string(dir.path().join(LAYOUT_FILE_NAME)).expect("read");
        assert!(!text.contains("connect_width"), "{text}");
    }

    #[test]
    fn an_unset_profile_list_split_is_not_written_and_loads_as_the_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        store(&dir).save(&PanelLayout::default()).expect("save");

        let text = std::fs::read_to_string(dir.path().join(LAYOUT_FILE_NAME)).expect("read");
        assert!(!text.contains("profile_list_split"), "{text}");
        let loaded = store(&dir).load().layout;
        assert_eq!(loaded.profile_list_split, None);
        assert_eq!(loaded.profile_list_split(), PROFILE_LIST_SPLIT_DEFAULT);
    }

    #[test]
    fn a_hand_edited_profile_list_split_is_clamped_or_reset_on_load() {
        let load = |value: &str| {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(
                dir.path().join(LAYOUT_FILE_NAME),
                format!("schema_version = 2\nprofile_list_split = {value}\n"),
            )
            .expect("write");
            store(&dir).load().layout.profile_list_split()
        };

        assert_eq!(load("0.0"), PROFILE_LIST_SPLIT_MIN);
        assert_eq!(load("5.0"), PROFILE_LIST_SPLIT_MAX);
        assert_eq!(load("nan"), PROFILE_LIST_SPLIT_DEFAULT);
        assert_eq!(load("0.3"), 0.3);
    }

    #[test]
    fn a_hand_edited_connect_width_is_clamped_or_reset_on_load() {
        let load = |value: &str| {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(
                dir.path().join(LAYOUT_FILE_NAME),
                format!("schema_version = 2\nconnect_width = {value}\n"),
            )
            .expect("write");
            store(&dir).load().layout.connect_width()
        };

        assert_eq!(load("10.0"), CONNECT_WIDTH_MIN);
        assert_eq!(load("100000.0"), CONNECT_WIDTH_MAX);
        assert_eq!(load("-4.0"), CONNECT_WIDTH_DEFAULT);
        assert_eq!(load("nan"), CONNECT_WIDTH_DEFAULT);
        assert_eq!(load("640.0"), 640.0);
    }

    #[test]
    fn the_file_split_defaults_are_3_3_4_for_the_drawer_and_a_quarter_high_transfers_in_tabs() {
        let split = PanelLayout::default().files_split();

        assert_eq!((split.drawer.local, split.drawer.server), (0.3, 0.3));
        assert!((split.drawer.transfers() - 0.4).abs() < 1e-6);
        assert_eq!(split.tab.top_columns, 0.5);
        assert_eq!(split.tab.transfers_height, 0.25);
    }

    #[test]
    fn file_splits_round_trip_and_an_unset_one_is_not_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        store(&dir).save(&PanelLayout::default()).expect("save");
        assert!(!written(&dir).contains("files_split"), "{}", written(&dir));

        let mut layout = sample();
        layout.files_split = Some(FileSplitPrefs {
            drawer: DrawerSplit {
                local: 0.25,
                server: 0.5,
            },
            tab: TabSplit {
                top_columns: 0.375,
                transfers_height: 0.5,
            },
        });
        store(&dir).save(&layout).expect("save");
        let loaded = store(&dir).load();

        assert!(loaded.notice.is_none(), "{:?}", loaded.notice);
        assert_eq!(loaded.layout, layout);
        assert_eq!(loaded.layout.files_split(), layout.files_split.unwrap());
    }

    #[test]
    fn an_old_file_without_file_splits_loads_unchanged_with_the_defaults() {
        let old = "schema_version = 2\nleft_open_on = \"click\"\nconnect_width = 640.0\n\
                   [bottom]\nvisible = true\nsize = 260.0\n";
        let outcome = loaded_from(old);

        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        assert_eq!(outcome.layout.files_split, None);
        assert_eq!(outcome.layout.files_split(), FileSplitPrefs::default());
        assert_eq!(outcome.layout.left_open_on, OpenOn::Click);
        assert_eq!(outcome.layout.connect_width, Some(640.0));
        assert_eq!(outcome.layout.bottom.size, 260.0);
        assert_eq!(
            outcome.layout.schema_version,
            PanelLayout::LAYOUT_SCHEMA_VERSION
        );
    }

    #[test]
    fn hand_edited_file_splits_are_clamped_and_a_missing_value_is_its_default() {
        let split = |text: &str| {
            loaded_from(&format!("schema_version = 2\n{text}"))
                .layout
                .files_split()
        };

        let tab = split("[files_split.tab]\ntransfers_height = 0.6\n");
        assert_eq!(tab.tab.transfers_height, 0.6);
        assert_eq!(tab.tab.top_columns, 0.5, "missing: the default");
        assert_eq!(
            tab.drawer,
            DrawerSplit::DEFAULT,
            "missing table: the defaults"
        );

        let wild = split(
            "[files_split.tab]\ntop_columns = -3.0\ntransfers_height = nan\n\
             [files_split.drawer]\nlocal = nan\nserver = 0.0\n",
        );
        assert_eq!(wild.tab.top_columns, FILE_SPLIT_MIN);
        assert_eq!(wild.tab.transfers_height, 0.25);
        assert_eq!(wild.drawer.local, 0.3);
        assert_eq!(wild.drawer.server, FILE_SPLIT_MIN);

        let wide = split("[files_split.drawer]\nlocal = 0.8\nserver = 0.8\n");
        assert!(
            (wide.drawer.local - wide.drawer.server).abs() < 1e-6,
            "{wide:?}"
        );
        assert!(
            (wide.drawer.transfers() - FILE_SPLIT_MIN).abs() < 1e-6,
            "Transfers keeps its share: {wide:?}"
        );

        let huge = split("[files_split.tab]\ntop_columns = 7.0\ntransfers_height = 1.0\n");
        assert_eq!(huge.tab.top_columns, 1.0 - FILE_SPLIT_MIN);
        assert_eq!(huge.tab.transfers_height, 1.0 - FILE_SPLIT_MIN);
    }

    fn customised() -> PanelPref {
        PanelPref {
            pinned: false,
            collapsed: false,
            close_on_action: false,
        }
    }

    fn ids(names: &[&str]) -> BTreeSet<PanelId> {
        names.iter().map(|name| PanelId::new(*name)).collect()
    }

    #[test]
    fn forgetting_a_panel_removes_only_its_preferences() {
        let mut layout = sample();
        *layout.panel_mut(&PanelId::new("sftp-1")) = customised();

        layout.forget(&PanelId::new("sftp-1"));

        assert!(!layout.panels.contains_key("sftp-1"));
        assert!(layout.panels.contains_key("tree"));
        layout.forget(&PanelId::new("sftp-1"));
    }

    #[test]
    fn pruning_keeps_registered_and_customised_entries_and_drops_defaults() {
        let mut layout = PanelLayout::default();
        *layout.panel_mut(&PanelId::new("tree")) = PanelPref::default();
        *layout.panel_mut(&PanelId::new("kept")) = customised();
        *layout.panel_mut(&PanelId::new("gone")) = PanelPref::default();

        layout.prune_unregistered(&ids(&["tree"]));

        let left: Vec<_> = layout.panels.keys().map(String::as_str).collect();
        assert_eq!(left, ["kept", "tree"]);
    }

    #[test]
    fn pruning_caps_the_customised_unregistered_entries() {
        let mut layout = PanelLayout::default();
        for n in 0..MAX_UNREGISTERED_PREFS + 10 {
            *layout.panel_mut(&PanelId::new(format!("sftp-{n:03}"))) = customised();
        }
        *layout.panel_mut(&PanelId::new("zz-registered")) = customised();

        layout.prune_unregistered(&ids(&["zz-registered"]));

        assert_eq!(layout.panels.len(), MAX_UNREGISTERED_PREFS + 1);
        assert!(
            layout.panels.contains_key("sftp-000"),
            "the first in id order stay"
        );
        assert!(!layout.panels.contains_key("sftp-073"));
        assert!(layout.panels.contains_key("zz-registered"));
    }

    #[test]
    fn a_missing_file_gives_the_defaults_without_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");

        let outcome = store(&dir).load();

        assert_eq!(outcome.layout, PanelLayout::default());
        assert!(outcome.notice.is_none());
    }

    #[test]
    fn a_corrupt_file_gives_the_defaults_and_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(dir.path().join(LAYOUT_FILE_NAME), "not [ toml").expect("write");

        let outcome = store.load();

        assert_eq!(outcome.layout, PanelLayout::default());
        assert!(outcome.notice.is_some());
    }

    #[test]
    fn a_corrupt_file_falls_back_to_the_newest_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        let layout = sample();
        store.save(&layout).expect("first save");
        // The second save backs up the first, valid, file.
        store.save(&layout).expect("second save");
        std::fs::write(dir.path().join(LAYOUT_FILE_NAME), "\0\0 garbage").expect("corrupt");

        let outcome = store.load();

        assert_eq!(outcome.layout, layout);
        assert!(outcome.notice.is_some(), "restoring a backup is reported");
    }

    #[test]
    fn out_of_range_and_non_finite_sizes_are_clamped_on_load() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        let mut layout = PanelLayout::default();
        layout.left.size = 5.0;
        layout.bottom.size = 1.0e9;
        store.save(&layout).expect("save");

        let loaded = store.load().layout;

        assert_eq!(loaded.left.size, Slot::Left.min_size());
        assert_eq!(loaded.bottom.size, Slot::Bottom.max_size());

        layout.bottom.size = f32::NAN;
        store.save(&layout).expect("save");

        assert_eq!(store.load().layout.bottom.size, Slot::Bottom.default_size());
    }

    #[test]
    fn a_file_with_the_removed_right_table_loads_without_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 1\n\n[left]\nvisible = false\nsize = 300.0\n\n\
             [right]\nvisible = false\nsize = 300.0\n\n[bottom]\nvisible = false\nsize = 200.0\n",
        )
        .expect("write");

        let outcome = store.load();

        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        assert!(!outcome.layout.left.visible);
        assert_eq!(outcome.layout.left.size, 300.0);
        assert!(!outcome.layout.bottom.visible);
        assert_eq!(outcome.layout.bottom.size, 200.0);

        store.save(&outcome.layout).expect("save");
        let rewritten = std::fs::read_to_string(dir.path().join(LAYOUT_FILE_NAME)).expect("read");
        assert!(!rewritten.contains("[right]"), "{rewritten}");
    }

    fn written(dir: &tempfile::TempDir) -> String {
        std::fs::read_to_string(dir.path().join(LAYOUT_FILE_NAME)).expect("read")
    }

    #[test]
    fn a_version_2_file_with_an_open_drawer_loads_with_the_drawer_closed_and_drops_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 2\nleft_open_on = \"click\"\ndrawer = \"scripts\"\n\n\
             [bottom]\nvisible = true\nsize = 200.0\n",
        )
        .expect("write");

        let outcome = store.load();

        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        assert_eq!(outcome.layout.drawer, None);
        assert_eq!(
            outcome.layout.left_open_on,
            OpenOn::Click,
            "the rest of the file is kept"
        );
        assert_eq!(outcome.layout.bottom.size, 200.0);

        store.save(&outcome.layout).expect("save");
        assert!(
            !written(&dir).contains("drawer = \"scripts\""),
            "{}",
            written(&dir)
        );
        assert!(
            written(&dir).contains("schema_version = 2"),
            "{}",
            written(&dir)
        );
    }

    #[test]
    fn a_version_1_file_loads_with_the_drawer_closed_and_no_bottom_pins() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 1\nleft_open_on = \"click\"\n\n[left]\nvisible = true\nsize = 300.0\n\n\
             [bottom]\nvisible = true\nsize = 200.0\n\n\
             [panels.command-panel]\npinned = false\n\n[panels.button-bars]\ncollapsed = true\n\n\
             [panels.scripts]\npinned = false\n\n[panels.\"sftp:host#0\"]\ncollapsed = true\n\n\
             [panels.session-tree]\npinned = false\n",
        )
        .expect("write");

        let outcome = store.load();

        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        let layout = outcome.layout;
        assert_eq!(layout.schema_version, PanelLayout::LAYOUT_SCHEMA_VERSION);
        assert_eq!(layout.drawer, None);
        assert_eq!(layout.left_open_on, OpenOn::Click);
        assert_eq!(layout.bottom.size, 200.0, "the drawer keeps the old height");
        let ids: Vec<_> = layout.panels.keys().map(String::as_str).collect();
        assert_eq!(ids, ["session-tree"], "left panels keep their flags");

        store.save(&layout).expect("save");
        assert!(
            written(&dir).contains("schema_version = 2"),
            "{}",
            written(&dir)
        );
    }

    #[test]
    fn a_file_from_a_newer_version_falls_back_to_the_defaults_with_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 3\n\n[left]\nsize = 300.0\n",
        )
        .expect("write");

        let outcome = store.load();

        assert_eq!(outcome.layout, PanelLayout::default());
        assert!(outcome.notice.is_some());
    }

    #[test]
    fn a_partial_file_keeps_the_defaults_for_missing_fields() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 1\n\n[panels.tree]\npinned = false\n\n[bottom]\nvisible = false\n",
        )
        .expect("write");

        let layout = store.load().layout;

        let tree = layout.panel(&PanelId::new("tree"));
        assert!(!tree.pinned);
        assert!(!tree.collapsed);
        assert_eq!(layout.left, PanelLayout::default().left);
        assert!(!layout.bottom.visible);
        assert_eq!(layout.bottom.size, Slot::Bottom.default_size());
    }

    #[test]
    fn the_retired_edge_labels_key_is_ignored_and_not_written_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(&dir);
        std::fs::write(
            dir.path().join(LAYOUT_FILE_NAME),
            "schema_version = 2\nedge_labels = true\n",
        )
        .expect("write");

        let outcome = store.load();

        assert!(outcome.notice.is_none(), "{:?}", outcome.notice);
        assert_eq!(outcome.layout, PanelLayout::default());

        store.save(&outcome.layout).expect("save");
        assert!(!written(&dir).contains("edge_labels"), "{}", written(&dir));
    }
}
