//! The state of one file pane (local or remote) of the file browser, without any UI or I/O of its
//! own: which folder it shows, the sorted entries, the selection and whether a listing is loading.
//! The browser loads listings asynchronously and hands the results back through
//! [`Pane::finish_load`], which drops results from loads that have been superseded.

use std::collections::HashSet;
use std::fmt::Display;
use std::path::Path;
use std::time::SystemTime;

use chrono::{Local, TimeZone};
use transitus_ssh::sftp::{EntryKind, FileEntry};
use transitus_ssh::transfer::paths::{remote_join, remote_parent};

use super::MAX_ROWS;
use super::complete::{Completion, PathCompletion, PathStyle};
use super::selection::Selection;
use crate::local_time::LocalTime;
use crate::widgets::key_select::SelectMove;

/// Which pane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Side {
    /// This computer.
    Local,
    /// The server.
    Remote,
}

/// A folder and what is in it, as one load returned it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    /// The folder's absolute path.
    pub path: String,
    pub entries: Vec<FileEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Load {
    Idle,
    Loading,
    /// The last load failed; the text is safe to show. The previous entries stay visible.
    Failed(String),
}

/// One pane.
#[derive(Debug)]
pub struct Pane {
    side: Side,
    path: String,
    /// What the path box contains (edited but not submitted yet).
    input: String,
    entries: Vec<FileEntry>,
    /// Only entries whose name contains this (ignoring case) are shown; empty shows all.
    filter: String,
    selection: Selection,
    load: Load,
    generation: u64,
    /// The folder names the path box offers for folders other than the one shown.
    completion: PathCompletion,
    /// The list's scroll offset and visible height as the view last reported them.
    viewport: Option<Viewport>,
}

/// How far the list is scrolled and how tall its visible part is, in logical pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Viewport {
    pub offset: f32,
    pub height: f32,
}

impl Pane {
    pub fn new(side: Side, path: impl Into<String>) -> Self {
        let path = path.into();
        Self {
            side,
            input: path.clone(),
            path,
            entries: Vec::new(),
            filter: String::new(),
            selection: Selection::default(),
            load: Load::Idle,
            generation: 0,
            completion: PathCompletion::default(),
            viewport: None,
        }
    }

    /// The folder shown (the last one loaded).
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn input(&self) -> &str {
        &self.input
    }

    pub fn set_input(&mut self, text: String) {
        self.input = text;
    }

    /// Every entry of the folder, whatever the filter hides.
    pub fn entries(&self) -> &[FileEntry] {
        &self.entries
    }

    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// The entries the filter lets through, in listing order and before the row cap.
    pub fn matching(&self) -> impl Iterator<Item = &FileEntry> {
        let needle = self.filter.to_lowercase();
        self.entries
            .iter()
            .filter(move |entry| needle.is_empty() || entry.name.to_lowercase().contains(&needle))
    }

    /// Whether the view draws the row of `name`: it passes the filter and is within the cap.
    pub fn is_visible(&self, name: &str) -> bool {
        self.matching()
            .take(MAX_ROWS)
            .any(|entry| entry.name == name)
    }

    /// Sets the filter. Selected rows that are no longer drawn are dropped (returns `true`), so
    /// no action can reach an entry the user cannot see.
    pub fn set_filter(&mut self, text: String) -> bool {
        self.filter = text;
        self.prune_selection()
    }

    /// Drops the selected names the view does not draw; whether any went.
    fn prune_selection(&mut self) -> bool {
        let drawn: HashSet<String> = self
            .matching()
            .take(MAX_ROWS)
            .map(|entry| entry.name.clone())
            .collect();
        let before = self.selection.len();
        self.selection.retain(|name| drawn.contains(name));
        self.selection.len() != before
    }

    pub fn load(&self) -> &Load {
        &self.load
    }

    /// Starts a load and returns its ticket, to pass to [`finish_load`](Self::finish_load).
    pub fn begin_load(&mut self) -> u64 {
        self.generation += 1;
        self.load = Load::Loading;
        self.completion.clear();
        self.generation
    }

    /// The folders the path box offers for what is typed in it: the shown folder's own entries,
    /// or the names last listed for the folder the text asks about.
    pub fn offers(&self, style: PathStyle) -> Vec<Completion> {
        let Some(split) = style.split(&self.input, &self.path) else {
            return Vec::new();
        };
        if self.load == Load::Loading {
            return Vec::new();
        }
        if split.dir == self.path {
            let folders = self.entries.iter().filter(|e| e.kind == EntryKind::Dir);
            style.offers(&split, folders.map(|e| e.name.as_str()))
        } else {
            let names = self.completion.names_of(&split.dir).unwrap_or_default();
            style.offers(&split, names.iter().map(String::as_str))
        }
    }

    /// The folder to list for the path box and the ticket of that listing, when what is typed
    /// asks about a folder that is neither shown nor listed and no listing is under way.
    pub fn next_completion(&mut self, style: PathStyle) -> Option<(String, u64)> {
        if self.load == Load::Loading {
            return None;
        }
        let split = style.split(&self.input, &self.path)?;
        if split.dir == self.path {
            return None;
        }
        let ticket = self.completion.begin(&split.dir)?;
        Some((split.dir, ticket))
    }

    pub fn completion_mut(&mut self) -> &mut PathCompletion {
        &mut self.completion
    }

    /// Applies the result of the load `ticket`; ignored (returns `false`) when a newer load has
    /// started since.
    pub fn finish_load(&mut self, ticket: u64, result: Result<Listing, String>) -> bool {
        if ticket != self.generation {
            return false;
        }
        match result {
            Ok(listing) => {
                if listing.path != self.path {
                    self.filter.clear();
                }
                self.path = listing.path;
                self.input.clone_from(&self.path);
                self.entries = sorted(listing.entries);
                self.prune_selection();
                self.load = Load::Idle;
            }
            Err(message) => self.load = Load::Failed(message),
        }
        true
    }

    /// The selected name when exactly one row is selected (`None` for none or several), so the
    /// actions on a single item never guess among several.
    pub fn selected(&self) -> Option<&str> {
        self.selection.only()
    }

    pub fn selected_entry(&self) -> Option<&FileEntry> {
        self.entry(self.selected()?)
    }

    pub fn selection_len(&self) -> usize {
        self.selection.len()
    }

    pub fn is_selected(&self, name: &str) -> bool {
        self.selection.contains(name)
    }

    /// The selected names in listing order.
    pub fn selected_names(&self) -> Vec<&str> {
        self.matching()
            .take(MAX_ROWS)
            .filter(|entry| self.selection.contains(&entry.name))
            .map(|entry| entry.name.as_str())
            .collect()
    }

    /// The row the keyboard moves from and the view scrolls to.
    pub fn cursor(&self) -> Option<&str> {
        self.selection.cursor()
    }

    /// The row the context menu opens on: the cursor when it is selected, else the first
    /// selected row.
    pub fn menu_row(&self) -> Option<&str> {
        self.cursor()
            .filter(|name| self.is_selected(name))
            .or_else(|| self.selected_names().first().copied())
    }

    /// Makes the menu row the cursor; whether there is one.
    pub fn focus_menu_row(&mut self) -> bool {
        let Some(name) = self.menu_row().map(ToOwned::to_owned) else {
            return false;
        };
        self.selection.move_cursor(&name);
        true
    }

    /// Selects only the row of `name` if the view draws it (a plain click).
    pub fn select(&mut self, name: &str) {
        if self.is_visible(name) {
            self.selection.set_one(name);
        }
    }

    /// Flips the row of `name` in the selection if the view draws it (Ctrl+click).
    pub fn toggle(&mut self, name: &str) {
        if self.is_visible(name) {
            self.selection.toggle(name);
        }
    }

    /// Makes the cursor the row of `name` without changing what is selected (a right click on a
    /// row that is already part of the selection).
    pub fn point_at(&mut self, name: &str) {
        if self.is_selected(name) {
            self.selection.move_cursor(name);
        }
    }

    /// Selects the rows from the anchor to the row of `name` (Shift+click). Without an anchor it
    /// selects just that row. Returns whether the selection changed.
    pub fn select_range(&mut self, name: &str) -> bool {
        self.select_through(name, MAX_ROWS)
    }

    fn select_through(&mut self, name: &str, limit: usize) -> bool {
        let shown: Vec<&str> = self
            .matching()
            .take(limit)
            .map(|entry| entry.name.as_str())
            .collect();
        let Some(to) = shown.iter().position(|shown| *shown == name) else {
            return false;
        };
        let Some(from) = self
            .selection
            .anchor()
            .and_then(|anchor| shown.iter().position(|shown| *shown == anchor))
        else {
            let changed = self.selection.only() != Some(name);
            self.selection.set_one(name);
            return changed;
        };
        let range: Vec<String> = shown[from.min(to)..=from.max(to)]
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        let changed = self.selection.cursor() != Some(name)
            || range.len() != self.selection.len()
            || range.iter().any(|name| !self.selection.contains(name));
        self.selection.set_range(range, name);
        changed
    }

    /// Moves the cursor one step among the first `limit` matching entries and selects from the
    /// anchor to it (Shift+arrows). Returns whether the selection changed.
    pub fn extend(&mut self, step: SelectMove, limit: usize) -> bool {
        let Some(target) = self.step_target(step, limit) else {
            return false;
        };
        self.select_through(&target, limit)
    }

    /// Selects every row the view draws among the first `limit` (Ctrl+A). Returns whether the
    /// selection changed.
    pub fn select_all(&mut self, limit: usize) -> bool {
        let names: Vec<String> = self
            .matching()
            .take(limit)
            .map(|entry| entry.name.clone())
            .collect();
        let Some(first) = names.first().cloned() else {
            return false;
        };
        let changed = names.len() != self.selection.len();
        self.selection.set_all(names, &first);
        changed
    }

    /// Reduces several selected rows to the menu row (Escape). Returns whether it changed.
    pub fn collapse(&mut self) -> bool {
        if self.selection_len() < 2 {
            return false;
        }
        let Some(keep) = self.menu_row().map(ToOwned::to_owned) else {
            return false;
        };
        self.selection.set_one(&keep);
        true
    }

    pub fn entry(&self, name: &str) -> Option<&FileEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Moves the cursor one step among the first `limit` matching entries (the ones the view
    /// draws) and selects only the row it lands on. It stops at the ends; with no cursor `Next`
    /// and `First` pick the first entry and `Previous` and `Last` the last. Returns whether the
    /// selection changed.
    pub fn move_selection(&mut self, step: SelectMove, limit: usize) -> bool {
        let Some(target) = self.step_target(step, limit) else {
            return self.collapse();
        };
        self.selection.set_one(&target);
        true
    }

    /// The name the cursor lands on after `step` among the first `limit` matching entries.
    fn step_target(&self, step: SelectMove, limit: usize) -> Option<String> {
        let shown: Vec<&FileEntry> = self.matching().take(limit).collect();
        let current = self
            .selection
            .cursor()
            .and_then(|name| shown.iter().find(|e| e.name == name));
        step.target(&shown, current).map(|e| e.name.clone())
    }

    /// Remembers what the view reported about the list's scroll position.
    pub fn set_viewport(&mut self, viewport: Viewport) {
        self.viewport = Some(viewport);
    }

    /// The scroll offset that brings the cursor row (`row_height` tall, rows start at the top
    /// of the list) into view with the least movement, or `None` when it already is, there is no
    /// cursor or the view has not reported its size yet.
    pub fn reveal_offset(&self, row_height: f32) -> Option<f32> {
        let viewport = self.viewport.filter(|v| v.height > 0.0)?;
        let name = self.selection.cursor()?;
        let index = self.matching().position(|e| e.name == name)?;
        let top = index as f32 * row_height;
        let bottom = top + row_height;
        if top < viewport.offset {
            Some(top)
        } else if bottom > viewport.offset + viewport.height {
            Some(bottom - viewport.height)
        } else {
            None
        }
    }

    /// The folder above the shown one, if there is one.
    pub fn parent(&self) -> Option<String> {
        match self.side {
            Side::Remote => remote_parent(&self.path),
            Side::Local => Path::new(&self.path)
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(|parent| parent.to_string_lossy().into_owned()),
        }
    }

    /// The path of the entry `name` in the shown folder.
    pub fn child(&self, name: &str) -> String {
        match self.side {
            Side::Remote => remote_join(&self.path, name),
            Side::Local => Path::new(&self.path)
                .join(name)
                .to_string_lossy()
                .into_owned(),
        }
    }
}

/// Folders first, then by name ignoring case (ties broken by the exact name).
pub fn sorted(mut entries: Vec<FileEntry>) -> Vec<FileEntry> {
    entries.sort_by(|a, b| {
        (!a.is_dir())
            .cmp(&!b.is_dir())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    entries
}

/// Lists a local folder. Names that are not valid text cannot be transferred and are left out.
pub fn list_local(path: &Path) -> std::io::Result<Listing> {
    let absolute = std::path::absolute(path)?;
    let mut entries = Vec::new();
    for item in std::fs::read_dir(&absolute)? {
        let item = item?;
        let Ok(name) = item.file_name().into_string() else {
            continue;
        };
        let Ok(file_type) = item.file_type() else {
            continue;
        };
        let kind = local_kind(file_type);
        let meta = item.metadata().ok();
        entries.push(FileEntry {
            name,
            kind,
            size: meta
                .as_ref()
                .filter(|_| kind == EntryKind::File)
                .map(std::fs::Metadata::len),
            mode: meta.as_ref().map(local_mode),
            modified: meta.and_then(|m| m.modified().ok()),
        });
    }
    Ok(Listing {
        path: absolute.to_string_lossy().into_owned(),
        entries: sorted(entries),
    })
}

/// What a local entry is; a link is reported as a link, never followed.
pub fn local_kind(file_type: std::fs::FileType) -> EntryKind {
    if file_type.is_symlink() {
        EntryKind::Symlink
    } else if file_type.is_dir() {
        EntryKind::Dir
    } else if file_type.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    }
}

/// The permission bits on Unix. Windows has no such bits; the read-only attribute is the only
/// thing that maps, so it is reported as `0o444` or `0o666` and shown as read-only or
/// read-write (see `strings::sftp_permissions`).
#[cfg(unix)]
fn local_mode(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn local_mode(meta: &std::fs::Metadata) -> u32 {
    if meta.permissions().readonly() {
        0o444
    } else {
        0o666
    }
}

/// Whether the local permission column shows POSIX bits (Unix) or only read-only/read-write.
pub const LOCAL_HAS_POSIX_MODES: bool = cfg!(unix);

/// `2026-09-29 14:03` in the local time zone; `-` when unknown.
pub fn format_mtime(time: Option<SystemTime>) -> String {
    format_mtime_in(time, &Local)
}

fn format_mtime_in<Tz>(time: Option<SystemTime>, zone: &Tz) -> String
where
    Tz: TimeZone,
    Tz::Offset: Display,
{
    time.map_or_else(|| "-".to_owned(), |at| LocalTime::format_in(at, zone))
}

/// A time `secs` after the epoch, for tests.
#[cfg(test)]
pub fn epoch_plus(secs: u64) -> SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)
}

#[cfg(test)]
mod tests {
    use chrono::FixedOffset;

    use super::*;

    fn entry(name: &str, kind: EntryKind) -> FileEntry {
        FileEntry {
            name: name.to_owned(),
            kind,
            size: Some(1),
            mode: Some(0o644),
            modified: None,
        }
    }

    fn listing(path: &str, names: &[(&str, EntryKind)]) -> Listing {
        Listing {
            path: path.to_owned(),
            entries: names.iter().map(|(n, k)| entry(n, *k)).collect(),
        }
    }

    #[test]
    fn folders_sort_first_then_by_name_ignoring_case() {
        let sorted = sorted(vec![
            entry("b.txt", EntryKind::File),
            entry("Zeta", EntryKind::Dir),
            entry("A.txt", EntryKind::File),
            entry("alpha", EntryKind::Dir),
        ]);
        let names: Vec<_> = sorted.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["alpha", "Zeta", "A.txt", "b.txt"]);
    }

    #[test]
    fn a_finished_load_replaces_the_entries_and_the_path() {
        let mut pane = Pane::new(Side::Remote, "/home/me");
        let ticket = pane.begin_load();
        assert_eq!(pane.load(), &Load::Loading);

        let applied = pane.finish_load(
            ticket,
            Ok(listing(
                "/srv",
                &[("b", EntryKind::File), ("a", EntryKind::Dir)],
            )),
        );

        assert!(applied);
        assert_eq!(pane.path(), "/srv");
        assert_eq!(pane.input(), "/srv");
        assert_eq!(pane.entries()[0].name, "a");
        assert_eq!(pane.load(), &Load::Idle);
    }

    #[test]
    fn a_result_from_a_superseded_load_is_ignored() {
        let mut pane = Pane::new(Side::Remote, "/");
        let first = pane.begin_load();
        let second = pane.begin_load();

        assert!(!pane.finish_load(first, Ok(listing("/old", &[]))));
        assert_eq!(
            pane.load(),
            &Load::Loading,
            "still waiting for the newer load"
        );
        assert!(pane.finish_load(second, Ok(listing("/new", &[]))));
        assert_eq!(pane.path(), "/new");
    }

    #[test]
    fn a_failed_load_keeps_the_old_entries_and_says_why() {
        let mut pane = Pane::new(Side::Remote, "/");
        let ticket = pane.begin_load();
        pane.finish_load(ticket, Ok(listing("/a", &[("f", EntryKind::File)])));
        let ticket = pane.begin_load();

        pane.finish_load(ticket, Err("permission denied".to_owned()));

        assert_eq!(pane.load(), &Load::Failed("permission denied".to_owned()));
        assert_eq!(pane.path(), "/a");
        assert_eq!(pane.entries().len(), 1);
    }

    #[test]
    fn the_selection_survives_a_reload_only_while_the_entry_exists() {
        let mut pane = Pane::new(Side::Remote, "/");
        let ticket = pane.begin_load();
        pane.finish_load(
            ticket,
            Ok(listing(
                "/",
                &[("a", EntryKind::File), ("b", EntryKind::File)],
            )),
        );
        pane.select("a");
        pane.select("missing");
        assert_eq!(pane.selected(), Some("a"));

        let ticket = pane.begin_load();
        pane.finish_load(ticket, Ok(listing("/", &[("a", EntryKind::File)])));
        assert_eq!(pane.selected(), Some("a"));

        let ticket = pane.begin_load();
        pane.finish_load(ticket, Ok(listing("/", &[("b", EntryKind::File)])));
        assert_eq!(pane.selected(), None);
    }

    fn pane_with(names: &[&str]) -> Pane {
        let mut pane = Pane::new(Side::Remote, "/");
        let ticket = pane.begin_load();
        let entries: Vec<_> = names.iter().map(|n| (*n, EntryKind::File)).collect();
        pane.finish_load(ticket, Ok(listing("/", &entries)));
        pane
    }

    #[test]
    fn the_selection_steps_through_the_entries_and_stops_at_the_ends() {
        let mut pane = pane_with(&["a", "b", "c"]);

        assert!(pane.move_selection(SelectMove::Next, 10));
        assert_eq!(
            pane.selected(),
            Some("a"),
            "nothing selected: Down picks the first"
        );
        assert!(pane.move_selection(SelectMove::Next, 10));
        assert!(pane.move_selection(SelectMove::Next, 10));
        assert_eq!(pane.selected(), Some("c"));
        assert!(
            !pane.move_selection(SelectMove::Next, 10),
            "no wrap past the end"
        );
        assert_eq!(pane.selected(), Some("c"));
        assert!(pane.move_selection(SelectMove::Previous, 10));
        assert_eq!(pane.selected(), Some("b"));
        assert!(pane.move_selection(SelectMove::First, 10));
        assert_eq!(pane.selected(), Some("a"));
        assert!(
            !pane.move_selection(SelectMove::Previous, 10),
            "no wrap past the start"
        );
        assert!(pane.move_selection(SelectMove::Last, 10));
        assert_eq!(pane.selected(), Some("c"));
    }

    #[test]
    fn up_with_nothing_selected_picks_the_last_entry_and_an_empty_pane_stays_empty() {
        let mut pane = pane_with(&["a", "b"]);
        assert!(pane.move_selection(SelectMove::Previous, 10));
        assert_eq!(pane.selected(), Some("b"));

        let mut empty = pane_with(&[]);
        for step in [SelectMove::Next, SelectMove::Last, SelectMove::Previous] {
            assert!(!empty.move_selection(step, 10));
        }
        assert_eq!(empty.selected(), None);
    }

    #[test]
    fn the_selection_never_moves_onto_a_row_the_view_does_not_draw() {
        let mut pane = pane_with(&["a", "b", "c", "d"]);

        assert!(pane.move_selection(SelectMove::Last, 2));
        assert_eq!(pane.selected(), Some("b"));
        assert!(!pane.move_selection(SelectMove::Next, 2));
        assert_eq!(pane.selected(), Some("b"));
    }

    #[test]
    fn scrolling_reveals_a_selected_row_with_the_least_movement() {
        let mut pane = pane_with(&["a", "b", "c", "d", "e", "f"]);
        // Three rows of 10 fit; the list is scrolled down by one row.
        pane.set_viewport(Viewport {
            offset: 10.0,
            height: 30.0,
        });

        pane.select("a");
        assert_eq!(
            pane.reveal_offset(10.0),
            Some(0.0),
            "above the view: align to the top"
        );
        pane.select("b");
        assert_eq!(pane.reveal_offset(10.0), None, "the first visible row");
        pane.select("d");
        assert_eq!(pane.reveal_offset(10.0), None, "the last visible row");
        pane.select("e");
        assert_eq!(
            pane.reveal_offset(10.0),
            Some(20.0),
            "below the view: align to the bottom"
        );
        pane.select("f");
        assert_eq!(pane.reveal_offset(10.0), Some(30.0));
    }

    #[test]
    fn nothing_scrolls_before_the_view_reported_its_size_or_without_a_selection() {
        let mut pane = pane_with(&["a", "b"]);
        pane.select("b");
        assert_eq!(pane.reveal_offset(10.0), None, "no viewport yet");

        pane.set_viewport(Viewport {
            offset: 0.0,
            height: 0.0,
        });
        assert_eq!(
            pane.reveal_offset(10.0),
            None,
            "a zero-height viewport is unknown"
        );

        let mut none = pane_with(&["a"]);
        none.set_viewport(Viewport {
            offset: 0.0,
            height: 5.0,
        });
        assert_eq!(none.reveal_offset(10.0), None, "nothing selected");
    }

    #[test]
    fn toggling_adds_and_removes_rows_and_only_a_single_row_is_the_selected_one() {
        let mut pane = pane_with(&["a", "b", "c", "d"]);
        pane.select("a");

        pane.toggle("c");
        assert_eq!(pane.selected_names(), ["a", "c"]);
        assert_eq!(pane.selection_len(), 2);
        assert_eq!(pane.selected(), None, "several rows: no single selection");
        assert!(pane.is_selected("c") && !pane.is_selected("b"));
        assert_eq!(pane.cursor(), Some("c"));

        pane.toggle("a");
        assert_eq!(pane.selected_names(), ["c"]);
        assert_eq!(pane.selected(), Some("c"));

        pane.toggle("c");
        assert_eq!(pane.selection_len(), 0);
        assert_eq!(pane.selected(), None);
        pane.toggle("missing");
        assert_eq!(pane.selection_len(), 0, "a row that does not exist");
    }

    #[test]
    fn a_range_runs_from_the_anchor_in_both_directions_and_replaces_the_last_range() {
        let mut pane = pane_with(&["a", "b", "c", "d", "e"]);
        pane.select("c");

        assert!(pane.select_range("a"));
        assert_eq!(pane.selected_names(), ["a", "b", "c"]);
        assert_eq!(pane.cursor(), Some("a"));

        assert!(pane.select_range("e"));
        assert_eq!(
            pane.selected_names(),
            ["c", "d", "e"],
            "the anchor stays on c, so the earlier range does not stay"
        );
        assert!(!pane.select_range("e"), "the same range again is no change");

        let mut fresh = pane_with(&["a", "b", "c"]);
        assert!(fresh.select_range("b"), "no anchor: just that row");
        assert_eq!(fresh.selected_names(), ["b"]);
        assert!(!fresh.select_range("missing"));
        assert_eq!(fresh.selected_names(), ["b"]);
    }

    #[test]
    fn extending_grows_and_shrinks_the_range_around_the_anchor() {
        let mut pane = pane_with(&["a", "b", "c", "d"]);
        pane.select("b");

        assert!(pane.extend(SelectMove::Next, 10));
        assert!(pane.extend(SelectMove::Next, 10));
        assert_eq!(pane.selected_names(), ["b", "c", "d"]);
        assert!(!pane.extend(SelectMove::Next, 10), "stops at the end");
        assert!(pane.extend(SelectMove::Previous, 10));
        assert_eq!(pane.selected_names(), ["b", "c"]);
        assert!(pane.extend(SelectMove::Previous, 10));
        assert_eq!(pane.selected_names(), ["b"]);
        assert!(pane.extend(SelectMove::Previous, 10));
        assert_eq!(pane.selected_names(), ["a", "b"]);
        assert!(pane.extend(SelectMove::Last, 10));
        assert_eq!(pane.selected_names(), ["b", "c", "d"]);
        assert!(pane.extend(SelectMove::First, 10));
        assert_eq!(pane.selected_names(), ["a", "b"]);

        let mut none = pane_with(&["a", "b"]);
        assert!(none.extend(SelectMove::Next, 10), "nothing selected: first");
        assert_eq!(none.selected_names(), ["a"]);
    }

    #[test]
    fn select_all_takes_only_the_rows_the_view_draws() {
        let mut pane = pane_with(&["apple", "bean", "cherry", "date"]);

        assert!(pane.select_all(3));
        assert_eq!(pane.selected_names(), ["apple", "bean", "cherry"]);
        assert!(!pane.select_all(3), "again: no change");

        assert!(pane.set_filter("AN".to_owned()), "rows were dropped");
        assert_eq!(pane.selected_names(), ["bean"]);
        assert_eq!(
            pane.selected(),
            Some("bean"),
            "one row left: a single selection"
        );

        assert!(!pane.select_all(10), "only bean is drawn and selected");
        pane.set_filter("rr".to_owned());
        assert_eq!(pane.selection_len(), 0, "bean is hidden too");
        assert!(pane.select_all(10));
        assert_eq!(pane.selected_names(), ["cherry"]);
    }

    #[test]
    fn rows_beyond_the_cap_or_hidden_by_the_filter_cannot_be_selected() {
        let names: Vec<String> = (0..MAX_ROWS + 3).map(|i| format!("f{i:05}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut pane = pane_with(&refs);
        let beyond = names.last().unwrap().clone();

        pane.select(&beyond);
        pane.toggle(&beyond);
        assert_eq!(pane.selection_len(), 0);
        assert!(pane.select_all(MAX_ROWS));
        assert_eq!(pane.selection_len(), MAX_ROWS);
        assert!(!pane.is_selected(&beyond));
        pane.select("f00000");
        assert!(!pane.select_range(&beyond), "a hidden end of a range");
        assert_eq!(pane.selected_names(), ["f00000"]);

        pane.set_filter("f0000".to_owned());
        pane.select("f00001");
        assert!(pane.select_all(MAX_ROWS));
        assert_eq!(pane.selection_len(), 10, "f00000 to f00009 match");
        pane.toggle("f00100");
        assert_eq!(pane.selection_len(), 10, "filtered out");
    }

    #[test]
    fn collapsing_keeps_the_cursor_row_or_else_the_first_selected_one() {
        let mut pane = pane_with(&["a", "b", "c", "d"]);
        pane.select_all(10);
        pane.toggle("c");
        pane.toggle("c");
        assert_eq!(pane.cursor(), Some("c"));

        assert!(pane.collapse());
        assert_eq!(pane.selected_names(), ["c"]);
        assert!(!pane.collapse(), "one row: nothing to collapse");

        pane.select_all(10);
        pane.toggle("d");
        assert!(!pane.is_selected("d") && pane.cursor() == Some("d"));
        assert!(pane.collapse());
        assert_eq!(
            pane.selected_names(),
            ["a"],
            "the cursor row is not selected"
        );
    }

    #[test]
    fn a_plain_step_from_several_rows_moves_the_cursor_and_selects_one_row() {
        let mut pane = pane_with(&["a", "b", "c", "d"]);
        pane.select("b");
        pane.extend(SelectMove::Next, 10);
        assert_eq!(pane.selected_names(), ["b", "c"]);

        assert!(pane.move_selection(SelectMove::Next, 10));
        assert_eq!(pane.selected_names(), ["d"], "from the cursor row c");

        pane.select_all(10);
        assert_eq!(pane.cursor(), Some("d"), "select all keeps the cursor");
        assert!(
            pane.move_selection(SelectMove::Last, 10),
            "already on the last row, but several are selected"
        );
        assert_eq!(pane.selected_names(), ["d"]);
    }

    #[test]
    fn a_reload_keeps_the_selected_names_that_still_exist() {
        let mut pane = pane_with(&["a", "b", "c"]);
        pane.select_all(10);

        let ticket = pane.begin_load();
        pane.finish_load(
            ticket,
            Ok(listing(
                "/",
                &[("c", EntryKind::File), ("a", EntryKind::File)],
            )),
        );

        assert_eq!(pane.selected_names(), ["a", "c"]);
        assert!(pane.is_selected("a") && !pane.is_selected("b"));
    }

    #[test]
    fn the_cursor_row_is_scrolled_to_and_the_menu_opens_on_it() {
        let mut pane = pane_with(&["a", "b", "c", "d", "e", "f"]);
        pane.set_viewport(Viewport {
            offset: 0.0,
            height: 30.0,
        });
        pane.select("a");
        pane.extend(SelectMove::Last, 10);
        assert_eq!(pane.selection_len(), 6);

        assert_eq!(pane.reveal_offset(10.0), Some(30.0), "follows the cursor f");
        assert_eq!(pane.menu_row(), Some("f"));
        pane.point_at("b");
        assert_eq!(pane.menu_row(), Some("b"));
        assert_eq!(pane.selection_len(), 6, "pointing changes no selection");
        pane.point_at("missing");
        assert_eq!(pane.menu_row(), Some("b"));
    }

    #[test]
    fn remote_paths_use_posix_rules_for_parent_and_child() {
        let mut pane = Pane::new(Side::Remote, "/a/b");
        assert_eq!(pane.parent(), Some("/a".to_owned()));
        assert_eq!(pane.child("c.txt"), "/a/b/c.txt");
        pane.path = "/".to_owned();
        assert_eq!(pane.parent(), None);
        assert_eq!(pane.child("etc"), "/etc");
    }

    #[test]
    fn local_paths_use_the_platform_rules_for_parent_and_child() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        let pane = Pane::new(Side::Local, sub.to_string_lossy());
        assert_eq!(
            pane.parent().as_deref(),
            Some(dir.path().to_string_lossy().as_ref())
        );
        assert_eq!(Path::new(&pane.child("f.txt")), sub.join("f.txt").as_path());
    }

    #[test]
    fn a_local_listing_has_kinds_sizes_and_sorts_folders_first() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("zdir")).unwrap();
        std::fs::write(dir.path().join("a.txt"), b"12345").unwrap();

        let listing = list_local(dir.path()).unwrap();

        let seen: Vec<_> = listing
            .entries
            .iter()
            .map(|e| (e.name.as_str(), e.kind, e.size))
            .collect();
        assert_eq!(
            seen,
            [
                ("zdir", EntryKind::Dir, None),
                ("a.txt", EntryKind::File, Some(5))
            ]
        );
        assert!(
            listing
                .entries
                .iter()
                .all(|e| e.mode.is_some() && e.modified.is_some())
        );
        assert!(Path::new(&listing.path).is_absolute());
    }

    #[test]
    fn listing_a_missing_folder_is_a_readable_error() {
        let dir = tempfile::tempdir().unwrap();
        let message =
            super::super::local_fs::io_message(&list_local(&dir.path().join("nope")).unwrap_err());
        assert!(!message.is_empty());
        assert!(!message.chars().any(char::is_control));
    }

    #[test]
    fn times_are_shown_in_the_given_zone_and_unknown_times_as_a_dash() {
        let ahead = FixedOffset::east_opt(5 * 3600 + 30 * 60).expect("offset in range");
        let behind = FixedOffset::west_opt(8 * 3600).expect("offset in range");
        let cases = [
            (0, "1970-01-01 05:30", "1969-12-31 16:00"),
            (1_700_000_000, "2023-11-15 03:43", "2023-11-14 14:13"),
            (951_782_400, "2000-02-29 05:30", "2000-02-28 16:00"),
            (4_102_444_799, "2100-01-01 05:29", "2099-12-31 15:59"),
        ];
        for (secs, ahead_text, behind_text) in cases {
            assert_eq!(format_mtime_in(Some(epoch_plus(secs)), &ahead), ahead_text);
            assert_eq!(
                format_mtime_in(Some(epoch_plus(secs)), &behind),
                behind_text
            );
        }
        assert_eq!(format_mtime_in(None, &ahead), "-");
    }
}
