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
mod tests;
