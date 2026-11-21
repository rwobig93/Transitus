//! Notices bar and assignment files written by another process.

use super::*;

/// A file's modified time and length, `None` when it does not exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileStamp(Option<(SystemTime, u64)>);

impl FileStamp {
    pub(super) fn of(path: &Path) -> Self {
        Self(
            std::fs::metadata(path)
                .and_then(|meta| meta.modified().map(|modified| (modified, meta.len())))
                .ok(),
        )
    }
}

/// Notices bar and assignment files written by another process.
pub(super) struct ExternalEdits {
    pub(super) bars: Option<StoreWatcher<ButtonBar>>,
    pub(super) assignments: FileStamp,
}

impl ExternalEdits {
    /// Starts watching `bars_dir` and remembers how `assignments` looks now, before anything is
    /// read, so an edit during the first read is not lost.
    pub(super) fn watch(bars_dir: &Path, assignments: &Path, poll: Duration) -> Self {
        let bars = StoreWatcher::watch(bars_dir, poll)
            .map_err(|err| tracing::warn!(error = %err, "the button bar files cannot be watched"))
            .ok();
        Self {
            bars,
            assignments: FileStamp::of(assignments),
        }
    }

    /// The bar changes seen since the last call.
    pub(super) fn bar_changes(&self) -> Vec<StoreChange<ButtonBarId>> {
        let Some(watcher) = &self.bars else {
            return Vec::new();
        };
        iter::from_fn(|| watcher.try_recv()).collect()
    }

    /// Whether the assignments file differs from the last one seen or written.
    pub(super) fn assignments_changed(&mut self, path: &Path) -> bool {
        let now = FileStamp::of(path);
        std::mem::replace(&mut self.assignments, now) != now
    }

    /// Remembers the panel's own write so it is not read back.
    pub(super) fn assignments_written(&mut self, path: &Path) {
        self.assignments = FileStamp::of(path);
    }
}

impl Drop for ExternalEdits {
    fn drop(&mut self) {
        // Dropping a watcher waits for its poll to end, which must not stall the UI thread.
        if let Some(watcher) = self.bars.take() {
            std::thread::spawn(move || drop(watcher));
        }
    }
}
