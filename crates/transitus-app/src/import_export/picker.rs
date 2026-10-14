//! Native file dialogs: save a file, open a file, pick a folder.
//!
//! [`FilePicker`] is the seam; [`NativePicker`] shows the platform dialog through `rfd` (the
//! Windows common item dialog, the XDG desktop portal on Linux) on a thread of its own, owned by
//! the window that asked so it stays in front of it. A dialog the user cancels answers `None`,
//! which callers treat as "nothing happened". Tests use a picker that only records requests.

use std::path::PathBuf;
use std::sync::Arc;

use iced::{Task, window};
use rfd::AsyncFileDialog;

/// Which dialog a [`FileRequest`] opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickKind {
    SaveFile,
    #[allow(dead_code, reason = "the import mode opens files")]
    OpenFile,
    #[allow(dead_code, reason = "the import mode picks folders")]
    Folder,
}

/// A named set of file extensions the dialog offers, without the dot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileFilter {
    pub name: &'static str,
    pub extensions: &'static [&'static str],
}

/// What a file dialog asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRequest {
    pub kind: PickKind,
    pub title: &'static str,
    /// The file name a save dialog suggests.
    pub file_name: Option<String>,
    pub filters: Vec<FileFilter>,
    /// The folder the dialog starts in.
    pub directory: Option<PathBuf>,
}

impl FileRequest {
    pub fn new(kind: PickKind, title: &'static str) -> Self {
        Self {
            kind,
            title,
            file_name: None,
            filters: Vec::new(),
            directory: None,
        }
    }

    #[must_use]
    pub fn file_name(mut self, name: impl Into<String>) -> Self {
        self.file_name = Some(name.into());
        self
    }

    #[must_use]
    pub fn filter(mut self, filter: FileFilter) -> Self {
        self.filters.push(filter);
        self
    }

    #[allow(
        dead_code,
        reason = "the import mode starts in the importers' default folders"
    )]
    #[must_use]
    pub fn directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.directory = Some(directory.into());
        self
    }

    fn dialog(&self) -> AsyncFileDialog {
        let mut dialog = AsyncFileDialog::new().set_title(self.title);
        for filter in &self.filters {
            dialog = dialog.add_filter(filter.name, filter.extensions);
        }
        if let Some(name) = &self.file_name {
            dialog = dialog.set_file_name(name);
        }
        if let Some(directory) = &self.directory {
            dialog = dialog.set_directory(directory);
        }
        dialog
    }
}

/// Shows file dialogs. The task answers with the chosen path, or `None` when the user cancelled.
pub trait FilePicker: Send + Sync {
    /// Opens the dialog `request` describes in front of `parent`.
    fn pick(&self, parent: Option<window::Id>, request: FileRequest) -> Task<Option<PathBuf>>;
}

/// The platform's own dialogs.
pub struct NativePicker;

impl NativePicker {
    pub fn shared() -> Arc<dyn FilePicker> {
        Arc::new(Self)
    }
}

impl FilePicker for NativePicker {
    fn pick(&self, parent: Option<window::Id>, request: FileRequest) -> Task<Option<PathBuf>> {
        let kind = request.kind;
        let show = move |dialog: AsyncFileDialog| {
            let future = async move {
                let handle = match kind {
                    PickKind::SaveFile => dialog.save_file().await,
                    PickKind::OpenFile => dialog.pick_file().await,
                    PickKind::Folder => dialog.pick_folder().await,
                };
                handle.map(|handle| handle.path().to_owned())
            };
            Task::future(future)
        };
        match parent {
            // The window handle is only reachable on the event loop; the dialog itself runs on
            // its own thread.
            Some(parent) => {
                window::run(parent, move |window| request.dialog().set_parent(window)).then(show)
            }
            None => show(request.dialog()),
        }
    }
}

#[cfg(test)]
pub mod test_support {
    use std::sync::Mutex;

    use super::*;

    /// Records every request and shows nothing; tests answer with the picked message themselves.
    #[derive(Clone, Default)]
    pub struct RecordingPicker {
        requests: Arc<Mutex<Vec<FileRequest>>>,
    }

    impl RecordingPicker {
        pub fn requests(&self) -> Vec<FileRequest> {
            self.requests.lock().expect("requests").clone()
        }
    }

    impl FilePicker for RecordingPicker {
        fn pick(&self, _parent: Option<window::Id>, request: FileRequest) -> Task<Option<PathBuf>> {
            self.requests.lock().expect("requests").push(request);
            Task::none()
        }
    }
}
