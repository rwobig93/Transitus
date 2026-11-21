//! Open, Open with and View for the files of either pane.
//!
//! - **Open** hands the file to its default application, **Open with...** lets the user choose
//!   the application (the platform's chooser; where there is none, a program picked in a file
//!   dialog) and **View** shows it in the built-in viewer. Enter and a double click on a file are
//!   Open, F3 is View.
//! - A file on this computer is acted on where it is. A file on the server is downloaded first,
//!   through the browser's own transfer queue (so the progress shows like any transfer), into the
//!   browser's cache folder ([`cache`](super::cache)); the action runs when the download has
//!   completed, on the read-only copy. Edits to the copy are never sent back.
//! - The state changes are pure like the rest of the browser: [`FileBrowser::step`] only records
//!   what became ready, and [`FileBrowser::update`] turns it into tasks that use the opener, the
//!   picker or (for View) the host.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iced::Task;
use transitus_ssh::sftp::{EntryKind, FileEntry};
use transitus_ssh::transfer::paths::{display_safe, sanitize_component};
use transitus_ssh::transfer::{TransferId, TransferRequest, TransferState};

use super::FileBrowser;
use super::OPEN_POPUP;
use super::browser::Side;
use super::cache::{self, FileCache};
use super::mark::MarkOfTheWeb;
use super::message::Message;
use crate::dialogs::popup::Popup;
use crate::import_export::picker::{FilePicker, FileRequest, PickKind};
use crate::opener::{FileOpener, OpenWith};
use crate::strings;

/// What the user wants done with a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileAction {
    /// Open it with the default application.
    Open,
    /// Choose the application to open it with.
    OpenWith,
    /// Show it in the built-in viewer.
    View,
}

/// How an open or open with ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenResult {
    Done,
    /// The desktop has no application chooser: pick a program for this file.
    NeedsProgram(PathBuf),
    /// Ready to show as the notice.
    Failed(String),
}

impl OpenResult {
    /// The end of opening the file called `name`.
    fn of(result: std::io::Result<()>, name: &str) -> Self {
        result.map_or_else(
            |error| Self::Failed(strings::file_open_failed(name, &error.to_string())),
            |()| Self::Done,
        )
    }
}

/// A file on this computer that is ready for its action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReadyFile {
    pub action: FileAction,
    pub path: PathBuf,
    /// The name to show for it.
    pub title: String,
    /// Whether it was downloaded from the server.
    pub remote: bool,
}

/// A file being downloaded to the cache, for the action that waits for it.
#[derive(Debug)]
struct Waiting {
    job: TransferId,
    file: ReadyFile,
}

/// What the browser asks of the desktop.
pub(super) struct FileTools {
    opener: Arc<dyn FileOpener>,
    picker: Arc<dyn FilePicker>,
}

impl FileTools {
    /// The platform's opener and file dialogs.
    #[cfg(not(test))]
    fn system() -> Self {
        Self {
            opener: Arc::new(crate::opener::SystemOpener),
            picker: crate::import_export::picker::NativePicker::shared(),
        }
    }

    /// Tests start nothing on the machine they run on.
    #[cfg(test)]
    fn system() -> Self {
        Self {
            opener: Arc::new(crate::opener::test_support::RecordingOpener::default()),
            picker: Arc::new(
                crate::import_export::picker::test_support::RecordingPicker::default(),
            ),
        }
    }

    #[cfg(test)]
    pub fn new(opener: Arc<dyn FileOpener>, picker: Arc<dyn FilePicker>) -> Self {
        Self { opener, picker }
    }
}

/// The browser's open, open with and view work in progress.
pub(super) struct FileOpens {
    tools: FileTools,
    session: cache::CacheSession,
    waiting: Vec<Waiting>,
    ready: Vec<ReadyFile>,
    /// Server files of a type that is not plain data, which wait for the user's answer before
    /// the default application gets them; the first one is the open question.
    asking: VecDeque<ReadyFile>,
    /// Whether such files are asked about. Windows decides by its attachment policy instead.
    confirms: bool,
    /// What the question calls the server.
    server: String,
}

impl FileOpens {
    pub fn new(scope: &str) -> Self {
        Self {
            tools: FileTools::system(),
            session: FileCache::unset().session(scope),
            waiting: Vec::new(),
            ready: Vec::new(),
            asking: VecDeque::new(),
            confirms: !cfg!(windows),
            server: String::new(),
        }
    }

    /// Whether the question about a server file is open.
    pub fn is_asking(&self) -> bool {
        !self.asking.is_empty()
    }

    /// Whether `file` has to be confirmed before the default application opens it.
    fn needs_confirmation(&self, file: &ReadyFile) -> bool {
        self.confirms
            && file.remote
            && file.action == FileAction::Open
            && !crate::opener::is_known_data(&file.path)
    }

    pub fn use_cache(&mut self, cache: &FileCache, scope: &str) {
        self.session = cache.session(scope);
    }

    /// Whether `file` is a cached download of this browser.
    pub fn holds(&self, file: &Path) -> bool {
        self.session.holds(file)
    }

    #[cfg(test)]
    pub fn use_tools(&mut self, tools: FileTools) {
        self.tools = tools;
    }

    #[cfg(test)]
    pub fn confirm_unknown_types(&mut self, confirms: bool) {
        self.confirms = confirms;
    }

    #[cfg(test)]
    pub fn session(&self) -> &cache::CacheSession {
        &self.session
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    #[cfg(test)]
    pub fn take_ready(&mut self) -> Vec<ReadyFile> {
        std::mem::take(&mut self.ready)
    }
}

impl FileBrowser {
    /// Keeps the files of this browser that wait to be opened in `cache`.
    #[must_use]
    pub fn with_cache(mut self, cache: &FileCache) -> Self {
        let scope = self.scope.clone();
        self.opens.use_cache(cache, &scope);
        self
    }

    /// Names the server in the question that asks before a file of an unknown type is opened.
    #[must_use]
    pub fn with_server_name(mut self, name: &str) -> Self {
        self.opens.server = display_safe(name);
        self
    }

    /// The question about the first server file waiting to be opened, if one is.
    pub(super) fn open_popup(&self) -> Option<Popup<'_, Message>> {
        let file = self.opens.asking.front()?;
        let server = if self.opens.server.is_empty() {
            strings::FILE_OPEN_ASK_SERVER_FALLBACK
        } else {
            &self.opens.server
        };
        Some(Popup::confirm(
            OPEN_POPUP,
            strings::FILE_OPEN_ASK_TITLE,
            strings::file_open_ask(&file.title, server),
            strings::FILE_OPEN_ASK_CONFIRM,
            Message::OpenConfirm,
            Message::OpenCancel,
        ))
    }

    /// The answer Open: the default application gets the file.
    pub(super) fn confirm_open(&mut self) -> Task<Message> {
        match self.opens.asking.pop_front() {
            Some(file) => self.file_task(file),
            None => Task::none(),
        }
    }

    /// The answer Cancel: the downloaded copy goes.
    pub(super) fn cancel_open(&mut self) {
        if let Some(file) = self.opens.asking.pop_front() {
            self.opens.session.discard(&file.path);
        }
    }

    /// The selected entry of `side` gets `action`.
    pub(super) fn start_file(&mut self, side: Side, action: FileAction) {
        match self.pane(side).selected_entry().cloned() {
            Some(entry) => self.begin_file(side, &entry, action),
            None => self.notice = Some(self.needs_one_notice(side)),
        }
    }

    /// `entry` of `side` gets `action`, when it is a file: at once when it is on this computer,
    /// after its download to the cache when it is on the server.
    pub(super) fn begin_file(&mut self, side: Side, entry: &FileEntry, action: FileAction) {
        if entry.kind != EntryKind::File {
            return;
        }
        let title = display_safe(&entry.name);
        if side == Side::Local {
            self.opens.ready.push(ReadyFile {
                action,
                path: PathBuf::from(self.local.child(&entry.name)),
                title,
                remote: false,
            });
            return;
        }
        let local_name = match sanitize_component(&entry.name) {
            Ok(name) => name,
            Err(reason) => {
                self.notice = Some(strings::file_cache_failed(&title, &reason.to_string()));
                return;
            }
        };
        let path = match self.opens.session.reserve(&local_name) {
            Ok(path) => path,
            Err(reason) => {
                self.notice = Some(strings::file_cache_failed(&title, &reason.to_string()));
                return;
            }
        };
        let mut request =
            TransferRequest::download(self.protocol, self.server.child(&entry.name), &path);
        request.bytes_total = entry.size;
        if action == FileAction::View {
            // The viewer reads a bounded head, so a huge file is not fetched whole into the cache.
            let limit = crate::viewer::download_limit();
            request.options = request.options.with_max_bytes(limit);
            request.bytes_total = entry.size.map(|size| size.min(limit));
        }
        match self.queue.enqueue(request) {
            Ok(job) => {
                self.notice = Some(strings::file_downloading(&title));
                self.opens.waiting.push(Waiting {
                    job,
                    file: ReadyFile {
                        action,
                        path,
                        title,
                        remote: true,
                    },
                });
            }
            Err(_) => {
                self.opens.session.discard(&path);
                self.notice = Some(strings::SFTP_NO_TRANSFER_BACKEND.to_owned());
            }
        }
    }

    /// Moves the downloads that completed to the ready files. One that failed stays (it can be
    /// retried or resumed from the queue); one that was cancelled or removed from the queue goes
    /// with its cache folder.
    pub(super) fn settle_files(&mut self) {
        let waiting = std::mem::take(&mut self.opens.waiting);
        for wait in waiting {
            match self.queue.job(wait.job).map(|job| job.state) {
                Some(state) if state.is_completed() => {
                    // Marked before it is made read-only, which would refuse the stream; a volume
                    // without streams leaves the copy unmarked.
                    let _ = MarkOfTheWeb::mark(&wait.file.path);
                    match cache::protect(&wait.file.path) {
                        Ok(()) => self.opens.ready.push(wait.file),
                        Err(reason) => {
                            self.notice = Some(strings::file_cache_failed(
                                &wait.file.title,
                                &reason.to_string(),
                            ));
                            self.opens.session.discard(&wait.file.path);
                        }
                    }
                }
                Some(TransferState::Cancelled | TransferState::Skipped) | None => {
                    self.opens.session.discard(&wait.file.path);
                }
                Some(_) => self.opens.waiting.push(wait),
            }
        }
    }

    /// The tasks for the files that became ready since the last call.
    pub(super) fn file_tasks(&mut self) -> Task<Message> {
        let ready = std::mem::take(&mut self.opens.ready);
        let mut tasks = Vec::new();
        for file in ready {
            if self.opens.needs_confirmation(&file) {
                self.opens.asking.push_back(file);
            } else {
                tasks.push(self.file_task(file));
            }
        }
        Task::batch(tasks)
    }

    fn file_task(&self, file: ReadyFile) -> Task<Message> {
        let ReadyFile {
            action,
            path,
            title,
            ..
        } = file;
        let opener = self.opens.tools.opener.clone();
        match action {
            FileAction::View => Task::done(Message::ViewReady { path, title }),
            FileAction::Open => Task::perform(
                async move { OpenResult::of(opener.open_file(&path), &title) },
                Message::Opened,
            ),
            FileAction::OpenWith => Task::perform(opener.open_with(&path), move |result| {
                Message::Opened(match result {
                    Ok(OpenWith::Chosen) => OpenResult::Done,
                    Ok(OpenWith::Unavailable) => OpenResult::NeedsProgram(path.clone()),
                    Err(error) => OpenResult::of(Err(error), &title),
                })
            }),
        }
    }

    /// Asks which program should open `file`, for a desktop without an application chooser.
    pub(super) fn pick_program(&self, file: PathBuf) -> Task<Message> {
        let request = FileRequest::new(PickKind::OpenFile, strings::FILE_PICK_PROGRAM);
        self.opens
            .tools
            .picker
            .pick(None, request)
            .map(move |program| Message::ProgramPicked {
                file: file.clone(),
                program,
            })
    }

    /// Opens `file` with the program the user picked.
    pub(super) fn run_program(&self, file: &Path, program: Option<PathBuf>) -> Task<Message> {
        let Some(program) = program else {
            return Task::none();
        };
        let opener = self.opens.tools.opener.clone();
        let file = file.to_owned();
        Task::perform(
            async move {
                let name = file
                    .file_name()
                    .map_or_else(String::new, |name| display_safe(&name.to_string_lossy()));
                OpenResult::of(opener.run_with(&program, &file), &name)
            },
            Message::Opened,
        )
    }
}
