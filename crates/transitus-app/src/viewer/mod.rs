//! The file viewer: a read-only window that shows one local file as text, as an image or as hex.
//!
//! # Layout of the code
//!
//! - [`load`] reads a file off the UI thread within the size caps and picks the view that suits
//!   it (no iced types, so it tests directly);
//! - [`hex`] draws the offset / hex / ASCII dump, only for the rows in view;
//! - [`find`] is the substring search of the text view;
//! - [`gutter`] is the line-number gutter of the text view and the scroll model it needs;
//! - this file is the shell: [`FileViewer`] is one window's state, [`Viewers`] the owner the app
//!   keeps, one viewer per [`WindowRole::FileViewer`](crate::windows::WindowRole) window.
//!
//! # How the app uses it
//!
//! Anything that wants a file shown sends a [`ViewerRequest`] to the app, which opens a window
//! with `App::open_child` and hands it to [`Viewers::open`]. Any number of windows may be open;
//! each loads its file on a blocking thread and reports back through
//! `Message::Viewer(window, ..)`. The OS and the title bar close a viewer directly, and the app
//! drops the state of closed windows with [`Viewers::retain_open`].
//!
//! # Keyboard
//!
//! Escape closes the find bar, and closes the window when the bar is not open; Ctrl+F opens the
//! find bar in the text view; Enter in the find field selects the next match. Tab walks the
//! controls inside the window.

mod find;
mod gutter;
mod hex;
mod load;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use iced::advanced::widget::Id;
use iced::widget::operation::{scroll_by, scroll_to};
use iced::widget::scrollable::AbsoluteOffset;
use iced::widget::text::Wrapping;
use iced::widget::text_editor::{Content, Cursor, Position};
use iced::widget::tooltip;
use iced::widget::{column, container, image, row, scrollable, space, text, text_editor};
use iced::{
    Alignment, ContentFit, Element, Font, Length, Subscription, Task, event, keyboard, window,
};

use self::find::{Find, Match};
use self::gutter::{Gutter, MAX_NUMBERED_LINES, TextScroll};
use self::hex::HexScroll;
use self::load::{Document, Loader, Mode, Notice, Picture};
use crate::dialogs::ModalKeys;
use crate::opener::{FileOpener, SystemOpener};
use crate::strings;
use crate::style;
use crate::theme;
use crate::widgets::named_button::with_reason;
use crate::widgets::readonly_text::CopyMark;
use crate::widgets::ui::ButtonKind;

/// How many bytes of a remote file the viewer can use; fetching more is wasted disk.
pub fn download_limit() -> u64 {
    load::Caps::default().download_limit()
}

/// What the rest of the app can ask of the viewer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViewerRequest {
    /// Show the local file `path` in a window named `title` (usually the file name).
    Open { path: PathBuf, title: String },
}

/// A message of one viewer window.
#[derive(Clone, Debug)]
pub enum Message {
    /// The file finished loading, or could not be read (the reason is ready to show).
    Loaded(Arc<Result<Document, String>>),
    Mode(Mode),
    /// An action of the text view; the view is read-only, so edits are dropped.
    Edit(text_editor::Action),
    WrapToggled,
    LineNumbersToggled,
    /// The numbered text view was scrolled.
    TextScrolled(TextScroll),
    FitToggled,
    HexScrolled(HexScroll),
    FindOpen,
    /// Copy the whole text to the clipboard.
    CopyText,
    /// The `Copied` mark of copy number `.0` is over.
    CopyEnded(u32),
    FindChanged(String),
    FindNext,
    FindPrevious,
    /// Open the file in its default application.
    OpenDefault,
    /// The default application was started, or the reason it was not.
    DefaultOpened(Result<(), String>),
    /// Escape: closes the find bar, else the window.
    Cancel,
    Close,
}

impl Message {
    /// Ctrl+F in `window`.
    fn find_chord(
        event: iced::Event,
        _status: event::Status,
        window: window::Id,
    ) -> Option<(window::Id, Self)> {
        let iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: keyboard::Key::Character(key),
            modifiers,
            ..
        }) = event
        else {
            return None;
        };
        (modifiers.command() && !modifiers.shift() && !modifiers.alt() && key.as_str() == "f")
            .then_some((window, Self::FindOpen))
    }
}

/// What [`Viewers::update`] did.
pub struct Update {
    pub task: Task<Message>,
    /// The window should close.
    pub closed: bool,
}

impl Update {
    fn task(task: Task<Message>) -> Self {
        Self {
            task,
            closed: false,
        }
    }

    fn close() -> Self {
        Self {
            task: Task::none(),
            closed: true,
        }
    }
}

/// An image ready to draw.
struct ImagePane {
    handle: image::Handle,
    width: u32,
    height: u32,
}

impl ImagePane {
    fn new(picture: Picture) -> Self {
        Self {
            handle: image::Handle::from_rgba(picture.width, picture.height, picture.rgba),
            width: picture.width,
            height: picture.height,
        }
    }
}

/// A loaded file in its views.
struct Ready {
    size: u64,
    head: Vec<u8>,
    /// The hex view shows less than the whole file.
    truncated: bool,
    notice: Option<Notice>,
    modes: Vec<Mode>,
    mode: Mode,
    text: Option<Content>,
    /// Characters in the longest line, to size the text view when lines are not wrapped.
    widest: usize,
    image: Option<ImagePane>,
    wrap: bool,
    /// Show the line numbers beside the text; the text does not wrap then.
    line_numbers: bool,
    /// Where the numbered text view is scrolled to.
    text_scroll: TextScroll,
    fit: bool,
    hex: HexScroll,
    find: Find,
    /// The Copy button's `Copied` mark.
    copy: CopyMark,
}

/// Width of one character of the monospace text, in units of the text size, with some margin.
const CHAR_WIDTH: f32 = 0.7;
/// Width of the text view when no line is longer than this many characters.
const MIN_CHARS: usize = 40;

impl Ready {
    fn new(mut document: Document) -> Self {
        Self {
            modes: document.modes(),
            mode: document.mode,
            text: document.text.take().map(|text| Content::with_text(&text)),
            widest: document.widest,
            image: document.image.take().map(ImagePane::new),
            size: document.size,
            truncated: document.hex_truncated(),
            head: document.head,
            notice: document.notice,
            wrap: true,
            line_numbers: false,
            text_scroll: TextScroll::default(),
            fit: true,
            hex: HexScroll::default(),
            find: Find::default(),
            copy: CopyMark::default(),
        }
    }

    /// The whole text, which is what Copy puts on the clipboard.
    fn copy_text(&self) -> Option<String> {
        self.text.as_ref().map(Content::text)
    }

    /// Lines wrap when asked to, except under line numbers, which need one row per line.
    fn wraps(&self) -> bool {
        self.wrap && !self.line_numbers
    }

    /// Performs a read-only `action` of the text view. The numbered view is as tall as the text
    /// and `scroll` does the scrolling, so the wheel and the cursor scroll that instead.
    fn perform(&mut self, action: text_editor::Action, scroll: &Id) -> Task<Message> {
        let Some(content) = self.text.as_mut() else {
            return Task::none();
        };
        if !self.line_numbers {
            content.perform(action);
            return Task::none();
        }
        if let text_editor::Action::Scroll { lines } = action {
            return scroll_by(scroll.clone(), TextScroll::wheel(lines));
        }
        self.text_scroll.perform(content, action);
        self.follow_cursor(scroll)
    }

    /// Scrolls the numbered view to the cursor when it is out of view.
    fn follow_cursor(&mut self, scroll: &Id) -> Task<Message> {
        let Some(content) = self.text.as_ref().filter(|_| self.line_numbers) else {
            return Task::none();
        };
        let Some(top) = self.text_scroll.follow(content.cursor().position.line) else {
            return Task::none();
        };
        self.text_scroll = self.text_scroll.scrolled_to(top);
        scroll_to(
            scroll.clone(),
            AbsoluteOffset {
                x: None,
                y: Some(top),
            },
        )
    }

    /// Scrolls the numbered view to the match just selected, if there is one.
    fn follow_match(&mut self, scroll: &Id) -> Task<Message> {
        if self.find.current().is_some() {
            self.follow_cursor(scroll)
        } else {
            Task::none()
        }
    }

    /// Whether the text is short enough to be numbered.
    fn can_number(&self) -> bool {
        self.text
            .as_ref()
            .is_some_and(|content| content.line_count() <= MAX_NUMBERED_LINES)
    }

    fn toggle_line_numbers(&mut self, scroll: &Id) -> Task<Message> {
        if !self.line_numbers && !self.can_number() {
            return Task::none();
        }
        self.line_numbers = !self.line_numbers;
        let above = std::mem::take(&mut self.text_scroll).rows_above();
        if self.line_numbers {
            return self.follow_cursor(scroll);
        }
        // Back in the editor's own scrolling: start where the numbered view was.
        if let Some(content) = self.text.as_mut() {
            content.perform(text_editor::Action::Scroll {
                lines: i32::try_from(above).unwrap_or(i32::MAX),
            });
        }
        Task::none()
    }

    fn search(&mut self, query: String) {
        if let Some(content) = &self.text {
            self.find
                .search(query, content.lines().map(|line| line.text));
        }
        self.reveal(self.find.current());
    }

    /// Selects `found` in the text view, which scrolls to it.
    fn reveal(&mut self, found: Option<Match>) {
        let (Some(found), Some(content)) = (found, self.text.as_mut()) else {
            return;
        };
        content.move_to(Cursor {
            position: Position {
                line: found.line,
                column: found.start + found.len,
            },
            selection: Some(Position {
                line: found.line,
                column: found.start,
            }),
        });
    }

    fn notice_text(&self) -> Option<String> {
        Some(match self.notice.as_ref()? {
            Notice::TextTooLarge { limit } => strings::viewer_text_too_large(*limit),
            Notice::LineTooLong { limit } => strings::viewer_line_too_long(*limit),
            Notice::ImageTooLarge { limit } => strings::viewer_image_too_large(*limit),
            Notice::ImageRejected(reason) => strings::viewer_image_rejected(reason),
        })
    }

    fn status_text(&self) -> String {
        let mut parts = vec![strings::viewer_file_size(self.size)];
        if let Some(image) = &self.image {
            parts.push(strings::viewer_image_size(image.width, image.height));
        }
        if self.mode == Mode::Hex && self.truncated {
            parts.push(strings::viewer_hex_truncated(self.head.len(), self.size));
        }
        parts.join("  |  ")
    }
}

enum State {
    Loading,
    Failed(String),
    Ready(Box<Ready>),
}

/// The file a viewer shows and how to open it in its default application.
struct Viewed {
    path: PathBuf,
    opener: Arc<dyn FileOpener>,
}

/// One viewer window.
pub struct FileViewer {
    title: String,
    state: State,
    find_id: Id,
    /// The scrollable of the numbered text view.
    scroll_id: Id,
    /// Known for a window opened on a file; the toolbar offers the default application then.
    file: Option<Viewed>,
    /// Why the default application could not be started, shown under the toolbar.
    problem: Option<String>,
}

impl FileViewer {
    fn new(title: String) -> Self {
        Self {
            title,
            state: State::Loading,
            find_id: Id::unique(),
            scroll_id: Id::unique(),
            file: None,
            problem: None,
        }
    }

    fn with_file(mut self, path: PathBuf, opener: Arc<dyn FileOpener>) -> Self {
        self.file = Some(Viewed { path, opener });
        self
    }

    fn update(&mut self, message: Message) -> Update {
        match message {
            Message::OpenDefault => {
                let Some(Viewed { path, opener }) = &self.file else {
                    return Update::task(Task::none());
                };
                self.problem = None;
                let (path, opener) = (path.clone(), opener.clone());
                return Update::task(Task::perform(
                    async move { opener.open_file(&path).map_err(|error| error.to_string()) },
                    Message::DefaultOpened,
                ));
            }
            Message::DefaultOpened(result) => {
                self.problem = result
                    .err()
                    .map(|reason| strings::viewer_open_failed(&reason));
                return Update::task(Task::none());
            }
            Message::Loaded(result) => {
                let result = Arc::try_unwrap(result).unwrap_or_else(|shared| (*shared).clone());
                self.state = match result {
                    Ok(document) => State::Ready(Box::new(Ready::new(document))),
                    Err(reason) => State::Failed(reason),
                };
                return Update::task(Task::none());
            }
            Message::Cancel => {
                return match &mut self.state {
                    State::Ready(ready) if ready.find.is_open() => {
                        ready.find.close();
                        Update::task(Task::none())
                    }
                    _ => Update::close(),
                };
            }
            Message::Close => return Update::close(),
            _ => {}
        }
        let State::Ready(ready) = &mut self.state else {
            return Update::task(Task::none());
        };
        let mut task = Task::none();
        match message {
            Message::Mode(mode) if ready.modes.contains(&mode) => ready.mode = mode,
            Message::Edit(action) if !action.is_edit() => {
                task = ready.perform(action, &self.scroll_id);
            }
            Message::WrapToggled => ready.wrap = !ready.wrap,
            Message::LineNumbersToggled => task = ready.toggle_line_numbers(&self.scroll_id),
            Message::TextScrolled(scroll) => ready.text_scroll = scroll,
            Message::FitToggled => ready.fit = !ready.fit,
            Message::HexScrolled(scroll) => ready.hex = scroll,
            Message::FindOpen if ready.text.is_some() => {
                ready.mode = Mode::Text;
                ready.find.open();
                task = iced::widget::operation::focus(self.find_id.clone());
            }
            Message::CopyText => {
                if let Some(text) = ready.copy_text() {
                    task = Task::batch([
                        iced::clipboard::write(text),
                        ready.copy.start(Message::CopyEnded),
                    ]);
                }
            }
            Message::CopyEnded(copy) => ready.copy.end(copy),
            Message::FindChanged(query) => {
                ready.search(query);
                task = ready.follow_match(&self.scroll_id);
            }
            Message::FindNext => {
                let found = ready.find.select_next();
                ready.reveal(found);
                task = ready.follow_match(&self.scroll_id);
            }
            Message::FindPrevious => {
                let found = ready.find.select_previous();
                ready.reveal(found);
                task = ready.follow_match(&self.scroll_id);
            }
            _ => {}
        }
        Update::task(task)
    }

    fn view(&self) -> Element<'_, Message> {
        let body: Element<'_, Message> = match &self.state {
            State::Loading => Self::centered(strings::VIEWER_LOADING.to_owned()),
            State::Failed(reason) => Self::centered(reason.clone()),
            State::Ready(ready) => self.ready_view(ready),
        };
        ModalKeys::new("file-viewer")
            .with_tab_traversal()
            .cancel(Message::Cancel)
            .wrap(body)
    }

    fn centered<'a>(message: String) -> Element<'a, Message> {
        container(
            text(message)
                .size(style::TEXT_BASE)
                .style(theme::secondary_text),
        )
        .center(Length::Fill)
        .into()
    }

    fn ready_view<'a>(&'a self, ready: &'a Ready) -> Element<'a, Message> {
        let mut page = column![self.toolbar(ready)];
        if let Some(problem) = &self.problem {
            page = page.push(
                container(
                    text(problem.as_str())
                        .size(style::TEXT_SM)
                        .style(text::danger),
                )
                .padding(style::SPACE_SM),
            );
        }
        if ready.find.is_open() && ready.mode == Mode::Text {
            page = page.push(self.find_bar(ready));
        }
        if let Some(notice) = ready.notice_text() {
            page = page.push(
                container(text(notice).size(style::TEXT_SM).style(text::warning))
                    .padding(style::SPACE_SM),
            );
        }
        let content = match ready.mode {
            Mode::Text => self.text_view(ready),
            Mode::Image => Self::image_view(ready),
            Mode::Hex => hex::view(&ready.head, ready.hex, Message::HexScrolled),
        };
        page.push(content)
            .push(
                container(
                    text(ready.status_text())
                        .size(style::TEXT_SM)
                        .style(theme::secondary_text),
                )
                .padding([style::SPACE_XS, style::SPACE_SM])
                .width(Length::Fill)
                .style(style::bar),
            )
            .height(Length::Fill)
            .into()
    }

    fn toolbar<'a>(&self, ready: &Ready) -> Element<'a, Message> {
        let mut tools = row![].spacing(style::SPACE_XS).align_y(Alignment::Center);
        for mode in &ready.modes {
            let label = match mode {
                Mode::Text => strings::VIEWER_MODE_TEXT,
                Mode::Image => strings::VIEWER_MODE_IMAGE,
                Mode::Hex => strings::VIEWER_MODE_HEX,
            };
            tools = tools.push(Self::tool(label, Message::Mode(*mode), ready.mode == *mode));
        }
        tools = tools.push(space().width(style::SPACE_MD));
        match ready.mode {
            Mode::Text => {
                let wrap = if ready.line_numbers {
                    with_reason(
                        Self::disabled_tool(strings::VIEWER_WRAP),
                        Some(strings::VIEWER_WRAP_OFF_WITH_NUMBERS),
                        tooltip::Position::Bottom,
                    )
                } else {
                    Self::tool(strings::VIEWER_WRAP, Message::WrapToggled, ready.wrap)
                };
                let numbers = if ready.line_numbers || ready.can_number() {
                    Self::tool(
                        strings::VIEWER_LINE_NUMBERS,
                        Message::LineNumbersToggled,
                        ready.line_numbers,
                    )
                } else {
                    with_reason(
                        Self::disabled_tool(strings::VIEWER_LINE_NUMBERS),
                        Some(strings::VIEWER_NUMBERS_TOO_MANY_LINES),
                        tooltip::Position::Bottom,
                    )
                };
                let copy = if ready.copy.showing() {
                    strings::VIEWER_COPIED
                } else {
                    strings::VIEWER_COPY
                };
                tools = tools
                    .push(wrap)
                    .push(numbers)
                    .push(Self::tool(
                        strings::VIEWER_FIND,
                        Message::FindOpen,
                        ready.find.is_open(),
                    ))
                    .push(Self::tool(copy, Message::CopyText, ready.copy.showing()));
            }
            Mode::Image => {
                tools = tools
                    .push(Self::tool(
                        strings::VIEWER_FIT,
                        Message::FitToggled,
                        ready.fit,
                    ))
                    .push(Self::tool(
                        strings::VIEWER_ACTUAL_SIZE,
                        Message::FitToggled,
                        !ready.fit,
                    ));
            }
            Mode::Hex => {}
        }
        tools = tools.push(space::horizontal());
        if self.file.is_some() {
            tools = tools.push(Self::tool(
                strings::VIEWER_OPEN_DEFAULT,
                Message::OpenDefault,
                false,
            ));
        }
        tools = tools.push(Self::tool(strings::VIEWER_CLOSE, Message::Close, false));
        container(tools)
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::bar)
            .into()
    }

    /// A toolbar button that cannot be pressed now.
    fn disabled_tool<'a>(label: &'static str) -> Element<'a, Message> {
        ButtonKind::Secondary
            .compact(label)
            .on_press_maybe(None)
            .into()
    }

    /// A toolbar button; `active` marks the view or option in use.
    fn tool<'a>(label: &'static str, on_press: Message, active: bool) -> Element<'a, Message> {
        let kind = if active {
            ButtonKind::Primary
        } else {
            ButtonKind::Secondary
        };
        kind.compact(label).on_press(on_press).into()
    }

    fn find_bar<'a>(&self, ready: &'a Ready) -> Element<'a, Message> {
        let find = &ready.find;
        let count = match find.position() {
            Some((position, total)) => {
                strings::viewer_find_position(position, total, find.capped())
            }
            None if find.query().is_empty() => String::new(),
            None => strings::VIEWER_FIND_NONE.to_owned(),
        };
        let has_matches = !find.is_empty();
        container(
            row![
                style::text_field(strings::VIEWER_FIND_PLACEHOLDER, find.query())
                    .id(self.find_id.clone())
                    .on_input(Message::FindChanged)
                    .on_submit(Message::FindNext)
                    .width(Length::FillPortion(1)),
                text(count)
                    .size(style::TEXT_SM)
                    .style(theme::secondary_text),
                ButtonKind::Secondary
                    .compact(strings::VIEWER_FIND_PREVIOUS)
                    .on_press_maybe(has_matches.then_some(Message::FindPrevious)),
                ButtonKind::Secondary
                    .compact(strings::VIEWER_FIND_NEXT)
                    .on_press_maybe(has_matches.then_some(Message::FindNext)),
                ButtonKind::Secondary
                    .compact(strings::VIEWER_FIND_CLOSE)
                    .on_press(Message::Cancel),
            ]
            .spacing(style::SPACE_SM)
            .align_y(Alignment::Center),
        )
        .padding(style::SPACE_SM)
        .width(Length::Fill)
        .into()
    }

    /// The text view, in one of three layouts.
    ///
    /// Line numbers cannot sit beside a text editor that scrolls itself: iced keeps its scroll
    /// offset private, so a sibling column has no way to follow it. The numbered layout therefore
    /// gives the editor the height of all lines, so it never scrolls, and puts it with the gutter
    /// in one scrollable. A 10 MiB text (185k lines) lays out at that height in 2.6 s in an
    /// unoptimised build, once, and the fixed height skips the per-frame measuring. The editor
    /// still captures wheel events, which [`Ready::perform`] hands on to that scrollable. Row
    /// heights of wrapped lines cannot be measured, so the numbered layout never wraps (see
    /// [`Ready::wraps`]).
    fn text_view<'a>(&'a self, ready: &'a Ready) -> Element<'a, Message> {
        let Some(content) = &ready.text else {
            return space().into();
        };
        let editor = text_editor(content)
            .on_action(Message::Edit)
            .style(style::text_editor)
            .font(Font::MONOSPACE)
            .size(style::TEXT_BASE)
            .padding(style::SPACE_SM)
            .height(Length::Fill);
        if ready.wraps() {
            return editor.wrapping(Wrapping::WordOrGlyph).into();
        }
        // The editor has no horizontal scrolling of its own: give it the width of its longest
        // line and scroll it instead.
        let width = ready.widest.max(MIN_CHARS) as f32 * style::TEXT_BASE * CHAR_WIDTH
            + 4.0 * style::SPACE_SM;
        let editor = editor.wrapping(Wrapping::None).width(width);
        if ready.line_numbers {
            let gutter = Gutter::new(content.line_count());
            let editor = editor.height(gutter.content_height());
            return scrollable(gutter.beside(editor, ready.text_scroll))
                .id(self.scroll_id.clone())
                .on_scroll(|viewport| Message::TextScrolled(TextScroll::of(viewport)))
                .direction(scrollable::Direction::Both {
                    vertical: scrollable::Scrollbar::default(),
                    horizontal: scrollable::Scrollbar::default(),
                })
                .style(style::scrollbar)
                .width(Length::Fill)
                .height(Length::Fill)
                .into();
        }
        scrollable(editor)
            .direction(scrollable::Direction::Horizontal(
                scrollable::Scrollbar::default(),
            ))
            .style(style::scrollbar)
            .height(Length::Fill)
            .into()
    }

    fn image_view<'a>(ready: &'a Ready) -> Element<'a, Message> {
        let Some(pane) = &ready.image else {
            return space().into();
        };
        if ready.fit {
            return container(image(pane.handle.clone()).content_fit(ContentFit::Contain))
                .center(Length::Fill)
                .into();
        }
        scrollable(
            image(pane.handle.clone())
                .width(pane.width as f32)
                .height(pane.height as f32),
        )
        .direction(scrollable::Direction::Both {
            vertical: scrollable::Scrollbar::default(),
            horizontal: scrollable::Scrollbar::default(),
        })
        .style(style::scrollbar)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }
}

/// The open viewer windows.
pub struct Viewers {
    open: HashMap<window::Id, FileViewer>,
    loader: Loader,
    opener: Arc<dyn FileOpener>,
}

impl Default for Viewers {
    fn default() -> Self {
        Self {
            open: HashMap::new(),
            loader: Loader::default(),
            opener: Arc::new(SystemOpener),
        }
    }
}

impl Viewers {
    /// Starts showing the file of `request` in the just opened `window`.
    pub fn open(&mut self, window: window::Id, request: ViewerRequest) -> Task<Message> {
        let ViewerRequest::Open { path, title } = request;
        self.open.insert(
            window,
            FileViewer::new(title).with_file(path.clone(), self.opener.clone()),
        );
        let loader = self.loader;
        Task::perform(
            async move {
                match tokio::task::spawn_blocking(move || loader.load(&path)).await {
                    Ok(Ok(document)) => Ok(document),
                    Ok(Err(error)) => Err(strings::viewer_load_failed(&error.to_string())),
                    Err(error) => Err(strings::viewer_load_failed(&error.to_string())),
                }
            },
            |result| Message::Loaded(Arc::new(result)),
        )
    }

    pub fn update(&mut self, window: window::Id, message: Message) -> Update {
        match self.open.get_mut(&window) {
            Some(viewer) => viewer.update(message),
            None => Update::task(Task::none()),
        }
    }

    /// The content of `window`; empty for a window that has no viewer (closing).
    pub fn view(&self, window: window::Id) -> Element<'_, Message> {
        match self.open.get(&window) {
            Some(viewer) => viewer.view(),
            None => space().into(),
        }
    }

    /// The title of `window`.
    pub fn title(&self, window: window::Id) -> String {
        strings::secondary_window_title(self.open.get(&window).map(|viewer| viewer.title.as_str()))
    }

    /// Drops the viewers of windows `is_open` says are gone, so a closed file's data is freed.
    pub fn retain_open(&mut self, is_open: impl Fn(window::Id) -> bool) {
        self.open.retain(|&window, _| is_open(window));
    }

    /// Ctrl+F in a viewer window.
    pub fn subscription(&self) -> Subscription<(window::Id, Message)> {
        if self.open.is_empty() {
            Subscription::none()
        } else {
            event::listen_with(Message::find_chord)
        }
    }
}

#[cfg(test)]
mod tests;
