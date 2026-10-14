//! The Import and export window's state: which mode it shows, the close question while work
//! runs, and the owner the app keeps ([`ImportExportWindow`]).
//!
//! There is at most one window. Asking for it again focuses it and switches to the asked mode,
//! unless the current mode is busy. A mode is a [`Mode`] variant with its own state, message
//! and view; [`Direction`] names it for the settings buttons and the mode tabs, which show once
//! more than one mode is available.

use std::sync::{Arc, Mutex};

use iced::advanced::widget::Id;
use iced::widget::{column, container};
use iced::{Element, Length, Task, window};
use transitus_vault::Vault;

pub use super::export_view::Request;
use super::export_view::{self, ExportState};
use super::import_wizard::{self, Effect, ImportWizard, Locations};
use super::picker::{FilePicker, NativePicker};
use super::service::ImportExport;
use crate::dialogs::ModalKeys;
use crate::dialogs::popup::{self, Popup, PopupButton};
use crate::session_lock::VaultState;
use crate::strings;
use crate::widgets::tab_strip::{tab_pane, tab_strip};

/// The kind of the close question popup.
const QUESTION_POPUP: &str = "import-export-question";
/// The widget id of the selected mode tab.
const TAB_ID: &str = "import-export-tab";
const PADDING: f32 = 16.0;

/// Which way data goes; names a [`Mode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    Export,
    Import,
}

impl Direction {
    pub const ALL: [Self; 2] = [Self::Export, Self::Import];

    /// Whether the window can show this mode.
    pub fn is_available(self) -> bool {
        matches!(self, Self::Export | Self::Import)
    }
}

/// What the window shows.
#[derive(Debug)]
pub enum Mode {
    Export(Box<ExportState>),
    Import(Box<ImportWizard>),
}

impl Mode {
    fn direction(&self) -> Direction {
        match self {
            Self::Export(_) => Direction::Export,
            Self::Import(_) => Direction::Import,
        }
    }

    fn is_busy(&self) -> bool {
        match self {
            Self::Export(state) => state.is_busy(),
            Self::Import(wizard) => wizard.is_busy(),
        }
    }

    fn cancel(&self) {
        match self {
            Self::Export(state) => state.cancel(),
            Self::Import(wizard) => wizard.cancel(),
        }
    }
}

/// Messages of the window.
#[derive(Clone, Debug)]
pub enum Message {
    /// A mode tab.
    Switch(Direction),
    Export(export_view::Message),
    Import(import_wizard::Message),
    /// Escape, or the window's close button: asks first while work runs.
    CloseRequested,
    /// "Keep waiting" on the close question.
    KeepOpen,
    /// "Close" on the close question: stops the work and closes.
    CloseAnyway,
}

/// What [`ImportExportWindow::update`] did.
pub struct Update {
    pub task: Task<Message>,
    pub request: Option<Request>,
}

impl Update {
    fn task(task: Task<Message>) -> Self {
        Self {
            task,
            request: None,
        }
    }
}

/// The open window.
#[derive(Debug)]
struct Open {
    mode: Mode,
    /// The close question is showing.
    asking: bool,
}

/// Owns the window's state while it is open, the service it works through and the file picker.
pub struct ImportExportWindow {
    service: ImportExport,
    picker: Arc<dyn FilePicker>,
    vault: VaultState,
    open: Option<Open>,
}

impl Default for ImportExportWindow {
    fn default() -> Self {
        Self::with_picker(NativePicker::shared())
    }
}

impl ImportExportWindow {
    pub fn with_picker(picker: Arc<dyn FilePicker>) -> Self {
        Self {
            service: ImportExport::default(),
            picker,
            vault: VaultState::Missing,
            open: None,
        }
    }

    pub fn service_mut(&mut self) -> &mut ImportExport {
        &mut self.service
    }

    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Whether work runs that closing would stop.
    #[cfg(test)]
    pub fn is_busy(&self) -> bool {
        self.open.as_ref().is_some_and(|open| open.mode.is_busy())
    }

    /// The mode shown; `None` while closed.
    pub fn direction(&self) -> Option<Direction> {
        self.open.as_ref().map(|open| open.mode.direction())
    }

    /// Opens the window's state in `direction`, or switches an open one to it unless its mode is
    /// busy. `None` for a mode that is not available; the task focuses the mode's first control.
    pub fn show(&mut self, direction: Direction) -> Option<Task<Message>> {
        if !direction.is_available() {
            return None;
        }
        if let Some(open) = &self.open
            && (open.mode.direction() == direction || open.mode.is_busy())
        {
            return Some(Task::none());
        }
        let (mode, task) = self.mode(direction);
        self.open = Some(Open {
            mode,
            asking: false,
        });
        Some(task)
    }

    fn mode(&self, direction: Direction) -> (Mode, Task<Message>) {
        match direction {
            Direction::Export => {
                let (state, task) = ExportState::new(self.vault, &self.service);
                let focus = iced::widget::operation::focus(Id::new(export_view::FIRST_ID));
                (
                    Mode::Export(Box::new(state)),
                    Task::batch([task.map(Message::Export), focus]),
                )
            }
            Direction::Import => {
                let wizard = ImportWizard::new(self.vault, Locations::detect());
                let focus = iced::widget::operation::focus(Id::new(import_wizard::FIRST_ID));
                (Mode::Import(Box::new(wizard)), focus)
            }
        }
    }

    /// The task and request of an effect of the Import mode.
    fn run(&self, effect: Option<Effect>, window: Option<window::Id>) -> Update {
        let env = export_view::Env {
            service: &self.service,
            picker: self.picker.as_ref(),
            window,
        };
        let (task, request) = Effect::run(effect, &env);
        Update {
            task: task.map(Message::Import),
            request,
        }
    }

    /// Takes the vault's state and handle; the open mode follows a change.
    pub fn set_vault(
        &mut self,
        state: VaultState,
        vault: Option<Arc<Mutex<Vault>>>,
    ) -> Task<Message> {
        self.vault = state;
        self.service.set_vault(vault);
        match self.open.as_mut().map(|open| &mut open.mode) {
            Some(Mode::Export(export)) => {
                export.set_vault(state, &self.service).map(Message::Export)
            }
            Some(Mode::Import(wizard)) => {
                let effect = wizard.set_vault(state);
                self.run(effect, None).task
            }
            None => Task::none(),
        }
    }

    /// Hands a message to the open mode; `window` is the window the state is shown in.
    pub fn update(&mut self, message: Message, window: Option<window::Id>) -> Update {
        let Some(open) = self.open.as_mut() else {
            match message {
                Message::Export(message) => message.wipe(),
                Message::Import(message) => message.wipe(),
                _ => {}
            }
            return Update::task(Task::none());
        };
        match message {
            Message::Switch(direction) => {
                return Update::task(self.show(direction).unwrap_or_else(Task::none));
            }
            Message::Export(export_view::Message::Close) => {
                return self.update(Message::CloseRequested, window);
            }
            Message::Export(message) => {
                let Mode::Export(export) = &mut open.mode else {
                    message.wipe();
                    return Update::task(Task::none());
                };
                let env = export_view::Env {
                    service: &self.service,
                    picker: self.picker.as_ref(),
                    window,
                };
                let (task, request) = export.update(message, &env);
                // Work that ended while the close question showed leaves nothing to ask about.
                open.asking &= open.mode.is_busy();
                return Update {
                    task: task.map(Message::Export),
                    request,
                };
            }
            Message::Import(import_wizard::Message::Close) => {
                return self.update(Message::CloseRequested, window);
            }
            Message::Import(message) => {
                let Mode::Import(wizard) = &mut open.mode else {
                    message.wipe();
                    return Update::task(Task::none());
                };
                let effect = wizard.update(message);
                open.asking &= open.mode.is_busy();
                return self.run(effect, window);
            }
            Message::CloseRequested => {
                if open.mode.is_busy() {
                    open.asking = true;
                    return Update::task(popup::focus(QUESTION_POPUP));
                }
                self.open = None;
            }
            Message::KeepOpen => open.asking = false,
            Message::CloseAnyway => {
                open.mode.cancel();
                self.open = None;
            }
        }
        Update::task(Task::none())
    }

    /// Drops the state, because the window is gone; running work does not write its result.
    pub fn close(&mut self) {
        if let Some(open) = self.open.take() {
            open.mode.cancel();
        }
    }

    /// The window title.
    pub fn title(&self) -> String {
        strings::import_export_title(self.direction())
    }

    /// The window's content; `None` while closed.
    pub fn view(&self) -> Option<Element<'_, Message>> {
        let open = self.open.as_ref()?;
        let body: Element<'_, Message> = match &open.mode {
            Mode::Export(state) => state.view().map(Message::Export),
            Mode::Import(wizard) => wizard.view().map(Message::Import),
        };
        let available: Vec<Direction> = Direction::ALL
            .into_iter()
            .filter(|direction| direction.is_available())
            .collect();
        let body = if available.len() > 1 {
            let tabs = available
                .into_iter()
                .map(|direction| (direction, strings::import_export_mode(direction).to_owned()));
            let strip = tab_strip(tabs, open.mode.direction(), Message::Switch).selected_id(TAB_ID);
            tab_pane(strip, body)
        } else {
            body
        };
        let content: Element<'_, Message> = container(column![body].height(Length::Fill))
            .padding(PADDING)
            .width(Length::Fill)
            .height(Length::Fill)
            .into();
        let keys = ModalKeys::new("import-export").with_tab_traversal();
        if !open.asking {
            return Some(keys.cancel(Message::CloseRequested).wrap(content));
        }
        // Both keys keep the window open; only the button closes it.
        let (title, prompt) = match open.mode.direction() {
            Direction::Export => (
                strings::IMPORT_EXPORT_CLOSE_TITLE,
                strings::IMPORT_EXPORT_CLOSE_PROMPT,
            ),
            Direction::Import => (strings::IMPORT_CLOSE_TITLE, strings::IMPORT_CLOSE_PROMPT),
        };
        let question = Popup::new(QUESTION_POPUP, title, Message::KeepOpen)
            .text(prompt)
            .button(PopupButton::new(strings::IMPORT_EXPORT_KEEP_WAITING, Message::KeepOpen).safe())
            .button(
                PopupButton::new(strings::IMPORT_EXPORT_CLOSE_ANYWAY, Message::CloseAnyway)
                    .danger(),
            );
        let keys = keys
            .cancel(Message::KeepOpen)
            .default_action(Message::KeepOpen);
        Some(keys.wrap(popup::over(content, question)))
    }

    #[cfg(test)]
    pub fn export_state(&self) -> Option<&ExportState> {
        match &self.open.as_ref()?.mode {
            Mode::Export(state) => Some(state),
            Mode::Import(_) => None,
        }
    }

    #[cfg(test)]
    pub fn import_wizard(&self) -> Option<&ImportWizard> {
        match &self.open.as_ref()?.mode {
            Mode::Import(wizard) => Some(wizard),
            Mode::Export(_) => None,
        }
    }

    #[cfg(test)]
    pub fn is_asking(&self) -> bool {
        self.open.as_ref().is_some_and(|open| open.asking)
    }
}
