//! The forwards window: the port forwards running on one connected SSH session, a Stop button
//! for each, and a form to add one. Changes apply to the current connection only; the saved
//! session is not touched, so a reconnect starts the saved forwards again.
//!
//! [`LiveForwardWindows`] is the owner the app keeps, one entry per
//! [`WindowRole::LiveForwards`](crate::windows::WindowRole) window. A tab has at most one window.
//! The window keeps only the form being filled in: the running forwards, the administrator's
//! gate and the vault credentials come in on every draw (see [`Context`]), so the window
//! follows the session. [`LiveForwards::update`] never touches the session itself; it returns
//! the [`Action`] the app carries out, and the app reports the outcome back as
//! [`Message::Added`] or [`Message::Stopped`].
//!
//! Enter adds the forward in the form, Escape and Close end the window.

use std::collections::HashMap;

use iced::widget::{column, container, row, space, text};
use iced::{Alignment, Element, Length, window};
use transitus_core::model::{PortForwardSpec, SshForwardingGate};

use super::ModalKeys;
use super::session_editor::{ForwardKind, ForwardProblem, ForwardRow, RowEdit, forward_row_view};
use crate::session::forwards::{ActiveForwardInfo, ForwardKey};
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};
use crate::workspace::TabId;

/// The Add button.
pub const ADD_ID: &str = "live-forwards-add";
/// The Close button.
pub const CLOSE_ID: &str = "live-forwards-close";

/// A message of one forwards window.
#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    /// An edit of the form row.
    Row(RowEdit),
    /// A message of the form row that edits nothing.
    Ignore,
    Add,
    Stop(ForwardKey),
    Close,
    /// What became of the add; the text is why it failed.
    Added(Result<(), String>),
    /// What became of a stop; the text is why it failed.
    Stopped(Result<(), String>),
}

/// What the app does for a window after an [`update`](LiveForwards::update).
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    None,
    Close,
    Add(PortForwardSpec),
    Stop(ForwardKey),
}

/// What the window shows besides its own form.
pub struct Context<'a> {
    pub active: &'a [ActiveForwardInfo],
    pub gate: SshForwardingGate,
    pub credentials: &'a [CredentialName],
    /// The vault could not be opened.
    pub vault_unopened: bool,
}

/// The window of one tab.
#[derive(Clone, Debug)]
pub struct LiveForwards {
    tab: TabId,
    row: ForwardRow,
    problem: Option<ForwardProblem>,
    error: Option<String>,
    busy: bool,
}

impl LiveForwards {
    pub fn new(tab: TabId) -> Self {
        Self {
            tab,
            row: ForwardRow::new(ForwardKind::Local),
            problem: None,
            error: None,
            busy: false,
        }
    }

    pub fn tab(&self) -> TabId {
        self.tab
    }

    /// The text under the form after a failed add or stop.
    #[cfg(test)]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    #[cfg(test)]
    pub fn row(&self) -> &ForwardRow {
        &self.row
    }

    pub fn update(&mut self, message: Message, gate: SshForwardingGate) -> Action {
        match message {
            Message::Row(edit) => {
                self.row.apply(edit);
                self.problem = None;
                Action::None
            }
            Message::Ignore => Action::None,
            Message::Add => self.add(gate),
            Message::Stop(key) => {
                self.error = None;
                Action::Stop(key)
            }
            Message::Close => Action::Close,
            Message::Added(result) => {
                self.busy = false;
                match result {
                    Ok(()) => self.row = ForwardRow::new(self.row.kind),
                    Err(error) => self.error = Some(error),
                }
                Action::None
            }
            Message::Stopped(result) => {
                if let Err(error) = result {
                    self.error = Some(error);
                }
                Action::None
            }
        }
    }

    fn add(&mut self, gate: SshForwardingGate) -> Action {
        if self.busy || !gate.port_forwarding {
            return Action::None;
        }
        self.error = None;
        match self.row.check(!gate.non_loopback_binds) {
            Ok(spec) => {
                self.problem = None;
                self.busy = true;
                Action::Add(spec)
            }
            Err(problem) => {
                self.problem = Some(problem);
                Action::None
            }
        }
    }

    pub fn view<'a>(&self, context: &Context<'_>) -> Element<'a, Message> {
        let gate = context.gate;
        let mut body = column![
            text(strings::LIVE_FORWARDS_NOTE)
                .size(style::TEXT_BASE)
                .style(crate::theme::secondary_text)
        ]
        .spacing(style::SPACE_SM);
        if !gate.port_forwarding {
            body = body.push(
                text(strings::forwarding_denied(
                    transitus_core::model::ForwardingFeature::PortForwarding,
                ))
                .style(text::warning),
            );
        } else if !gate.non_loopback_binds {
            body = body.push(
                text(strings::EDITOR_FORWARD_BINDS_LOCKED)
                    .size(style::TEXT_BASE)
                    .style(crate::theme::secondary_text),
            );
        }
        body = body.push(running_view(context.active));
        body = body.push(text(strings::LIVE_FORWARDS_ADD_HEADING).size(style::TEXT_BASE));
        let problems: Vec<ForwardProblem> = self.problem.into_iter().collect();
        body = body.push(
            forward_row_view(
                context.credentials,
                context.vault_unopened,
                &self.row,
                &problems,
            )
            .map(|edit| edit.map_or(Message::Ignore, Message::Row)),
        );
        if let Some(error) = &self.error {
            body = body.push(text(error.clone()).style(text::danger));
        }
        let add = ButtonKind::Primary
            .button(strings::EDITOR_FORWARD_ADD)
            .id(ADD_ID)
            .on_press_maybe((gate.port_forwarding && !self.busy).then_some(Message::Add));
        let buttons = container(
            ButtonRow::new().push(add).push(
                ButtonKind::Secondary
                    .button(strings::LIVE_FORWARDS_CLOSE)
                    .id(CLOSE_ID)
                    .on_press(Message::Close),
            ),
        )
        .padding(style::SPACE_SM)
        .width(Length::Fill)
        .style(style::bar);
        let page = column![
            container(WindowHeader::new(strings::LIVE_FORWARDS_TITLE))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            container(style::scroll_form(body))
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .height(Length::Fill),
            buttons
        ]
        .height(Length::Fill);
        ModalKeys::new("live-forwards")
            .with_tab_traversal()
            .cancel(Message::Close)
            .default_action_maybe((gate.port_forwarding && !self.busy).then_some(Message::Add))
            .wrap(page.into())
    }
}

/// The running forwards, one line each with its Stop button.
fn running_view<'a>(active: &[ActiveForwardInfo]) -> Element<'a, Message> {
    if active.is_empty() {
        return text(strings::LIVE_FORWARDS_NONE)
            .size(style::TEXT_BASE)
            .into();
    }
    let mut list = column![].spacing(style::SPACE_SM);
    for info in active {
        list = list.push(
            row![
                text(strings::session_forward_detail(&info.kind)).width(Length::Fill),
                ButtonKind::Secondary
                    .button(strings::LIVE_FORWARDS_STOP)
                    .on_press(Message::Stop(info.key)),
            ]
            .spacing(style::SPACE_SM)
            .align_y(Alignment::Center),
        );
    }
    list.into()
}

/// The forwards windows, the tab each one belongs to.
#[derive(Default)]
pub struct LiveForwardWindows {
    open: HashMap<window::Id, LiveForwards>,
}

impl LiveForwardWindows {
    /// Starts showing the forwards of `tab` in `window`.
    pub fn open(&mut self, window: window::Id, tab: TabId) {
        self.open.insert(window, LiveForwards::new(tab));
    }

    /// The windows showing the forwards of `tab`.
    pub fn windows_for(&self, tab: TabId) -> impl Iterator<Item = window::Id> + '_ {
        self.open
            .iter()
            .filter(move |(_, shown)| shown.tab == tab)
            .map(|(&window, _)| window)
    }

    /// The tab `window` belongs to.
    pub fn tab(&self, window: window::Id) -> Option<TabId> {
        self.open.get(&window).map(LiveForwards::tab)
    }

    /// Every window with its tab.
    pub fn windows(&self) -> impl Iterator<Item = (window::Id, TabId)> + '_ {
        self.open.iter().map(|(&window, shown)| (window, shown.tab))
    }

    pub fn get_mut(&mut self, window: window::Id) -> Option<&mut LiveForwards> {
        self.open.get_mut(&window)
    }

    /// The content of `window`; empty for a window that shows no tab (closing).
    pub fn view<'a>(&self, window: window::Id, context: &Context<'_>) -> Element<'a, Message> {
        match self.open.get(&window) {
            Some(shown) => shown.view(context),
            None => space().into(),
        }
    }

    /// Drops the windows `is_open` says are gone.
    pub fn retain_open(&mut self, is_open: impl Fn(window::Id) -> bool) {
        self.open.retain(|&window, _| is_open(window));
    }
}

#[cfg(test)]
mod tests;
