//! The failure detail window: the whole output of one failed session in selectable monospace
//! text, with Copy and Close.
//!
//! [`FailureDetail`] is one window's state and [`FailureDetails`] the owner the app keeps, one
//! per [`WindowRole::FailureDetail`](crate::windows::WindowRole) window. A tab has at most one
//! window: asking again for the same tab brings it forward (`windows_for`, `show`).
//!
//! The text is a fixed set of lines - session name, protocol, server, time, reason - followed by
//! the report's whole error, untruncated. Nothing else goes in: no user name, password or
//! credential is read, and the error comes from the same sources the log does, where secrets
//! only ever appear as `Secret`, which prints as redacted.
//!
//! Escape and the title bar close the window; Copy puts exactly the shown text on the
//! clipboard and the button reads `Copied` until a later message ends it.

use std::collections::HashMap;
use std::time::SystemTime;

use iced::widget::{column, container, space, text, text_editor};
use iced::{Element, Length, Task, window};
use transitus_core::tab_title::TitleContext;

use crate::dialogs::ModalKeys;
use crate::local_time::LocalTime;
use crate::session::spec::endpoint;
use crate::strings;
use crate::style;
use crate::widgets::failure_panel::FailureReport;
use crate::widgets::readonly_text::ReadonlyText;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};
use crate::workspace::TabId;

/// Which session a failure belongs to, as far as its tab knows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    pub session: String,
    pub protocol: Option<String>,
    /// `host:port`, or the serial device.
    pub server: Option<String>,
}

impl Origin {
    /// The origin of a tab titled `title` whose session has `context` (known once it connected).
    pub fn new(title: &str, context: Option<&TitleContext>) -> Self {
        let Some(context) = context else {
            return Self {
                session: title.to_owned(),
                ..Self::default()
            };
        };
        let server = match (&context.host, context.port) {
            (Some(host), Some(port)) => Some(endpoint(host, port)),
            (Some(host), None) => Some(host.clone()),
            _ => None,
        };
        Self {
            session: if context.session.is_empty() {
                title.to_owned()
            } else {
                context.session.clone()
            },
            protocol: Some(context.protocol.to_owned()).filter(|protocol| !protocol.is_empty()),
            server,
        }
    }
}

/// A message of one failure detail window.
#[derive(Clone, Debug)]
pub enum Message {
    /// An action of the text; it is read-only, so edits are dropped.
    Edit(text_editor::Action),
    Copy,
    /// The `Copied` mark of the copy numbered so many ended; an older one is ignored.
    CopiedEnded(u32),
    /// Escape.
    Cancel,
    Close,
}

/// What [`FailureDetails::update`] did.
pub struct Update {
    pub task: Task<Message>,
    /// The window should close.
    pub closed: bool,
}

/// One failure detail window.
pub struct FailureDetail {
    tab: TabId,
    origin: Origin,
    report: FailureReport,
    text: ReadonlyText,
}

impl FailureDetail {
    /// The detail of `report` for the session of `tab`, as of `at`.
    pub fn new(tab: TabId, origin: Origin, report: FailureReport, at: SystemTime) -> Self {
        let mut text = ReadonlyText::default();
        text.set_text(Self::compose(&origin, &report, at));
        Self {
            tab,
            origin,
            report,
            text,
        }
    }

    fn compose(origin: &Origin, report: &FailureReport, at: SystemTime) -> String {
        let mut lines = vec![format!(
            "{}: {}",
            strings::FAILURE_DETAIL_SESSION,
            origin.session
        )];
        if let Some(protocol) = &origin.protocol {
            lines.push(format!("{}: {protocol}", strings::FAILURE_DETAIL_PROTOCOL));
        }
        if let Some(server) = &origin.server {
            lines.push(format!("{}: {server}", strings::FAILURE_DETAIL_SERVER));
        }
        lines.push(format!(
            "{}: {}",
            strings::FAILURE_DETAIL_TIME,
            LocalTime::format(at)
        ));
        lines.push(format!(
            "{}: {}",
            strings::FAILURE_DETAIL_REASON,
            report.reason.heading()
        ));
        lines.push(format!(
            "{}: {}",
            strings::FAILURE_DETAIL_SUMMARY,
            report.short
        ));
        lines.push(String::new());
        lines.push(format!("{}:", strings::FAILURE_DETAIL_ERROR));
        lines.push(report.detail.clone());
        lines.join("\n")
    }

    fn title(&self) -> String {
        strings::failure_detail_title(&self.origin.session, self.report.reason)
    }

    fn update(&mut self, message: Message) -> Update {
        let mut task = Task::none();
        match message {
            Message::Edit(action) => self.text.perform(action),
            Message::Copy => task = self.text.copy(Message::CopiedEnded),
            Message::CopiedEnded(copy) => self.text.copy_ended(copy),
            Message::Cancel | Message::Close => {
                return Update { task, closed: true };
            }
        }
        Update {
            task,
            closed: false,
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let heading = column![
            WindowHeader::new(self.report.reason.heading()),
            text(self.origin.session.as_str())
                .size(style::TEXT_BASE)
                .style(crate::theme::secondary_text),
        ]
        .spacing(style::SPACE_XS);
        let copy = if self.text.copied() {
            strings::FAILURE_DETAIL_COPIED
        } else {
            strings::FAILURE_DETAIL_COPY
        };
        let buttons = container(
            ButtonRow::new()
                .push(
                    ButtonKind::Primary
                        .button(copy)
                        .id(COPY_ID)
                        .on_press(Message::Copy),
                )
                .push(
                    ButtonKind::Secondary
                        .button(strings::FAILURE_DETAIL_CLOSE)
                        .id(CLOSE_ID)
                        .on_press(Message::Close),
                ),
        )
        .padding(style::SPACE_SM)
        .width(Length::Fill)
        .style(style::bar);
        let page = column![
            container(heading)
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            self.text.view(Message::Edit),
            buttons
        ]
        .height(Length::Fill);
        ModalKeys::new("failure-detail")
            .with_tab_traversal()
            .cancel(Message::Cancel)
            .wrap(page.into())
    }
}

/// The Copy button.
pub const COPY_ID: &str = "failure-detail-copy";
/// The Close button.
pub const CLOSE_ID: &str = "failure-detail-close";

/// The failure detail windows, one state per window.
#[derive(Default)]
pub struct FailureDetails {
    open: HashMap<window::Id, FailureDetail>,
}

impl FailureDetails {
    /// Starts showing `detail` in `window`.
    pub fn open(&mut self, window: window::Id, detail: FailureDetail) {
        self.open.insert(window, detail);
    }

    /// The windows showing a failure of `tab`.
    pub fn windows_for(&self, tab: TabId) -> impl Iterator<Item = window::Id> + '_ {
        self.open
            .iter()
            .filter(move |(_, detail)| detail.tab == tab)
            .map(|(&window, _)| window)
    }

    /// Shows `detail` in `window`, which already shows a failure of the same tab: the window
    /// keeps its text, selection and `Copied` mark unless the tab failed differently since.
    pub fn show(&mut self, window: window::Id, detail: FailureDetail) {
        match self.open.get_mut(&window) {
            Some(shown) if shown.report == detail.report && shown.origin == detail.origin => {}
            _ => self.open(window, detail),
        }
    }

    pub fn update(&mut self, window: window::Id, message: Message) -> Update {
        match self.open.get_mut(&window) {
            Some(detail) => detail.update(message),
            None => Update {
                task: Task::none(),
                closed: false,
            },
        }
    }

    /// The content of `window`; empty for a window that has no detail (closing).
    pub fn view(&self, window: window::Id) -> Element<'_, Message> {
        match self.open.get(&window) {
            Some(detail) => detail.view(),
            None => space().into(),
        }
    }

    /// The title of `window`.
    pub fn title(&self, window: window::Id) -> String {
        self.open.get(&window).map_or_else(
            || strings::secondary_window_title(None),
            FailureDetail::title,
        )
    }

    /// Drops the details of windows `is_open` says are gone.
    pub fn retain_open(&mut self, is_open: impl Fn(window::Id) -> bool) {
        self.open.retain(|&window, _| is_open(window));
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};
    use std::time::UNIX_EPOCH;

    use iced::futures::StreamExt;
    use iced::keyboard::key::Named;
    use transitus_core::logging::Secret;

    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::widgets::failure_panel::FailureReason;

    fn tab() -> TabId {
        TabId::test(4)
    }

    fn context() -> TitleContext {
        TitleContext {
            session: "router".into(),
            host: Some("10.0.0.5".into()),
            port: Some(2222),
            user: Some("alice".into()),
            protocol: "ssh",
            folder: None,
            title: None,
        }
    }

    fn detail_of(report: FailureReport) -> FailureDetail {
        FailureDetail::new(
            tab(),
            Origin::new("tab", Some(&context())),
            report,
            UNIX_EPOCH,
        )
    }

    fn long_chain() -> String {
        (0..40)
            .map(|level| format!("level {level}: the lower layer refused the handshake"))
            .collect::<Vec<_>>()
            .join("\ncaused by: ")
    }

    /// The actions `task` yields without waiting for a timer.
    fn actions(task: Task<Message>) -> Vec<iced_runtime::Action<Message>> {
        let Some(mut stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let mut context = Context::from_waker(Waker::noop());
        let mut found = Vec::new();
        let mut idle = 0;
        loop {
            let next = std::pin::pin!(stream.next());
            match std::future::Future::poll(next, &mut context) {
                Poll::Ready(Some(action)) => found.push(action),
                Poll::Ready(None) => return found,
                Poll::Pending if idle < 8 => idle += 1,
                Poll::Pending => return found,
            }
        }
    }

    fn clipboard_writes(task: Task<Message>) -> Vec<String> {
        actions(task)
            .into_iter()
            .filter_map(|action| match action {
                iced_runtime::Action::Clipboard(iced_runtime::clipboard::Action::Write {
                    contents,
                    ..
                }) => Some(contents),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_text_names_the_session_server_and_reason_and_keeps_the_whole_error() {
        let chain = long_chain();
        let detail = detail_of(FailureReport::new(
            FailureReason::ConnectFailed,
            chain.clone(),
        ));

        let text = detail.text.text();
        assert!(text.contains("Session: router"), "{text}");
        assert!(text.contains("Protocol: ssh"), "{text}");
        assert!(text.contains("Server: 10.0.0.5:2222"), "{text}");
        assert!(
            text.contains(&format!("Shown at: {}", LocalTime::format(UNIX_EPOCH))),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "Reason: {}",
                FailureReason::ConnectFailed.heading()
            )),
            "{text}"
        );
        assert!(
            text.ends_with(&chain),
            "the chain is neither cut nor cleaned"
        );
        assert!(chain.len() > 300, "longer than the panel line");
    }

    #[test]
    fn the_detail_of_every_reason_holds_the_raw_chain_the_panel_leaves_out() {
        let raw = "network error: connection refused (os error 10061) [context @ connect.rs:12]";
        for reason in [
            FailureReason::TimedOut,
            FailureReason::ConnectFailed,
            FailureReason::SignInFailed,
            FailureReason::Untrusted,
            FailureReason::ConnectionLost,
            FailureReason::Protocol,
            FailureReason::KeepaliveFailed,
            FailureReason::NotStarted,
            FailureReason::Closed,
            FailureReason::Cancelled,
        ] {
            let report = FailureReport::new(reason, raw);
            assert!(!report.short.contains("os error"), "{reason:?}");
            let detail = detail_of(report);
            let text = detail.text.text();
            assert!(text.ends_with(raw), "{reason:?}: {text}");
            assert!(
                text.contains(&format!("Summary: {}", strings::failure_generic(reason))),
                "{reason:?}: {text}"
            );
        }
    }

    #[test]
    fn a_failure_shows_the_plain_words_and_the_whole_raw_error() {
        let raw = format!("connection lost: early eof {}", "x".repeat(400));
        let detail = detail_of(
            FailureReport::new(FailureReason::ConnectionLost, raw.clone())
                .with_line("The server closed the connection"),
        );

        let text = detail.text.text();
        assert!(
            text.contains("Summary: The server closed the connection\n"),
            "{text}"
        );
        assert!(
            text.ends_with(&raw),
            "the raw error is neither cut nor cleaned"
        );

        let plain = detail_of(FailureReport::new(FailureReason::ConnectionLost, "gone"));
        let generic = strings::failure_generic(FailureReason::ConnectionLost);
        assert!(
            plain.text.text().contains(&format!("Summary: {generic}\n")),
            "{}",
            plain.text.text()
        );
    }

    #[test]
    fn a_tab_without_a_connected_session_still_names_itself() {
        let origin = Origin::new("quick", None);
        let report = FailureReport::new(FailureReason::NotStarted, "no route");
        let detail = FailureDetail::new(tab(), origin, report, UNIX_EPOCH);
        let text = detail.text.text();
        assert!(text.starts_with("Session: quick\nShown at:"));
        assert!(!text.contains("Protocol"));
        assert!(!text.contains("Server"));

        let serial = TitleContext {
            host: Some("COM3".into()),
            port: None,
            protocol: "serial",
            ..context()
        };
        assert_eq!(
            Origin::new("tab", Some(&serial)).server.as_deref(),
            Some("COM3")
        );
        let v6 = TitleContext {
            host: Some("::1".into()),
            ..context()
        };
        assert_eq!(
            Origin::new("tab", Some(&v6)).server.as_deref(),
            Some("[::1]:2222")
        );
    }

    #[tokio::test]
    async fn copy_writes_exactly_the_shown_text_and_marks_it_copied_until_that_copy_ends() {
        let mut detail = detail_of(FailureReport::new(FailureReason::TimedOut, long_chain()));
        let shown = detail.text.text().to_owned();

        let first = detail.update(Message::Copy);
        assert!(!first.closed);
        assert_eq!(clipboard_writes(first.task), std::slice::from_ref(&shown));
        assert!(detail.text.copied());

        let _ = detail.update(Message::Copy);
        let _ = detail.update(Message::CopiedEnded(1));
        assert!(detail.text.copied(), "an older copy's end is ignored");
        let _ = detail.update(Message::CopiedEnded(2));
        assert!(!detail.text.copied());
    }

    #[test]
    fn the_window_is_headed_by_the_reason() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        let detail = detail_of(FailureReport::new(FailureReason::Closed, "gone"));

        assert_eq!(
            collect::<Part, _>(detail.view()),
            [Part::WindowTitle(
                FailureReason::Closed.heading().to_owned()
            )]
        );
    }

    #[test]
    fn the_copy_button_reads_copied_and_enter_presses_it() {
        let mut detail = detail_of(FailureReport::new(FailureReason::Closed, "gone"));
        let mut ui = Ui::new(detail.view());
        ui.focus(COPY_ID);
        assert!(matches!(&ui.tap(Named::Enter)[..], [Message::Copy]));
        drop(ui);
        let _ = detail.update(Message::Copy);
        assert!(detail.text.copied());
        // The label is the only difference; drawing it must not panic.
        drop(detail.view());
    }

    #[test]
    fn escape_and_close_end_the_window_and_edits_are_dropped() {
        let mut detail = detail_of(FailureReport::new(FailureReason::Closed, "gone"));
        let before = detail.text.text().to_owned();
        let edit = text_editor::Action::Edit(text_editor::Edit::Insert('x'));
        assert!(!detail.update(Message::Edit(edit)).closed);
        assert_eq!(detail.text.text(), before);

        assert!(detail.update(Message::Close).closed);
        let mut ui = Ui::new(detail.view());
        assert!(matches!(&ui.tap(Named::Escape)[..], [Message::Cancel]));
        drop(ui);
        assert!(detail.update(Message::Cancel).closed);
    }

    #[test]
    fn a_credential_never_appears_in_the_detail() {
        let password = Secret::new(String::from("hunter2-correct-horse"));
        // What the log would say of a failure that holds the password: the wrapper prints
        // redacted, and the user name of the session is not part of the text at all.
        let error = format!("sign-in refused with {password:?} / {password}");
        let detail = detail_of(FailureReport::new(FailureReason::SignInFailed, error));

        let text = detail.text.text();
        assert!(!text.contains(password.expose_secret()), "{text}");
        assert!(text.contains("[REDACTED]"), "{text}");
        assert!(!text.contains("alice"), "{text}");
        let origin = Origin::new("tab", Some(&context()));
        let lines = FailureDetail::compose(
            &origin,
            &FailureReport::new(FailureReason::SignInFailed, "refused"),
            UNIX_EPOCH,
        );
        assert!(
            !lines.contains("alice"),
            "the session's user is not read: {lines}"
        );
    }

    #[test]
    fn a_tab_has_one_window_and_asking_again_keeps_its_state_unless_the_failure_changed() {
        let mut details = FailureDetails::default();
        let window = window::Id::unique();
        let report = FailureReport::new(FailureReason::ConnectFailed, "refused");
        details.open(window, detail_of(report.clone()));
        assert_eq!(details.windows_for(tab()).collect::<Vec<_>>(), [window]);
        assert_eq!(details.windows_for(TabId::test(5)).count(), 0);

        let _ = details.update(window, Message::Copy);
        details.show(window, detail_of(report));
        assert!(
            details.open[&window].text.copied(),
            "same failure keeps the window as it was"
        );

        let changed = FailureReport::new(FailureReason::TimedOut, "timed out after 30s");
        details.show(window, detail_of(changed));
        assert!(!details.open[&window].text.copied());
        assert!(
            details.open[&window]
                .text
                .text()
                .contains("timed out after 30s")
        );
        assert_eq!(
            details.title(window),
            strings::failure_detail_title("router", FailureReason::TimedOut)
        );

        details.retain_open(|_| false);
        assert_eq!(details.windows_for(tab()).count(), 0);
        assert_eq!(details.title(window), strings::secondary_window_title(None));
    }
}
