//! The result window of one script run: who ran, how it ended, how long it took and the whole
//! output in selectable text.
//!
//! The window keeps a [`RunSnapshot`] of the run's record and the output text, refreshed by
//! [`RunWindow::sync`] after every app message while the panel still lists the run. A run the
//! history dropped keeps showing its last snapshot with a note. Run arguments are never kept,
//! so none can show here.

use std::time::{Duration, SystemTime};

use iced::widget::{column, container, row, text, text_editor};
use iced::{Element, Length};
use transitus_script::host::LogStream;

use super::Update;
use crate::automation::history::RunRecord;
use crate::automation::panel::runs::status_pill;
use crate::automation::panel::{RunId, ScriptsPanel};
use crate::dialogs::ModalKeys;
use crate::local_time::LocalTime;
use crate::strings::{self, ScriptRunState};
use crate::style;
use crate::widgets::readonly_text::ReadonlyText;
use crate::widgets::ui::{ButtonKind, ButtonRow, SectionHeader, WindowHeader};

/// The Copy output button.
pub const COPY_ID: &str = "script-run-copy";
/// The Close button.
pub const CLOSE_ID: &str = "script-run-close";

/// The width of the label column of a fact.
const LABEL_WIDTH: f32 = 96.0;

/// A message of a run window.
#[derive(Clone, Debug)]
pub enum Message {
    /// An action of the output text; it is read-only, so edits are dropped.
    Edit(text_editor::Action),
    CopyOutput,
    /// The `Copied` mark of the copy numbered so many ended; an older one is ignored.
    CopiedEnded(u32),
    /// Escape.
    Cancel,
    Close,
}

/// What the window shows of a run's record, as of the last [`RunWindow::sync`].
#[derive(Clone, Debug, PartialEq, Eq)]
struct RunSnapshot {
    number: u64,
    name: String,
    state: ScriptRunState,
    started_at: SystemTime,
    /// The time the run took so far, or took in all once it ended.
    elapsed: Duration,
    ended: bool,
    /// Why a failed run failed: the last error line of its log.
    error: Option<String>,
}

impl RunSnapshot {
    fn of(record: &RunRecord, now: std::time::Instant) -> Self {
        Self {
            number: record.number(),
            name: record.name.clone(),
            state: record.state,
            started_at: record.started_at,
            elapsed: record.elapsed(now),
            ended: record.finished.is_some(),
            error: (record.state == ScriptRunState::Failed)
                .then(|| record.error_line().map(str::to_owned))
                .flatten(),
        }
    }

    fn finished_at(&self) -> Option<SystemTime> {
        self.ended.then(|| self.started_at + self.elapsed)
    }
}

/// One run window. The run's record stays in the panel; the window reads it through
/// [`RunWindow::sync`].
pub struct RunWindow {
    id: RunId,
    snapshot: Option<RunSnapshot>,
    /// The panel no longer lists the run.
    gone: bool,
    output: ReadonlyText,
}

impl RunWindow {
    pub fn new(id: RunId) -> Self {
        Self {
            id,
            snapshot: None,
            gone: false,
            output: ReadonlyText::default(),
        }
    }

    pub fn id(&self) -> RunId {
        self.id
    }

    /// Reads the run from `panel`: a new snapshot and, when the log changed, the output text.
    /// A run the panel dropped keeps its last snapshot and output.
    pub fn sync(&mut self, panel: &ScriptsPanel) {
        let Some(record) = panel.run(self.id) else {
            self.gone = self.snapshot.is_some();
            return;
        };
        self.gone = false;
        let snapshot = RunSnapshot::of(record, panel.now());
        // The log of an ended run cannot change again.
        let settled = self
            .snapshot
            .as_ref()
            .is_some_and(|shown| shown.ended && shown.state == snapshot.state);
        if !settled {
            self.output.set_text(Self::output_text(record));
        }
        self.snapshot = Some(snapshot);
    }

    /// The log as text: output lines as they are, error lines marked.
    fn output_text(record: &RunRecord) -> String {
        record
            .log
            .iter()
            .map(|(stream, line)| match stream {
                LogStream::Output => line.clone(),
                LogStream::Error => strings::scripts_error_line(line),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The title of the run, or the app's when nothing is known of it.
    pub fn title(&self) -> String {
        self.snapshot.as_ref().map_or_else(
            || strings::secondary_window_title(None),
            |run| strings::script_run_title(run.number, &run.name),
        )
    }

    pub fn update(&mut self, message: Message) -> Update<Message> {
        match message {
            Message::Edit(action) => {
                self.output.perform(action);
                Update::none()
            }
            Message::CopyOutput => Update {
                task: self.output.copy(Message::CopiedEnded),
                closed: false,
            },
            Message::CopiedEnded(copy) => {
                self.output.copy_ended(copy);
                Update::none()
            }
            Message::Cancel | Message::Close => Update::close(),
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let header = match &self.snapshot {
            Some(run) => WindowHeader::new(strings::script_run_heading(run.number, &run.name))
                .trailing(status_pill(run.state, run.elapsed)),
            None => WindowHeader::new(String::new()),
        };
        let mut details = column![].spacing(style::SPACE_SM);
        if let Some(run) = &self.snapshot {
            details = details.push(Self::facts_rows(run));
            if let Some(error) = &run.error {
                details = details.push(Self::error_card(error));
            }
        }
        if self.gone {
            details = details.push(
                text(strings::SCRIPT_RUN_GONE)
                    .size(style::TEXT_BASE)
                    .style(crate::theme::secondary_text),
            );
        }
        let page = column![
            container(header)
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            container(details)
                .padding([0.0, style::SPACE_SM])
                .width(Length::Fill),
            container(self.output_view())
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .height(Length::Fill),
            container(
                ButtonRow::new()
                    .push(
                        ButtonKind::Secondary
                            .button(self.copy_label())
                            .id(COPY_ID)
                            .on_press_maybe(
                                (!self.output.text().is_empty()).then_some(Message::CopyOutput)
                            ),
                    )
                    .push(
                        ButtonKind::Secondary
                            .button(strings::SCRIPT_WINDOW_CLOSE)
                            .id(CLOSE_ID)
                            .on_press(Message::Close),
                    ),
            )
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::bar),
        ]
        .height(Length::Fill);
        ModalKeys::new("script-run")
            .with_tab_traversal()
            .cancel(Message::Cancel)
            .wrap(page.into())
    }

    fn copy_label(&self) -> &'static str {
        if self.output.copied() {
            strings::SCRIPT_RUN_COPIED
        } else {
            strings::SCRIPT_RUN_COPY
        }
    }

    /// The labelled facts of the run.
    fn facts_rows(run: &RunSnapshot) -> Element<'_, Message> {
        let finished = run.finished_at().map_or_else(
            || strings::SCRIPT_RUN_STILL_RUNNING.to_owned(),
            LocalTime::format,
        );
        column![
            Self::fact(strings::SCRIPT_RUN_SCRIPT, run.name.clone()),
            Self::fact(strings::SCRIPT_RUN_NUMBER, format!("#{}", run.number)),
            Self::fact(
                strings::SCRIPT_RUN_STARTED,
                LocalTime::format(run.started_at)
            ),
            Self::fact(strings::SCRIPT_RUN_FINISHED_AT, finished),
            Self::fact(
                strings::SCRIPT_RUN_DURATION,
                strings::scripts_elapsed(run.elapsed)
            ),
            Self::fact(
                strings::SCRIPT_RUN_RESULT,
                strings::script_run_result(run.state).to_owned()
            ),
        ]
        .spacing(style::SPACE_XS)
        .into()
    }

    /// Why a failed run failed, in full.
    fn error_card(error: &str) -> Element<'_, Message> {
        container(
            text(error)
                .size(style::TEXT_BASE)
                .width(Length::Fill)
                .wrapping(text::Wrapping::WordOrGlyph),
        )
        .padding(style::SPACE_SM)
        .width(Length::Fill)
        .style(style::card_danger)
        .into()
    }

    /// The output heading over the text, or the note that the run printed nothing.
    fn output_view(&self) -> Element<'_, Message> {
        let body: Element<'_, Message> = if self.output.text().is_empty() {
            text(strings::SCRIPT_RUN_NO_OUTPUT)
                .size(style::TEXT_BASE)
                .style(crate::theme::secondary_text)
                .into()
        } else {
            self.output.view(Message::Edit)
        };
        column![SectionHeader::new(strings::SCRIPT_RUN_OUTPUT), body]
            .spacing(style::SPACE_SM)
            .height(Length::Fill)
            .into()
    }

    /// One labelled value; a long value wraps.
    fn fact<'a>(label: &'a str, value: String) -> Element<'a, Message> {
        row![
            text(label)
                .size(style::TEXT_BASE)
                .width(LABEL_WIDTH)
                .style(crate::theme::secondary_text),
            text(value)
                .size(style::TEXT_BASE)
                .width(Length::Fill)
                .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .spacing(style::SPACE_SM)
        .into()
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use iced::Task;
    use iced::futures::StreamExt;
    use iced::keyboard::key::Named;
    use iced::widget::text_editor::{Action, Edit};
    use transitus_script::api::CancelToken;

    use super::*;
    use crate::automation::RunEvent;
    use crate::automation::history::{ManualRunClock, RunClock};
    use crate::credential_origin::probe::texts;
    use crate::panels::focus_probe::Probe;
    use crate::style::PillKind;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    const ID: RunId = RunId(5);

    /// A panel with run 5 started on a manual clock, and a window synced to it.
    fn started() -> (ScriptsPanel, std::sync::Arc<ManualRunClock>, RunWindow) {
        let clock = ManualRunClock::new();
        let mut panel = ScriptsPanel::with_clock(clock.clone());
        panel.started(ID, "backup.lua".to_owned(), CancelToken::new());
        let mut window = RunWindow::new(ID);
        window.sync(&panel);
        (panel, clock, window)
    }

    fn line(panel: &mut ScriptsPanel, stream: LogStream, text: &str) {
        panel.on_run_event(ID, RunEvent::Line(stream, text.to_owned()));
    }

    fn finish(panel: &mut ScriptsPanel, succeeded: bool) {
        panel.on_run_event(ID, RunEvent::Finished { succeeded });
    }

    fn shown(window: &RunWindow) -> Vec<String> {
        texts(window.view())
    }

    fn has(texts: &[String], expected: &str) -> bool {
        texts.iter().any(|text| text == expected)
    }

    fn pill(window: &RunWindow) -> (PillKind, String) {
        collect::<Part, _>(window.view())
            .into_iter()
            .find_map(|part| match part {
                Part::Pill(kind, label) => Some((kind, label)),
                _ => None,
            })
            .expect("a pill")
    }

    fn clipboard_writes(task: Task<Message>) -> Vec<String> {
        let Some(mut stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let mut context = Context::from_waker(Waker::noop());
        let mut found = Vec::new();
        loop {
            let next = std::pin::pin!(stream.next());
            match std::future::Future::poll(next, &mut context) {
                Poll::Ready(Some(iced_runtime::Action::Clipboard(
                    iced_runtime::clipboard::Action::Write { contents, .. },
                ))) => found.push(contents),
                Poll::Ready(Some(_)) => {}
                Poll::Ready(None) | Poll::Pending => return found,
            }
        }
    }

    #[test]
    fn a_finished_run_shows_when_it_started_ended_and_how_long_it_took() {
        let (mut panel, clock, mut window) = started();
        line(&mut panel, LogStream::Output, "all done");
        clock.advance(Duration::from_secs(95));
        finish(&mut panel, true);
        window.sync(&panel);

        let texts = shown(&window);

        let started_at = LocalTime::format(clock.wall() - Duration::from_secs(95));
        assert!(has(&texts, &started_at), "{texts:?}");
        assert!(has(&texts, &LocalTime::format(clock.wall())));
        assert!(has(&texts, "1:35"));
        assert!(has(
            &texts,
            strings::script_run_result(ScriptRunState::Succeeded)
        ));
        assert!(has(&texts, "#5"), "{texts:?}");
        assert!(!has(&texts, strings::SCRIPT_RUN_STILL_RUNNING));
        assert_eq!(
            pill(&window),
            (PillKind::Success, strings::SCRIPTS_RUN_FINISHED.to_owned())
        );
        assert_eq!(window.output.text(), "all done");
    }

    #[test]
    fn a_failed_run_shows_its_last_error_in_full_and_its_output() {
        let (mut panel, _, mut window) = started();
        line(&mut panel, LogStream::Output, "step one");
        line(&mut panel, LogStream::Error, "first problem");
        line(
            &mut panel,
            LogStream::Error,
            "the disk is full and the run gave up",
        );
        finish(&mut panel, false);
        window.sync(&panel);

        let texts = shown(&window);

        assert!(
            has(&texts, "the disk is full and the run gave up"),
            "{texts:?}"
        );
        assert_eq!(
            window.output.text(),
            "step one\nError: first problem\nError: the disk is full and the run gave up"
        );
        assert_eq!(pill(&window).0, PillKind::Danger);
    }

    #[test]
    fn a_run_that_did_not_fail_has_no_error_card() {
        let (mut panel, _, mut window) = started();
        line(&mut panel, LogStream::Error, "a warning");
        finish(&mut panel, true);
        window.sync(&panel);

        let texts = shown(&window);

        assert!(!has(&texts, "a warning"), "only the output lists it");
        assert_eq!(window.output.text(), "Error: a warning");
    }

    #[test]
    fn a_cancelled_run_says_it_was_cancelled_by_you() {
        let (mut panel, _, mut window) = started();
        panel.update(crate::automation::panel::Message::Cancel(ID));
        finish(&mut panel, false);
        window.sync(&panel);

        let texts = shown(&window);

        assert!(has(
            &texts,
            strings::script_run_result(ScriptRunState::Cancelled)
        ));
        assert_eq!(pill(&window).0, PillKind::Warning);
    }

    #[test]
    fn a_running_run_counts_the_time_and_has_no_end() {
        let (panel, clock, mut window) = started();
        let texts = shown(&window);
        assert!(has(&texts, strings::SCRIPT_RUN_STILL_RUNNING));
        assert!(has(&texts, "0:00"), "{texts:?}");

        clock.advance(Duration::from_secs(65));
        window.sync(&panel);

        let texts = shown(&window);
        assert!(has(&texts, "1:05"), "{texts:?}");
        assert_eq!(
            pill(&window),
            (PillKind::Running, strings::SCRIPTS_RUNNING.to_owned())
        );
    }

    #[test]
    fn a_run_without_output_says_so_and_cannot_copy() {
        let (mut panel, _, mut window) = started();
        finish(&mut panel, true);
        window.sync(&panel);

        assert!(has(&shown(&window), strings::SCRIPT_RUN_NO_OUTPUT));
        let pressed: Vec<String> = Probe::new(window.view())
            .activate_each(Named::Enter)
            .into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect();
        assert_eq!(pressed, ["[Close]"], "Copy output is disabled");
    }

    #[test]
    fn the_truncation_note_is_the_last_line_of_the_output() {
        let (mut panel, _, mut window) = started();
        line(&mut panel, LogStream::Output, "line");
        line(&mut panel, LogStream::Error, strings::SCRIPTS_LOG_TRUNCATED);
        window.sync(&panel);

        let note = strings::scripts_error_line(strings::SCRIPTS_LOG_TRUNCATED);
        assert!(window.output.text().ends_with(&note));
    }

    #[tokio::test]
    async fn copy_output_writes_exactly_the_shown_output_and_edits_are_ignored() {
        let (mut panel, _, mut window) = started();
        line(&mut panel, LogStream::Output, "one");
        line(&mut panel, LogStream::Error, "two");
        window.sync(&panel);

        let _ = window.update(Message::Edit(Action::Edit(Edit::Insert('x'))));
        let update = window.update(Message::CopyOutput);

        assert_eq!(clipboard_writes(update.task), ["one\nError: two"]);
        assert_eq!(window.copy_label(), strings::SCRIPT_RUN_COPIED);
        let _ = window.update(Message::CopiedEnded(1));
        assert_eq!(window.copy_label(), strings::SCRIPT_RUN_COPY);
    }

    #[test]
    fn a_running_run_updates_its_output_as_lines_arrive() {
        let (mut panel, _, mut window) = started();
        line(&mut panel, LogStream::Output, "first");
        window.sync(&panel);
        assert_eq!(window.output.text(), "first");

        window.sync(&panel);
        assert_eq!(window.output.text(), "first", "nothing new");

        line(&mut panel, LogStream::Output, "second");
        window.sync(&panel);
        assert_eq!(window.output.text(), "first\nsecond");
    }

    #[test]
    fn a_run_the_history_dropped_keeps_its_last_snapshot_and_says_so() {
        let (mut panel, _, mut window) = started();
        line(&mut panel, LogStream::Output, "kept output");
        finish(&mut panel, true);
        window.sync(&panel);

        window.sync(&ScriptsPanel::default());

        let texts = shown(&window);
        assert!(has(&texts, strings::SCRIPT_RUN_GONE), "{texts:?}");
        assert!(has(&texts, "backup.lua"));
        assert_eq!(window.output.text(), "kept output");
        assert_eq!(window.title(), strings::script_run_title(5, "backup.lua"));
    }

    #[test]
    fn a_window_that_never_saw_its_run_is_empty_and_has_the_app_title() {
        let mut window = RunWindow::new(ID);

        window.sync(&ScriptsPanel::default());

        assert_eq!(window.title(), strings::secondary_window_title(None));
        assert!(!has(&shown(&window), strings::SCRIPT_RUN_GONE));
    }
}
