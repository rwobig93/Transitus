//! The result window of one script run: who ran, how it ended and how long it took, the
//! script's own summary, its detail sections and the whole output in selectable text.
//!
//! The window keeps a [`RunSnapshot`] of the run's record and the output text, refreshed by
//! [`RunWindow::sync`] after every app message while the panel still lists the run. A run the
//! history dropped keeps showing its last snapshot with a note. Run arguments are never kept,
//! so none can show here.
//!
//! The Summary is always shown. The script's sections and the output are collapsible and start
//! collapsed, except for a run that reported no result, whose output is open: such a script
//! still gets its outcome on top and its output below. Once the user opens or closes a section
//! the window keeps that choice.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use iced::widget::{column, container, row, text, text_editor};
use iced::{Element, Font, Length};
use transitus_script::api::{ResultRow, ResultStatus, RunProgress, RunResult};
use transitus_script::host::LogStream;

use super::Update;
use crate::automation::history::RunRecord;
use crate::automation::panel::runs::status_pill;
use crate::automation::panel::{RunId, ScriptsPanel};
use crate::dialogs::ModalKeys;
use crate::local_time::LocalTime;
use crate::strings::{self, ScriptRunState};
use crate::style::{self, PillKind};
use crate::widgets::key_value_rows::KeyValueRows;
use crate::widgets::readonly_text::ReadonlyText;
use crate::widgets::resizable_text::{ResizableHeight, resizable_text};
use crate::widgets::reveal_focused;
use crate::widgets::ui::{ButtonKind, ButtonRow, Collapsible, Pill, SectionHeader, WindowHeader};

/// The Copy summary button.
pub const COPY_ID: &str = "script-run-copy";
/// The Close button.
pub const CLOSE_ID: &str = "script-run-close";

/// The height an open text section starts at, at most; a longer text scrolls inside it and the
/// user can drag the box taller.
const SECTION_MAX_HEIGHT: f32 = 320.0;
/// The height of a text line of a section, with room for its padding added per section.
const LINE_HEIGHT: f32 = style::TEXT_BASE * 1.4;

/// A collapsible part of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SectionKey {
    /// The run's output.
    Output,
    /// The script's section of this position.
    Section(usize),
}

/// A message of a run window.
#[derive(Clone, Debug)]
pub enum Message {
    /// An action of the output text; it is read-only, so edits are dropped.
    Edit(text_editor::Action),
    /// An action of the text of a section of the script.
    EditSection(usize, text_editor::Action),
    /// The grip under the output moved so many pixels since it was pressed.
    ResizeOutput(f32),
    OutputResized,
    /// The grip under the text of a section moved so many pixels since it was pressed.
    ResizeSection(usize, f32),
    SectionResized(usize),
    /// Opens or closes a part.
    Toggle(SectionKey),
    CopyOutput,
    /// The `Copied` mark of the copy numbered so many ended; an older one is ignored.
    CopiedEnded(u32),
    CopySection(usize),
    SectionCopied(usize, u32),
    CopySummary,
    SummaryCopied(u32),
    /// Escape.
    Cancel,
    Close,
}

/// What the window shows of a run's record, as of the last [`RunWindow::sync`].
#[derive(Clone, Debug, PartialEq)]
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
    /// What the script reported as its result.
    result: Option<RunResult>,
    /// How far a running script says it is.
    progress: Option<RunProgress>,
    /// The lines of the output.
    output_lines: usize,
    /// What started the run, when a trigger did.
    trigger: Option<String>,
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
            result: record.result.clone(),
            progress: record.progress.clone(),
            output_lines: record.log_len(),
            trigger: record.trigger.as_ref().map(strings::trigger_kind_label),
        }
    }

    fn finished_at(&self) -> Option<SystemTime> {
        self.ended.then(|| self.started_at + self.elapsed)
    }

    /// The labelled facts of the run.
    fn facts(&self) -> Vec<(&'static str, String)> {
        let finished = self.finished_at().map_or_else(
            || strings::SCRIPT_RUN_STILL_RUNNING.to_owned(),
            LocalTime::format,
        );
        let mut facts = vec![
            (strings::SCRIPT_RUN_SCRIPT, self.name.clone()),
            (strings::SCRIPT_RUN_NUMBER, format!("#{}", self.number)),
            (
                strings::SCRIPT_RUN_STARTED,
                LocalTime::format(self.started_at),
            ),
            (strings::SCRIPT_RUN_FINISHED_AT, finished),
            (
                strings::SCRIPT_RUN_DURATION,
                strings::scripts_elapsed(self.elapsed),
            ),
            (
                strings::SCRIPT_RUN_RESULT,
                strings::script_run_result(self.state).to_owned(),
            ),
        ];
        if let Some(trigger) = &self.trigger {
            facts.push((strings::SCRIPT_RUN_TRIGGER, trigger.clone()));
        }
        facts
    }

    /// The verdict the script gave, which Info and none leave out.
    fn verdict(&self) -> Option<(PillKind, &'static str)> {
        match self.result.as_ref()?.status? {
            ResultStatus::Success => {
                Some((PillKind::Success, strings::SCRIPT_RESULT_STATUS_SUCCESS))
            }
            ResultStatus::Warning => {
                Some((PillKind::Warning, strings::SCRIPT_RESULT_STATUS_WARNING))
            }
            ResultStatus::Error => Some((PillKind::Danger, strings::SCRIPT_RESULT_STATUS_ERROR)),
            ResultStatus::Info => None,
        }
    }

    /// What a script that runs says about its progress, `40% - copying`.
    fn progress_text(&self) -> Option<String> {
        let progress = self.progress.as_ref()?;
        strings::script_result_progress(progress.fraction, progress.message.as_deref())
    }

    /// The summary as lines of text: the verdict, the summary, the rows and the facts.
    fn summary_text(&self) -> String {
        let mut lines = Vec::new();
        if let Some((_, word)) = self.verdict() {
            lines.push(word.to_owned());
        }
        if let Some(result) = &self.result {
            lines.extend(result.summary.clone());
            lines.extend(
                result
                    .rows
                    .iter()
                    .map(|row| format!("{}: {}", row.label, row.value)),
            );
        }
        lines.extend(
            self.facts()
                .into_iter()
                .map(|(label, value)| format!("{label}: {value}")),
        );
        lines.join("\n")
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
    output_height: ResizableHeight,
    /// The text of each section of the script's result, in order.
    sections: Vec<ReadonlyText>,
    section_heights: Vec<ResizableHeight>,
    /// The summary as text, which Copy summary puts on the clipboard.
    summary: ReadonlyText,
    expanded: BTreeSet<SectionKey>,
    /// The user opened or closed a part, so the window no longer picks what is open.
    chosen: bool,
}

impl RunWindow {
    pub fn new(id: RunId) -> Self {
        Self {
            id,
            snapshot: None,
            gone: false,
            output: ReadonlyText::default(),
            output_height: ResizableHeight::default(),
            sections: Vec::new(),
            section_heights: Vec::new(),
            summary: ReadonlyText::default(),
            expanded: BTreeSet::new(),
            chosen: false,
        }
    }

    pub fn id(&self) -> RunId {
        self.id
    }

    /// Reads the run from `panel`: a new snapshot and, when the log changed, the output text.
    /// A run the panel dropped keeps its last snapshot, output, sections and open parts.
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
        self.read_result(&snapshot);
        self.summary.set_text(snapshot.summary_text());
        self.snapshot = Some(snapshot);
    }

    /// Takes the sections of the snapshot's result and, until the user chooses, opens the
    /// output of a run that reported none.
    fn read_result(&mut self, snapshot: &RunSnapshot) {
        let sections = snapshot
            .result
            .as_ref()
            .map_or(&[][..], |result| &result.sections[..]);
        self.sections
            .resize_with(sections.len(), ReadonlyText::default);
        self.section_heights
            .resize_with(sections.len(), ResizableHeight::default);
        for (shown, section) in self.sections.iter_mut().zip(sections) {
            shown.set_text(section.text.clone().unwrap_or_default());
        }
        self.expanded.retain(|key| match key {
            SectionKey::Output => true,
            SectionKey::Section(position) => *position < sections.len(),
        });
        if !self.chosen {
            self.expanded.clear();
            if snapshot.result.is_none() {
                self.expanded.insert(SectionKey::Output);
            }
        }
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
            Message::EditSection(position, action) => {
                if let Some(section) = self.sections.get_mut(position) {
                    section.perform(action);
                }
                Update::none()
            }
            Message::ResizeOutput(delta) => {
                let default = Self::default_height(&self.output);
                self.output_height.drag(delta, default);
                Update::none()
            }
            Message::OutputResized => {
                self.output_height.end();
                // A keyboard resize can push the focused grip out of view.
                Update::task(reveal_focused::task())
            }
            Message::ResizeSection(position, delta) => {
                if let (Some(height), Some(section)) = (
                    self.section_heights.get_mut(position),
                    self.sections.get(position),
                ) {
                    height.drag(delta, Self::default_height(section));
                }
                Update::none()
            }
            Message::SectionResized(position) => {
                if let Some(height) = self.section_heights.get_mut(position) {
                    height.end();
                }
                Update::task(reveal_focused::task())
            }
            Message::Toggle(key) => {
                self.chosen = true;
                if !self.expanded.remove(&key) {
                    self.expanded.insert(key);
                }
                Update::none()
            }
            Message::CopyOutput => Update {
                task: self.output.copy(Message::CopiedEnded),
                ..Update::none()
            },
            Message::CopiedEnded(copy) => {
                self.output.copy_ended(copy);
                Update::none()
            }
            Message::CopySection(position) => Update {
                task: self
                    .sections
                    .get_mut(position)
                    .map_or_else(iced::Task::none, |section| {
                        section.copy(move |copy| Message::SectionCopied(position, copy))
                    }),
                ..Update::none()
            },
            Message::SectionCopied(position, copy) => {
                if let Some(section) = self.sections.get_mut(position) {
                    section.copy_ended(copy);
                }
                Update::none()
            }
            Message::CopySummary => Update {
                task: self.summary.copy(Message::SummaryCopied),
                ..Update::none()
            },
            Message::SummaryCopied(copy) => {
                self.summary.copy_ended(copy);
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
        let mut body = column![self.summary_view()].spacing(style::SPACE_MD);
        if let Some(result) = self.snapshot.as_ref().and_then(|run| run.result.as_ref()) {
            for (position, section) in result.sections.iter().enumerate() {
                body = body.push(self.section_view(position, section));
            }
        }
        body = body.push(self.output_view());
        let page = column![
            container(header)
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            container(style::scroll_form(
                container(body)
                    .padding([0.0, style::SPACE_SM])
                    .width(Length::Fill)
            ))
            .padding([0.0, style::SPACE_XS])
            .width(Length::Fill)
            .height(Length::Fill),
            container(
                ButtonRow::new()
                    .push(
                        ButtonKind::Secondary
                            .button(Self::copy_label(
                                &self.summary,
                                strings::SCRIPT_RESULT_COPY_SUMMARY
                            ))
                            .id(COPY_ID)
                            .on_press_maybe(self.snapshot.as_ref().map(|_| Message::CopySummary)),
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

    /// A Copy button's label: `plain`, or `Copied` while the copy's mark shows.
    fn copy_label(text: &ReadonlyText, plain: &'static str) -> &'static str {
        if text.copied() {
            strings::SCRIPT_RUN_COPIED
        } else {
            plain
        }
    }

    /// The summary: the verdict, the script's summary and rows, the facts, why a run failed
    /// and the hints.
    fn summary_view(&self) -> Element<'_, Message> {
        let mut heading = SectionHeader::new(strings::SCRIPT_RESULT_SUMMARY);
        let mut details = column![].spacing(style::SPACE_SM);
        if let Some(run) = &self.snapshot {
            if let Some(pill) = Self::verdict_pill(run) {
                heading = heading.trailing(pill);
            }
            details = details
                .extend(Self::summary_block(run))
                .push(Self::facts_block(run))
                .extend(Self::error_block(run));
        }
        details = details.extend(self.hints_block());
        column![heading, details].spacing(style::SPACE_SM).into()
    }

    /// What the script concluded, as a pill; Info and no verdict show none.
    fn verdict_pill(run: &RunSnapshot) -> Option<Pill<'_, Message>> {
        run.verdict().map(|(kind, word)| Pill::new(kind, word))
    }

    /// The script's own summary text.
    fn summary_block(run: &RunSnapshot) -> Option<Element<'_, Message>> {
        let summary = run.result.as_ref()?.summary.as_deref()?;
        Some(
            text(summary)
                .size(style::TEXT_BASE)
                .width(Length::Fill)
                .wrapping(text::Wrapping::WordOrGlyph)
                .into(),
        )
    }

    /// The script's rows, the facts of the run and what a running script says of its progress,
    /// under one key column.
    fn facts_block(run: &RunSnapshot) -> Element<'_, Message> {
        let rows = run
            .result
            .as_ref()
            .map_or(&[][..], |result| &result.rows[..]);
        let mut facts = Self::result_rows(rows);
        for (label, value) in run.facts() {
            facts = facts.push_text(label, value);
        }
        if let Some(progress) = run.progress_text() {
            facts = facts.push_text(strings::SCRIPT_RESULT_PROGRESS, progress);
        }
        facts.into()
    }

    /// Why a failed run failed, in full.
    fn error_block(run: &RunSnapshot) -> Option<Element<'_, Message>> {
        let error = run.error.as_deref()?;
        Some(
            container(
                text(error)
                    .size(style::TEXT_BASE)
                    .width(Length::Fill)
                    .wrapping(text::Wrapping::WordOrGlyph),
            )
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::card_danger)
            .into(),
        )
    }

    /// The notes under the summary: a run that reported no result, and a run the panel dropped.
    fn hints_block(&self) -> Option<Element<'_, Message>> {
        let hint = |content: &'static str| -> Element<'_, Message> {
            text(content)
                .size(style::TEXT_BASE)
                .style(crate::theme::secondary_text)
                .into()
        };
        let no_result = self
            .snapshot
            .as_ref()
            .is_some_and(|run| run.result.is_none());
        if !no_result && !self.gone {
            return None;
        }
        Some(
            column![]
                .extend(no_result.then(|| hint(strings::SCRIPT_RESULT_NO_SUMMARY)))
                .extend(self.gone.then(|| hint(strings::SCRIPT_RUN_GONE)))
                .spacing(style::SPACE_SM)
                .into(),
        )
    }

    /// One section of the script's result.
    fn section_view<'a>(
        &'a self,
        position: usize,
        section: &'a transitus_script::api::ResultSection,
    ) -> Element<'a, Message> {
        let key = SectionKey::Section(position);
        let shown = self.sections.get(position);
        let mut part = Collapsible::new(
            section.title.clone(),
            self.expanded.contains(&key),
            Message::Toggle(key),
        );
        if let Some(text) = shown.filter(|text| !text.text().is_empty()) {
            part = part.trailing(Self::text_controls(
                text,
                strings::SCRIPT_RESULT_COPY_SECTION,
                Message::CopySection(position),
            ));
        }
        part.body(move || {
            let mut content = column![].spacing(style::SPACE_SM);
            if !section.rows.is_empty() {
                content = content.push(Self::result_rows(&section.rows));
            }
            if let Some(text) = shown.filter(|text| !text.text().is_empty()) {
                let font = if section.monospace {
                    Font::MONOSPACE
                } else {
                    Font::DEFAULT
                };
                let height = self
                    .section_heights
                    .get(position)
                    .copied()
                    .unwrap_or_default();
                content = content.push(Self::text_view(
                    text,
                    height,
                    font,
                    move |action| Message::EditSection(position, action),
                    move |delta| Message::ResizeSection(position, delta),
                    Message::SectionResized(position),
                ));
            }
            content.into()
        })
        .into()
    }

    /// The output of the run.
    fn output_view(&self) -> Element<'_, Message> {
        let mut part = Collapsible::new(
            strings::SCRIPT_RUN_OUTPUT,
            self.expanded.contains(&SectionKey::Output),
            Message::Toggle(SectionKey::Output),
        );
        if !self.output.text().is_empty() {
            part = part.trailing(Self::text_controls(
                &self.output,
                strings::SCRIPT_RUN_COPY,
                Message::CopyOutput,
            ));
        }
        part.body(|| {
            if self.output.text().is_empty() {
                text(strings::SCRIPT_RUN_NO_OUTPUT)
                    .size(style::TEXT_BASE)
                    .style(crate::theme::secondary_text)
                    .into()
            } else {
                Self::text_view(
                    &self.output,
                    self.output_height,
                    Font::MONOSPACE,
                    Message::Edit,
                    Message::ResizeOutput,
                    Message::OutputResized,
                )
            }
        })
        .into()
    }

    /// The line count of `text` and its Copy button.
    fn text_controls<'a>(
        shown: &ReadonlyText,
        label: &'static str,
        copy: Message,
    ) -> Element<'a, Message> {
        row![
            text(strings::script_result_lines(shown.text().lines().count()))
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
            ButtonKind::Secondary
                .compact(Self::copy_label(shown, label))
                .on_press(copy),
        ]
        .spacing(style::SPACE_SM)
        .align_y(iced::Alignment::Center)
        .into()
    }

    /// The height a text box starts at: tall enough for its lines, at most [`SECTION_MAX_HEIGHT`].
    fn default_height(shown: &ReadonlyText) -> f32 {
        let lines = shown.text().lines().count().max(1) as f32;
        (lines * LINE_HEIGHT + 2.0 * style::SPACE_SM).min(SECTION_MAX_HEIGHT)
    }

    /// `shown` as a scrollable box with a grip under it that resizes it.
    fn text_view<'a>(
        shown: &'a ReadonlyText,
        height: ResizableHeight,
        font: Font,
        on_action: impl Fn(text_editor::Action) -> Message + 'a,
        on_resizing: impl Fn(f32) -> Message + 'a,
        on_resized: Message,
    ) -> Element<'a, Message> {
        resizable_text(
            shown,
            height.shown(Self::default_height(shown)),
            font,
            on_action,
            on_resizing,
            on_resized,
        )
    }

    /// The labelled values of a script's rows or section, to push more onto.
    fn result_rows(rows: &[ResultRow]) -> KeyValueRows<'_, Message> {
        rows.iter().fold(KeyValueRows::new(), |all, result_row| {
            all.push_text(&result_row.label, result_row.value.clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use iced::Task;
    use iced::futures::StreamExt;
    use iced::keyboard::key::Named;
    use iced::widget::text_editor::{Action, Edit};
    use transitus_script::api::{CancelToken, ResultSection};

    use super::*;
    use crate::automation::RunEvent;
    use crate::automation::history::{ManualRunClock, RunClock};
    use crate::credential_origin::probe::texts;
    use crate::panels::focus_probe::Probe;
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

    /// Where `expected` is among the texts shown.
    fn at(texts: &[String], expected: &str) -> usize {
        texts
            .iter()
            .position(|text| text == expected)
            .unwrap_or_else(|| panic!("{expected:?} not in {texts:?}"))
    }

    fn pills(window: &RunWindow) -> Vec<(PillKind, String)> {
        collect::<Part, _>(window.view())
            .into_iter()
            .filter_map(|part| match part {
                Part::Pill(kind, label) => Some((kind, label)),
                _ => None,
            })
            .collect()
    }

    fn pill(window: &RunWindow) -> (PillKind, String) {
        pills(window).into_iter().next().expect("a pill")
    }

    /// The collapsible parts in order, with whether each is open.
    fn parts(window: &RunWindow) -> Vec<(String, bool)> {
        collect::<Part, _>(window.view())
            .into_iter()
            .filter_map(|part| match part {
                Part::Collapsible(title, open) => Some((title, open)),
                _ => None,
            })
            .collect()
    }

    fn row_of(label: &str, value: &str) -> ResultRow {
        ResultRow {
            label: label.to_owned(),
            value: value.to_owned(),
        }
    }

    /// A warning result with a summary, two rows and two sections: a text and a table.
    fn report() -> RunResult {
        RunResult {
            status: Some(ResultStatus::Warning),
            summary: Some("Backup mostly done".to_owned()),
            rows: vec![row_of("Copied", "12"), row_of("Skipped", "2")],
            sections: vec![
                ResultSection {
                    title: "Details".to_owned(),
                    text: Some("alpha\nbeta".to_owned()),
                    rows: Vec::new(),
                    monospace: true,
                },
                ResultSection {
                    title: "Hosts".to_owned(),
                    text: None,
                    rows: vec![row_of("web1", "ok")],
                    monospace: false,
                },
            ],
        }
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
    fn a_declined_run_is_neutral_and_shows_no_error() {
        let (mut panel, _, mut window) = started();
        line(&mut panel, LogStream::Error, "a note on stderr");
        panel.on_run_event(ID, RunEvent::Declined);
        window.sync(&panel);

        let texts = shown(&window);

        assert!(has(
            &texts,
            strings::script_run_result(ScriptRunState::Declined)
        ));
        assert_eq!(pill(&window).0, PillKind::Inactive);
        assert!(!has(&texts, "a note on stderr"), "no error card: {texts:?}");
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
    fn a_run_without_output_says_so_and_has_no_copy_output() {
        let (mut panel, _, mut window) = started();
        finish(&mut panel, true);
        window.sync(&panel);

        assert!(has(&shown(&window), strings::SCRIPT_RUN_NO_OUTPUT));
        let pressed: Vec<String> = Probe::new(window.view())
            .activate_each(Named::Enter)
            .into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect();
        assert_eq!(
            pressed,
            ["[Toggle(Output)]", "[CopySummary]", "[Close]"],
            "no Copy output without output"
        );
    }

    #[test]
    fn dragging_the_output_grip_resizes_it_and_a_reopened_window_starts_over() {
        let (panel, _clock, mut window) = started();
        let start = window
            .output_height
            .shown(RunWindow::default_height(&window.output));

        let _ = window.update(Message::ResizeOutput(60.0));
        let _ = window.update(Message::OutputResized);
        let taller = window
            .output_height
            .shown(RunWindow::default_height(&window.output));
        assert_eq!(taller, start + 60.0);

        let mut reopened = RunWindow::new(ID);
        reopened.sync(&panel);
        let fresh = reopened
            .output_height
            .shown(RunWindow::default_height(&reopened.output));
        assert_eq!(fresh, start);
    }

    #[test]
    fn the_end_of_a_resize_scrolls_the_focused_grip_into_view() {
        let (_panel, _clock, mut window) = started();

        for message in [Message::OutputResized, Message::SectionResized(0)] {
            assert_eq!(window.update(message).task.units(), 1);
        }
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
        assert!(window.output.copied());
        let _ = window.update(Message::CopiedEnded(1));
        assert!(!window.output.copied());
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

    #[test]
    fn a_run_with_no_result_shows_its_facts_and_a_hint_over_its_open_output() {
        let (mut panel, _, mut window) = started();
        line(&mut panel, LogStream::Output, "hello");
        finish(&mut panel, true);
        window.sync(&panel);

        let texts = shown(&window);

        assert!(has(&texts, strings::SCRIPT_RESULT_SUMMARY));
        assert!(has(&texts, strings::SCRIPT_RESULT_NO_SUMMARY), "{texts:?}");
        assert!(at(&texts, strings::SCRIPT_RESULT_SUMMARY) < at(&texts, "#5"));
        assert_eq!(
            parts(&window),
            [(strings::SCRIPT_RUN_OUTPUT.to_owned(), true)]
        );
        assert_eq!(pills(&window).len(), 1, "no verdict without a result");
    }

    #[test]
    fn a_result_shows_its_verdict_summary_and_rows_before_the_facts_with_every_part_closed() {
        let (mut panel, _, mut window) = started();
        line(&mut panel, LogStream::Output, "raw output line");
        panel.set_result(ID, report());
        finish(&mut panel, true);
        window.sync(&panel);

        let texts = shown(&window);

        assert_eq!(
            pills(&window)[1],
            (
                PillKind::Warning,
                strings::SCRIPT_RESULT_STATUS_WARNING.to_owned()
            )
        );
        let order = [
            "Backup mostly done",
            "Copied",
            "12",
            "Skipped",
            "2",
            strings::SCRIPT_RUN_SCRIPT,
        ];
        let places: Vec<usize> = order.iter().map(|text| at(&texts, text)).collect();
        assert!(
            places.windows(2).all(|pair| pair[0] < pair[1]),
            "{places:?}"
        );
        assert!(!has(&texts, strings::SCRIPT_RESULT_NO_SUMMARY));
        assert_eq!(
            parts(&window),
            [
                ("Details".to_owned(), false),
                ("Hosts".to_owned(), false),
                (strings::SCRIPT_RUN_OUTPUT.to_owned(), false),
            ]
        );
        assert!(!has(&texts, "web1"), "a closed section builds no body");
    }

    #[test]
    fn the_key_column_hugs_the_longest_key_and_aligns_the_rows_with_the_facts() {
        use crate::widgets::key_value_rows::probe::cells;

        let value_xs = |result: Option<RunResult>| {
            let (mut panel, _, mut window) = started();
            if let Some(result) = result {
                panel.set_result(ID, result);
            }
            window.sync(&panel);
            let run = window.snapshot.as_ref().expect("a snapshot");
            cells(RunWindow::facts_block(run), 600.0)
                .chunks(2)
                .map(|pair| pair[1].x)
                .collect::<Vec<_>>()
        };

        let plain = value_xs(None);
        assert_eq!(plain.len(), 6, "the facts of the run");
        assert!(plain.iter().all(|x| *x == plain[0]), "{plain:?}");
        assert!(
            plain[0] < 96.0 + style::SPACE_SM,
            "short keys leave the old fixed width: {}",
            plain[0]
        );

        let long = value_xs(Some(RunResult {
            rows: vec![row_of("Free space on / before", "12 GB")],
            ..report()
        }));
        assert_eq!(long.len(), 7, "the row and the facts share one list");
        assert!(long.iter().all(|x| *x == long[0]), "{long:?}");
        assert!(long[0] > plain[0], "{} vs {}", long[0], plain[0]);
    }

    #[test]
    fn opening_a_section_shows_its_body_and_only_its_body() {
        let (mut panel, _, mut window) = started();
        panel.set_result(ID, report());
        window.sync(&panel);

        let _ = window.update(Message::Toggle(SectionKey::Section(1)));

        let texts = shown(&window);
        assert!(has(&texts, "web1") && has(&texts, "ok"), "{texts:?}");
        assert_eq!(
            parts(&window)
                .into_iter()
                .map(|(_, open)| open)
                .collect::<Vec<_>>(),
            [false, true, false]
        );
        let _ = window.update(Message::Toggle(SectionKey::Section(1)));
        assert!(!has(&shown(&window), "web1"), "closed again");
    }

    #[test]
    fn a_result_arriving_later_closes_the_output_until_the_user_chose() {
        let (mut panel, _, mut window) = started();
        assert!(window.expanded.contains(&SectionKey::Output));

        panel.set_result(ID, report());
        window.sync(&panel);
        assert!(window.expanded.is_empty(), "nothing chosen: the default");

        let _ = window.update(Message::Toggle(SectionKey::Output));
        let mut other = report();
        other.summary = Some("again".to_owned());
        panel.set_result(ID, other);
        window.sync(&panel);
        assert!(
            window.expanded.contains(&SectionKey::Output),
            "the user's choice stays"
        );
    }

    #[test]
    fn a_result_with_fewer_sections_drops_the_open_parts_that_are_gone() {
        let (mut panel, _, mut window) = started();
        panel.set_result(ID, report());
        window.sync(&panel);
        let _ = window.update(Message::Toggle(SectionKey::Section(0)));
        let _ = window.update(Message::Toggle(SectionKey::Section(1)));
        assert_eq!(window.sections.len(), 2);

        let mut one = report();
        one.sections.truncate(1);
        panel.set_result(ID, one);
        window.sync(&panel);

        assert_eq!(window.sections.len(), 1);
        assert_eq!(
            window.expanded.iter().copied().collect::<Vec<_>>(),
            [SectionKey::Section(0)]
        );
    }

    #[test]
    fn a_running_script_shows_its_progress_until_it_ends() {
        let (mut panel, _, mut window) = started();
        panel.set_progress(
            ID,
            RunProgress {
                fraction: Some(0.4),
                message: Some("copying".to_owned()),
            },
        );
        window.sync(&panel);

        let texts = shown(&window);
        assert!(has(&texts, strings::SCRIPT_RESULT_PROGRESS), "{texts:?}");
        assert!(has(&texts, "40% - copying"), "{texts:?}");

        finish(&mut panel, true);
        window.sync(&panel);
        let texts = shown(&window);
        assert!(!has(&texts, strings::SCRIPT_RESULT_PROGRESS));
        assert!(!has(&texts, "40% - copying"));
    }

    #[tokio::test]
    async fn copy_summary_writes_the_verdict_summary_rows_and_facts_but_never_the_rest() {
        let (mut panel, clock, mut window) = started();
        line(&mut panel, LogStream::Output, "raw output line");
        panel.set_result(ID, report());
        clock.advance(Duration::from_secs(2));
        finish(&mut panel, true);
        window.sync(&panel);

        let update = window.update(Message::CopySummary);

        let started_at = LocalTime::format(clock.wall() - Duration::from_secs(2));
        let finished_at = LocalTime::format(clock.wall());
        let expected = format!(
            "Warning\nBackup mostly done\nCopied: 12\nSkipped: 2\nScript: backup.lua\n\
             Run number: #5\nStarted: {started_at}\nFinished: {finished_at}\nDuration: 0:02\n\
             Result: Finished successfully"
        );
        assert_eq!(clipboard_writes(update.task), [expected]);
        assert!(window.summary.copied());
        let _ = window.update(Message::SummaryCopied(1));
        assert!(!window.summary.copied());
    }

    #[tokio::test]
    async fn a_section_copies_its_own_text_and_marks_only_its_own_button() {
        let (mut panel, _, mut window) = started();
        panel.set_result(ID, report());
        window.sync(&panel);

        let update = window.update(Message::CopySection(0));

        assert_eq!(clipboard_writes(update.task), ["alpha\nbeta"]);
        assert!(window.sections[0].copied());
        assert!(!window.sections[1].copied());
        let _ = window.update(Message::SectionCopied(0, 1));
        assert!(!window.sections[0].copied());
    }

    #[test]
    fn an_evicted_run_keeps_its_result_and_what_the_user_opened() {
        let (mut panel, _, mut window) = started();
        panel.set_result(ID, report());
        finish(&mut panel, true);
        window.sync(&panel);
        let _ = window.update(Message::Toggle(SectionKey::Section(1)));

        window.sync(&ScriptsPanel::default());

        let texts = shown(&window);
        assert!(has(&texts, strings::SCRIPT_RUN_GONE));
        assert!(has(&texts, "Backup mostly done"));
        assert!(has(&texts, "web1"));
        assert_eq!(
            parts(&window)
                .into_iter()
                .map(|(_, open)| open)
                .collect::<Vec<_>>(),
            [false, true, false]
        );
    }
}
