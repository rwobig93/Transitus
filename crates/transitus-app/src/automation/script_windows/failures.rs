//! The failed automatic runs window: the failures of [`TriggerFailures`], newest first. A row
//! whose run is still in the history opens that run's window; a refused launch never ran, so its
//! row offers the script's Properties instead. It keeps no state; at most one is open.
//!
//! Escape, Close and the title bar close the window.

use iced::widget::{column, container, row, text};
use iced::{Alignment, Element, Length};

use crate::automation::panel::RunId;
use crate::automation::triggers::TriggerFailures;
use crate::dialogs::ModalKeys;
use crate::local_time::LocalTime;
use crate::strings;
use crate::style;
use crate::theme::secondary_text;
use crate::widgets::key_button::key_button;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// A message of the failed automatic runs window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A row: open the window of this run.
    OpenRun(RunId),
    /// A refused launch's row: open the Properties of this script.
    OpenProperties(String),
    Close,
}

/// The Close button.
pub const CLOSE_ID: &str = "trigger-failures-close";

/// What a row leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// The run is in the history.
    Run(RunId),
    /// The run ended but the history no longer holds it.
    RunGone,
    /// The launch was refused, so there is no run; the script's Properties explain what to fix.
    Script(String),
}

/// One failure as the window shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureRow {
    pub script: String,
    pub trigger: String,
    pub at: String,
    pub reason: String,
    pub target: Target,
}

pub struct FailuresWindow;

impl FailuresWindow {
    /// The rows for `failures`, newest first; `in_history` says whether the history still holds
    /// a run.
    pub fn rows(failures: &TriggerFailures, in_history: impl Fn(RunId) -> bool) -> Vec<FailureRow> {
        failures
            .entries()
            .rev()
            .map(|entry| FailureRow {
                script: entry.script_name.clone(),
                trigger: strings::trigger_kind_label(&entry.trigger),
                at: LocalTime::format(entry.at),
                reason: entry.reason.clone(),
                target: match entry.run {
                    Some(run) if in_history(run) => Target::Run(run),
                    Some(_) => Target::RunGone,
                    None => Target::Script(entry.script_name.clone()),
                },
            })
            .collect()
    }

    pub fn view<'a>(rows: &[FailureRow]) -> Element<'a, Message> {
        let mut list = column![].spacing(style::SPACE_SM);
        for failure in rows {
            list = list.push(Self::row(failure));
        }
        if rows.is_empty() {
            list = list.push(
                text(strings::TRIGGER_FAILURES_EMPTY)
                    .style(secondary_text)
                    .size(style::TEXT_BASE),
            );
        }
        let buttons = container(
            ButtonRow::new().push(
                ButtonKind::Secondary
                    .button(strings::TRIGGER_FAILURES_CLOSE)
                    .id(CLOSE_ID)
                    .on_press(Message::Close),
            ),
        )
        .padding(style::SPACE_SM)
        .width(Length::Fill)
        .style(style::bar);
        let page = column![
            container(WindowHeader::new(strings::TRIGGER_FAILURES_TITLE))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            container(style::scroll_form(list.width(Length::Fill)))
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .height(Length::Fill),
            buttons
        ]
        .height(Length::Fill);
        ModalKeys::new("trigger-failures")
            .with_tab_traversal()
            .cancel(Message::Close)
            .wrap(page.into())
    }

    fn row<'a>(failure: &FailureRow) -> Element<'a, Message> {
        let mut lines = column![
            row![
                text(failure.script.clone()).size(style::TEXT_BASE),
                text(failure.trigger.clone())
                    .size(style::TEXT_SM)
                    .style(secondary_text),
                text(failure.at.clone())
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            ]
            .spacing(style::SPACE_MD)
            .align_y(Alignment::Center),
            text(failure.reason.clone())
                .size(style::TEXT_SM)
                .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .spacing(2.0)
        .width(Length::Fill);
        if failure.target == Target::RunGone {
            lines = lines.push(
                text(strings::TRIGGER_FAILURES_RUN_GONE)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
        }
        let content = lines.width(Length::Fill);
        match &failure.target {
            Target::Run(run) => key_button(content)
                .padding(style::COMPACT_PADDING)
                .width(Length::Fill)
                .style(ButtonKind::Secondary.style())
                .on_press(Message::OpenRun(*run))
                .into(),
            // A disabled button keeps the row in the keyboard order, as a hint that it was a run.
            Target::RunGone => key_button(content)
                .padding(style::COMPACT_PADDING)
                .width(Length::Fill)
                .style(ButtonKind::Secondary.style())
                .into(),
            Target::Script(script) => row![
                container(content)
                    .padding(style::COMPACT_PADDING)
                    .width(Length::Fill),
                ButtonKind::Secondary
                    .compact(strings::SCRIPTS_LIST_PROPERTIES)
                    .on_press(Message::OpenProperties(script.clone())),
            ]
            .spacing(style::SPACE_SM)
            .align_y(Alignment::Center)
            .into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use iced::keyboard::key::Named;
    use transitus_core::model::{ScriptIdentity, TriggerKind};

    use super::*;
    use crate::automation::triggers::TriggeredFailure;
    use crate::credential_origin::probe::texts;
    use crate::panels::focus_probe::Probe;

    fn failure(script: &str, run: Option<u64>, reason: &str) -> TriggeredFailure {
        TriggeredFailure {
            run: run.map(RunId),
            identity: ScriptIdentity::parse(script).expect("identity"),
            trigger: TriggerKind::FirstUnlockOfDay.id(),
            reason: reason.to_owned(),
        }
    }

    fn tracker(failures: Vec<TriggeredFailure>) -> TriggerFailures {
        let mut tracker = TriggerFailures::default();
        for (second, failure) in failures.into_iter().enumerate() {
            let at =
                SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + second as u64 * 120);
            tracker.record(failure, at);
        }
        tracker
    }

    fn pressed(rows: &[FailureRow]) -> Vec<String> {
        Probe::new(FailuresWindow::view(rows))
            .activate_each(Named::Enter)
            .into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect()
    }

    #[test]
    fn rows_are_newest_first_and_show_script_trigger_time_and_reason() {
        let tracker = tracker(vec![
            failure("one.lua", Some(1), "first reason"),
            failure("two.lua", Some(2), "second reason"),
        ]);
        let rows = FailuresWindow::rows(&tracker, |_| true);

        let shown = texts(FailuresWindow::view(&rows));

        let at = |text: &str| shown.iter().position(|shown| shown == text);
        assert_eq!(shown[0], strings::TRIGGER_FAILURES_TITLE);
        let (two, one) = (at("two.lua").expect("two"), at("one.lua").expect("one"));
        assert!(two < one, "{shown:?}");
        assert!(at("second reason").expect("reason") < one, "{shown:?}");
        assert_eq!(
            shown
                .iter()
                .filter(|text| text.as_str() == "First unlock of the day")
                .count(),
            2
        );
        assert!(shown.contains(&rows[0].at), "{shown:?}");
        assert_ne!(rows[0].at, rows[1].at);
    }

    #[test]
    fn an_empty_tracker_shows_the_empty_text() {
        let shown = texts(FailuresWindow::view(&[]));

        assert!(
            shown.contains(&strings::TRIGGER_FAILURES_EMPTY.to_owned()),
            "{shown:?}"
        );
    }

    #[test]
    fn a_row_opens_its_own_run_and_close_closes() {
        let tracker = tracker(vec![
            failure("one.lua", Some(1), "a"),
            failure("two.lua", Some(2), "b"),
        ]);
        let rows = FailuresWindow::rows(&tracker, |_| true);

        assert_eq!(
            pressed(&rows),
            ["[OpenRun(RunId(2))]", "[OpenRun(RunId(1))]", "[Close]"],
            "newest first, each to its own run"
        );
    }

    #[test]
    fn a_run_that_left_the_history_says_so_and_cannot_be_pressed() {
        let tracker = tracker(vec![failure("one.lua", Some(1), "a")]);
        let rows = FailuresWindow::rows(&tracker, |_| false);

        assert_eq!(rows[0].target, Target::RunGone);
        let shown = texts(FailuresWindow::view(&rows));
        assert!(
            shown.contains(&strings::TRIGGER_FAILURES_RUN_GONE.to_owned()),
            "{shown:?}"
        );
        assert_eq!(pressed(&rows), ["[Close]"]);
    }

    #[test]
    fn a_refused_launch_has_no_run_to_open_and_offers_the_properties() {
        let tracker = tracker(vec![failure("one.lua", None, "needs a value")]);
        let rows = FailuresWindow::rows(&tracker, |_| true);

        assert_eq!(rows[0].target, Target::Script("one.lua".to_owned()));
        assert_eq!(pressed(&rows), ["[OpenProperties(\"one.lua\")]", "[Close]"]);
    }
}
