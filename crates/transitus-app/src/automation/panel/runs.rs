//! The runs half of the Scripts panel: the Script run history list, one item per run with its
//! status pill and, while it runs, a Cancel button.

use std::time::{Duration, Instant};

use iced::widget::{column, row, text};
use iced::{Alignment, Element, Length};

use super::{GAP, Message, RUNS_PORTION, ScriptsPanel, TEXT_SIZE};
use crate::automation::history::RunRecord;
use crate::local_time::LocalTime;
use crate::strings::{self, ScriptRunState};
use crate::style::{self, PillKind};
use crate::widgets::ui::{ButtonKind, PaneHeader, Pill};

/// The status pill of `record` at `now`.
pub(crate) fn run_pill(record: &RunRecord, now: Instant) -> Pill<'static, Message> {
    let elapsed = record.elapsed(now);
    match record
        .progress
        .as_ref()
        .and_then(|progress| progress.fraction)
    {
        Some(fraction) if record.is_running() => {
            Pill::new(PillKind::Running, strings::SCRIPTS_RUNNING)
                .trailing(strings::scripts_running_trailing(Some(fraction), elapsed))
        }
        _ => status_pill(record.state, elapsed),
    }
}

/// The pill of a run in `state` that has taken `elapsed`: the state in words, with the elapsed
/// time while it runs.
pub(crate) fn status_pill<'a, M: Clone + 'a>(
    state: ScriptRunState,
    elapsed: Duration,
) -> Pill<'a, M> {
    match state {
        ScriptRunState::Running => Pill::new(PillKind::Running, strings::SCRIPTS_RUNNING)
            .trailing(strings::scripts_elapsed(elapsed)),
        ScriptRunState::Succeeded => Pill::new(PillKind::Success, strings::SCRIPTS_RUN_FINISHED),
        ScriptRunState::Failed => Pill::new(PillKind::Danger, strings::SCRIPTS_RUN_FAILED),
        ScriptRunState::Cancelled => Pill::new(PillKind::Warning, strings::SCRIPTS_RUN_CANCELLED),
        ScriptRunState::Declined => Pill::new(PillKind::Inactive, strings::SCRIPTS_RUN_DECLINED),
    }
}

impl ScriptsPanel {
    pub(super) fn runs_view(&self) -> Element<'_, Message> {
        let now = self.history.now();
        let mut items = column![].spacing(GAP);
        for run in self.history.newest_first() {
            items = items.push(Self::run_item(run, now));
        }
        if self.history.len() == 0 {
            items = items.push(text(strings::SCRIPTS_NO_RUNS).size(TEXT_SIZE));
        }
        column![
            PaneHeader::new(strings::SCRIPTS_HISTORY_TITLE),
            style::scroll(items.width(Length::Fill)).height(Length::Fill),
        ]
        .spacing(GAP)
        .width(Length::FillPortion(RUNS_PORTION))
        .into()
    }

    /// One run: the button that opens its result, the status pill and, while it runs, Cancel.
    fn run_item(run: &RunRecord, now: Instant) -> Element<'_, Message> {
        let label =
            strings::scripts_run_item(run.number(), &LocalTime::format(run.started_at), &run.name);
        let mut item = row![
            ButtonKind::Ghost
                .compact(label)
                .width(Length::Fill)
                .on_press(Message::OpenRun(run.id)),
            run_pill(run, now),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        if run.is_running() {
            item = item.push(
                ButtonKind::Secondary
                    .compact(strings::SCRIPTS_CANCEL)
                    .on_press_maybe((!run.cancel_requested).then_some(Message::Cancel(run.id))),
            );
        }
        match &run.trigger {
            Some(trigger) => column![
                item,
                text(strings::trigger_run_label(trigger))
                    .size(TEXT_SIZE)
                    .style(crate::theme::secondary_text)
            ]
            .into(),
            None => item.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iced::keyboard::key::Named;
    use transitus_script::api::CancelToken;
    use transitus_script::host::LogStream;

    use super::*;
    use crate::automation::RunEvent;
    use crate::automation::history::{ManualRunClock, RunClock};
    use crate::automation::panel::RunId;
    use crate::credential_origin::probe::texts;
    use crate::panels::focus_probe::Probe;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    fn panel_at(clock: &std::sync::Arc<ManualRunClock>) -> ScriptsPanel {
        ScriptsPanel::with_clock(clock.clone())
    }

    fn start(panel: &mut ScriptsPanel, id: u64, name: &str) {
        panel.started(RunId(id), name.to_owned(), CancelToken::new());
    }

    fn pressed(panel: &ScriptsPanel) -> Vec<String> {
        Probe::new(panel.runs_view())
            .activate_each(Named::Enter)
            .into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect()
    }

    fn pills(panel: &ScriptsPanel) -> Vec<(PillKind, String)> {
        collect::<Part, _>(panel.runs_view())
            .into_iter()
            .filter_map(|part| match part {
                Part::Pill(kind, label) => Some((kind, label)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_triggered_run_names_its_trigger_below_its_item() {
        let clock = ManualRunClock::new();
        let mut panel = panel_at(&clock);
        start(&mut panel, 1, "one.lua");
        start(&mut panel, 2, "two.lua");
        panel.set_trigger(
            RunId(1),
            transitus_core::model::TriggerKind::FirstUnlockOfDay.id(),
        );

        let shown = texts(panel.runs_view());

        let label = "Automatic - first unlock of the day".to_owned();
        assert_eq!(shown.iter().filter(|text| **text == label).count(), 1);
        let two = shown
            .iter()
            .position(|text| text.ends_with("two.lua"))
            .expect("two");
        let one = shown
            .iter()
            .position(|text| text.ends_with("one.lua"))
            .expect("one");
        assert!(two < one, "{shown:?}");
        assert_eq!(
            shown.iter().position(|text| *text == label),
            Some(one + 4),
            "the label follows the item of the triggered run: {shown:?}"
        );
    }

    #[test]
    fn each_run_is_one_item_newest_first_with_its_number_time_and_name() {
        let clock = ManualRunClock::new();
        let mut panel = panel_at(&clock);
        start(&mut panel, 1, "one.lua");
        start(&mut panel, 2, "two.lua");
        let at = LocalTime::format(clock.wall());

        let shown = texts(panel.runs_view());

        assert_eq!(
            shown[..3],
            [
                strings::SCRIPTS_HISTORY_TITLE.to_owned(),
                format!("#2  {at}  two.lua"),
                strings::SCRIPTS_RUNNING.to_owned()
            ]
        );
        assert!(shown.contains(&format!("#1  {at}  one.lua")), "{shown:?}");
        assert_eq!(pressed(&panel).len(), 4, "two items and two Cancel buttons");
    }

    #[test]
    fn a_running_item_offers_open_then_cancel_and_a_finished_one_only_open() {
        let clock = ManualRunClock::new();
        let mut panel = panel_at(&clock);
        start(&mut panel, 7, "a.lua");
        assert_eq!(
            pressed(&panel),
            ["[OpenRun(RunId(7))]", "[Cancel(RunId(7))]"]
        );

        panel.update(Message::Cancel(RunId(7)));
        assert_eq!(
            pressed(&panel),
            ["[OpenRun(RunId(7))]"],
            "a run being cancelled cannot be cancelled again"
        );

        panel.on_run_event(RunId(7), RunEvent::Finished { succeeded: false });
        assert_eq!(pressed(&panel), ["[OpenRun(RunId(7))]"]);
    }

    #[test]
    fn the_pill_follows_the_state_and_the_running_one_counts_the_time() {
        let clock = ManualRunClock::new();
        let mut panel = panel_at(&clock);
        start(&mut panel, 1, "a.lua");
        let running = |panel: &ScriptsPanel| {
            texts(panel.runs_view())
                .into_iter()
                .skip_while(|text| text != strings::SCRIPTS_RUNNING)
                .take(2)
                .collect::<Vec<_>>()
        };

        assert_eq!(running(&panel), ["Running", "0:00"]);
        clock.advance(Duration::from_secs(65));
        assert_eq!(running(&panel), ["Running", "1:05"]);
        assert_eq!(
            pills(&panel),
            [(PillKind::Running, strings::SCRIPTS_RUNNING.to_owned())]
        );

        panel.on_run_event(RunId(1), RunEvent::Finished { succeeded: true });
        clock.advance(Duration::from_secs(30));
        let shown = texts(panel.runs_view());
        assert!(!shown.contains(&"1:35".to_owned()), "frozen: {shown:?}");
        assert!(!shown.contains(&"1:05".to_owned()), "no clock: {shown:?}");
        assert_eq!(
            pills(&panel),
            [(PillKind::Success, strings::SCRIPTS_RUN_FINISHED.to_owned())]
        );

        for (id, cancel, expected) in [
            (2, false, (PillKind::Danger, strings::SCRIPTS_RUN_FAILED)),
            (3, true, (PillKind::Warning, strings::SCRIPTS_RUN_CANCELLED)),
        ] {
            let mut panel = panel_at(&clock);
            start(&mut panel, id, "b.lua");
            if cancel {
                panel.update(Message::Cancel(RunId(id)));
            }
            panel.on_run_event(RunId(id), RunEvent::Finished { succeeded: false });
            assert_eq!(pills(&panel), [(expected.0, expected.1.to_owned())]);
        }
    }

    #[test]
    fn a_running_pill_shows_the_percent_the_run_reported_before_the_time() {
        let clock = ManualRunClock::new();
        let mut panel = panel_at(&clock);
        start(&mut panel, 1, "a.lua");
        let running = |panel: &ScriptsPanel| {
            texts(panel.runs_view())
                .into_iter()
                .skip_while(|text| text != strings::SCRIPTS_RUNNING)
                .take(2)
                .collect::<Vec<_>>()
        };
        let progress = |fraction| transitus_script::api::RunProgress {
            fraction,
            message: Some("busy".to_owned()),
        };

        clock.advance(Duration::from_secs(12));
        panel.set_progress(RunId(1), progress(None));
        assert_eq!(running(&panel), ["Running", "0:12"], "no fraction");
        panel.set_progress(RunId(1), progress(Some(0.4)));
        assert_eq!(running(&panel), ["Running", "40% 0:12"]);

        panel.on_run_event(RunId(1), RunEvent::Finished { succeeded: true });
        let shown = texts(panel.runs_view());
        assert!(!shown.iter().any(|text| text.contains('%')), "{shown:?}");
    }

    #[test]
    fn the_log_of_a_run_is_not_drawn_in_the_panel() {
        let clock = ManualRunClock::new();
        let mut panel = panel_at(&clock);
        start(&mut panel, 1, "a.lua");
        panel.on_run_event(
            RunId(1),
            RunEvent::Line(LogStream::Output, "some output line".to_owned()),
        );

        let shown = texts(panel.content());

        assert!(
            !shown.iter().any(|text| text.contains("some output line")),
            "{shown:?}"
        );
    }

    #[test]
    fn the_history_title_is_a_pane_header_and_not_a_control() {
        let panel = ScriptsPanel::default();

        let parts = collect::<Part, _>(panel.runs_view());

        assert!(
            parts.contains(&Part::PaneTitle(strings::SCRIPTS_HISTORY_TITLE.to_owned())),
            "{parts:?}"
        );
        assert!(pressed(&panel).is_empty());
    }

    #[test]
    fn an_empty_history_says_so() {
        let panel = ScriptsPanel::default();

        assert!(texts(panel.runs_view()).contains(&strings::SCRIPTS_NO_RUNS.to_owned()));
    }
}
