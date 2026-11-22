//! The failed automatic script runs: recording and reporting them, their status bar pill and
//! their window.

use super::*;

impl App {
    /// The pill that counts the failed automatic script runs the user has not looked at, opening
    /// the window that lists them; `None` when there are none.
    pub(super) fn failures_pill(&self) -> Option<Element<'_, Message>> {
        let count = self.trigger_failures.unread();
        (count > 0).then(|| {
            let pill = Pill::new(PillKind::Danger, strings::trigger_failures_pill(count))
                .on_press(Message::TriggerFailuresPillClicked)
                .id(FAILURES_PILL)
                .view();
            crate::widgets::named_button::tip(
                pill,
                iced::widget::text(strings::TRIGGER_FAILURES_TIP),
                iced::widget::tooltip::Position::Top,
            )
        })
    }

    /// Keeps the failed automatic runs `failure` and the refused launches reported since the
    /// last call.
    /// Returns the notice text of each one.
    pub(super) fn record_trigger_failures(
        &mut self,
        failure: Option<TriggeredFailure>,
    ) -> Vec<String> {
        let at = std::time::SystemTime::now();
        let mut notices = Vec::new();
        for failure in failure
            .into_iter()
            .chain(self.automation.take_refused_triggers())
        {
            notices.push(strings::trigger_failure_notice(
                failure.identity.as_str(),
                &strings::trigger_kind_label(&failure.trigger),
            ));
            self.trigger_failures.record(failure, at);
        }
        notices
    }

    /// Records the failures like [`Self::record_trigger_failures`] and tells the user in a
    /// notice, because nobody started the run and watches it. The notice is a modal dialog, so
    /// only the first failure since the list was last read raises one (the first of several
    /// arriving together); a trigger that keeps failing would otherwise stack a dialog per run.
    /// Later failures only count in the failures pill.
    pub(super) fn report_trigger_failures(&mut self, failure: Option<TriggeredFailure>) {
        let nothing_unread = self.trigger_failures.unread() == 0;
        let notices = self.record_trigger_failures(failure);
        if nothing_unread && let Some(notice) = notices.into_iter().next() {
            self.sessions.notify(notice);
        }
    }

    /// Opens the window that lists the failed automatic runs, or brings it forward.
    pub(super) fn open_trigger_failures(&mut self) -> Task<Message> {
        if let Some(window) = self.open_window_of(WindowRole::TriggerFailures) {
            return self.focus(window);
        }
        self.open_child(ChildKind::TriggerFailures).1
    }

    /// The content of the window that lists the failed automatic runs.
    pub(super) fn trigger_failures_window_view(&self, window: window::Id) -> Element<'_, Message> {
        let rows = script_windows::failures::FailuresWindow::rows(&self.trigger_failures, |run| {
            self.scripts_panel()
                .is_some_and(|panel| panel.run(run).is_some())
        });
        script_windows::failures::FailuresWindow::view(&rows)
            .map(move |message| Message::TriggerFailures(window, message))
    }
}
