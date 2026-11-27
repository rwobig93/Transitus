//! A button bar's script hook and what a running script reports.

use iced::Task;
use transitus_core::button_bar::HookArgs;
use transitus_core::model::RunScope;
use transitus_script::api;
use transitus_script::host::ResultWindow;

use super::panel::{RunId, ScriptsPanel};
use super::parameters::{Asking, Launch};
use super::{Automation, EndedRun, Outcome, RunEvent, scripts_panel};
use crate::panels::Panels;
use crate::panels::button_bar_panel::ButtonBarPanel;
use crate::session::Sessions;
use crate::strings;
use crate::window_modes::WindowModes;

impl Automation {
    /// A button bar asked to run library script `name`; the notice of a refusal is answered in
    /// the bar, where the press happened.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn hook(
        &mut self,
        name: String,
        args: HookArgs,
        ask: bool,
        tab: Option<api::TabId>,
        scope: RunScope,
        windows: &WindowModes,
        sessions: &Sessions,
        panels: &mut Panels<crate::app::Message>,
    ) -> Outcome {
        let Some(panel) = scripts_panel(panels) else {
            return Outcome::of(Task::none());
        };
        let asking = if ask {
            Asking::Prefilled
        } else {
            Asking::Never
        };
        let launch = Launch::new(name, asking, tab)
            .with_values(args.to_map())
            .with_scope(scope);
        // A hook queued before the setting turned off is stopped here.
        let launched = match self.builtin_run_gate().check(&launch.name) {
            Ok(()) => self.launch(launch, windows, sessions, panel),
            Err(off) => Err(strings::scripts_not_started(&launch.name, &off.to_string())),
        };
        let task = match launched {
            Ok(launched) => launched.task,
            Err(notice) => {
                if let Some(bars) = panels.host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id()) {
                    bars.set_notice(notice);
                }
                Task::none()
            }
        };
        Outcome::of(task)
    }

    /// A run reported a line or ended.
    pub(super) fn run_event(
        &mut self,
        id: RunId,
        event: RunEvent,
        panel: Option<&mut ScriptsPanel>,
    ) -> Outcome {
        let finished = matches!(event, RunEvent::Finished { .. } | RunEvent::Declined);
        let mut ended = EndedRun::of(&event);
        let mut reread = Task::none();
        if let Some(panel) = panel {
            // What the run reported last is kept before it is marked finished.
            if finished {
                self.run_updates(panel);
            }
            panel.on_run_event(id, event);
            if finished && let Some(record) = panel.run(id) {
                ended = EndedRun::of_record(record);
            }
            // A run by hand records the consent it was given before it starts, so a row that
            // waited for one may show it now.
            if finished && panel.awaits_consent() {
                reread = self.reread_caps(panel);
            }
        }
        if !finished {
            return Outcome::of(Task::none());
        }
        let trigger = self.run_ended(id);
        let triggered_failure = trigger.and_then(|key| self.triggered_run_ended(id, key, ended));
        // Decided now, so a changed setting applies to the next end.
        let opens = self
            .opens_result
            .remove(&id)
            .is_some_and(|window| self.result_window.opens(window == ResultWindow::Auto));
        Outcome {
            open_run: opens.then_some(id),
            triggered_failure,
            ..Outcome::of(reread)
        }
    }
}
