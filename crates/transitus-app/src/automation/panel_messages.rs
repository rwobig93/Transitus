//! What the scripts panel and the files dropped on it ask for.

use iced::Task;
use transitus_core::model::RunScope;

use super::panel::{self, ScriptsPanel};
use super::parameters::Asking;
use super::{Automation, Message, Outcome, drops};
use crate::dialogs::popup;
use crate::session::Sessions;
use crate::strings;
use crate::window_modes::WindowModes;

impl Automation {
    /// A message of the scripts panel; `scope` is the one a run pressed now would get.
    pub(super) fn panel_message(
        &mut self,
        message: panel::Message,
        scope: RunScope,
        windows: &WindowModes,
        sessions: &Sessions,
        panel: Option<&mut ScriptsPanel>,
    ) -> Outcome {
        match message {
            panel::Message::Run(name) => {
                return self.pressed(name, Asking::ByScript, scope, windows, sessions, panel);
            }
            panel::Message::RunAsk(name) => {
                return self.pressed(name, Asking::Always, scope, windows, sessions, panel);
            }
            panel::Message::Refresh => {
                if let Some(panel) = panel {
                    return Outcome::of(self.refresh(panel));
                }
            }
            panel::Message::CopyBuiltin(name) => {
                if let Some(panel) = panel {
                    // The copy is listed in the library at once.
                    let copied = self.copy_builtin(&name, panel);
                    return Outcome::of(if copied {
                        self.refresh(panel)
                    } else {
                        Task::none()
                    });
                }
            }
            panel::Message::Dropped(path) => {
                if panel.is_some() {
                    let first = self.dropped.is_empty();
                    self.dropped.push(path);
                    if first {
                        return Outcome::of(Task::future(async {
                            tokio::time::sleep(drops::SETTLE).await;
                            Message::ImportDrops
                        }));
                    }
                }
            }
            panel::Message::Imported(report) => {
                if let Some(panel) = panel {
                    panel.update(panel::Message::Imported(report));
                    // The copies are listed at once.
                    return Outcome::of(self.refresh(panel));
                }
            }
            panel::Message::ReviewConsent(name) => {
                if let Some(panel) = panel {
                    panel.update(panel::Message::ReviewConsent(name));
                    if panel.is_reviewing_consent() {
                        return Outcome::of(popup::focus(panel::CONSENT_POPUP));
                    }
                }
            }
            // Records exactly the review the question showed, off the UI thread.
            panel::Message::AllowConsent => {
                if let Some(review) = panel.and_then(ScriptsPanel::take_consent_review) {
                    return Outcome::of(Task::perform(review.allow_off_thread(), |result| {
                        Message::Panel(panel::Message::ConsentRecorded(result))
                    }));
                }
            }
            panel::Message::ConsentRecorded(Ok(())) => {
                if let Some(panel) = panel {
                    return Outcome::of(self.reread_caps(panel));
                }
            }
            // The app opens these windows (`App::open_script_properties`, `App::open_script_run`).
            panel::Message::Properties(_)
            | panel::Message::OpenRun(_)
            | panel::Message::EditSeveral => {}
            message => {
                if let Some(panel) = panel {
                    panel.update(message);
                }
            }
        }
        Outcome::of(Task::none())
    }

    /// The files dropped on the panel settled: they are copied into the library.
    pub(super) fn import_drops(&mut self, panel: Option<&mut ScriptsPanel>) -> Outcome {
        let import = self.take_drops();
        let Some(panel) = panel else {
            return Outcome::of(Task::none());
        };
        Outcome::of(match import {
            Some(import) => {
                Task::future(
                    async move { tokio::task::spawn_blocking(move || import.run()).await.ok() },
                )
                .then(|report| {
                    report.map_or_else(Task::none, |report| {
                        Task::done(Message::Panel(panel::Message::Imported(report)))
                    })
                })
            }
            None => {
                panel.set_notice(strings::SCRIPTS_UNAVAILABLE.to_owned());
                Task::none()
            }
        })
    }
}
