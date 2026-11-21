//! The calls a script or API client makes that only the UI thread can answer.

use iced::Task;
use transitus_script::api::{ApiError, ErrorKind};

use super::holds::{self, Hold};
use super::{
    Automation, DialogOwner, HostCall, Message, Outcome, PendingConnect, UiCall, scripts_panel,
};
use crate::panels::Panels;
use crate::panels::button_bar_panel::ButtonBarPanel;
use crate::panels::send_sink::SendTabs;
use crate::rdp_session::RdpSessions;
use crate::session::Sessions;
use crate::window_modes::WindowModes;

impl Automation {
    /// Answers `call`, or hands back what the app must do to answer it.
    pub(super) fn host_call(
        &mut self,
        call: HostCall,
        sessions: &mut Sessions,
        rdp: &mut RdpSessions,
        windows: &mut WindowModes,
        panels: &mut Panels<crate::app::Message>,
    ) -> Outcome {
        match call {
            HostCall::Connect(session, reply) => {
                let mut live = self.live(sessions, rdp, windows);
                let before = live.tabs().into_iter().map(|tab| tab.id.0).collect();
                return Outcome {
                    connect: Some(PendingConnect {
                        session,
                        before,
                        reply,
                    }),
                    ..Outcome::of(Task::none())
                };
            }
            HostCall::InvokeButton(tab, bar, index, answers, vault, reply) => {
                let tab = self
                    .live(sessions, rdp, windows)
                    .open_tab(tab)
                    .ok_or_else(|| ApiError::not_found(format!("no tab {}", tab.0)));
                let invoked = tab.and_then(|tab| {
                    let bars = panels
                        .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
                        .ok_or_else(|| {
                            ApiError::new(ErrorKind::Unavailable, "button bars are not available")
                        })?;
                    bars.invoke(
                        tab,
                        bar,
                        index,
                        Some(&answers),
                        &vault,
                        &SendTabs::new(windows, sessions),
                    )
                    .map_err(ApiError::from)
                });
                return match invoked {
                    Ok(task) => {
                        reply.send(Ok(()));
                        Outcome::of(task.map(Message::Bars))
                    }
                    Err(err) => {
                        reply.send(Err(err));
                        Outcome::of(Task::none())
                    }
                };
            }
            HostCall::Ui(call) => {
                let UiCall {
                    id,
                    origin,
                    prompt,
                    reply,
                } = *call;
                // A request's tab picks the window; one that is not open leaves it to the
                // window used last.
                let owner = prompt
                    .tab()
                    .and_then(|tab| self.live(sessions, rdp, windows).open_tab(tab))
                    .map_or(DialogOwner::Recent, DialogOwner::Tab);
                let outcome = self.prompts.push(id, origin, owner, prompt, reply);
                return Outcome::of(self.prompt_task(outcome, windows));
            }
            HostCall::UiWithdrawn(id) => {
                let outcome = self.prompts.withdraw(id);
                return Outcome::of(self.prompt_task(outcome, windows));
            }
            HostCall::Hold(key, tabs, reply) => {
                let panel = scripts_panel(panels);
                let script = self.run_keys.get(&key).copied().and_then(|id| {
                    let run = panel.as_deref()?.run(id)?;
                    Some((id, run.name.clone()))
                });
                if let Some((id, script)) = script {
                    for tab in tabs.into_iter().filter(|tab| {
                        holds::can_hold(windows, sessions, *tab)
                            && self.holds.holder(*tab).is_none_or(|hold| hold.run == id)
                    }) {
                        let hold = Hold {
                            run: id,
                            key: key.clone(),
                            script: script.clone(),
                        };
                        self.holds.hold(tab, hold);
                    }
                }
                reply.send(Ok(()));
                return Outcome::of(Task::none());
            }
            call => call.answer(&mut self.live(sessions, rdp, windows)),
        }
        Outcome::of(Task::none())
    }
}
