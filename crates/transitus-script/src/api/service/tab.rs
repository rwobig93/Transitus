use serde_json::Value;
use transitus_core::broadcast::SendMode;

use super::{Api, encode_keys, live, refuse_handle, to_json};
use crate::api::cancel::CancelToken;
use crate::api::error::ApiError;
use crate::api::host::{BroadcastCaller, CallOrigin};
use crate::api::model::BroadcastResult;
use crate::api::request::{ButtonAnswers, MAX_SCROLLBACK_LINES, Request};

impl Api {
    /// The requests that act on a live tab, the broadcast and the button bars.
    pub(super) async fn dispatch_tab(
        &self,
        request: Request,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        let host = self.host.as_ref();
        let method = request.method();
        match request {
            Request::ListTabs(_) => to_json(live(cancel, host.tabs()).await?),
            Request::Disconnect(p) => to_json(live(cancel, host.disconnect(p.tab)).await?),
            Request::Forwards(p) => to_json(live(cancel, host.forwards(p.tab)).await?),
            Request::AddForward(p) => {
                p.forward
                    .validate()
                    .map_err(|err| ApiError::invalid(err.to_string()))?;
                self.admit_forward(method, origin, cancel, &p.forward)
                    .await?;
                to_json(live(cancel, host.add_forward(p.tab, p.forward)).await?)
            }
            Request::RemoveForward(p) => {
                to_json(live(cancel, host.remove_forward(p.tab, p.id)).await?)
            }
            Request::SendText(p) => {
                refuse_handle(&p.text)?;
                to_json(live(cancel, host.send(p.tab, p.text.into_bytes())).await?)
            }
            Request::SendKeys(p) => {
                let bytes = encode_keys(&p.keys)?;
                to_json(live(cancel, host.send(p.tab, bytes)).await?)
            }
            Request::ReadScreen(p) => to_json(live(cancel, host.read_screen(p.tab)).await?),
            Request::ReadScrollback(p) => {
                if !(1..=MAX_SCROLLBACK_LINES).contains(&p.lines) {
                    return Err(ApiError::invalid(format!(
                        "lines must be between 1 and {MAX_SCROLLBACK_LINES}"
                    )));
                }
                to_json(live(cancel, host.read_scrollback(p.tab, p.lines)).await?)
            }
            Request::ReadText(p) => {
                let spec = p.spec()?;
                to_json(live(cancel, host.read_text(p.tab, spec)).await?)
            }
            Request::WaitFor(p) => to_json(self.wait_for(p, cancel).await?),
            Request::RunCommand(p) => to_json(self.run_command(p, origin, cancel).await?),
            Request::Broadcast(p) => {
                refuse_handle(&p.text)?;
                let bytes = match (p.keys, p.line_ending) {
                    (true, Some(_)) => {
                        return Err(ApiError::invalid("keys and line_ending cannot be combined"));
                    }
                    (true, None) => SendMode::encode_raw(&p.text)
                        .map_err(|error| ApiError::invalid(error.to_string()))?,
                    (false, ending) => ending
                        .map_or(SendMode::Raw, |e| SendMode::Line(e.into()))
                        .encode_verbatim(&p.text),
                };
                let target = p.target.to_send_target();
                let caller = BroadcastCaller {
                    local_shells: origin.local_shells(),
                    run: origin.run().cloned(),
                };
                let sent = host.broadcast(target, bytes, caller);
                let tabs = live(cancel, sent).await?;
                to_json(BroadcastResult { tabs })
            }
            Request::ListButtonBars(_) => to_json(self.store.button_bars()?),
            Request::InvokeButton(p) => {
                let answers = ButtonAnswers::new(p.answers, p.use_defaults)?;
                let vault = origin.vault().clone().for_script(origin.script().cloned());
                let call = host.invoke_button_with(p.tab, p.bar, p.button, answers, vault);
                to_json(live(cancel, call).await?)
            }
            _ => Err(ApiError::invalid(
                "the request does not belong to this method group",
            )),
        }
    }
}
