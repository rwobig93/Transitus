use serde_json::Value;

use super::{Api, live, to_json};
use crate::api::cancel::CancelToken;
use crate::api::error::ApiError;
use crate::api::host::CallOrigin;
use crate::api::request::Request;

impl Api {
    /// The `sessions.*` requests and `sessions.connect`.
    pub(super) async fn dispatch_session(
        &self,
        request: Request,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        let host = self.host.as_ref();
        match request {
            Request::ListSessions(p) => to_json(self.store.sessions(p.folder)?),
            Request::GetSession(p) => to_json(self.store.session(p.id)?),
            Request::GetEffectiveSession(p) => {
                let tagged = host.vault_tag_credentials().await?;
                to_json(self.store.effective_session(p.id, tagged)?)
            }
            Request::CreateSession(p) => to_json(self.store.create_session(p)?),
            Request::UpdateSession(p) => {
                to_json(self.store.update_session(p.session, origin.attended())?)
            }
            Request::MoveSession(p) => to_json(self.store.move_session(p.id, p.folder)?),
            Request::DeleteSession(p) => to_json(self.store.delete_session(p.id)?),
            Request::Connect(p) => {
                self.store.connectable(p.id)?;
                to_json(live(cancel, host.connect(p.id)).await?)
            }
            _ => Err(ApiError::invalid(
                "the request does not belong to this method group",
            )),
        }
    }
}
