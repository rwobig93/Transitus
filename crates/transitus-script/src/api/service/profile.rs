use serde_json::Value;

use super::{Api, to_json};
use crate::api::cancel::CancelToken;
use crate::api::error::ApiError;
use crate::api::host::CallOrigin;
use crate::api::request::Request;

impl Api {
    /// The `profiles.*` requests.
    pub(super) async fn dispatch_profile(
        &self,
        request: Request,
        _origin: &CallOrigin,
        _cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        match request {
            Request::ListProfiles(p) => to_json(self.store.profiles(p.kind)?),
            Request::GetDefaultProfile(p) => to_json(self.store.default_profile(p.kind)?),
            Request::GetProfile(p) => to_json(self.store.profile(p.kind, p.id)?),
            Request::CreateProfile(p) => to_json(self.store.create_profile(p.kind, p.profile)?),
            Request::UpdateProfile(p) => {
                to_json(self.store.update_profile(p.kind, p.id, p.profile)?)
            }
            Request::DeleteProfile(p) => {
                to_json(
                    self.store
                        .delete_profile(p.kind, p.id, p.replacement, p.use_default)?,
                )
            }
            Request::SetDefaultProfile(p) => to_json(self.store.set_default_profile(p.kind, p.id)?),
            _ => Err(ApiError::invalid(
                "the request does not belong to this method group",
            )),
        }
    }
}
