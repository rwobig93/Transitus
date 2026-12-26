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
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        let method = request.method();
        match request {
            Request::ListProfiles(p) => to_json(self.store.profiles(p.kind)?),
            Request::GetDefaultProfile(p) => to_json(self.store.default_profile(p.kind)?),
            Request::GetProfile(p) => to_json(self.store.profile(p.kind, p.id)?),
            Request::CreateProfile(p) => {
                self.save(method, origin, cancel, || {
                    self.store.new_profile(p.kind, p.profile.clone())
                })
                .await
            }
            Request::UpdateProfile(p) => {
                self.save(method, origin, cancel, || {
                    self.store.changed_profile(p.kind, p.id, p.profile.clone())
                })
                .await
            }
            Request::DeleteProfile(p) => {
                self.save(method, origin, cancel, || {
                    self.store
                        .removed_profile(p.kind, p.id, p.replacement, p.use_default)
                })
                .await
            }
            Request::SetDefaultProfile(p) => {
                self.save(method, origin, cancel, || {
                    self.store.changed_default(p.kind, p.id)
                })
                .await
            }
            _ => Err(ApiError::invalid(
                "the request does not belong to this method group",
            )),
        }
    }
}
