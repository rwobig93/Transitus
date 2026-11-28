use serde_json::Value;

use super::Api;
use crate::api::cancel::CancelToken;
use crate::api::error::ApiError;
use crate::api::host::CallOrigin;
use crate::api::prompt::UiPrompt;
use crate::api::request::Request;

impl Api {
    /// The `ui.*` requests.
    pub(super) async fn dispatch_ui(
        &self,
        request: Request,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        match request {
            Request::Confirm(p) => self.ask(UiPrompt::Confirm(p), origin, cancel).await,
            Request::Select(p) => self.ask(UiPrompt::Select(p), origin, cancel).await,
            Request::Choose(p) => self.ask(UiPrompt::Choose(p), origin, cancel).await,
            Request::Checklist(p) => self.ask(UiPrompt::Checklist(p), origin, cancel).await,
            Request::Input(p) => self.ask(UiPrompt::Input(p), origin, cancel).await,
            Request::Form(p) => self.ask(UiPrompt::Form(p), origin, cancel).await,
            Request::Secret(p) => self.ask(UiPrompt::Secret(p), origin, cancel).await,
            _ => Err(ApiError::invalid(
                "the request does not belong to this method group",
            )),
        }
    }
}
