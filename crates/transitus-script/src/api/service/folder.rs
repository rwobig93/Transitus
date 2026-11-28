use serde_json::Value;

use super::{Api, to_json};
use crate::api::cancel::CancelToken;
use crate::api::error::ApiError;
use crate::api::host::CallOrigin;
use crate::api::request::Request;

impl Api {
    /// The `folders.*` requests.
    pub(super) async fn dispatch_folder(
        &self,
        request: Request,
        _origin: &CallOrigin,
        _cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        match request {
            Request::ListFolders(_) => to_json(self.store.folders()?),
            Request::CreateFolder(p) => to_json(self.store.create_folder(p.name, p.parent)?),
            Request::RenameFolder(p) => to_json(self.store.rename_folder(p.id, p.name)?),
            Request::MoveFolder(p) => to_json(self.store.move_folder(p.id, p.parent)?),
            Request::DeleteFolder(p) => to_json(self.store.delete_folder(p.id)?),
            _ => Err(ApiError::invalid(
                "the request does not belong to this method group",
            )),
        }
    }
}
