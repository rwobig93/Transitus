use serde_json::Value;

use super::{Api, live, to_json};
use crate::api::cancel::CancelToken;
use crate::api::error::ApiError;
use crate::api::host::{CallOrigin, ScriptSecretAccess};
use crate::api::model::{
    ScriptSecretAnswer, ScriptSecretSaved, ScriptSecretValue, VaultMatches, VaultRef, VaultTags,
};
use crate::api::request::Request;

impl Api {
    /// The vault and script secret requests.
    pub(super) async fn dispatch_vault(
        &self,
        request: Request,
        origin: &CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        let host = self.host.as_ref();
        let method = request.method();
        match request {
            Request::ListVault(_) => {
                let ids = live(cancel, host.vault_entries()).await?;
                to_json(ids.into_iter().map(VaultRef::bare).collect::<Vec<_>>())
            }
            Request::FindVault(p) => {
                let labels = p.checked()?;
                let matches = live(cancel, host.vault_find(labels)).await?;
                to_json(VaultMatches { matches })
            }
            Request::SetVaultTags(p) => {
                let (id, tags) = p.checked()?;
                self.save_tags(method, origin, cancel, id, &tags).await?;
                to_json(VaultTags { id, tags })
            }
            Request::ClearVaultTags(p) => {
                self.save_tags(method, origin, cancel, p.id, &[]).await?;
                to_json(VaultTags {
                    id: p.id,
                    tags: Vec::new(),
                })
            }
            Request::GetScriptSecret(p) => {
                let caller = self.admit_script_secret(origin, &p.name, ScriptSecretAccess::Read)?;
                let read =
                    host.script_secret(origin.clone(), caller.script.clone(), p.name.clone());
                let value = live(cancel, read)
                    .await
                    .map_err(|err| caller.refusal(err, &p.name))?;
                let value = ScriptSecretValue::stored(value);
                self.secrets.watch(caller.run, value.shared())?;
                to_json(ScriptSecretAnswer { value })
            }
            Request::SetScriptSecret(p) => {
                let caller =
                    self.admit_script_secret(origin, &p.name, ScriptSecretAccess::Write)?;
                self.secrets.watch(caller.run, p.value.shared())?;
                let write = host.set_script_secret(
                    origin.clone(),
                    caller.script.clone(),
                    p.name.clone(),
                    p.value.to_secret(),
                );
                let created = live(cancel, write)
                    .await
                    .map_err(|err| caller.refusal(err, &p.name))?;
                to_json(ScriptSecretSaved { created })
            }
            _ => Err(ApiError::invalid(
                "the request does not belong to this method group",
            )),
        }
    }
}
