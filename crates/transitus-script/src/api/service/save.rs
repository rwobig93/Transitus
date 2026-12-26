//! Saving what sessions and profiles store: a caller that may not make any vault entry a login
//! ([`CredentialAccess`]) is held to the entries it lists, to its `credentials:assign` scope and
//! to the scripts each entry allows, before anything is written.

use std::collections::HashSet;

use serde_json::Value;
use tokio::sync::MutexGuard;
use transitus_core::model::CredentialRef;
use transitus_core::profiles::protocol::TagCredentials;
use transitus_core::profiles::protocol::credential_reach::{
    Added, CredentialUse, Destination, Protection, Service,
};

use super::{Api, live, to_json};
use crate::api::cancel::CancelToken;
use crate::api::error::{ApiError, ErrorKind};
use crate::api::host::{CallOrigin, CredentialAccess};
use crate::api::policy::CleartextGuard;
use crate::api::store::{ApiStore, PendingWrite};

impl Api {
    /// Saves the write `prepare` builds from the store as it is, once nothing in it is refused to
    /// `origin`. Writes are checked and saved one at a time, so two calls cannot each make a
    /// harmless half of a change that would be refused as a whole. Nothing waits for the user
    /// while other writes are held up: after an unlock the write is built and checked again. The
    /// vault is read only for a write its tags may decide.
    pub(super) async fn save<W: PendingWrite>(
        &self,
        method: &'static str,
        origin: &CallOrigin,
        cancel: &CancelToken,
        prepare: impl Fn() -> Result<W, ApiError>,
    ) -> Result<Value, ApiError> {
        let mut check = CredentialCheck::new(method, origin.credential_access());
        loop {
            let question = {
                let _saving = self.saving_turn(cancel).await?;
                let write = prepare()?;
                let question = match write.reach() {
                    Some((change, stored)) => {
                        CleartextGuard.check_move(&change, stored)?;
                        if check.limits() {
                            ApiStore::check_unread(&change, stored)?;
                            let tagged = if self.store.depends_on_tags(&change, stored) {
                                live(cancel, self.host.vault_tag_credentials()).await?
                            } else {
                                TagCredentials::unknown()
                            };
                            check.judge(&self.store.added(&change, stored, tagged))?
                        } else {
                            None
                        }
                    }
                    None => None,
                };
                match question {
                    None => return to_json(write.save(&self.store)?),
                    Some(question) => question,
                }
            };
            let ids = question.entries();
            let asked = self.host.check_vault_entries(origin.clone(), ids);
            check.answered(question, live(cancel, asked).await)?;
        }
    }

    /// Waits for the writes before this one, as long as `cancel` lets it.
    pub(super) async fn saving_turn(
        &self,
        cancel: &CancelToken,
    ) -> Result<MutexGuard<'_, ()>, ApiError> {
        live(
            cancel,
            Box::pin(async move { Ok(self.saving.lock().await) }),
        )
        .await
    }
}

/// What only the vault can say about a write.
#[derive(Debug)]
enum Question {
    /// Whether these entries allow the caller's script.
    Allowed(Vec<CredentialRef>),
    /// Which entry the tags of a session choose; the vault was never unlocked.
    Tags,
}

impl Question {
    fn entries(&self) -> Vec<CredentialRef> {
        match self {
            Self::Allowed(ids) => ids.clone(),
            Self::Tags => Vec::new(),
        }
    }
}

/// The judgement of one write of one caller, with the answers of the vault so far.
struct CredentialCheck<'a> {
    method: &'static str,
    access: &'a CredentialAccess,
    /// The entries that allow the caller's script.
    allowed: HashSet<CredentialRef>,
    /// The vault was asked to unlock for the tags of a session.
    asked_for_tags: bool,
}

impl<'a> CredentialCheck<'a> {
    fn new(method: &'static str, access: &'a CredentialAccess) -> Self {
        Self {
            method,
            access,
            allowed: HashSet::new(),
            asked_for_tags: false,
        }
    }

    fn limits(&self) -> bool {
        *self.access != CredentialAccess::Any
    }

    fn may_assign_any(&self) -> bool {
        match self.access {
            CredentialAccess::Any => true,
            CredentialAccess::Scoped { assign } | CredentialAccess::Limited { assign, .. } => {
                *assign
            }
        }
    }

    fn lists(&self, id: CredentialRef) -> bool {
        match self.access {
            CredentialAccess::Any => true,
            CredentialAccess::Scoped { .. } => false,
            CredentialAccess::Limited { entries, .. } => entries.contains(&id),
        }
    }

    /// Refuses the first use in `added` the caller may not make; otherwise what the vault still
    /// has to say, `None` when nothing is open.
    fn judge(&self, added: &Added) -> Result<Option<Question>, ApiError> {
        for used in &added.uses {
            self.admit(used)?;
        }
        let mut open: Vec<CredentialRef> = Vec::new();
        for id in added.uses.iter().filter_map(|used| used.credential) {
            if !self.allowed.contains(&id) && !open.contains(&id) {
                open.push(id);
            }
        }
        if !open.is_empty() {
            return Ok(Some(Question::Allowed(open)));
        }
        if !added.unknown_tags {
            return Ok(None);
        }
        if !self.asked_for_tags {
            return Ok(Some(Question::Tags));
        }
        if self.may_assign_any() {
            return Ok(None);
        }
        Err(ApiError::new(
            ErrorKind::Unavailable,
            "the vault is locked or cannot be opened, so the credential the session's tags choose \
             is not known; unlock it or give the session `credential = \"none\"`",
        ))
    }

    /// Takes the vault's answer to `question`. A vault that stays locked leaves the tags unknown,
    /// which [`Self::judge`] then decides on.
    fn answered(
        &mut self,
        question: Question,
        answer: Result<(), ApiError>,
    ) -> Result<(), ApiError> {
        match (question, answer) {
            (Question::Allowed(ids), Ok(())) => self.allowed.extend(ids),
            (Question::Tags, Ok(())) => self.asked_for_tags = true,
            (Question::Tags, Err(err)) if err.kind == ErrorKind::Unavailable => {
                self.asked_for_tags = true;
            }
            (_, Err(err)) => return Err(err),
        }
        Ok(())
    }

    fn admit(&self, used: &CredentialUse) -> Result<(), ApiError> {
        let method = self.method;
        let Some(id) = used.credential else {
            if self.may_assign_any() {
                return Ok(());
            }
            let carrier = used.destination.as_ref().map_or_else(String::new, carrier);
            return Err(ApiError::denied(format!(
                "`{method}` would send a login set later to {carrier}, which this script may not \
                 choose. {}",
                self.advice(false)
            )));
        };
        if self.lists(id) {
            return Ok(());
        }
        let id = id.0;
        if !self.may_assign_any() {
            let to = used
                .destination
                .as_ref()
                .map(|to| format!(" for {}", place(to)))
                .unwrap_or_default();
            return Err(ApiError::denied(format!(
                "`{method}` would use vault entry `{id}`{to}, which this script may not assign. {}",
                self.advice(true)
            )));
        }
        if used.protection == Protection::Checked {
            return Ok(());
        }
        let to = used
            .destination
            .as_ref()
            .map(|to| format!(" to {}", place(to)))
            .unwrap_or_default();
        let advice = match self.access {
            CredentialAccess::Scoped { .. } => "use a connection that checks the server",
            _ => "list the entry under `vault` to allow it",
        };
        Err(ApiError::denied(format!(
            "`{method}` would send vault entry `{id}`{to} without encryption or a check of the \
             server; {advice}"
        )))
    }

    /// How the caller gets a use it lacks; `listable` when naming the entry in its manifest does.
    fn advice(&self, listable: bool) -> &'static str {
        match self.access {
            CredentialAccess::Scoped { .. } => "It needs the scope `credentials:assign`",
            _ if listable => {
                "Add the entry to `vault` or `credentials:assign` to `api` in the script's manifest"
            }
            _ => "Add `credentials:assign` to `api` in the script's manifest",
        }
    }
}

/// The address of `to`, with the hop that can read the login on its way.
fn place(to: &Destination) -> String {
    match &to.hop {
        Some(hop) => format!("`{to}` through `{hop}`"),
        None => format!("`{to}`"),
    }
}

fn carrier(to: &Destination) -> String {
    let what = match to.service {
        Service::Server(_) => "the server",
        Service::JumpHost => "the jump host",
        Service::HttpProxy | Service::SocksProxy => "the proxy",
        Service::RdpGateway => "the RD Gateway",
    };
    format!("{what} `{to}`")
}
