//! WebAuthn redirection of one RDP tab, on the app side: the bridge between the session's
//! blocking-free `WebAuthnPrompter` and the dialogs, the administrator's site list, and the
//! tab's transient status.
//!
//! The session threads never wait on the UI: [`AppWebAuthnPrompter`] posts a [`WebAuthnAsk`] to
//! the app and returns a future on a one-shot reply. Dropping that future (the request timeout
//! passed, the server cancelled, the tab closed) closes the reply, and the dialog is withdrawn
//! the next time the queue is pruned. A dialog that is never answered is a Deny, never an Allow.
//!
//! The Allow dialog shows only what the client knows: the session's name, its saved host and the
//! website (rpId) the server named, which is validated before it gets here. Nothing else the
//! server sent is shown.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use transitus_core::logging::Secret;
use transitus_core::settings::SiteAllowlist;
use transitus_rdp::BoxFuture;
use transitus_rdp::channels::webauthn::{
    AllowRequest, CeremonyCancel, OperationKind, PinPurpose, SiteFilter, WebAuthnBackend,
    WebAuthnPrompter,
};

use crate::remote_prompt::Reply;
use crate::workspace::TabId;

/// The most refused sites one tab remembers (each is shown once).
const MAX_BLOCKED_SITES: usize = 5;

/// The one-shot answer to the Allow question.
pub type AllowReply = Reply<bool>;
/// The one-shot answer to the PIN question; `None` cancels the ceremony.
pub type PinReply = Reply<Option<Secret<String>>>;

/// Finds the platform's backend; replaceable so tests need no authenticator.
pub type BackendSource = fn() -> Option<Arc<dyn WebAuthnBackend>>;

/// What a session thread tells the app about a ceremony.
#[derive(Clone)]
pub enum WebAuthnAsk {
    /// May the server use the local authenticator for this request?
    Allow(AllowAsk),
    /// The key asks for its PIN.
    Pin(PinAsk),
    /// The key waits for a touch.
    Touch {
        tab: TabId,
        generation: u64,
        rp_id: String,
        /// When the request runs out.
        deadline: Instant,
        /// Stops the wait for the touch.
        cancel: CeremonyCancel,
    },
    /// The ceremony ended: the touch notice and PIN question go.
    Done { tab: TabId, generation: u64 },
    /// The administrator's site list refused a request for `rp_id`.
    Refused {
        tab: TabId,
        generation: u64,
        rp_id: String,
    },
}

impl fmt::Debug for WebAuthnAsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow(ask) => f.debug_tuple("Allow").field(ask).finish(),
            Self::Pin(ask) => f.debug_tuple("Pin").field(ask).finish(),
            Self::Touch { tab, rp_id, .. } => f
                .debug_struct("Touch")
                .field("tab", tab)
                .field("rp_id", rp_id)
                .finish(),
            Self::Done { tab, .. } => f.debug_struct("Done").field("tab", tab).finish(),
            Self::Refused { tab, rp_id, .. } => f
                .debug_struct("Refused")
                .field("tab", tab)
                .field("rp_id", rp_id)
                .finish(),
        }
    }
}

/// The Allow question of one request.
#[derive(Clone, Debug)]
pub struct AllowAsk {
    pub tab: TabId,
    /// The saved name of the session.
    pub session: String,
    pub request: AllowRequest,
    pub reply: AllowReply,
}

/// The PIN question of one ceremony.
#[derive(Clone, Debug)]
pub struct PinAsk {
    pub tab: TabId,
    /// The saved name of the session.
    pub session: String,
    pub rp_id: String,
    /// Attempts left before the key locks.
    pub retries: u32,
    /// What the PIN unlocks: a sign-in or a listing of the accounts saved for the site.
    pub purpose: PinPurpose,
    pub reply: PinReply,
}

/// The wait for a security key touch, which the user may cancel.
#[derive(Clone, Debug)]
pub struct TouchAsk {
    pub tab: TabId,
    pub rp_id: String,
    /// When the request runs out.
    pub deadline: Instant,
    pub cancel: CeremonyCancel,
}

impl TouchAsk {
    /// The time left at `now`, rounded up to whole seconds so the countdown reaches 0:00 only at
    /// the deadline.
    pub fn left(&self, now: Instant) -> Duration {
        let left = self.deadline.saturating_duration_since(now);
        Duration::from_secs(left.as_secs() + u64::from(left.subsec_nanos() > 0))
    }
}

/// Posts the questions of one tab's session to the app.
pub struct AppWebAuthnPrompter {
    asks: mpsc::UnboundedSender<WebAuthnAsk>,
    tab: TabId,
    generation: u64,
    session: String,
}

impl AppWebAuthnPrompter {
    pub fn new(
        asks: mpsc::UnboundedSender<WebAuthnAsk>,
        tab: TabId,
        generation: u64,
        session: String,
    ) -> Self {
        Self {
            asks,
            tab,
            generation,
            session,
        }
    }
}

impl WebAuthnPrompter for AppWebAuthnPrompter {
    fn allow(&self, request: AllowRequest) -> BoxFuture<'static, bool> {
        let (tx, rx) = oneshot::channel();
        let sent = self.asks.send(WebAuthnAsk::Allow(AllowAsk {
            tab: self.tab,
            session: self.session.clone(),
            request,
            reply: Reply::new(tx),
        }));
        Box::pin(async move {
            match sent {
                // No answer (the dialog went away) is a Deny.
                Ok(()) => rx.await.unwrap_or(false),
                Err(_) => false,
            }
        })
    }

    fn touch(&self, rp_id: &str, _kind: OperationKind, deadline: Instant, cancel: &CeremonyCancel) {
        let _ = self.asks.send(WebAuthnAsk::Touch {
            tab: self.tab,
            generation: self.generation,
            rp_id: rp_id.to_owned(),
            deadline,
            cancel: cancel.clone(),
        });
    }

    fn pin(
        &self,
        rp_id: &str,
        retries: u32,
        purpose: PinPurpose,
    ) -> BoxFuture<'static, Option<Secret<String>>> {
        let (tx, rx) = oneshot::channel();
        let sent = self.asks.send(WebAuthnAsk::Pin(PinAsk {
            tab: self.tab,
            session: self.session.clone(),
            rp_id: rp_id.to_owned(),
            retries,
            purpose,
            reply: Reply::new(tx),
        }));
        Box::pin(async move {
            match sent {
                Ok(()) => rx.await.ok().flatten(),
                Err(_) => None,
            }
        })
    }

    fn done(&self) {
        let _ = self.asks.send(WebAuthnAsk::Done {
            tab: self.tab,
            generation: self.generation,
        });
    }
}

/// The administrator's site list as the pipeline's filter. A refusal is also posted to the app,
/// which tells the user once per site.
pub struct PolicySiteFilter {
    sites: SiteAllowlist,
    asks: mpsc::UnboundedSender<WebAuthnAsk>,
    tab: TabId,
    generation: u64,
}

impl PolicySiteFilter {
    pub fn new(
        sites: SiteAllowlist,
        asks: mpsc::UnboundedSender<WebAuthnAsk>,
        tab: TabId,
        generation: u64,
    ) -> Self {
        Self {
            sites,
            asks,
            tab,
            generation,
        }
    }
}

impl SiteFilter for PolicySiteFilter {
    fn allows(&self, rp_id: &str) -> bool {
        let allowed = self.sites.allows(rp_id);
        if !allowed {
            let _ = self.asks.send(WebAuthnAsk::Refused {
                tab: self.tab,
                generation: self.generation,
                rp_id: rp_id.to_owned(),
            });
        }
        allowed
    }

    fn is_restricting(&self) -> bool {
        true
    }
}

/// What [`super::channels::TabChannels::redirect_webauthn`] builds the redirection from.
pub struct WebAuthnWiring {
    pub backend: BackendSource,
    pub prompter: Arc<dyn WebAuthnPrompter>,
    /// The session's host as saved.
    pub remote_host: String,
    /// The administrator's site list; `None` allows every site.
    pub sites: Option<Arc<dyn SiteFilter>>,
}

/// What a tab says while a ceremony runs, and the sites it refused.
#[derive(Debug, Default)]
pub struct WebAuthnStatus {
    /// The website of the ceremony in progress.
    rp_id: Option<String>,
    /// The key waits for a touch.
    touch: bool,
    blocked: Vec<String>,
}

impl WebAuthnStatus {
    /// A ceremony for `rp_id` started.
    pub fn requested(&mut self, rp_id: &str) {
        self.rp_id = Some(rp_id.to_owned());
        self.touch = false;
    }

    /// The key waits for a touch (for `rp_id`).
    pub fn touch(&mut self, rp_id: &str) {
        self.rp_id = Some(rp_id.to_owned());
        self.touch = true;
    }

    /// The ceremony ended.
    pub fn finished(&mut self) {
        self.rp_id = None;
        self.touch = false;
    }

    /// The website of the ceremony in progress and whether the key waits for a touch.
    pub fn current(&self) -> Option<(&str, bool)> {
        self.rp_id.as_deref().map(|rp_id| (rp_id, self.touch))
    }

    /// The administrator's list refused `rp_id`: true the first time for this tab.
    pub fn refused(&mut self, rp_id: &str) -> bool {
        if self.blocked.len() >= MAX_BLOCKED_SITES || self.blocked.iter().any(|seen| seen == rp_id)
        {
            return false;
        }
        self.blocked.push(rp_id.to_owned());
        true
    }

    /// The sites refused so far, in the order they were first refused.
    pub fn blocked(&self) -> &[String] {
        &self.blocked
    }
}

/// The time the Allow question states, in whole seconds.
pub fn timeout_seconds(timeout: Duration) -> u64 {
    timeout.as_secs().max(1)
}
