//! WebAuthn redirection (MS-RDPEWA): the server's browser signs in with the local security key
//! or platform authenticator over the dynamic virtual channel `WebAuthN_Channel`.
//!
//! # Pipeline
//!
//! Every request passes, in this order:
//!
//! 1. [`RequestGuard`] (see `guard`): structure, sizes, known commands, the CTAP map re-encoded
//!    from validated fields, rpId and clientDataJSON consistency;
//! 2. the session's single ceremony slot: a second WEB_AUTHN while one runs is `E_BUSY`;
//! 3. the [`SiteFilter`] (the administrator's site list): a refused rpId is `E_ACCESSDENIED`;
//! 4. when the prompt is on, the Allow question ([`WebAuthnPrompter`]): Deny, no answer within
//!    the request timeout, the server's cancel and the session's end all answer
//!    `NTE_USER_CANCELLED`;
//! 5. the [`WebAuthnBackend`] (the platform's authenticator access).
//!
//! A request refused at a step never reaches the next one, so prompts and site refusals are the
//! same whatever the backend. API_VERSION, IUVPAA, GET_CREDENTIALS and GET_AUTHENTICATOR_LIST
//! neither sign nor create credentials and are not prompted; the last two go to the backend's
//! raw path ([`WebAuthnBackend::forward_raw`]) or answer `E_NOTIMPL`.
//!
//! # Channel instances and the session
//!
//! Windows opens and closes the channel around each RPC, so the ceremony in progress and its
//! cancellation id belong to the session ([`WebAuthnHub`], one per [`crate::RdpSession`]), not
//! to a channel instance: a CANCEL_CUR_OP on a new channel still reaches the operation. The Allow
//! question and the backend finish later; their answers come back to the session loop
//! ([`WebAuthnHub::next`]) and go out on the channel the request came on, unless the server
//! closed it meanwhile. A lost connection or the session's end cancels the ceremony; answers
//! that arrive later are dropped.
//!
//! # Logging
//!
//! Command ids, sizes, HRESULTs and the guard's refusal reason only; the rpId at DEBUG at most.
//! Never clientDataJSON, hashes, credential or user ids, user names, signatures, attestation or
//! PINs.

mod guard;
#[cfg(test)]
mod tests;
// Built for the tests on every platform: its logic is the same everywhere, only the real HID
// access is Linux's.
#[cfg(any(target_os = "linux", test))]
pub mod linux;
#[cfg(windows)]
pub mod windows;

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ironrdp_core::{Encode, EncodeResult, WriteCursor, ensure_size, impl_as_any};
use ironrdp_dvc::{
    DrdynvcClient, DvcChannelListener, DvcClientProcessor, DvcEncode, DvcMessage, DvcProcessor,
    DynamicChannelId,
};
use ironrdp_pdu::PduResult;
use ironrdp_rdpewa::pdu::{RdpewaResponse, WebAuthnResponsePayload};
use ironrdp_session::ActiveStage;
use ironrdp_svc::ChannelFlags;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use transitus_core::logging::Secret;

pub use self::guard::{
    CLIENT_DATA_HASH_LEN, GuardedOperation, Hresult, MAX_NESTING, MAX_REQUEST_BYTES, MAX_TIMEOUT,
    MIN_TIMEOUT, OperationKind, Refusal, RequestGuard, Screened, UvRequirement, encode_ctap,
};
use crate::BoxFuture;
use crate::session::RdpEvent;

/// The dynamic virtual channel name (MS-RDPEWA 2.1).
pub const CHANNEL_NAME: &str = ironrdp_rdpewa::CHANNEL_NAME;

/// A backend for one session on this platform: webauthn.dll on Windows (see [`windows`]),
/// USB and NFC security keys on Linux (see [`linux`]). `None` when the platform cannot
/// redirect WebAuthn; the channel is then not registered.
pub fn platform_backend() -> Option<Arc<dyn WebAuthnBackend>> {
    #[cfg(windows)]
    {
        windows::session_backend().map(|backend| Arc::new(backend) as Arc<dyn WebAuthnBackend>)
    }
    #[cfg(target_os = "linux")]
    {
        Some(Arc::new(linux::HidBackend::new()))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

/// One ceremony of a session; what [`WebAuthnBackend::cancel`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperationId(u64);

/// Stops one ceremony on the user's behalf (a Cancel button), through the backend's
/// [`WebAuthnBackend::cancel`]. Does nothing once the ceremony has ended.
#[derive(Clone)]
pub struct CeremonyCancel(Arc<dyn Fn() + Send + Sync>);

impl CeremonyCancel {
    pub fn new(cancel: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(cancel))
    }

    pub fn cancel(&self) {
        (self.0)();
    }
}

impl fmt::Debug for CeremonyCancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CeremonyCancel")
    }
}

/// The platform's access to authenticators (the Windows WebAuthn service, or CTAP2 over USB
/// HID and NFC). Every call runs on the session's thread and must return quickly; a ceremony runs
/// elsewhere and answers through its [`Reply`].
pub trait WebAuthnBackend: Send + Sync {
    /// The WebAuthn API version the client reports (API_VERSION).
    fn api_version(&self) -> Result<u32, Hresult>;

    /// Whether a user-verifying platform authenticator is available (IUVPAA).
    fn is_uvpaa(&self) -> Result<bool, Hresult>;

    /// Starts a ceremony the guard, the site filter and (when on) the user approved; answers
    /// through `reply`, from any thread, once it ends. `Err` only when `reply` was not used.
    fn begin(&self, operation: GuardedOperation, reply: Reply) -> Result<(), Hresult>;

    /// The server cancelled the ceremony, or the connection or session ended. The backend stops
    /// it and still answers its reply (an answer after a connection loss is dropped).
    fn cancel(&self, operation: OperationId);

    /// GET_CREDENTIALS and GET_AUTHENTICATOR_LIST as the server sent them (after the guard's
    /// size, structure and command checks), for a backend that hands them to the platform
    /// unchanged. `Err` only when `reply` was not used; without a raw path, `E_NOTIMPL`.
    fn forward_raw(&self, request: &[u8], reply: Reply) -> Result<(), Hresult> {
        let _ = (request, reply);
        Err(Hresult::E_NOTIMPL)
    }

    /// The connection or the session ended: stop raw-path work still running (its answer is
    /// dropped) and dismiss any question it opened.
    fn cancel_raw(&self) {}
}

/// What the Allow question shows. Nothing in it but the rpId comes from the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowRequest {
    /// The website (relying party id) the server wants to sign in to or register with.
    pub rp_id: String,
    /// The host of the session, as the user saved it.
    pub remote_host: String,
    pub kind: OperationKind,
    /// How long the question may stay open; after that it counts as Deny.
    pub timeout: Duration,
}

/// What a PIN question unlocks, so the dialog can say what entering the PIN lets happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinPurpose {
    /// A sign-in or registration.
    Ceremony,
    /// A credential listing (GET_CREDENTIALS): the server learns which accounts the key holds
    /// for the site.
    Listing,
}

/// Asks the user before a ceremony reaches the authenticator, and (for a backend that talks to
/// a security key itself, as on Linux) during the ceremony. Windows shows its own dialog for
/// the latter, so only `allow` is called there.
pub trait WebAuthnPrompter: Send + Sync {
    /// Whether the server may use the local authenticator for `request`. Dropping the future
    /// (the timeout passed, the server cancelled, the session ended) counts as Deny and must
    /// dismiss the question.
    fn allow(&self, request: AllowRequest) -> BoxFuture<'static, bool>;

    /// The security key waits for a touch (or several keys wait for the one to use) to sign in
    /// to or register with `rp_id`, until `deadline`. `cancel` ends the wait on the user's
    /// behalf; the server then gets the answer of a user cancel. Called from the backend's
    /// thread, possibly again for the same ceremony.
    fn touch(&self, rp_id: &str, kind: OperationKind, deadline: Instant, cancel: &CeremonyCancel) {
        let _ = (rp_id, kind, deadline, cancel);
    }

    /// The security key's PIN for a ceremony or a credential listing (GET_CREDENTIALS) of
    /// `rp_id`, with `retries` attempts left before the key locks. `None` cancels the ceremony
    /// or the listing. Dropping the future (the server cancelled, the timeout passed, the session
    /// ended) must dismiss the question. A ceremony asks it only after the Allow question, so
    /// there it is not consent itself; a listing has no Allow question, and a declined PIN
    /// lists nothing.
    fn pin(
        &self,
        rp_id: &str,
        retries: u32,
        purpose: PinPurpose,
    ) -> BoxFuture<'static, Option<Secret<String>>> {
        let _ = (rp_id, retries, purpose);
        Box::pin(async { None })
    }

    /// The ceremony ended: dismiss the touch notice and any PIN question.
    fn done(&self) {}
}

/// The administrator's site list, applied before any prompt or authenticator call.
pub trait SiteFilter: Send + Sync {
    /// Whether requests for `rp_id` may go on.
    fn allows(&self, rp_id: &str) -> bool;
    /// Whether the filter limits sites at all; requests that name no site are then refused.
    fn is_restricting(&self) -> bool;
}

/// Every site is allowed (no administrator list).
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAllSites;

impl SiteFilter for AllowAllSites {
    fn allows(&self, _rp_id: &str) -> bool {
        true
    }

    fn is_restricting(&self) -> bool {
        false
    }
}

/// How a session redirects WebAuthn: the backend, the Allow question and the site list. Off
/// unless set in [`super::ChannelConfig`].
#[derive(Clone)]
pub struct WebAuthnRedirect {
    backend: Arc<dyn WebAuthnBackend>,
    prompter: Arc<dyn WebAuthnPrompter>,
    prompt: bool,
    remote_host: String,
    site_filter: Arc<dyn SiteFilter>,
}

impl WebAuthnRedirect {
    /// Redirection through `backend`, asking `prompter` before every ceremony, every site
    /// allowed. `remote_host` is the session's host as the user saved it (the question shows it).
    pub fn new(
        backend: Arc<dyn WebAuthnBackend>,
        prompter: Arc<dyn WebAuthnPrompter>,
        remote_host: impl Into<String>,
    ) -> Self {
        Self {
            backend,
            prompter,
            prompt: true,
            remote_host: remote_host.into(),
            site_filter: Arc::new(AllowAllSites),
        }
    }

    /// Turns the Allow question on or off.
    pub fn with_prompt(mut self, prompt: bool) -> Self {
        self.prompt = prompt;
        self
    }

    /// Applies the administrator's site list.
    pub fn with_site_filter(mut self, site_filter: Arc<dyn SiteFilter>) -> Self {
        self.site_filter = site_filter;
        self
    }

    /// Whether every ceremony waits for the user's Allow.
    pub fn prompts(&self) -> bool {
        self.prompt
    }

    pub fn remote_host(&self) -> &str {
        &self.remote_host
    }
}

impl fmt::Debug for WebAuthnRedirect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnRedirect")
            .field("prompt", &self.prompt)
            .field("remote_host", &self.remote_host)
            .field("site_filter_restricts", &self.site_filter.is_restricting())
            .finish_non_exhaustive()
    }
}

impl PartialEq for WebAuthnRedirect {
    fn eq(&self, other: &Self) -> bool {
        self.prompt == other.prompt
            && self.remote_host == other.remote_host
            && std::ptr::addr_eq(Arc::as_ptr(&self.backend), Arc::as_ptr(&other.backend))
            && std::ptr::addr_eq(Arc::as_ptr(&self.prompter), Arc::as_ptr(&other.prompter))
            && std::ptr::addr_eq(
                Arc::as_ptr(&self.site_filter),
                Arc::as_ptr(&other.site_filter),
            )
    }
}

impl Eq for WebAuthnRedirect {}

/// Runs the Allow question of one ceremony.
pub(crate) struct ConsentGate<'a> {
    redirect: &'a WebAuthnRedirect,
}

impl<'a> ConsentGate<'a> {
    pub(crate) fn new(redirect: &'a WebAuthnRedirect) -> Self {
        Self { redirect }
    }

    /// Asks now; resolves to the answer, false when the user denies, does not answer within
    /// the operation's timeout, or `cancel` fires (the server's CANCEL_CUR_OP).
    pub(crate) fn ask(
        &self,
        operation: &GuardedOperation,
        cancel: CancellationToken,
    ) -> BoxFuture<'static, bool> {
        let timeout = operation.timeout();
        let question = self.redirect.prompter.allow(AllowRequest {
            rp_id: operation.rp_id().to_owned(),
            remote_host: self.redirect.remote_host.clone(),
            kind: operation.kind(),
            timeout,
        });
        Box::pin(async move {
            tokio::select! {
                biased;
                () = cancel.cancelled() => false,
                allowed = question => allowed,
                () = tokio::time::sleep(timeout) => false,
            }
        })
    }
}

/// Where a ceremony stands.
enum Waiting {
    /// The Allow question is open; cancelling the token answers Deny.
    User(CancellationToken),
    Authenticator,
}

/// The ceremony in progress.
struct InFlight {
    id: OperationId,
    cancellation_id: Option<Vec<u8>>,
    waiting: Waiting,
}

/// What survives channel instances: the ceremony in progress. `epoch` changes with every
/// connection loss, so answers meant for an earlier connection are recognised and dropped.
#[derive(Default)]
struct SessionState {
    epoch: u64,
    operations: u64,
    in_flight: Option<InFlight>,
}

/// Where an answer goes: the connection (`epoch`), the channel and the ceremony, if any.
#[derive(Clone, Copy, Debug)]
struct Ticket {
    epoch: u64,
    channel_id: u32,
    operation: Option<OperationId>,
}

/// A ceremony waiting for the user's answer.
struct PendingConsent {
    ticket: Ticket,
    operation: GuardedOperation,
    decision: BoxFuture<'static, bool>,
}

/// What reaches the session loop from outside the channel.
enum Posted {
    Response { ticket: Ticket, response: Vec<u8> },
    Consent(Box<PendingConsent>),
    Event { epoch: u64, event: RdpEvent },
}

/// What the session loop does next for WebAuthn.
#[derive(Debug)]
pub(crate) enum WebAuthnOutput {
    /// Send this response on the channel.
    Response { channel_id: u32, response: Vec<u8> },
    /// Tell the owner.
    Event(RdpEvent),
}

/// The session side shared by the hub, every channel instance and every [`Reply`].
struct Shared {
    redirect: WebAuthnRedirect,
    state: Mutex<SessionState>,
    outbox: mpsc::UnboundedSender<Posted>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, SessionState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn post(&self, posted: Posted) {
        // Nobody receives once the session has ended; the answer has nowhere to go.
        let _ = self.outbox.send(posted);
    }

    fn is_current(&self, epoch: u64) -> bool {
        self.state().epoch == epoch
    }

    /// One request from the server; the answer when there is one right away.
    fn handle(self: &Arc<Self>, channel_id: u32, payload: &[u8]) -> Option<Vec<u8>> {
        let screened = match RequestGuard.screen(payload) {
            Ok(screened) => screened,
            Err(refusal) => {
                let hresult = refusal.hresult();
                tracing::info!(size = payload.len(), ?refusal, %hresult, "WebAuthn request refused");
                return Some(answer(hresult));
            }
        };
        let command = screened.command();
        let response = match screened {
            Screened::WebAuthn(operation) => self.begin(channel_id, command, *operation),
            Screened::ApiVersion => Some(match self.redirect.backend.api_version() {
                Ok(version) => RdpewaResponse::with_u32(Hresult::S_OK.code(), version).to_bytes(),
                Err(hresult) => answer(hresult),
            }),
            Screened::Iuvpaa => Some(match self.redirect.backend.is_uvpaa() {
                Ok(available) => {
                    RdpewaResponse::with_u32(Hresult::S_OK.code(), u32::from(available)).to_bytes()
                }
                Err(hresult) => answer(hresult),
            }),
            Screened::Cancel { cancellation_id } => {
                self.cancel(cancellation_id.as_deref());
                Some(answer(Hresult::S_OK))
            }
            Screened::GetCredentials { rp_id } => {
                let filter = &self.redirect.site_filter;
                let allowed = match &rp_id {
                    Some(rp_id) => filter.allows(rp_id),
                    None => !filter.is_restricting(),
                };
                if allowed {
                    self.forward_raw(channel_id, payload)
                } else {
                    Some(self.refuse_site(command, rp_id.as_deref()))
                }
            }
            Screened::GetAuthenticatorList => self.forward_raw(channel_id, payload),
        };
        match &response {
            Some(response) => tracing::debug!(
                command,
                size = payload.len(),
                hresult = %hresult_of(response),
                "WebAuthn request answered"
            ),
            None => tracing::debug!(
                command,
                size = payload.len(),
                "WebAuthn request in progress"
            ),
        }
        response
    }

    /// The administrator's site list refused the request. The one audit line carries the site
    /// (a public name the administrator needs to extend the list) and nothing else of the request.
    fn refuse_site(&self, command: u32, rp_id: Option<&str>) -> Vec<u8> {
        tracing::info!(
            rp_id = rp_id.unwrap_or("(none)"),
            remote_host = self.redirect.remote_host(),
            command,
            "webauthn request refused by site policy"
        );
        answer(Hresult::E_ACCESSDENIED)
    }

    /// A WEB_AUTHN past the guard: the slot, the site filter, then the question or the backend.
    fn begin(
        self: &Arc<Self>,
        channel_id: u32,
        command: u32,
        operation: GuardedOperation,
    ) -> Option<Vec<u8>> {
        let (ticket, question) = {
            let mut state = self.state();
            if state.in_flight.is_some() {
                return Some(answer(Hresult::E_BUSY));
            }
            if !self.redirect.site_filter.allows(operation.rp_id()) {
                return Some(self.refuse_site(command, Some(operation.rp_id())));
            }
            state.operations += 1;
            let id = OperationId(state.operations);
            let question = self.redirect.prompt.then(CancellationToken::new);
            state.in_flight = Some(InFlight {
                id,
                cancellation_id: operation.cancellation_id().map(<[u8]>::to_vec),
                waiting: match &question {
                    Some(cancel) => Waiting::User(cancel.clone()),
                    None => Waiting::Authenticator,
                },
            });
            let ticket = Ticket {
                epoch: state.epoch,
                channel_id,
                operation: Some(id),
            };
            (ticket, question)
        };
        self.post(Posted::Event {
            epoch: ticket.epoch,
            event: RdpEvent::WebAuthnRequested {
                rp_id: operation.rp_id().to_owned(),
                kind: operation.kind(),
            },
        });
        let Some(cancel) = question else {
            return self.dispatch(ticket, operation);
        };
        tracing::debug!(
            rp_id = operation.rp_id(),
            kind = ?operation.kind(),
            "WebAuthn request waits for the user"
        );
        let decision = ConsentGate::new(&self.redirect).ask(&operation, cancel);
        self.post(Posted::Consent(Box::new(PendingConsent {
            ticket,
            operation,
            decision,
        })));
        None
    }

    /// Hands an approved ceremony to the backend; the answer when it refused at once.
    fn dispatch(self: &Arc<Self>, ticket: Ticket, operation: GuardedOperation) -> Option<Vec<u8>> {
        let reply = Reply::new(self.clone(), ticket);
        match self.redirect.backend.begin(operation, reply) {
            Ok(()) => None,
            Err(hresult) => {
                self.finish(ticket);
                Some(answer(hresult))
            }
        }
    }

    fn forward_raw(self: &Arc<Self>, channel_id: u32, request: &[u8]) -> Option<Vec<u8>> {
        let ticket = Ticket {
            epoch: self.state().epoch,
            channel_id,
            operation: None,
        };
        match self
            .redirect
            .backend
            .forward_raw(request, Reply::new(self.clone(), ticket))
        {
            Ok(()) => None,
            Err(hresult) => Some(answer(hresult)),
        }
    }

    /// The user's answer for a ceremony waiting on it.
    fn decided(self: &Arc<Self>, pending: PendingConsent, allowed: bool) -> Option<WebAuthnOutput> {
        let PendingConsent {
            ticket, operation, ..
        } = pending;
        {
            let mut state = self.state();
            let epoch = state.epoch;
            match &mut state.in_flight {
                Some(in_flight)
                    if epoch == ticket.epoch && Some(in_flight.id) == ticket.operation =>
                {
                    if allowed {
                        in_flight.waiting = Waiting::Authenticator;
                    }
                }
                // Cancelled with its connection.
                _ => return None,
            }
        }
        let response = if allowed {
            self.dispatch(ticket, operation)?
        } else {
            tracing::debug!("WebAuthn request denied, unanswered or cancelled at the question");
            self.finish(ticket);
            answer(Hresult::NTE_USER_CANCELLED)
        };
        Some(WebAuthnOutput::Response {
            channel_id: ticket.channel_id,
            response,
        })
    }

    /// CANCEL_CUR_OP: the ceremony with this cancellation id stops; any other id is ignored.
    fn cancel(&self, cancellation_id: Option<&[u8]>) {
        let backend_operation = {
            let state = self.state();
            match &state.in_flight {
                Some(in_flight)
                    if cancellation_id.is_some()
                        && in_flight.cancellation_id.as_deref() == cancellation_id =>
                {
                    match &in_flight.waiting {
                        Waiting::User(question) => {
                            question.cancel();
                            None
                        }
                        Waiting::Authenticator => Some(in_flight.id),
                    }
                }
                _ => {
                    tracing::debug!("WebAuthn cancel for no ceremony in progress");
                    return;
                }
            }
        };
        tracing::debug!("WebAuthn cancel for the ceremony in progress");
        if let Some(operation) = backend_operation {
            self.redirect.backend.cancel(operation);
        }
    }

    /// The user cancels ceremony `id` while the authenticator works on it. One that ended, or
    /// that is still at the Allow question, is left alone.
    #[cfg(any(target_os = "linux", test))]
    fn cancel_by_user(&self, id: OperationId) {
        let running = self.state().in_flight.as_ref().is_some_and(|in_flight| {
            in_flight.id == id && matches!(in_flight.waiting, Waiting::Authenticator)
        });
        if running {
            tracing::debug!("WebAuthn ceremony cancelled by the user");
            self.redirect.backend.cancel(id);
        }
    }

    /// Frees the slot of `ticket`'s ceremony if it still holds it; true when it did.
    fn finish(&self, ticket: Ticket) -> bool {
        let released = {
            let mut state = self.state();
            let held = state.epoch == ticket.epoch
                && ticket.operation.is_some()
                && state.in_flight.as_ref().map(|in_flight| in_flight.id) == ticket.operation;
            if held {
                state.in_flight = None;
            }
            held
        };
        if released {
            self.post(Posted::Event {
                epoch: ticket.epoch,
                event: RdpEvent::WebAuthnFinished,
            });
        }
        released
    }

    /// An answer from a [`Reply`]; dropped when its connection is gone.
    fn respond(&self, ticket: Ticket, response: Vec<u8>) {
        if !self.is_current(ticket.epoch) {
            return;
        }
        self.post(Posted::Response { ticket, response });
        self.finish(ticket);
    }
}

/// The answer to one request, from any thread. Dropping it unanswered frees the session's
/// ceremony slot without sending anything.
pub struct Reply {
    shared: Arc<Shared>,
    ticket: Ticket,
    answered: bool,
}

impl Reply {
    fn new(shared: Arc<Shared>, ticket: Ticket) -> Self {
        Self {
            shared,
            ticket,
            answered: false,
        }
    }

    /// The ceremony this reply answers ([`WebAuthnBackend::cancel`] names it); `None` on the raw
    /// path.
    pub fn operation(&self) -> Option<OperationId> {
        self.ticket.operation
    }

    /// Answers with `response`.
    pub fn send(self, response: &RdpewaResponse) {
        self.raw(response.to_bytes());
    }

    /// Answers with an HRESULT alone.
    pub fn hresult(self, hresult: Hresult) {
        self.raw(answer(hresult));
    }

    /// Answers a ceremony with the authenticator's result (`S_OK` and the WEB_AUTHN map).
    pub fn webauthn(self, payload: &WebAuthnResponsePayload) {
        match payload.encode() {
            Ok(map) => self.send(&RdpewaResponse::with_payload(Hresult::S_OK.code(), map)),
            Err(error) => {
                tracing::warn!(%error, "WebAuthn response could not be encoded");
                self.hresult(Hresult::E_FAIL);
            }
        }
    }

    /// Answers with the bytes the platform wrote (the HRESULT first).
    pub fn raw(mut self, response: Vec<u8>) {
        self.answered = true;
        self.shared.respond(self.ticket, response);
    }

    /// What cancels this ceremony on the user's behalf; `None` on the raw path.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn canceller(&self) -> Option<CeremonyCancel> {
        let id = self.ticket.operation?;
        let shared = self.shared.clone();
        Some(CeremonyCancel::new(move || shared.cancel_by_user(id)))
    }

    /// The session's prompter, for a backend that asks for a PIN or a touch during the ceremony.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn prompter(&self) -> Arc<dyn WebAuthnPrompter> {
        self.shared.redirect.prompter.clone()
    }

    /// Tells the session's owner `event` (dropped when the connection is gone).
    #[cfg(windows)]
    pub(crate) fn notify(&self, event: RdpEvent) {
        if self.shared.is_current(self.ticket.epoch) {
            self.shared.post(Posted::Event {
                epoch: self.ticket.epoch,
                event,
            });
        }
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        if !self.answered {
            self.shared.finish(self.ticket);
        }
    }
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reply")
            .field("operation", &self.ticket.operation)
            .finish_non_exhaustive()
    }
}

/// The session side of WebAuthn redirection: the ceremony state shared by every channel
/// instance, and the answers that complete outside the channel. One per session, across its
/// connections.
pub(crate) struct WebAuthnHub {
    shared: Arc<Shared>,
    inbox: mpsc::UnboundedReceiver<Posted>,
    consent: Option<Box<PendingConsent>>,
}

impl WebAuthnHub {
    pub(crate) fn new(redirect: WebAuthnRedirect) -> Self {
        let (outbox, inbox) = mpsc::unbounded_channel();
        Self {
            shared: Arc::new(Shared {
                redirect,
                state: Mutex::new(SessionState::default()),
                outbox,
            }),
            inbox,
            consent: None,
        }
    }

    /// The hub of a session whose channels include WebAuthn.
    pub(crate) fn for_channels(config: &super::ChannelConfig) -> Option<Self> {
        config.webauthn.clone().map(Self::new)
    }

    /// Registers the channel with a connection's DRDYNVC client (a new processor per channel the
    /// server opens).
    pub(crate) fn attach(&self, drdynvc: DrdynvcClient) -> DrdynvcClient {
        drdynvc.with_listener(WebAuthnListener {
            shared: self.shared.clone(),
        })
    }

    /// The next answer or event; never resolves while nothing is pending.
    pub(crate) async fn next(&mut self) -> WebAuthnOutput {
        loop {
            let inbox = &mut self.inbox;
            let consent = &mut self.consent;
            let step = tokio::select! {
                posted = inbox.recv() => Step::Posted(posted),
                allowed = decision(consent) => Step::Decided(allowed),
            };
            match step {
                // The hub holds a sender itself, so the inbox never closes.
                Step::Posted(None) => std::future::pending::<()>().await,
                Step::Posted(Some(Posted::Response { ticket, response })) => {
                    if self.shared.is_current(ticket.epoch) {
                        return WebAuthnOutput::Response {
                            channel_id: ticket.channel_id,
                            response,
                        };
                    }
                }
                Step::Posted(Some(Posted::Event { epoch, event })) => {
                    if self.shared.is_current(epoch) {
                        return WebAuthnOutput::Event(event);
                    }
                }
                Step::Posted(Some(Posted::Consent(pending))) => {
                    if self.shared.is_current(pending.ticket.epoch) {
                        self.consent = Some(pending);
                    }
                }
                Step::Decided(allowed) => {
                    if let Some(pending) = self.consent.take()
                        && let Some(output) = self.shared.decided(*pending, allowed)
                    {
                        return output;
                    }
                }
            }
        }
    }

    /// Cancels the ceremony in progress (the connection is gone or the session ends): an open
    /// question is dismissed, the backend is told to stop, later answers are dropped. The event
    /// for the owner when a ceremony was running.
    pub(crate) fn cancel_all(&mut self) -> Option<RdpEvent> {
        self.consent = None;
        self.shared.redirect.backend.cancel_raw();
        let in_flight = {
            let mut state = self.shared.state();
            state.epoch += 1;
            state.in_flight.take()
        }?;
        tracing::debug!("WebAuthn ceremony cancelled with its connection");
        match in_flight.waiting {
            Waiting::User(question) => question.cancel(),
            Waiting::Authenticator => self.shared.redirect.backend.cancel(in_flight.id),
        }
        Some(RdpEvent::WebAuthnFinished)
    }
}

impl Drop for WebAuthnHub {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

enum Step {
    Posted(Option<Posted>),
    Decided(bool),
}

async fn decision(consent: &mut Option<Box<PendingConsent>>) -> bool {
    match consent {
        Some(pending) => (&mut pending.decision).await,
        None => std::future::pending().await,
    }
}

/// Creates a [`WebAuthnChannel`] for every `WebAuthN_Channel` the server opens.
struct WebAuthnListener {
    shared: Arc<Shared>,
}

impl DvcChannelListener for WebAuthnListener {
    fn channel_name(&self) -> &str {
        CHANNEL_NAME
    }

    fn create(&mut self, _channel_id: DynamicChannelId) -> Option<Box<dyn DvcClientProcessor>> {
        Some(Box::new(WebAuthnChannel {
            shared: self.shared.clone(),
        }))
    }
}

/// One instance of the channel; the state is the session's ([`WebAuthnHub`]).
pub(crate) struct WebAuthnChannel {
    shared: Arc<Shared>,
}

impl_as_any!(WebAuthnChannel);

impl DvcProcessor for WebAuthnChannel {
    fn channel_name(&self) -> &str {
        CHANNEL_NAME
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        tracing::debug!(channel_id, "WebAuthn channel opened");
        Ok(Vec::new())
    }

    // Never fails: a DRDYNVC error would end the session.
    fn process(&mut self, channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        Ok(self
            .shared
            .handle(channel_id, payload)
            .map(|response| vec![Box::new(ResponsePdu(response)) as DvcMessage])
            .unwrap_or_default())
    }
}

impl DvcClientProcessor for WebAuthnChannel {}

/// The connection's DRDYNVC client with the WebAuthn channel when the session has a hub.
pub(crate) fn dynamic_channels(drdynvc: DrdynvcClient, hub: Option<&WebAuthnHub>) -> DrdynvcClient {
    match hub {
        Some(hub) => hub.attach(drdynvc),
        None => drdynvc,
    }
}

/// The frame carrying an answer that completed outside the channel; nothing when the server
/// closed the channel meanwhile (it no longer waits) or the answer cannot be encoded.
pub(crate) fn response_frame(
    stage: &mut ActiveStage,
    channel_id: u32,
    response: Vec<u8>,
) -> Option<Vec<u8>> {
    if stage
        .get_dvc_by_channel_id::<WebAuthnChannel>(channel_id)
        .is_none()
    {
        tracing::debug!(channel_id, "WebAuthn answer dropped: its channel is closed");
        return None;
    }
    let size = response.len();
    let messages = ironrdp_dvc::encode_dvc_messages(
        channel_id,
        vec![Box::new(ResponsePdu(response))],
        ChannelFlags::empty(),
    );
    match messages
        .map_err(|error| error.to_string())
        .and_then(|messages| {
            stage
                .encode_dvc_messages(messages)
                .map_err(|error| error.to_string())
        }) {
        Ok(frame) => {
            tracing::debug!(channel_id, size, "WebAuthn answer sent");
            Some(frame)
        }
        Err(error) => {
            tracing::warn!(channel_id, %error, "WebAuthn answer could not be encoded");
            None
        }
    }
}

/// A response as it goes on the wire: the HRESULT, then the payload.
struct ResponsePdu(Vec<u8>);

impl Encode for ResponsePdu {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.0.len());
        dst.write_slice(&self.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "RDPEWA_RESPONSE"
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

impl DvcEncode for ResponsePdu {}

/// An HRESULT-only answer.
fn answer(hresult: Hresult) -> Vec<u8> {
    RdpewaResponse::from_hresult(hresult.code()).to_bytes()
}

/// The HRESULT an answer starts with (for logs).
fn hresult_of(response: &[u8]) -> Hresult {
    Hresult(
        response
            .first_chunk::<4>()
            .map_or(0, |bytes| u32::from_le_bytes(*bytes)),
    )
}
