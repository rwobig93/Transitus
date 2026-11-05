//! The Windows backend: webauthn.dll's channel plugin first, the public WebAuthn API second.
//!
//! mstsc does not answer `WebAuthN_Channel` itself: it loads `webauthn.dll` from the system
//! directory as a DVC client plugin (`VirtualChannelGetInstance`) and hands it the channel. Only
//! that path serves hosts that send the clientDataHash without clientDataJSON (Windows 10,
//! Server 2019 and 2022, Windows 11 through 24H2); it covers Windows Hello and security keys and
//! shows the Windows Security dialog. The public API (`WebAuthNAuthenticatorMakeCredential` /
//! `GetAssertion`) hashes clientDataJSON itself, so it serves only hosts that send it.
//!
//! [`WindowsBackend`] uses the plugin when it loads ([`plugin_available`], probed once per
//! process) and the public API otherwise. Without the plugin a hash-only request answers
//! `E_NOTIMPL` and the session reports [`RdpEvent::WebAuthnUnsupported`] once.
//!
//! The channel core screens every request before it gets here (guard, site list, Allow
//! question). The plugin gets the approved requests as the server sent them
//! ([`GuardedOperation::original_request`]): hash-only hosts are served only from the untouched
//! request. The plugin runs in-process on a COM thread of `ironrdp-dvc-com-plugin`; its unsafe
//! code stays in that crate.

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use ironrdp_core::{Decode as _, ReadCursor};
use ironrdp_dvc::pdu::{DrdynvcClientPdu, DrdynvcDataPdu};
use ironrdp_dvc::{DvcChannelListener as _, DvcClientProcessor};
use ironrdp_dvc_com_plugin::{DvcComChannelListener, load_dvc_plugin_listeners, webauthn_dll_path};
use ironrdp_pdu::PduResult;
use ironrdp_rdpewa::pdu::{RdpewaRequest, RpcCommand, WebAuthnPara, WebAuthnResponsePayload};
use ironrdp_rdpewa::{
    RdpewaClientHandler as _, RdpewaHandlerError, RdpewaResponseSender, WebAuthnDispatch,
    WebAuthnOperationRequest, WebAuthnSubcommand,
};
use ironrdp_rdpewa_native::WindowsRdpewaBackend;
use ironrdp_svc::SvcMessage;

use super::{CHANNEL_NAME, GuardedOperation, Hresult, OperationId, Reply, WebAuthnBackend};
use crate::session::RdpEvent;

/// The path the plugin is loaded from: `webauthn.dll` in the directory `GetSystemDirectoryW`
/// names, never a relative or user-controlled path (a relative name would be searched for in
/// the application and working directories first).
pub fn plugin_path() -> Result<PathBuf, String> {
    webauthn_dll_path()
}

/// Whether webauthn.dll loads as a channel plugin and registers `WebAuthN_Channel`. Probed once
/// per process (the probe loads and shuts down one plugin instance); later calls return the
/// cached answer.
pub fn plugin_available() -> bool {
    static PROBE: OnceLock<bool> = OnceLock::new();
    *PROBE.get_or_init(|| match load_com_plugin(Arc::new(|_, _| {})) {
        Ok(_plugin) => {
            tracing::debug!("webauthn.dll serves the WebAuthn channel");
            true
        }
        Err(error) => {
            tracing::info!(%error, "webauthn.dll cannot serve the WebAuthn channel");
            false
        }
    })
}

/// The backend for one session: the plugin when [`plugin_available`], the public API for
/// everything the plugin does not cover, or for every request when it is unavailable. `None`
/// when neither works (no webauthn.dll API on this Windows), so the channel is not registered.
pub fn session_backend() -> Option<WindowsBackend> {
    let public = Arc::new(PublicApiBackend::new());
    let plugin = if plugin_available() {
        match PluginBackend::spawn(Box::new(load_com_plugin)) {
            Ok(plugin) => Some(plugin),
            Err(error) => {
                tracing::warn!(%error, "the WebAuthn plugin thread could not start");
                None
            }
        }
    } else {
        None
    };
    if plugin.is_none()
        && let Err(hresult) = public.api_version()
    {
        tracing::info!(%hresult, "no WebAuthn API on this Windows; redirection is off");
        return None;
    }
    Some(WindowsBackend::new(plugin, public))
}

/// Routes a session's requests to the plugin or the public API (see the module docs).
pub struct WindowsBackend {
    plugin: Option<PluginBackend>,
    public: Arc<dyn WebAuthnBackend>,
    warned: AtomicBool,
}

impl WindowsBackend {
    /// `plugin` serves ceremonies and the raw commands when present; `public` answers API_VERSION
    /// and IUVPAA (the same webauthn.dll), and ceremonies with clientDataJSON when `plugin` is
    /// `None`.
    pub(crate) fn new(plugin: Option<PluginBackend>, public: Arc<dyn WebAuthnBackend>) -> Self {
        Self {
            plugin,
            public,
            warned: AtomicBool::new(false),
        }
    }

    /// Whether webauthn.dll's plugin serves this session (hash-only hosts work).
    pub fn uses_plugin(&self) -> bool {
        self.plugin.is_some()
    }
}

impl WebAuthnBackend for WindowsBackend {
    fn api_version(&self) -> Result<u32, Hresult> {
        self.public.api_version()
    }

    fn is_uvpaa(&self) -> Result<bool, Hresult> {
        self.public.is_uvpaa()
    }

    fn begin(&self, operation: GuardedOperation, reply: Reply) -> Result<(), Hresult> {
        if let Some(plugin) = &self.plugin {
            plugin.forward(operation, reply);
            return Ok(());
        }
        if operation.client_data_json().is_some() {
            return self.public.begin(operation, reply);
        }
        tracing::info!(
            "WebAuthn request without clientDataJSON; only webauthn.dll's plugin serves it"
        );
        if !self.warned.swap(true, Ordering::Relaxed) {
            reply.notify(RdpEvent::WebAuthnUnsupported);
        }
        reply.hresult(Hresult::E_NOTIMPL);
        Ok(())
    }

    fn cancel(&self, operation: OperationId) {
        match &self.plugin {
            Some(plugin) => plugin.cancel(operation),
            None => self.public.cancel(operation),
        }
    }

    fn forward_raw(&self, request: &[u8], reply: Reply) -> Result<(), Hresult> {
        match &self.plugin {
            Some(plugin) => {
                plugin.forward_raw(request, reply);
                Ok(())
            }
            None => Err(Hresult::E_NOTIMPL),
        }
    }
}

// ---- the plugin ----

/// webauthn.dll's plugin as the plugin thread drives it: one instance per session, a channel
/// instance opened and closed per request (as Windows hosts do).
pub(crate) trait Plugin {
    /// Opens a channel instance; the plugin answers on it through the [`WriteSink`].
    fn open(&mut self, channel_id: u32);
    /// Hands the plugin one request on an open channel instance.
    fn deliver(&mut self, channel_id: u32, request: &[u8]);
    fn close(&mut self, channel_id: u32);
}

/// Where the plugin's writes go: the channel instance and the bytes (the HRESULT first).
pub(crate) type WriteSink = Arc<dyn Fn(u32, Vec<u8>) + Send + Sync>;

/// Loads the plugin on the plugin thread, at the first request.
pub(crate) type PluginLoader = Box<dyn FnOnce(WriteSink) -> Result<Box<dyn Plugin>, String> + Send>;

enum Command {
    Forward {
        request: Vec<u8>,
        reply: Reply,
        timeout: Duration,
        cancellation_id: Option<Vec<u8>>,
    },
    Cancel(OperationId),
    Written {
        channel_id: u32,
        response: Vec<u8>,
    },
    Shutdown,
}

/// How long the plugin may take before a request is answered `E_FAIL`. webauthn.dll answers a
/// ceremony's timeout and a cancel itself; these only bound a plugin that never writes, so a
/// session's backend (which a waiting answer keeps alive) is released in bounded time.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PluginLimits {
    /// Beyond the ceremony's own timeout.
    pub(crate) grace: Duration,
    /// GET_CREDENTIALS and GET_AUTHENTICATOR_LIST.
    pub(crate) raw: Duration,
    /// After a cancel: for the cancelled ceremony and the CANCEL_CUR_OP handed on.
    pub(crate) cancel: Duration,
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            grace: Duration::from_secs(30),
            raw: Duration::from_secs(30),
            cancel: Duration::from_secs(5),
        }
    }
}

/// The guard-approved requests of one session, handed to its own webauthn.dll plugin instance
/// on a thread of their own, so a plugin that blocks for a ceremony never blocks the session.
/// Dropping it closes the plugin's channels and shuts the plugin down on its COM thread.
pub(crate) struct PluginBackend {
    commands: mpsc::Sender<Command>,
    limits: PluginLimits,
}

impl PluginBackend {
    /// Starts the plugin thread; `loader` runs on it at the first request.
    pub(crate) fn spawn(loader: PluginLoader) -> std::io::Result<Self> {
        Self::spawn_with(loader, PluginLimits::default())
    }

    pub(crate) fn spawn_with(loader: PluginLoader, limits: PluginLimits) -> std::io::Result<Self> {
        let (sender, commands) = mpsc::channel();
        let written = sender.clone();
        let sink: WriteSink = Arc::new(move |channel_id, response| {
            // Nothing receives once the plugin thread ended; the write has nowhere to go.
            let _ = written.send(Command::Written {
                channel_id,
                response,
            });
        });
        thread::Builder::new()
            .name("webauthn-plugin".into())
            .spawn(move || {
                PluginThread {
                    loader: Some(loader),
                    plugin: None,
                    sink,
                    pending: HashMap::new(),
                    last_channel: 0,
                    cancel_after: limits.cancel,
                }
                .run(&commands);
            })?;
        Ok(Self {
            commands: sender,
            limits,
        })
    }

    fn send(&self, command: Command) {
        let sent = self.commands.send(command);
        if let Err(mpsc::SendError(Command::Forward { reply, .. })) = sent {
            tracing::warn!("the WebAuthn plugin thread is gone");
            reply.hresult(Hresult::E_FAIL);
        }
    }

    /// A ceremony, as the server sent it.
    pub(crate) fn forward(&self, operation: GuardedOperation, reply: Reply) {
        self.send(Command::Forward {
            request: operation.original_request().to_vec(),
            reply,
            timeout: operation.timeout() + self.limits.grace,
            cancellation_id: operation.cancellation_id().map(<[u8]>::to_vec),
        });
    }

    /// GET_CREDENTIALS or GET_AUTHENTICATOR_LIST, as the server sent it.
    pub(crate) fn forward_raw(&self, request: &[u8], reply: Reply) {
        self.send(Command::Forward {
            request: request.to_vec(),
            reply,
            timeout: self.limits.raw,
            cancellation_id: None,
        });
    }

    /// Hands the plugin a CANCEL_CUR_OP for the ceremony; the plugin answers the ceremony.
    pub(crate) fn cancel(&self, operation: OperationId) {
        self.send(Command::Cancel(operation));
    }
}

impl Drop for PluginBackend {
    fn drop(&mut self) {
        self.send(Command::Shutdown);
    }
}

/// A request the plugin has not answered yet.
struct Pending {
    /// `None` for a forwarded CANCEL_CUR_OP: the server has its acknowledgement already.
    reply: Option<Reply>,
    operation: Option<OperationId>,
    cancellation_id: Option<Vec<u8>>,
    deadline: Instant,
}

/// The plugin thread's state: the plugin (loaded at the first request) and its open channels.
struct PluginThread {
    loader: Option<PluginLoader>,
    plugin: Option<Box<dyn Plugin>>,
    sink: WriteSink,
    pending: HashMap<u32, Pending>,
    last_channel: u32,
    cancel_after: Duration,
}

impl PluginThread {
    fn run(mut self, commands: &mpsc::Receiver<Command>) {
        loop {
            let next = match self.pending.values().map(|pending| pending.deadline).min() {
                Some(deadline) => {
                    commands.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                }
                None => commands.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match next {
                Ok(Command::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(Command::Forward {
                    request,
                    reply,
                    timeout,
                    cancellation_id,
                }) => self.forward(&request, reply, timeout, cancellation_id),
                Ok(Command::Cancel(operation)) => self.cancel(operation),
                Ok(Command::Written {
                    channel_id,
                    response,
                }) => self.written(channel_id, response),
                Err(RecvTimeoutError::Timeout) => {}
            }
            self.expire();
        }
        // Unanswered replies free the session's slot as they drop; the plugin shuts down on its
        // COM thread once the last channel and listener are gone.
        let open: Vec<u32> = self
            .pending
            .drain()
            .map(|(channel_id, _)| channel_id)
            .collect();
        if let Some(plugin) = &mut self.plugin {
            for channel_id in open {
                plugin.close(channel_id);
            }
        }
    }

    /// Loads the plugin at the first request; later requests find it loaded (or failed).
    fn load(&mut self) {
        if let Some(loader) = self.loader.take() {
            match loader(self.sink.clone()) {
                Ok(plugin) => self.plugin = Some(plugin),
                Err(error) => tracing::warn!(%error, "webauthn.dll could not be loaded"),
            }
        }
    }

    fn next_channel(&mut self) -> u32 {
        loop {
            self.last_channel = self.last_channel.wrapping_add(1).max(1);
            if !self.pending.contains_key(&self.last_channel) {
                return self.last_channel;
            }
        }
    }

    /// Hands `request` to the plugin on a channel instance of its own.
    fn open(&mut self, request: &[u8], pending: Pending) {
        self.load();
        let channel_id = self.next_channel();
        let Some(plugin) = self.plugin.as_mut() else {
            if let Some(reply) = pending.reply {
                reply.hresult(Hresult::E_FAIL);
            }
            return;
        };
        plugin.open(channel_id);
        // Pending before delivery: a plugin may write before `deliver` returns.
        self.pending.insert(channel_id, pending);
        plugin.deliver(channel_id, request);
        tracing::debug!(
            channel_id,
            size = request.len(),
            "WebAuthn request handed to webauthn.dll"
        );
    }

    fn forward(
        &mut self,
        request: &[u8],
        reply: Reply,
        timeout: Duration,
        cancellation_id: Option<Vec<u8>>,
    ) {
        let pending = Pending {
            operation: reply.operation(),
            reply: Some(reply),
            cancellation_id,
            deadline: Instant::now() + timeout,
        };
        self.open(request, pending);
    }

    /// The server cancelled the ceremony or the connection is gone: the plugin gets a
    /// CANCEL_CUR_OP, and the ceremony's answer is not waited for longer than `cancel_after`
    /// (nobody waits for it any more; a plugin busy with the ceremony may only see the cancel
    /// once the user closed the Windows Security dialog).
    fn cancel(&mut self, operation: OperationId) {
        let deadline = Instant::now() + self.cancel_after;
        let Some(ceremony) = self
            .pending
            .values_mut()
            .find(|pending| pending.operation == Some(operation))
        else {
            tracing::debug!("WebAuthn cancel for no ceremony the plugin runs");
            return;
        };
        ceremony.deadline = ceremony.deadline.min(deadline);
        let Some(cancellation_id) = ceremony.cancellation_id.clone() else {
            return;
        };
        let request = match cancel_request(&cancellation_id) {
            Ok(request) => request,
            Err(error) => {
                tracing::warn!(%error, "WebAuthn cancel could not be encoded");
                return;
            }
        };
        let pending = Pending {
            reply: None,
            operation: None,
            cancellation_id: None,
            deadline,
        };
        self.open(&request, pending);
    }

    fn written(&mut self, channel_id: u32, response: Vec<u8>) {
        let Some(pending) = self.pending.remove(&channel_id) else {
            tracing::debug!(
                channel_id,
                "webauthn.dll wrote on a channel no request waits on"
            );
            return;
        };
        tracing::debug!(
            channel_id,
            size = response.len(),
            "webauthn.dll answered a WebAuthn request"
        );
        if let Some(plugin) = &mut self.plugin {
            plugin.close(channel_id);
        }
        if let Some(reply) = pending.reply {
            reply.raw(response);
        }
    }

    fn expire(&mut self) {
        let now = Instant::now();
        let expired: Vec<u32> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(channel_id, _)| *channel_id)
            .collect();
        for channel_id in expired {
            let Some(pending) = self.pending.remove(&channel_id) else {
                continue;
            };
            if let Some(plugin) = &mut self.plugin {
                plugin.close(channel_id);
            }
            if let Some(reply) = pending.reply {
                tracing::warn!(
                    channel_id,
                    "webauthn.dll did not answer a WebAuthn request in time"
                );
                reply.hresult(Hresult::E_FAIL);
            }
        }
    }
}

/// A CANCEL_CUR_OP naming `cancellation_id`, for the plugin.
fn cancel_request(cancellation_id: &[u8]) -> Result<Vec<u8>, String> {
    RdpewaRequest {
        command: RpcCommand::CancelCurOp,
        flags: 0,
        rp_id: None,
        timeout_ms: 0,
        transaction_id: Vec::new(),
        client_data_json: None,
        webauthn_para: Some(WebAuthnPara {
            cancellation_id: Some(cancellation_id.to_vec()),
            ..WebAuthnPara::default()
        }),
        request_body: Vec::new(),
        raw: std::collections::BTreeMap::new(),
    }
    .encode()
    .map_err(|error| error.to_string())
}

/// The plugin's write callback type in `ironrdp-dvc-com-plugin`.
type OnWrite = Box<dyn Fn(u32, Vec<SvcMessage>) -> PduResult<()> + Send + 'static>;

/// The real plugin: webauthn.dll from [`plugin_path`], with its `WebAuthN_Channel` listener.
struct ComPlugin {
    listener: DvcComChannelListener,
    channels: HashMap<u32, Box<dyn DvcClientProcessor>>,
}

fn load_com_plugin(sink: WriteSink) -> Result<Box<dyn Plugin>, String> {
    let path = plugin_path()?;
    let listeners = load_dvc_plugin_listeners(&path, move || -> OnWrite {
        let sink = sink.clone();
        Box::new(move |channel_id, messages| {
            match written_bytes(&messages) {
                Ok(response) => sink(channel_id, response),
                Err(error) => {
                    tracing::warn!(channel_id, %error, "webauthn.dll wrote an unreadable answer");
                }
            }
            Ok(())
        })
    })
    .map_err(|error| error.to_string())?;
    let listener = listeners
        .into_iter()
        .find(|listener| listener.channel_name() == CHANNEL_NAME)
        .ok_or_else(|| format!("webauthn.dll registered no {CHANNEL_NAME} listener"))?;
    Ok(Box::new(ComPlugin {
        listener,
        channels: HashMap::new(),
    }))
}

impl Plugin for ComPlugin {
    fn open(&mut self, channel_id: u32) {
        let Some(mut channel) = self.listener.create(channel_id) else {
            return;
        };
        // Blocks until the plugin's COM thread accepted or refused the channel.
        if let Err(error) = channel.start(channel_id) {
            tracing::warn!(channel_id, %error, "webauthn.dll did not open the channel");
            return;
        }
        self.channels.insert(channel_id, channel);
    }

    fn deliver(&mut self, channel_id: u32, request: &[u8]) {
        if let Some(channel) = self.channels.get_mut(&channel_id)
            && let Err(error) = channel.process(channel_id, request)
        {
            tracing::warn!(channel_id, %error, "webauthn.dll did not take the request");
        }
    }

    fn close(&mut self, channel_id: u32) {
        if let Some(mut channel) = self.channels.remove(&channel_id) {
            channel.close(channel_id);
        }
    }
}

impl Drop for ComPlugin {
    fn drop(&mut self) {
        for (channel_id, mut channel) in self.channels.drain() {
            channel.close(channel_id);
        }
    }
}

/// The bytes of one plugin write, from the DVC data PDUs `ironrdp-dvc-com-plugin` framed them in
/// (a long answer is split into a DATA_FIRST and DATA PDUs).
fn written_bytes(messages: &[SvcMessage]) -> Result<Vec<u8>, String> {
    let mut response = Vec::new();
    for message in messages {
        let bytes = message
            .encode_unframed_pdu()
            .map_err(|error| error.to_string())?;
        match DrdynvcClientPdu::decode(&mut ReadCursor::new(&bytes))
            .map_err(|error| error.to_string())?
        {
            DrdynvcClientPdu::Data(DrdynvcDataPdu::DataFirst(pdu)) => {
                response.extend_from_slice(pdu.data());
            }
            DrdynvcClientPdu::Data(DrdynvcDataPdu::Data(pdu)) => {
                response.extend_from_slice(pdu.data());
            }
            _ => return Err("not a DVC data PDU".to_owned()),
        }
    }
    Ok(response)
}

// ---- the public API ----

/// The public webauthn.dll API through `ironrdp-rdpewa-native`: requests with clientDataJSON
/// only (the API hashes it itself). The crate gets the guard's validated rp id and CTAP map, not
/// the server's.
pub(crate) struct PublicApiBackend {
    native: Mutex<WindowsRdpewaBackend>,
    /// The ceremony in progress and its cancellation id (one per session at a time).
    current: Mutex<Option<(OperationId, Vec<u8>)>>,
}

impl PublicApiBackend {
    pub(crate) fn new() -> Self {
        Self {
            // Parent window 0: the crate parents the Windows Security dialog to the foreground
            // window, the Transitus window that owns the focused tab. The request's `wnd` is a
            // window of the server's session, meaningless on this client, and is ignored.
            native: Mutex::new(WindowsRdpewaBackend::new(0)),
            current: Mutex::new(None),
        }
    }

    fn native(&self) -> std::sync::MutexGuard<'_, WindowsRdpewaBackend> {
        self.native.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn hresult(error: &RdpewaHandlerError) -> Hresult {
    Hresult(error.hresult)
}

/// Takes the reply out of a slot shared with the crate's response sender.
fn take(slot: &Mutex<Option<Reply>>) -> Option<Reply> {
    slot.lock().unwrap_or_else(PoisonError::into_inner).take()
}

impl WebAuthnBackend for PublicApiBackend {
    fn api_version(&self) -> Result<u32, Hresult> {
        self.native().api_version().map_err(|error| hresult(&error))
    }

    fn is_uvpaa(&self) -> Result<bool, Hresult> {
        self.native().is_uvpaa().map_err(|error| hresult(&error))
    }

    fn begin(&self, operation: GuardedOperation, reply: Reply) -> Result<(), Hresult> {
        let Some(client_data_json) = operation.client_data_json() else {
            return Err(Hresult::E_NOTIMPL);
        };
        let subcommand = WebAuthnSubcommand::from_u8(operation.kind().subcommand())
            .ok_or(Hresult::E_INVALIDARG)?;
        // The guard decoded this request already; only the parameters it does not keep
        // (attachment, attestation, resident key) are read again.
        let para = RdpewaRequest::decode(operation.original_request())
            .ok()
            .and_then(|request| request.webauthn_para)
            .unwrap_or_default();
        let request = WebAuthnOperationRequest {
            subcommand,
            rp_id: Some(operation.rp_id().to_owned()),
            timeout_ms: u32::try_from(operation.timeout().as_millis()).unwrap_or(u32::MAX),
            transaction_id: operation.transaction_id().to_vec(),
            client_data_json: client_data_json.to_vec(),
            para,
            ctap_cbor: operation.ctap_map().to_vec(),
            raw_request: operation.original_request().to_vec(),
        };
        if let (Some(id), Some(cancellation_id)) = (reply.operation(), operation.cancellation_id())
        {
            *self.current.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((id, cancellation_id.to_vec()));
        }
        let slot = Arc::new(Mutex::new(Some(reply)));
        let answer = slot.clone();
        let sender = RdpewaResponseSender::new(move |response| {
            if let Some(reply) = take(&answer) {
                reply.raw(response);
            }
        });
        match self.native().begin_webauthn(request, sender) {
            Ok(WebAuthnDispatch::Async) => {}
            Ok(WebAuthnDispatch::Sync(result)) => {
                if let Some(reply) = take(&slot) {
                    reply.webauthn(&WebAuthnResponsePayload {
                        device_info: result.device_info,
                        status: result.status,
                        response: result.response,
                    });
                }
            }
            Err(error) => {
                if let Some(reply) = take(&slot) {
                    reply.hresult(hresult(&error));
                }
            }
        }
        Ok(())
    }

    fn cancel(&self, operation: OperationId) {
        let current = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match current {
            Some((id, cancellation_id)) if id == operation => {
                if let Err(error) = self.native().cancel_current_operation(&cancellation_id) {
                    tracing::debug!(%error, "the WebAuthn API did not cancel the ceremony");
                }
            }
            other => {
                *self.current.lock().unwrap_or_else(PoisonError::into_inner) = other;
            }
        }
    }
}
