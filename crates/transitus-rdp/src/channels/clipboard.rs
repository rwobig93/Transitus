//! Clipboard text over CLIPRDR (MS-RDPECLIP), on `ironrdp-cliprdr`'s client state machine.
//!
//! Only Unicode text (`CF_UNICODETEXT`) is exchanged, and only in the directions the session
//! allows ([`ClipboardSharing`], off by default):
//!
//! - **From the server:** the server announces a copy, [`ClipboardChannel`] reports it as
//!   [`RdpEvent::ClipboardOffered`](crate::RdpEvent::ClipboardOffered), and the owner asks for
//!   the text ([`RdpSession::request_clipboard`](crate::RdpSession::request_clipboard)) through
//!   `transitus_display::ClipboardBridge`, which bounds the wait. One request is in flight at a
//!   time and pastes meanwhile share its answer. A server that never answers leaves only a
//!   dropped reply behind: the next request supersedes it, and a late answer to the old
//!   request serves the new one only if no copy came in between.
//! - **To the server:** the owner offers local text
//!   ([`RdpSession::send_clipboard`](crate::RdpSession::send_clipboard)); it is announced as a
//!   copy and handed over when the server asks for it (delayed rendering).
//!
//! A direction that is off is refused here, whatever the owner asks: nothing is announced, the
//! server's requests get an error response and its copies are not reported. File copy
//! (`FileGroupDescriptorW`, streams, locks) is never negotiated, so `ironrdp-cliprdr` answers
//! file requests with an error itself. Clipboard text is never logged.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use ironrdp_cliprdr::backend::CliprdrBackend;
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest,
    FileContentsResponse, FormatDataRequest, FormatDataResponse, LockDataId,
    OwnedFormatDataResponse,
};
use ironrdp_cliprdr::{Cliprdr, CliprdrClient};
use ironrdp_core::impl_as_any;
use ironrdp_svc::SvcMessage;
use tokio::sync::oneshot;
use transitus_core::model::ClipboardSharing;

use crate::session::RdpEvent;

/// The one format exchanged.
const TEXT: ClipboardFormatId = ClipboardFormatId::CF_UNICODETEXT;

/// Why a clipboard transfer did not happen. The texts carry no clipboard content.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ClipboardFailure {
    #[error("this clipboard direction is off for the session")]
    NotAllowed,
    #[error("the clipboard channel is not ready")]
    NotReady,
    #[error("the server has no text on its clipboard")]
    NothingOffered,
    #[error("the server refused the clipboard transfer")]
    Refused,
    /// The session ended, reconnected or a newer transfer superseded this one.
    #[error("the clipboard transfer was abandoned")]
    Abandoned,
}

/// A clipboard request from the session's owner; the result goes back through the sender.
#[derive(Debug)]
pub(crate) enum ClipboardCommand {
    Paste(oneshot::Sender<Result<String, ClipboardFailure>>),
    Offer(String, oneshot::Sender<Result<(), ClipboardFailure>>),
}

/// What `ironrdp-cliprdr` reported through the backend, for [`ClipboardChannel::pump`]. The
/// backend runs inside the channel processor, so it can only leave notes.
#[derive(Debug)]
enum Signal {
    /// Channel initialisation: announce the (empty) local clipboard.
    FormatListRequested,
    Ready,
    RemoteCopy {
        text: bool,
    },
    DataRequested(ClipboardFormatId),
    /// Text the server delivered; `None` when it failed.
    Data(Option<String>),
    ListAnswered(bool),
}

#[derive(Clone, Debug, Default)]
struct Signals(Arc<Mutex<VecDeque<Signal>>>);

impl Signals {
    fn push(&self, signal: Signal) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(signal);
    }

    fn take(&self) -> VecDeque<Signal> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// The `CliprdrBackend` handed to `ironrdp-cliprdr`: records what happened for the channel.
#[derive(Debug)]
struct Backend {
    signals: Signals,
}

impl_as_any!(Backend);

impl CliprdrBackend for Backend {
    fn temporary_directory(&self) -> &str {
        // Only used for file copy, which is never negotiated; sending none keeps the local
        // temporary path (and user name in it) from the server.
        ""
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        // No file streams, no locking: text only.
        ClipboardGeneralCapabilityFlags::empty()
    }

    fn on_ready(&mut self) {
        self.signals.push(Signal::Ready);
    }

    fn on_request_format_list(&mut self) {
        self.signals.push(Signal::FormatListRequested);
    }

    fn on_format_list_response(&mut self, ok: bool) {
        self.signals.push(Signal::ListAnswered(ok));
    }

    fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let text = available_formats.iter().any(|format| format.id() == TEXT);
        self.signals.push(Signal::RemoteCopy { text });
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        self.signals.push(Signal::DataRequested(request.format));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        let text = (!response.is_error())
            .then(|| response.to_unicode_string().ok())
            .flatten()
            .map(|text| text.trim_end_matches('\0').to_owned());
        self.signals.push(Signal::Data(text));
    }

    fn on_file_contents_request(&mut self, _: FileContentsRequest) {}

    fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}

    fn on_lock(&mut self, _: LockDataId) {}

    fn on_unlock(&mut self, _: LockDataId) {}
}

impl ClipboardCommand {
    /// Answers the request with `failure` without doing anything.
    pub(crate) fn refuse(self, failure: ClipboardFailure) {
        match self {
            Self::Paste(reply) => {
                let _ = reply.send(Err(failure));
            }
            Self::Offer(_, reply) => {
                let _ = reply.send(Err(failure));
            }
        }
    }
}

type PasteReply = oneshot::Sender<Result<String, ClipboardFailure>>;
type OfferReply = oneshot::Sender<Result<(), ClipboardFailure>>;

/// The one data request in flight. Requests are never sent concurrently: xrdp 0.9 answers
/// only one of several outstanding requests, which would leave the others waiting forever.
#[derive(Debug)]
struct Fetch {
    /// Owners waiting for the answer; a paste while the request is out joins it.
    replies: Vec<PasteReply>,
    /// The [`ClipboardChannel::generation`] the request asked about; once the server announces
    /// newer text the answer is out of date.
    generation: u32,
    /// Times the request was repeated because the answer was out of date.
    retries: u8,
}

impl Fetch {
    /// Repeats allowed per paste; after that the latest answer is delivered as it is.
    const MAX_RETRIES: u8 = 2;

    fn waited_for(&self) -> bool {
        self.replies.iter().any(|reply| !reply.is_closed())
    }
}

/// One session's clipboard: the direction policy and the transfers in flight. See the module
/// docs.
#[derive(Debug)]
pub(crate) struct ClipboardChannel {
    sharing: ClipboardSharing,
    signals: Signals,
    ready: bool,
    /// The server's clipboard holds text.
    remote_text: bool,
    /// Local text announced to the server, handed over when it asks.
    local: Option<String>,
    fetch: Option<Fetch>,
    /// Counts the server's copies that offer text.
    generation: u32,
    /// The generations of requests replaced while unanswered, oldest first. Answers carry no
    /// request id and come in send order, so these take the next answers before the fetch.
    abandoned: VecDeque<u32>,
    offer: Option<OfferReply>,
}

impl ClipboardChannel {
    /// Replaced requests remembered; a server that never answers cannot grow the list.
    const MAX_ABANDONED: usize = 4;

    /// The channel for `sharing`; `None` when both directions are off (then the channel is not
    /// offered to the server at all).
    pub(crate) fn new(sharing: ClipboardSharing) -> Option<Self> {
        (sharing != ClipboardSharing::Off).then(|| Self {
            sharing,
            signals: Signals::default(),
            ready: false,
            remote_text: false,
            local: None,
            fetch: None,
            generation: 0,
            abandoned: VecDeque::new(),
            offer: None,
        })
    }

    /// A fresh CLIPRDR processor for a new connection. Transfers of the previous connection
    /// end as [`ClipboardFailure::Abandoned`].
    pub(crate) fn processor(&mut self) -> CliprdrClient {
        self.signals = Signals::default();
        self.ready = false;
        self.remote_text = false;
        self.local = None;
        self.fetch = None;
        self.abandoned.clear();
        self.offer = None;
        Cliprdr::new(Box::new(Backend {
            signals: self.signals.clone(),
        }))
    }

    /// Acts on what the processor reported since the last call: the messages to send and the
    /// events for the owner.
    pub(crate) fn pump(&mut self, cliprdr: &mut CliprdrClient) -> (Vec<SvcMessage>, Vec<RdpEvent>) {
        let mut messages = Vec::new();
        let mut events = Vec::new();
        for signal in self.signals.take() {
            match signal {
                Signal::FormatListRequested => {
                    // Nothing is announced until the owner offers text.
                    extend(&mut messages, cliprdr.initiate_copy(&[]));
                }
                Signal::Ready => self.ready = true,
                Signal::RemoteCopy { text } => {
                    // The server owns the shared clipboard now; what was offered is stale.
                    self.local = None;
                    self.remote_text = text;
                    tracing::debug!(text, "RDP clipboard format list received");
                    if text {
                        self.generation = self.generation.wrapping_add(1);
                    }
                    if text && self.sharing.from_remote() {
                        events.push(RdpEvent::ClipboardOffered);
                    }
                }
                Signal::DataRequested(format) => {
                    let response = match (&self.local, format == TEXT) {
                        (Some(text), true) if self.sharing.to_remote() => {
                            OwnedFormatDataResponse::new_unicode_string(text)
                        }
                        _ => OwnedFormatDataResponse::new_error(),
                    };
                    extend(&mut messages, cliprdr.submit_format_data(response));
                }
                Signal::Data(text) => {
                    tracing::debug!(
                        ok = text.is_some(),
                        bytes = text.as_deref().map_or(0, str::len),
                        "RDP clipboard data response received"
                    );
                    if !self.answers_fetch() {
                        tracing::debug!(
                            "the late answer to a replaced RDP clipboard request was dropped"
                        );
                        continue;
                    }
                    match self.fetch.take() {
                        // One copy can arrive as two lists: ask again for the newest text.
                        Some(fetch)
                            if fetch.generation != self.generation
                                && fetch.retries < Fetch::MAX_RETRIES
                                && fetch.waited_for()
                                && self.can_paste().is_ok() =>
                        {
                            tracing::debug!("an out-of-date RDP clipboard response was dropped");
                            self.request(fetch.replies, fetch.retries + 1, &mut messages, cliprdr);
                        }
                        Some(fetch) => {
                            let result = text.ok_or(ClipboardFailure::Refused);
                            for reply in fetch.replies {
                                let _ = reply.send(result.clone());
                            }
                        }
                        None => {
                            tracing::debug!("an unrequested RDP clipboard response was dropped");
                        }
                    }
                }
                Signal::ListAnswered(ok) => {
                    if let Some(reply) = self.offer.take() {
                        let _ = reply.send(if ok {
                            Ok(())
                        } else {
                            Err(ClipboardFailure::Refused)
                        });
                    }
                }
            }
        }
        (messages, events)
    }

    /// Carries out an owner's request; returns the messages to send.
    pub(crate) fn command(
        &mut self,
        command: ClipboardCommand,
        cliprdr: &mut CliprdrClient,
    ) -> Vec<SvcMessage> {
        let mut messages = Vec::new();
        match command {
            ClipboardCommand::Paste(reply) => {
                if let Err(failure) = self.can_paste() {
                    let _ = reply.send(Err(failure));
                } else {
                    match &mut self.fetch {
                        Some(fetch) if fetch.waited_for() => fetch.replies.push(reply),
                        // A request nobody waits for any more (timed out) is replaced; a late
                        // answer to it is matched in `answers_fetch`.
                        _ => {
                            if let Some(replaced) = self.fetch.take() {
                                self.abandon(replaced.generation);
                            }
                            self.request(vec![reply], 0, &mut messages, cliprdr);
                        }
                    }
                }
            }
            ClipboardCommand::Offer(text, reply) => {
                if let Err(failure) = self.can_offer() {
                    let _ = reply.send(Err(failure));
                } else {
                    self.local = Some(text);
                    self.offer = Some(reply);
                    extend(
                        &mut messages,
                        cliprdr.initiate_copy(&[ClipboardFormat::new(TEXT)]),
                    );
                }
            }
        }
        messages
    }

    /// Sends a data request for the server's text, answered to `replies`.
    fn request(
        &mut self,
        replies: Vec<PasteReply>,
        retries: u8,
        messages: &mut Vec<SvcMessage>,
        cliprdr: &mut CliprdrClient,
    ) {
        self.fetch = Some(Fetch {
            replies,
            generation: self.generation,
            retries,
        });
        extend(messages, cliprdr.initiate_paste(TEXT));
    }

    /// Remembers a request replaced before its answer came.
    fn abandon(&mut self, generation: u32) {
        if self.abandoned.len() == Self::MAX_ABANDONED {
            self.abandoned.pop_front();
        }
        self.abandoned.push_back(generation);
    }

    /// Whether the answer that came in serves the current fetch. A replaced request takes it
    /// first, and its answer still carries the text the fetch asks for when no copy came in
    /// between. The fetch's own request is then given up: xrdp answers only one of several.
    fn answers_fetch(&mut self) -> bool {
        self.abandoned.pop_front().is_none_or(|generation| {
            self.fetch
                .as_ref()
                .is_some_and(|fetch| fetch.generation == generation)
        })
    }

    fn can_paste(&self) -> Result<(), ClipboardFailure> {
        if !self.sharing.from_remote() {
            Err(ClipboardFailure::NotAllowed)
        } else if !self.ready {
            Err(ClipboardFailure::NotReady)
        } else if !self.remote_text {
            Err(ClipboardFailure::NothingOffered)
        } else {
            Ok(())
        }
    }

    fn can_offer(&self) -> Result<(), ClipboardFailure> {
        if !self.sharing.to_remote() {
            Err(ClipboardFailure::NotAllowed)
        } else if !self.ready {
            Err(ClipboardFailure::NotReady)
        } else {
            Ok(())
        }
    }
}

/// Appends the messages of a CLIPRDR call; a failed call (not ready, an encoding error) sends
/// nothing and is logged without content.
fn extend<T>(
    messages: &mut Vec<SvcMessage>,
    result: ironrdp_pdu::PduResult<ironrdp_svc::SvcProcessorMessages<T>>,
) where
    T: ironrdp_svc::SvcProcessor,
{
    match result {
        Ok(new) => messages.extend(Vec::<SvcMessage>::from(new)),
        Err(err) => tracing::debug!(error = %err, "RDP clipboard message not sent"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ironrdp_cliprdr::pdu::{
        Capabilities, ClipboardPdu, ClipboardProtocolVersion, FormatList, FormatListResponse,
    };
    use ironrdp_core::{decode, encode_vec};
    use ironrdp_svc::SvcProcessor as _;
    use transitus_display::{ClipboardBridge, ClipboardContent, ClipboardError};

    use super::*;

    /// What the client sent, decoded.
    #[derive(Debug, PartialEq)]
    enum Sent {
        FormatList(Vec<u32>),
        DataRequest(u32),
        /// Text, or `None` for an error response.
        Data(Option<String>),
        Other(&'static str),
    }

    fn decode_all(messages: Vec<SvcMessage>) -> Vec<Sent> {
        messages
            .iter()
            .map(|message| {
                let bytes = message.encode_unframed_pdu().expect("encode");
                match decode::<ClipboardPdu<'_>>(&bytes).expect("decode") {
                    ClipboardPdu::FormatList(list) => Sent::FormatList(
                        list.get_formats(true)
                            .expect("formats")
                            .iter()
                            .map(|format| format.id().value())
                            .collect(),
                    ),
                    ClipboardPdu::FormatDataRequest(request) => {
                        Sent::DataRequest(request.format.value())
                    }
                    ClipboardPdu::FormatDataResponse(response) => {
                        Sent::Data((!response.is_error()).then(|| {
                            let text = response.to_unicode_string().expect("text");
                            text.trim_end_matches('\0').to_owned()
                        }))
                    }
                    other => Sent::Other(other.message_name()),
                }
            })
            .collect()
    }

    /// A CLIPRDR client driven by server PDUs built here, as the session drives it.
    struct Harness {
        channel: ClipboardChannel,
        cliprdr: CliprdrClient,
    }

    impl Harness {
        fn new(sharing: ClipboardSharing) -> Self {
            let mut channel = ClipboardChannel::new(sharing).expect("a direction is on");
            let cliprdr = channel.processor();
            Self { channel, cliprdr }
        }

        /// The server sends `pdu`; returns what the client sends back and reports.
        fn server(&mut self, pdu: ClipboardPdu<'_>) -> (Vec<Sent>, Vec<RdpEvent>) {
            let payload = encode_vec(&pdu).expect("encode");
            let mut sent = self.cliprdr.process(&payload).expect("process");
            let (more, events) = self.channel.pump(&mut self.cliprdr);
            sent.extend(more);
            (decode_all(sent), events)
        }

        fn command(&mut self, command: ClipboardCommand) -> Vec<Sent> {
            decode_all(self.channel.command(command, &mut self.cliprdr))
        }

        /// Capabilities, Monitor Ready and the acknowledgement of the initial format list.
        fn ready(mut self) -> Self {
            let caps = Capabilities::new(
                ClipboardProtocolVersion::V2,
                ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES,
            );
            self.server(ClipboardPdu::Capabilities(caps));
            let (sent, _) = self.server(ClipboardPdu::MonitorReady);
            let lists: Vec<_> = sent
                .into_iter()
                .filter(|sent| matches!(sent, Sent::FormatList(_)))
                .collect();
            assert_eq!(
                lists,
                [Sent::FormatList(Vec::new())],
                "an empty initial list"
            );
            self.server(ClipboardPdu::FormatListResponse(FormatListResponse::Ok));
            self
        }

        fn remote_copy(&mut self, ids: &[u32]) -> Vec<RdpEvent> {
            let formats: Vec<_> = ids
                .iter()
                .map(|id| ClipboardFormat::new(ClipboardFormatId::new(*id)))
                .collect();
            let list = FormatList::new_unicode(&formats, true).expect("list");
            self.server(ClipboardPdu::FormatList(list)).1
        }

        fn server_asks_for(&mut self, format: ClipboardFormatId) -> Vec<Sent> {
            self.server(ClipboardPdu::FormatDataRequest(FormatDataRequest {
                format,
            }))
            .0
        }

        fn server_delivers(&mut self, response: OwnedFormatDataResponse) -> Vec<Sent> {
            self.server(ClipboardPdu::FormatDataResponse(response)).0
        }
    }

    fn offered(events: &[RdpEvent]) -> bool {
        events
            .iter()
            .any(|event| matches!(event, RdpEvent::ClipboardOffered))
    }

    fn paste(
        h: &mut Harness,
    ) -> (
        Vec<Sent>,
        oneshot::Receiver<Result<String, ClipboardFailure>>,
    ) {
        let (tx, rx) = oneshot::channel();
        (h.command(ClipboardCommand::Paste(tx)), rx)
    }

    fn offer(
        h: &mut Harness,
        text: &str,
    ) -> (Vec<Sent>, oneshot::Receiver<Result<(), ClipboardFailure>>) {
        let (tx, rx) = oneshot::channel();
        (h.command(ClipboardCommand::Offer(text.to_owned(), tx)), rx)
    }

    #[test]
    fn both_directions_off_means_no_channel() {
        assert!(ClipboardChannel::new(ClipboardSharing::Off).is_none());
    }

    #[tokio::test]
    async fn server_text_comes_home_when_that_direction_is_on() {
        let mut h = Harness::new(ClipboardSharing::FromRemote).ready();
        assert!(offered(&h.remote_copy(&[13, 1])));

        let (sent, rx) = paste(&mut h);
        assert_eq!(sent, [Sent::DataRequest(13)]);
        h.server_delivers(OwnedFormatDataResponse::new_unicode_string(
            "Grüße from the server",
        ));
        assert_eq!(
            rx.await.expect("reply"),
            Ok("Grüße from the server".to_owned())
        );
    }

    #[tokio::test]
    async fn local_text_goes_out_only_when_the_server_asks_for_it() {
        let mut h = Harness::new(ClipboardSharing::ToRemote).ready();
        let (sent, rx) = offer(&mut h, "local text");
        assert_eq!(sent, [Sent::FormatList(vec![13])]);
        h.server(ClipboardPdu::FormatListResponse(FormatListResponse::Ok));
        assert_eq!(rx.await.expect("reply"), Ok(()));

        assert_eq!(
            h.server_asks_for(TEXT),
            [Sent::Data(Some("local text".into()))]
        );
        // Another format, or the text after the server copied something itself: an error.
        assert_eq!(
            h.server_asks_for(ClipboardFormatId::CF_TEXT),
            [Sent::Data(None)]
        );
        h.remote_copy(&[13]);
        assert_eq!(h.server_asks_for(TEXT), [Sent::Data(None)]);
    }

    /// Each offer replaces the text the server gets: after a second answered offer it pastes
    /// the second text, never the first.
    #[tokio::test]
    async fn the_latest_answered_offer_is_what_the_server_pastes() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        for text in ["first", "second"] {
            let (sent, rx) = offer(&mut h, text);
            assert_eq!(sent, [Sent::FormatList(vec![13])]);
            h.server(ClipboardPdu::FormatListResponse(FormatListResponse::Ok));
            assert_eq!(rx.await.expect("reply"), Ok(()));
        }
        assert_eq!(h.server_asks_for(TEXT), [Sent::Data(Some("second".into()))]);
    }

    #[tokio::test]
    async fn a_direction_that_is_off_is_refused_whatever_the_owner_or_server_asks() {
        let mut h = Harness::new(ClipboardSharing::ToRemote).ready();
        assert!(
            !offered(&h.remote_copy(&[13])),
            "remote copies are not reported"
        );
        let (sent, rx) = paste(&mut h);
        assert!(sent.is_empty());
        assert_eq!(rx.await.expect("reply"), Err(ClipboardFailure::NotAllowed));

        let mut h = Harness::new(ClipboardSharing::FromRemote).ready();
        let (sent, rx) = offer(&mut h, "x");
        assert!(sent.is_empty());
        assert_eq!(rx.await.expect("reply"), Err(ClipboardFailure::NotAllowed));
        assert_eq!(h.server_asks_for(TEXT), [Sent::Data(None)]);
    }

    #[tokio::test]
    async fn requests_before_the_channel_is_ready_or_without_remote_text_fail_at_once() {
        let mut h = Harness::new(ClipboardSharing::Both);
        let (sent, rx) = paste(&mut h);
        assert!(sent.is_empty());
        assert_eq!(rx.await.expect("reply"), Err(ClipboardFailure::NotReady));
        let (_, rx) = offer(&mut h, "x");
        assert_eq!(rx.await.expect("reply"), Err(ClipboardFailure::NotReady));

        let mut h = h.ready();
        let (_, rx) = paste(&mut h);
        assert_eq!(
            rx.await.expect("reply"),
            Err(ClipboardFailure::NothingOffered)
        );
        h.remote_copy(&[8]);
        let (_, rx) = paste(&mut h);
        assert_eq!(
            rx.await.expect("reply"),
            Err(ClipboardFailure::NothingOffered),
            "a bitmap-only copy offers no text"
        );
    }

    /// Regression for stuck transfers (xrdp #2596/#469, Remmina #1886): a server that never
    /// answers makes the bridge give up within its timeout, and the channel stays usable.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_transfer_times_out_and_the_next_one_still_works() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        let timeout = Duration::from_secs(5);
        let mut bridge = ClipboardBridge::new(timeout, 1024);
        let through = |rx: oneshot::Receiver<Result<String, ClipboardFailure>>| async move {
            rx.await
                .unwrap_or(Err(ClipboardFailure::Abandoned))
                .map(ClipboardContent::Text)
        };

        let (_, rx) = paste(&mut h);
        let started = tokio::time::Instant::now();
        assert_eq!(
            bridge.receive(through(rx)).await,
            Err(ClipboardError::TimedOut(timeout))
        );
        assert!(started.elapsed() < timeout + Duration::from_secs(1));

        let (sent, rx) = paste(&mut h);
        assert_eq!(sent, [Sent::DataRequest(13)], "the channel still sends");
        h.server_delivers(OwnedFormatDataResponse::new_unicode_string("next"));
        assert_eq!(
            bridge.receive(through(rx)).await,
            Ok(ClipboardContent::Text("next".into()))
        );
    }

    #[tokio::test]
    async fn a_reconnect_abandons_the_transfers_of_the_old_connection() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        let (_, rx) = paste(&mut h);
        let _fresh = h.channel.processor();
        assert!(rx.await.is_err(), "the reply was dropped");
        assert!(!h.channel.ready && h.channel.local.is_none());
    }

    /// Two lists for one copy: the paste for the second joins the request out for the first,
    /// whose failed answer is out of date, so the text is asked for once more.
    #[test]
    fn the_newest_request_gets_the_newest_response_when_an_older_one_failed() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        let (sent, mut old) = paste(&mut h);
        assert_eq!(sent, [Sent::DataRequest(13)]);
        h.remote_copy(&[13]);
        let (sent, mut new) = paste(&mut h);
        assert!(sent.is_empty(), "one request at a time");
        assert_eq!(
            h.server_delivers(OwnedFormatDataResponse::new_error()),
            [Sent::DataRequest(13)]
        );
        assert!(new.try_recv().is_err(), "still waiting for the newest text");
        h.server_delivers(OwnedFormatDataResponse::new_unicode_string("hello"));
        assert_eq!(old.try_recv().expect("reply"), Ok("hello".to_owned()));
        assert_eq!(new.try_recv().expect("reply"), Ok("hello".to_owned()));
    }

    #[test]
    fn a_stale_response_does_not_resolve_the_newest_request() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        let (_, _old) = paste(&mut h);
        h.remote_copy(&[13]);
        let (_, mut new) = paste(&mut h);
        assert_eq!(
            h.server_delivers(OwnedFormatDataResponse::new_unicode_string("old")),
            [Sent::DataRequest(13)]
        );
        assert!(new.try_recv().is_err(), "the old text is not handed over");
        h.server_delivers(OwnedFormatDataResponse::new_unicode_string("new"));
        assert_eq!(new.try_recv().expect("reply"), Ok("new".to_owned()));
    }

    /// xrdp answers only one of two outstanding requests; back-to-back pastes share one.
    #[test]
    fn back_to_back_pastes_share_one_request() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        let (sent, mut first) = paste(&mut h);
        assert_eq!(sent, [Sent::DataRequest(13)]);
        let (sent, mut second) = paste(&mut h);
        assert!(sent.is_empty(), "one request at a time");
        assert!(
            h.server_delivers(OwnedFormatDataResponse::new_unicode_string("text"))
                .is_empty(),
            "an answer that is not out of date is not asked for again"
        );
        assert_eq!(first.try_recv().expect("reply"), Ok("text".to_owned()));
        assert_eq!(second.try_recv().expect("reply"), Ok("text".to_owned()));
    }

    /// An out-of-date answer nobody waits for any more is not asked for again.
    #[test]
    fn a_stale_response_nobody_waits_for_is_dropped() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        drop(paste(&mut h));
        h.remote_copy(&[13]);
        assert!(
            h.server_delivers(OwnedFormatDataResponse::new_unicode_string("old"))
                .is_empty()
        );
        assert!(h.channel.fetch.is_none());
    }

    /// Both requests asked about one copy, so the late answer is the text the paste wants;
    /// the answer to its own request, if it comes, is not handed to anyone.
    #[test]
    fn a_late_answer_about_the_same_copy_resolves_the_paste_that_replaced_its_request() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        drop(paste(&mut h));
        let (sent, mut second) = paste(&mut h);
        assert_eq!(sent, [Sent::DataRequest(13)]);
        h.server_delivers(OwnedFormatDataResponse::new_unicode_string("late"));
        assert_eq!(second.try_recv().expect("reply"), Ok("late".to_owned()));
        assert!(
            h.server_delivers(OwnedFormatDataResponse::new_unicode_string("own"))
                .is_empty()
        );
        assert!(h.channel.fetch.is_none() && h.channel.abandoned.is_empty());
    }

    #[test]
    fn a_late_answer_from_before_a_copy_is_dropped() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        drop(paste(&mut h));
        h.remote_copy(&[13]);
        let (sent, mut second) = paste(&mut h);
        assert_eq!(sent, [Sent::DataRequest(13)]);
        assert!(
            h.server_delivers(OwnedFormatDataResponse::new_unicode_string("old"))
                .is_empty(),
            "the answer to the replaced request is not asked for again"
        );
        assert!(
            second.try_recv().is_err(),
            "the old text is not handed over"
        );
        h.server_delivers(OwnedFormatDataResponse::new_unicode_string("new"));
        assert_eq!(second.try_recv().expect("reply"), Ok("new".to_owned()));
    }

    /// xrdp 0.9 answers one of two outstanding requests; the paste after the next copy is not
    /// left waiting for the answer that never came.
    #[test]
    fn one_answer_to_two_requests_resolves_the_paste_and_the_next_one_still_works() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        drop(paste(&mut h));
        let (_, mut second) = paste(&mut h);
        h.server_delivers(OwnedFormatDataResponse::new_unicode_string("text"));
        assert_eq!(second.try_recv().expect("reply"), Ok("text".to_owned()));

        h.remote_copy(&[13]);
        let (sent, mut third) = paste(&mut h);
        assert_eq!(sent, [Sent::DataRequest(13)]);
        h.server_delivers(OwnedFormatDataResponse::new_unicode_string("next"));
        assert_eq!(third.try_recv().expect("reply"), Ok("next".to_owned()));
    }

    /// The late answer stands for the paste's own request, which a copy since made out of
    /// date, so the text is asked for again.
    #[test]
    fn a_late_answer_for_an_out_of_date_paste_asks_again() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        drop(paste(&mut h));
        let (_, mut second) = paste(&mut h);
        h.remote_copy(&[13]);
        assert_eq!(
            h.server_delivers(OwnedFormatDataResponse::new_unicode_string("old")),
            [Sent::DataRequest(13)]
        );
        assert!(second.try_recv().is_err());
        h.server_delivers(OwnedFormatDataResponse::new_unicode_string("new"));
        assert_eq!(second.try_recv().expect("reply"), Ok("new".to_owned()));
    }

    #[test]
    fn a_server_that_never_answers_cannot_grow_the_replaced_requests() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        for _ in 0..ClipboardChannel::MAX_ABANDONED + 3 {
            let (sent, _) = paste(&mut h);
            assert_eq!(sent, [Sent::DataRequest(13)]);
        }
        assert_eq!(h.channel.abandoned.len(), ClipboardChannel::MAX_ABANDONED);
    }

    #[test]
    fn a_server_that_keeps_sending_lists_is_asked_a_bounded_number_of_times() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        let (_, mut rx) = paste(&mut h);
        let mut requests = 1;
        for round in 0..10 {
            h.remote_copy(&[13]);
            let sent = h.server_delivers(OwnedFormatDataResponse::new_unicode_string(&format!(
                "text {round}"
            )));
            requests += sent.len();
            if rx.try_recv().is_ok() {
                break;
            }
        }
        assert_eq!(requests, usize::from(Fetch::MAX_RETRIES) + 1);
        assert!(h.channel.fetch.is_none(), "the paste was answered");
    }

    #[test]
    fn the_latest_text_is_delivered_once_the_retries_are_used() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        let (_, mut rx) = paste(&mut h);
        for _ in 0..Fetch::MAX_RETRIES {
            h.remote_copy(&[13]);
            h.server_delivers(OwnedFormatDataResponse::new_unicode_string("old"));
        }
        h.remote_copy(&[13]);
        assert!(
            h.server_delivers(OwnedFormatDataResponse::new_unicode_string("last"))
                .is_empty()
        );
        assert_eq!(rx.try_recv().expect("reply"), Ok("last".to_owned()));
    }

    #[test]
    fn a_list_without_text_keeps_the_earlier_request_answerable() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        let (_, mut rx) = paste(&mut h);
        h.remote_copy(&[8]);
        h.server_delivers(OwnedFormatDataResponse::new_unicode_string("kept"));
        assert_eq!(rx.try_recv().expect("reply"), Ok("kept".to_owned()));
    }

    #[test]
    fn a_server_error_response_fails_the_paste() {
        let mut h = Harness::new(ClipboardSharing::Both).ready();
        h.remote_copy(&[13]);
        let (_, mut rx) = paste(&mut h);
        h.server_delivers(OwnedFormatDataResponse::new_error());
        assert_eq!(
            rx.try_recv().expect("reply"),
            Err(ClipboardFailure::Refused)
        );
    }
}
