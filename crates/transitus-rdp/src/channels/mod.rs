//! RDP virtual channels: clipboard text over CLIPRDR ([`clipboard`]) and one local folder
//! as a drive over RDPDR ([`drive`]); one local smart card reader over RDPDR too
//! ([`smartcard`]); WebAuthn requests over the `WebAuthN_Channel` dynamic channel
//! ([`webauthn`]); the server's sound on the default output device over RDPSND ([`audio`]).
//! The graphics pipeline is a dynamic channel too, offered by [`crate::graphics`].
//! Every channel is off unless the session turns it on
//! ([`ChannelConfig`]), and a channel that is off is not offered to the server at all.
//!
//! # IronRDP channel crates
//!
//! - `ironrdp-cliprdr` 0.9: a complete CLIPRDR state machine (text, file lists and streams,
//!   locks, bounded lock and request tables); used for text only, file copy is not negotiated.
//! - `ironrdp-rdpdr` 0.9: device announce and bounds-checked I/O request decoding; the
//!   filesystem is the caller's. The drive backend here is our own (see [`drive`] for why
//!   `ironrdp-rdpdr-native` is not used); requests it does not implement (flush, security,
//!   newer IRPs) are refused, and IronRDP itself refuses unknown information classes. Smart
//!   card calls (MS-RDPESC) are decoded too; what it leaves out is listed in [`smartcard`].
//! - `ironrdp-rdpsnd` 0.11 with `ironrdp-rdpsnd-native` 0.8: the `WaveInfo` + `Wave` PDUs of
//!   older servers such as xrdp and the version 8 `Wave2` PDU, played through CPAL when the
//!   session turns audio output on ([`audio`]). Otherwise a silent rdpsnd channel with no
//!   formats rides along with RDPDR, because Windows servers only use RDPDR when rdpsnd is
//!   present too.
//!
//! # Robustness
//!
//! IronRDP ends the whole session when a static channel fails to decode or process a message,
//! and reassembles chunked channel messages without any size limit. [`Channels::inspect`] sees
//! every incoming channel message first: one that grows past [`MAX_CHANNEL_MESSAGE`] ends the
//! session instead of exhausting memory, and a failure on one of these optional channels is
//! logged (without content) and dropped instead of ending the session.

pub mod audio;
pub mod clipboard;
pub mod drive;
pub mod smartcard;
pub mod webauthn;

use std::collections::HashMap;

use ironrdp_cliprdr::CliprdrClient;
use ironrdp_connector::{ClientConnector, ConnectionResult};
use ironrdp_core::impl_as_any;
use ironrdp_pdu::gcc::ChannelName;
use ironrdp_pdu::{Action, PduResult, decode_err};
use ironrdp_rdpdr::pdu::RdpdrPdu;
use ironrdp_rdpdr::pdu::efs::{
    DeviceControlRequest, ServerDeviceAnnounceResponse, ServerDriveIoRequest,
};
use ironrdp_rdpdr::pdu::esc::{ScardCall, ScardIoCtlCode};
use ironrdp_rdpdr::{Rdpdr, RdpdrBackend};
use ironrdp_rdpsnd::client::Rdpsnd;
use ironrdp_session::ActiveStage;
use ironrdp_svc::{
    CompressionCondition, SvcClientProcessor, SvcMessage, SvcProcessor, SvcProcessorMessages,
};
use tokio::sync::mpsc;
use transitus_core::model::ClipboardSharing;

pub use self::clipboard::ClipboardFailure;
pub(crate) use self::clipboard::{ClipboardChannel, ClipboardCommand};
use self::drive::DriveBackend;
pub use self::drive::{DriveShare, DriveShareError};
use self::smartcard::{Reply, SmartCardRedirect};
pub use self::smartcard::{SMARTCARD_DEVICE_ID, SmartCardShare};
pub use self::webauthn::WebAuthnRedirect;
use crate::error::RdpError;
use crate::gateway::GatewayLimits;
use crate::session::RdpEvent;

/// The largest message any static virtual channel may reassemble from chunks. Clipboard text
/// is capped at 16 MiB further on (`transitus_display::ClipboardBridge`); UTF-16 doubles it.
pub const MAX_CHANNEL_MESSAGE: usize = 32 * 1024 * 1024;
/// The RDPDR device id of the shared folder (the smart card reader has
/// [`SMARTCARD_DEVICE_ID`]).
pub const DRIVE_DEVICE_ID: u32 = 1;
/// Smart card answers sent in one frame at most.
const MAX_REPLY_BATCH: usize = 64;
/// `CHANNEL_FLAG_LAST` in the channel PDU header (MS-RDPBCGR 2.2.6.1.1).
const CHANNEL_FLAG_LAST: u32 = 0x2;
/// Channel PDU header: total length and flags.
const CHANNEL_HEADER: usize = 8;

/// What one session shares over virtual channels. Nothing by default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChannelConfig {
    /// Clipboard text directions.
    pub clipboard: ClipboardSharing,
    /// The one local folder redirected as a drive.
    pub drive: Option<DriveShare>,
    /// The one local smart card reader redirected.
    pub smartcard: Option<SmartCardShare>,
    /// WebAuthn requests of the server's browser go to the local authenticator ([`webauthn`]);
    /// without it the client has no `WebAuthN_Channel` listener and the server cannot open one.
    pub webauthn: Option<WebAuthnRedirect>,
    /// The server's sound plays on the default output device ([`audio`]).
    pub audio_output: bool,
    /// The graphics pipeline with H.264 through Cisco's OpenH264 library at this place
    /// ([`crate::graphics`]); without it, or when the library cannot be used, the server draws
    /// with the classic codecs unless [`crate::RdpConfig::graphics_pipeline`] keeps the pipeline
    /// without H.264.
    pub h264: Option<crate::graphics::H264Library>,
}

/// The RDPDR backend of a connection: the shared folder and the smart card reader, whichever
/// the session redirects.
#[derive(Debug)]
pub(crate) struct Devices {
    drive: Option<DriveBackend>,
    smartcard: Option<SmartCardRedirect>,
}

impl_as_any!(Devices);

impl RdpdrBackend for Devices {
    fn handle_server_device_announce_response(
        &mut self,
        _: ServerDeviceAnnounceResponse,
    ) -> PduResult<()> {
        Ok(())
    }

    fn handle_scard_call(
        &mut self,
        req: DeviceControlRequest<ScardIoCtlCode>,
        call: ScardCall,
    ) -> PduResult<Vec<SvcMessage>> {
        // Only announced devices are addressed, so a smart card call means one is redirected.
        if let Some(smartcard) = &mut self.smartcard {
            smartcard.call(req, call);
        }
        // Its one reply goes out of band (`Channels::smartcard_replies`).
        Ok(Vec::new())
    }

    fn handle_drive_io_request(&mut self, req: ServerDriveIoRequest) -> PduResult<Vec<SvcMessage>> {
        match &mut self.drive {
            Some(drive) => drive.handle_drive_io_request(req),
            None => Ok(Vec::new()),
        }
    }
}

/// The RDPDR channel: IronRDP's, except for the two smart card calls [`smartcard`] decodes
/// itself (see there why).
#[derive(Debug)]
pub(crate) struct RdpdrChannel(Rdpdr);

impl_as_any!(RdpdrChannel);

impl SvcProcessor for RdpdrChannel {
    fn channel_name(&self) -> ChannelName {
        Rdpdr::NAME
    }

    fn compression_condition(&self) -> CompressionCondition {
        self.0.compression_condition()
    }

    fn start(&mut self) -> PduResult<Vec<SvcMessage>> {
        self.0.start()
    }

    fn process(&mut self, payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
        let Some(decoded) = smartcard::lenient_call(payload) else {
            return self.0.process(payload);
        };
        let (req, call) = decoded.map_err(|err| decode_err!(err))?;
        if let Some(devices) = self.0.downcast_backend_mut::<Devices>() {
            devices.handle_scard_call(req, call)?;
        }
        Ok(Vec::new())
    }
}

impl SvcClientProcessor for RdpdrChannel {}

/// The channels of a session across its connections: registers them with each connection and
/// moves their traffic. See the module docs.
#[derive(Debug)]
pub(crate) struct Channels {
    clipboard: Option<ClipboardChannel>,
    drive: Option<DriveShare>,
    smartcard: Option<SmartCardShare>,
    /// The server's sound plays on the default output device.
    audio_output: bool,
    /// Answers of the smart card threads of the current connection.
    smartcard_replies: Option<mpsc::UnboundedReceiver<Reply>>,
    /// MCS ids of the optional channels of the current connection.
    optional: Vec<u16>,
    /// The I/O and message channels, which carry no virtual channel traffic.
    control: Vec<u16>,
    /// Bytes reassembled so far per channel, for the message in progress.
    reassembly: HashMap<u16, usize>,
}

impl Channels {
    pub(crate) fn new(config: &ChannelConfig) -> Self {
        Self {
            clipboard: ClipboardChannel::new(config.clipboard),
            drive: config.drive.clone(),
            smartcard: config.smartcard.clone(),
            audio_output: config.audio_output,
            smartcard_replies: None,
            optional: Vec::new(),
            control: Vec::new(),
            reassembly: HashMap::new(),
        }
    }

    /// Adds the enabled channels to a new connection, except those the RD Gateway of this
    /// connection turned off (`limits`). `client_name` is what the server shows next to the
    /// drive.
    pub(crate) fn attach(
        &mut self,
        connector: &mut ClientConnector,
        client_name: &str,
        limits: GatewayLimits,
    ) {
        self.optional.clear();
        self.control.clear();
        self.reassembly.clear();
        // Answers still due on the previous connection are dropped with its channel.
        self.smartcard_replies = None;
        let clipboard_off = limits.clipboard_off && self.clipboard.is_some();
        let drive_off = limits.drive_off && self.drive.is_some();
        if clipboard_off || drive_off {
            tracing::info!(
                clipboard_off,
                drive_off,
                "the RD Gateway turned off device redirection for this connection"
            );
        }
        if let Some(clipboard) = self.clipboard.as_mut().filter(|_| !limits.clipboard_off) {
            connector.attach_static_channel(clipboard.processor());
        }
        let rdpdr = self.rdpdr(client_name, limits);
        let with_rdpdr = rdpdr.is_some();
        if let Some(rdpdr) = rdpdr {
            connector.attach_static_channel(rdpdr);
        }
        if self.audio_output || with_rdpdr {
            connector.attach_static_channel(audio::rdpsnd_channel(self.audio_output));
        }
    }

    /// The RDPDR channel for a new connection, when a drive the gateway allows or a smart card
    /// is redirected.
    fn rdpdr(&mut self, client_name: &str, limits: GatewayLimits) -> Option<RdpdrChannel> {
        let drive = self.drive.clone().filter(|_| !limits.drive_off);
        if drive.is_none() && self.smartcard.is_none() {
            return None;
        }
        let smartcard = self.smartcard.as_ref().map(|share| {
            let (replies, receiver) = mpsc::unbounded_channel();
            self.smartcard_replies = Some(receiver);
            SmartCardRedirect::new(share, replies)
        });
        let mut rdpdr = Rdpdr::new(
            Box::new(Devices {
                drive: drive.clone().map(DriveBackend::new),
                smartcard,
            }),
            client_name.to_owned(),
        );
        if let Some(share) = &drive {
            let drives = vec![(DRIVE_DEVICE_ID, share.name().to_owned())];
            rdpdr = rdpdr.with_drives(Some(drives));
        }
        if self.smartcard.is_some() {
            rdpdr = rdpdr.with_smartcard(SMARTCARD_DEVICE_ID);
        }
        Some(RdpdrChannel(rdpdr))
    }

    /// The next smart card answers (as many as are ready); never resolves when no smart card is
    /// redirected.
    pub(crate) async fn smartcard_replies(&mut self) -> Vec<Reply> {
        let Some(receiver) = &mut self.smartcard_replies else {
            return std::future::pending().await;
        };
        let Some(first) = receiver.recv().await else {
            // Every thread of this connection has ended.
            self.smartcard_replies = None;
            return std::future::pending().await;
        };
        let mut replies = vec![first];
        while replies.len() < MAX_REPLY_BATCH
            && let Ok(reply) = receiver.try_recv()
        {
            replies.push(reply);
        }
        replies
    }

    /// Encodes smart card answers into one frame for the wire.
    pub(crate) fn smartcard(
        &self,
        replies: Vec<Reply>,
        stage: &ActiveStage,
    ) -> Result<Option<Vec<u8>>, RdpError> {
        if replies.is_empty() {
            return Ok(None);
        }
        let messages = replies
            .into_iter()
            .map(|reply| {
                SvcMessage::from(RdpdrPdu::DeviceControlResponse(smartcard::response(reply)))
            })
            .collect();
        stage
            .process_svc_processor_messages(SvcProcessorMessages::<RdpdrChannel>::new(messages))
            .map(Some)
            .map_err(|err| RdpError::from_session(&err))
    }

    /// Learns the channel ids the connection ended up with.
    pub(crate) fn connected(&mut self, result: &ConnectionResult) {
        let channels = &result.static_channels;
        self.optional = [
            channels.get_channel_id_by_type::<CliprdrClient>(),
            channels.get_channel_id_by_type::<RdpdrChannel>(),
            channels.get_channel_id_by_type::<Rdpsnd>(),
        ]
        .into_iter()
        .flatten()
        .collect();
        self.control = [Some(result.io_channel_id), result.message_channel_id]
            .into_iter()
            .flatten()
            .collect();
    }

    /// Looks at an incoming frame before IronRDP processes it: enforces the reassembly limit
    /// and returns the channel id when the frame belongs to an optional channel (whose
    /// failures the session may drop).
    pub(crate) fn inspect(
        &mut self,
        action: Action,
        frame: &[u8],
    ) -> Result<Option<u16>, RdpError> {
        if action != Action::X224 {
            return Ok(None);
        }
        let Ok(data) = ironrdp_pdu::mcs::decode_send_data_indication(frame) else {
            return Ok(None);
        };
        if self.control.contains(&data.channel_id) {
            return Ok(None);
        }
        self.reassemble(data.channel_id, data.user_data)?;
        Ok(self
            .optional
            .contains(&data.channel_id)
            .then_some(data.channel_id))
    }

    /// Mirrors IronRDP's reassembly (every chunk appended, `CHANNEL_FLAG_LAST` completes it).
    fn reassemble(&mut self, channel: u16, chunk: &[u8]) -> Result<(), RdpError> {
        let (Some(flags), Some(data)) = (chunk.get(4..CHANNEL_HEADER), chunk.get(CHANNEL_HEADER..))
        else {
            return Ok(());
        };
        let last = u32::from_le_bytes([flags[0], flags[1], flags[2], flags[3]]) & CHANNEL_FLAG_LAST;
        let pending = self.reassembly.entry(channel).or_default();
        *pending = pending.saturating_add(data.len());
        if *pending > MAX_CHANNEL_MESSAGE {
            return Err(RdpError::Protocol(format!(
                "a message on virtual channel {channel} is larger than {MAX_CHANNEL_MESSAGE} bytes"
            )));
        }
        if last != 0 {
            self.reassembly.remove(&channel);
        }
        Ok(())
    }

    /// Acts on what the channels reported while processing: frames to send, events for the
    /// owner.
    pub(crate) fn pump(
        &mut self,
        stage: &mut ActiveStage,
    ) -> Result<(Option<Vec<u8>>, Vec<RdpEvent>), RdpError> {
        let Some(clipboard) = &mut self.clipboard else {
            return Ok((None, Vec::new()));
        };
        let Some(cliprdr) = stage.get_svc_processor_mut::<CliprdrClient>() else {
            return Ok((None, Vec::new()));
        };
        let (messages, events) = clipboard.pump(cliprdr);
        Ok((encode(stage, messages)?, events))
    }

    /// Carries out a clipboard request of the owner; the frame to send, if any.
    pub(crate) fn clipboard(
        &mut self,
        command: ClipboardCommand,
        stage: &mut ActiveStage,
    ) -> Result<Option<Vec<u8>>, RdpError> {
        let cliprdr = stage.get_svc_processor_mut::<CliprdrClient>();
        let (Some(clipboard), Some(cliprdr)) = (&mut self.clipboard, cliprdr) else {
            // The clipboard is off for this session (or the server refused the channel).
            command.refuse(ClipboardFailure::NotAllowed);
            return Ok(None);
        };
        let messages = clipboard.command(command, cliprdr);
        encode(stage, messages)
    }
}

/// Encodes clipboard messages into one frame for the wire.
fn encode(stage: &ActiveStage, messages: Vec<SvcMessage>) -> Result<Option<Vec<u8>>, RdpError> {
    if messages.is_empty() {
        return Ok(None);
    }
    stage
        .process_svc_processor_messages(SvcProcessorMessages::<CliprdrClient>::new(messages))
        .map(Some)
        .map_err(|err| RdpError::from_session(&err))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(flags: u32, data: usize) -> Vec<u8> {
        let mut chunk = Vec::with_capacity(CHANNEL_HEADER + data);
        chunk.extend_from_slice(&0u32.to_le_bytes());
        chunk.extend_from_slice(&flags.to_le_bytes());
        chunk.resize(CHANNEL_HEADER + data, 0);
        chunk
    }

    #[test]
    fn a_channel_message_may_not_grow_past_the_limit() {
        let mut channels = Channels::new(&ChannelConfig::default());
        let piece = 1024 * 1024;
        for _ in 0..MAX_CHANNEL_MESSAGE / piece {
            channels
                .reassemble(1004, &chunk(0, piece))
                .expect("within the limit");
        }
        // Another channel counts on its own.
        channels
            .reassemble(1005, &chunk(0, piece))
            .expect("other channel");
        assert!(matches!(
            channels.reassemble(1004, &chunk(0, 1)),
            Err(RdpError::Protocol(_))
        ));
    }

    #[test]
    fn the_last_chunk_completes_a_message_and_resets_the_count() {
        let mut channels = Channels::new(&ChannelConfig::default());
        let half = MAX_CHANNEL_MESSAGE / 2;
        for _ in 0..8 {
            channels
                .reassemble(1004, &chunk(0, half))
                .expect("first half");
            channels
                .reassemble(1004, &chunk(CHANNEL_FLAG_LAST, half))
                .expect("second half");
        }
        channels
            .reassemble(1004, &chunk(0, 3))
            .expect("header only chunk");
        channels
            .reassemble(1004, &[1, 2])
            .expect("too short to count");
    }

    #[test]
    fn nothing_is_attached_when_every_channel_is_off() {
        let channels = Channels::new(&ChannelConfig::default());
        assert!(channels.clipboard.is_none() && channels.drive.is_none());
        assert!(channels.smartcard.is_none());
        let mut channels = Channels::new(&ChannelConfig::default());
        assert!(
            channels.rdpdr("client", GatewayLimits::default()).is_none(),
            "no RDPDR without a device"
        );
        let on = Channels::new(&ChannelConfig {
            clipboard: ClipboardSharing::FromRemote,
            ..ChannelConfig::default()
        });
        assert!(on.clipboard.is_some());
    }

    /// A resource manager that is not running.
    #[derive(Debug)]
    struct NoService;

    impl transitus_smartcard::redirect::CardHost for NoService {
        fn establish(
            &self,
        ) -> transitus_smartcard::redirect::ScardResult<
            Box<dyn transitus_smartcard::redirect::HostContext>,
        > {
            Err(transitus_smartcard::redirect::ScardCode::NO_SERVICE)
        }
    }

    /// What a new connection offers: the clipboard channel, and the drive and smart card
    /// devices of its RDPDR channel.
    fn offered(channels: &mut Channels, limits: GatewayLimits) -> (bool, Option<(bool, bool)>) {
        use crate::config::{Credentials, RdpConfig};
        use crate::display::DesktopLayout;

        let config = RdpConfig::new("h", 3389, Credentials::new("alice", "pw".to_owned().into()))
            .connector_config(DesktopLayout::default(), None)
            .expect("config");
        let mut connector = ClientConnector::new(config, "127.0.0.1:3389".parse().expect("addr"));
        channels.attach(&mut connector, "client", limits);
        let devices = connector
            .static_channels
            .get_by_type::<RdpdrChannel>()
            .and_then(|channel| channel.channel_processor_downcast_ref::<RdpdrChannel>())
            .and_then(|rdpdr| rdpdr.0.downcast_backend::<Devices>())
            .map(|devices| (devices.drive.is_some(), devices.smartcard.is_some()));
        let clipboard = connector
            .static_channels
            .get_by_type::<CliprdrClient>()
            .is_some();
        (clipboard, devices)
    }

    /// The RD Gateway's device redirection limits apply to the connection through it; the smart
    /// card is never among them, and the next connection starts from the session's channels.
    #[test]
    fn a_gateway_limit_drops_the_clipboard_and_the_drive_but_keeps_the_smart_card() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut channels = Channels::new(&ChannelConfig {
            clipboard: ClipboardSharing::Both,
            drive: Some(DriveShare::new(dir.path()).expect("share")),
            smartcard: Some(SmartCardShare::with_host(
                "Reader",
                std::sync::Arc::new(NoService),
            )),
            webauthn: None,
            audio_output: false,
            h264: None,
        });
        let everything = (true, Some((true, true)));
        assert_eq!(offered(&mut channels, GatewayLimits::default()), everything);

        let limited = GatewayLimits {
            clipboard_off: true,
            drive_off: true,
            ..GatewayLimits::default()
        };
        assert_eq!(
            offered(&mut channels, limited),
            (false, Some((false, true)))
        );
        let drive_only = GatewayLimits {
            drive_off: true,
            ..GatewayLimits::default()
        };
        assert_eq!(
            offered(&mut channels, drive_only),
            (true, Some((false, true)))
        );
        assert_eq!(offered(&mut channels, GatewayLimits::default()), everything);
    }

    /// The handler behind the `rdpsnd` channel a new connection offers, by its debug name.
    fn rdpsnd_handler(channels: &mut Channels) -> Option<&'static str> {
        use crate::config::{Credentials, RdpConfig};
        use crate::display::DesktopLayout;

        let config = RdpConfig::new("h", 3389, Credentials::new("alice", "pw".to_owned().into()))
            .connector_config(DesktopLayout::default(), None)
            .expect("config");
        let mut connector = ClientConnector::new(config, "127.0.0.1:3389".parse().expect("addr"));
        channels.attach(&mut connector, "client", GatewayLimits::default());
        let rdpsnd = connector
            .static_channels
            .get_by_type::<Rdpsnd>()?
            .channel_processor_downcast_ref::<Rdpsnd>()
            .expect("an rdpsnd processor");
        let debug = format!("{rdpsnd:?}");
        ["handler: AudioOutput", "handler: NoopRdpsndBackend"]
            .into_iter()
            .find(|handler| debug.contains(handler))
            .or(Some("unknown"))
    }

    /// Audio output on plays through the CPAL backend, with or without RDPDR; off, the channel
    /// is only the silent companion of RDPDR, and absent without it.
    #[test]
    fn the_audio_toggle_picks_the_rdpsnd_backend() {
        let dir = tempfile::tempdir().expect("temp dir");
        let drive = || Some(DriveShare::new(dir.path()).expect("share"));
        let cases = [
            (false, false, None),
            (false, true, Some("handler: NoopRdpsndBackend")),
            (true, false, Some("handler: AudioOutput")),
            (true, true, Some("handler: AudioOutput")),
        ];
        for (audio_output, with_drive, expected) in cases {
            let mut channels = Channels::new(&ChannelConfig {
                drive: if with_drive { drive() } else { None },
                audio_output,
                ..ChannelConfig::default()
            });
            assert_eq!(
                rdpsnd_handler(&mut channels),
                expected,
                "audio {audio_output}, drive {with_drive}"
            );
        }
    }

    #[test]
    fn a_gateway_limit_on_the_only_device_leaves_no_rdpdr_channel() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut channels = Channels::new(&ChannelConfig {
            drive: Some(DriveShare::new(dir.path()).expect("share")),
            ..ChannelConfig::default()
        });
        let drive_off = GatewayLimits {
            drive_off: true,
            ..GatewayLimits::default()
        };
        assert_eq!(offered(&mut channels, drive_off), (false, None));
    }

    /// An `SCardEstablishContext` IRP for the smart card device as the server sends it.
    fn establish_context_irp(device_id: u32, completion_id: u32) -> Vec<u8> {
        let words: [u32; 16] = [
            // RDPDR_CTYP_CORE, PAKID_CORE_DEVICE_IOREQUEST
            0x4952_4472,
            device_id,
            0,
            completion_id,
            0x0E, // IRP_MJ_DEVICE_CONTROL
            0,
            2048,
            20,
            0x0009_0014, // SCARD_IOCTL_ESTABLISHCONTEXT
            0,
            0,
            0,
            0,
            0,
            // RPCE stream header: version 1, little endian, 8-byte header, filler
            0x0008_1001,
            0xCCCC_CCCC,
        ];
        let mut irp: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        // Type header of a 4-byte body, then the scope (user).
        for word in [4u32, 0, 0] {
            irp.extend_from_slice(&word.to_le_bytes());
        }
        irp
    }

    /// A smart card alone brings RDPDR; the server's call reaches the redirector through
    /// IronRDP's decoding, and its answer comes back on the reply channel for this device.
    #[tokio::test]
    async fn a_smart_card_call_is_answered_through_rdpdr() {
        use ironrdp_rdpdr::pdu::esc::ReturnCode;
        use ironrdp_svc::SvcProcessor as _;

        let share = SmartCardShare::with_host("Reader", std::sync::Arc::new(NoService));
        let mut channels = Channels::new(&ChannelConfig {
            smartcard: Some(share),
            ..ChannelConfig::default()
        });
        let mut rdpdr = channels
            .rdpdr("client", GatewayLimits::default())
            .expect("RDPDR for the smart card");
        let sent = rdpdr
            .process(&establish_context_irp(SMARTCARD_DEVICE_ID, 7))
            .expect("decoded");
        assert!(sent.is_empty(), "answered out of band");
        // A call for a device that was not announced is ignored.
        rdpdr
            .process(&establish_context_irp(DRIVE_DEVICE_ID, 8))
            .expect("ignored");

        let replies = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            channels.smartcard_replies(),
        )
        .await
        .expect("an answer");
        assert_eq!(replies.len(), 1);
        let (req, answer) = &replies[0];
        assert_eq!(
            (req.header.device_id, req.header.completion_id),
            (SMARTCARD_DEVICE_ID, 7)
        );
        assert_eq!(
            *answer,
            smartcard::Answer::Context(ReturnCode::NoService, 0)
        );
    }
}
