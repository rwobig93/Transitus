//! RDP virtual channels (7-4): clipboard text over CLIPRDR ([`clipboard`]) and one local folder
//! as a drive over RDPDR ([`drive`]). Every channel is off unless the session turns it on
//! ([`ChannelConfig`]), and a channel that is off is not offered to the server at all.
//!
//! # IronRDP channel crates (2026-07 release train, read 2026-09)
//!
//! - `ironrdp-cliprdr` 0.7: a complete CLIPRDR state machine (text, file lists and streams,
//!   locks, bounded lock and request tables); used for text only, file copy is not negotiated.
//! - `ironrdp-rdpdr` 0.7: device announce and bounds-checked I/O request decoding; the
//!   filesystem is the caller's. The drive backend here is our own (see [`drive`] for why
//!   `ironrdp-rdpdr-native` is not used).
//! - `ironrdp-rdpsnd` 0.9: audio output is not offered (its client only plays the version 8
//!   `Wave2` PDU; older servers such as xrdp send `WaveInfo` + `Wave`, which it misparses into a
//!   session-ending error). A silent rdpsnd channel with no formats rides along with RDPDR,
//!   because Windows servers only use RDPDR when rdpsnd is present too.
//!
//! # Robustness
//!
//! IronRDP ends the whole session when a static channel fails to decode or process a message,
//! and reassembles chunked channel messages without any size limit. [`Channels::inspect`] sees
//! every incoming channel message first: one that grows past [`MAX_CHANNEL_MESSAGE`] ends the
//! session instead of exhausting memory, and a failure on one of these optional channels is
//! logged (without content) and dropped instead of ending the session.

pub mod clipboard;
pub mod drive;

use std::collections::HashMap;

use ironrdp_cliprdr::CliprdrClient;
use ironrdp_connector::{ClientConnector, ConnectionResult};
use ironrdp_pdu::Action;
use ironrdp_rdpdr::Rdpdr;
use ironrdp_rdpsnd::client::{NoopRdpsndBackend, Rdpsnd};
use ironrdp_session::ActiveStage;
use ironrdp_svc::{SvcMessage, SvcProcessorMessages};
use transitus_core::model::ClipboardSharing;

pub use self::clipboard::ClipboardFailure;
pub(crate) use self::clipboard::{ClipboardChannel, ClipboardCommand};
use self::drive::DriveBackend;
pub use self::drive::{DriveShare, DriveShareError};
use crate::error::RdpError;
use crate::session::RdpEvent;

/// The largest message any static virtual channel may reassemble from chunks. Clipboard text
/// is capped at 16 MiB further on (`transitus_display::ClipboardBridge`); UTF-16 doubles it.
pub const MAX_CHANNEL_MESSAGE: usize = 32 * 1024 * 1024;
/// The RDPDR device id of the shared folder (a smart card, 7-11, needs another).
pub const DRIVE_DEVICE_ID: u32 = 1;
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
}

/// The channels of a session across its connections: registers them with each connection and
/// moves their traffic. See the module docs.
#[derive(Debug)]
pub(crate) struct Channels {
    clipboard: Option<ClipboardChannel>,
    drive: Option<DriveShare>,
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
            optional: Vec::new(),
            control: Vec::new(),
            reassembly: HashMap::new(),
        }
    }

    /// Adds the enabled channels to a new connection. `client_name` is what the server shows
    /// next to the drive.
    pub(crate) fn attach(&mut self, connector: &mut ClientConnector, client_name: &str) {
        self.optional.clear();
        self.control.clear();
        self.reassembly.clear();
        if let Some(clipboard) = &mut self.clipboard {
            connector.attach_static_channel(clipboard.processor());
        }
        if let Some(share) = &self.drive {
            let drives = vec![(DRIVE_DEVICE_ID, share.name().to_owned())];
            let rdpdr = Rdpdr::new(
                Box::new(DriveBackend::new(share.clone())),
                client_name.to_owned(),
            )
            .with_drives(Some(drives));
            connector.attach_static_channel(rdpdr);
            connector.attach_static_channel(Rdpsnd::new(Box::new(NoopRdpsndBackend)));
        }
    }

    /// Learns the channel ids the connection ended up with.
    pub(crate) fn connected(&mut self, result: &ConnectionResult) {
        let channels = &result.static_channels;
        self.optional = [
            channels.get_channel_id_by_type::<CliprdrClient>(),
            channels.get_channel_id_by_type::<Rdpdr>(),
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
        let on = Channels::new(&ChannelConfig {
            clipboard: ClipboardSharing::FromRemote,
            drive: None,
        });
        assert!(on.clipboard.is_some());
    }
}
