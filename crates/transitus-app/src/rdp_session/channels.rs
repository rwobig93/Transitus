//! RDP virtual channels of one tab (7-4): what the session shares and its clipboard.
//!
//! - **What is shared** ([`TabChannels::plan`]): the stored session's channel settings with
//!   everything the admin policy turns off removed (`RdpChannelGate`), decided when the session
//!   starts, so a policy applies to every connect whatever the session says. A folder that
//!   cannot be shared (gone, not a folder, a whole disk) is left out and reported; the session
//!   still connects.
//! - **Clipboard from the server:** `RdpEvent::ClipboardOffered` asks for the text through the
//!   `ClipboardBridge` (timeout, 16 MiB cap), and it lands on the local clipboard.
//! - **Clipboard to the server:** a click into the display, or its window regaining focus,
//!   reads the local clipboard and offers it when it changed; the server gets the text only
//!   when it pastes.
//!
//! - **Smart card (7-11):** the one reader the session names is redirected, the same way (off by
//!   default, the admin policy wins); the server then asks for the PIN itself.
//! - **Smart card sign-in (7-12):** a session may turn NLA off for itself so its card signs in at
//!   the server's sign-in screen (smart card NLA is a no-go). The admin policy can forbid that;
//!   then the session keeps NLA and its reader, and a session that turned NLA off by itself
//!   keeps its reader too.
//!
//! Directions that are off are refused again by `transitus_rdp` itself. Clipboard text is never
//! logged.

use std::time::{Duration, Instant};

use iced::Task;
use transitus_core::model::{ClipboardSharing, RdpChannelGate, RdpChannelSettings};
use transitus_display::{ClipboardBridge, ClipboardContent, ClipboardError, RemoteInputEvent};
use transitus_rdp::{ChannelConfig, DriveShare, RdpSession, SmartCardShare};

use super::Message;
use crate::strings;
use crate::workspace::TabId;

/// Clipboard reads closer together than this count as one.
const READ_DEBOUNCE: Duration = Duration::from_millis(300);

/// The channels of one RDP tab. Nothing is shared by default.
#[derive(Debug, Default)]
pub struct TabChannels {
    clipboard: ClipboardSharing,
    drive: bool,
    smartcard: bool,
    /// 7-12: the session turns NLA off to sign in with the card.
    card_sign_in: bool,
    bridge: ClipboardBridge,
    /// The text exchanged last, either way: not offered back to where it came from.
    last: Option<String>,
    /// When the local clipboard was last read for an offer.
    read_at: Option<Instant>,
}

impl TabChannels {
    /// What a session shares: `settings` less what `gate` forbids. The text says why a folder
    /// was left out.
    pub fn plan(
        settings: &RdpChannelSettings,
        gate: RdpChannelGate,
    ) -> (ChannelConfig, Self, Option<String>) {
        let allowed = gate.apply(settings);
        let (drive, notice) = match &allowed.drive {
            Some(share) => match DriveShare::new(&share.path) {
                Ok(drive) => (Some(drive.read_only(share.read_only)), None),
                Err(err) => (None, Some(strings::rdp_drive_unavailable(&err))),
            },
            None => (None, None),
        };
        // 7-11: the reader is looked for when the server asks; a missing one is simply empty.
        let smartcard = allowed.smartcard.map(|share| {
            let redirected = SmartCardShare::new(share.reader);
            if share.sign_in_without_nla {
                redirected.sign_in_without_nla()
            } else {
                redirected
            }
        });
        let channels = Self {
            clipboard: allowed.clipboard,
            drive: drive.is_some(),
            smartcard: smartcard.is_some(),
            card_sign_in: smartcard
                .as_ref()
                .is_some_and(SmartCardShare::signs_in_without_nla),
            ..Self::default()
        };
        let config = ChannelConfig {
            clipboard: allowed.clipboard,
            drive,
            smartcard,
        };
        (config, channels, notice)
    }

    /// Whether a local folder is shared (a standing warning).
    pub fn shares_drive(&self) -> bool {
        self.drive
    }

    /// Whether a local smart card reader is redirected (a standing warning, 7-11).
    pub fn shares_smartcard(&self) -> bool {
        self.smartcard
    }

    /// Whether the session turns NLA off to sign in with its smart card (standing warnings,
    /// 7-12).
    pub fn signs_in_with_card(&self) -> bool {
        self.card_sign_in
    }

    /// The server copied text: bring it home when that direction is on.
    pub fn offered(&mut self, session: &RdpSession, tab: TabId, generation: u64) -> Task<Message> {
        if !self.clipboard.from_remote() {
            return Task::none();
        }
        let request = session.request_clipboard();
        let received = self
            .bridge
            .receive(async move { request.await.map(ClipboardContent::Text) });
        Task::perform(received, move |result| Message::ClipboardReceived {
            tab,
            generation,
            result: result.map(|ClipboardContent::Text(text)| text),
        })
    }

    /// The server's text arrived (or failed): put it on the local clipboard.
    pub fn received(&mut self, result: Result<String, ClipboardError>) -> Task<Message> {
        match result {
            Ok(text) => {
                self.last = Some(text.clone());
                iced::clipboard::write(text)
            }
            Err(err) => {
                tracing::debug!(error = %strings::rdp_clipboard_failed(&err), "RDP clipboard");
                Task::none()
            }
        }
    }

    /// Whether `input` should offer the local clipboard: a button press into the display, when
    /// text may go to the server.
    pub fn wants_local(&mut self, input: &[RemoteInputEvent]) -> bool {
        input
            .iter()
            .any(|event| matches!(event, RemoteInputEvent::PointerButton { pressed: true, .. }))
            && self.read_due(Instant::now())
    }

    /// Whether the display taking the keyboard back (its window regained focus) should offer
    /// the local clipboard, when text may go to the server.
    pub fn wants_refocus(&mut self) -> bool {
        self.read_due(Instant::now())
    }

    /// Whether the clipboard may be read at `now`: sending is on and the last read was not
    /// just now (a click into a window that regains focus triggers both).
    fn read_due(&mut self, now: Instant) -> bool {
        let recent = self
            .read_at
            .is_some_and(|at| now.saturating_duration_since(at) < READ_DEBOUNCE);
        if !self.clipboard.to_remote() || recent {
            return false;
        }
        self.read_at = Some(now);
        true
    }

    /// Offers the local clipboard's `text` unless it is empty or what was exchanged last.
    pub fn local(&mut self, session: &RdpSession, text: Option<String>) -> Task<Message> {
        let Some(text) = text.filter(|text| !text.is_empty()) else {
            return Task::none();
        };
        if !self.clipboard.to_remote() || self.last.as_deref() == Some(text.as_str()) {
            return Task::none();
        }
        self.last = Some(text.clone());
        let offer = |content| {
            let ClipboardContent::Text(text) = content;
            session.send_clipboard(text)
        };
        let sent = self.bridge.send(ClipboardContent::Text(text), offer);
        Task::perform(sent, Message::ClipboardSent)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use transitus_core::model::{RdpDriveShare, RdpSmartCardShare};
    use transitus_display::PointerButton;

    use super::*;

    const READER: &str = "Test Reader 0";

    fn settings(folder: Option<PathBuf>) -> RdpChannelSettings {
        RdpChannelSettings {
            clipboard: ClipboardSharing::Both,
            drive: folder.map(RdpDriveShare::new),
            smartcard: Some(RdpSmartCardShare {
                reader: READER.into(),
                sign_in_without_nla: false,
            }),
        }
    }

    fn signing_in() -> RdpChannelSettings {
        RdpChannelSettings {
            smartcard: Some(RdpSmartCardShare {
                reader: READER.into(),
                sign_in_without_nla: true,
            }),
            ..RdpChannelSettings::default()
        }
    }

    /// Acceptance (7-12): a session asking for smart card sign-in gets a reader that turns
    /// NLA off for it; under the admin policy it keeps NLA and its reader, and a session that
    /// turned NLA off by itself keeps its reader too.
    #[test]
    fn smart_card_sign_in_follows_the_session_and_the_admin_policy() {
        let (config, channels, notice) =
            TabChannels::plan(&signing_in(), RdpChannelGate::default());
        let share = config.smartcard.as_ref().expect("the reader");
        assert!(share.signs_in_without_nla() && channels.signs_in_with_card());
        assert!(channels.shares_smartcard() && notice.is_none());

        let (config, channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
        assert!(!config.smartcard.expect("the reader").signs_in_without_nla());
        assert!(!channels.signs_in_with_card());

        let forbidden = RdpChannelGate {
            smartcard_nla_fallback: false,
            ..RdpChannelGate::default()
        };
        let (config, channels, notice) = TabChannels::plan(&signing_in(), forbidden);
        let share = config.smartcard.as_ref().expect("the reader stays");
        assert!(!share.signs_in_without_nla() && !channels.signs_in_with_card());
        assert!(notice.is_none());

        // A session without sign-in (for example a TLS-only one) keeps its reader, no notice.
        let (config, channels, notice) = TabChannels::plan(&settings(None), forbidden);
        assert_eq!(
            config.smartcard.as_ref().map(SmartCardShare::reader),
            Some(READER)
        );
        assert!(channels.shares_smartcard() && !channels.signs_in_with_card());
        assert!(notice.is_none());

        // Smart card redirection itself forbidden: no reader, and no notice.
        let no_cards = RdpChannelGate {
            smartcard_redirection: false,
            ..forbidden
        };
        let (config, _, notice) = TabChannels::plan(&signing_in(), no_cards);
        assert!(config.smartcard.is_none() && notice.is_none());
    }

    #[test]
    fn nothing_is_shared_unless_the_session_asks() {
        let (config, channels, notice) =
            TabChannels::plan(&RdpChannelSettings::default(), RdpChannelGate::default());
        assert_eq!(config, ChannelConfig::default());
        assert!(!channels.shares_drive() && notice.is_none());
        assert!(!channels.shares_smartcard());
    }

    /// Acceptance (7-4, 7-11): a channel the admin policy turns off stays off whatever the
    /// session says.
    #[test]
    fn the_admin_policy_wins_over_the_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wanted = settings(Some(dir.path().to_owned()));

        let (config, channels, _) = TabChannels::plan(&wanted, RdpChannelGate::default());
        assert_eq!(config.clipboard, ClipboardSharing::Both);
        assert!(config.drive.is_some() && channels.shares_drive());
        assert_eq!(
            config.smartcard.as_ref().map(SmartCardShare::reader),
            Some(READER)
        );
        assert!(channels.shares_smartcard());

        let off = RdpChannelGate {
            clipboard: false,
            drive_redirection: false,
            smartcard_redirection: false,
            smartcard_nla_fallback: false,
            tls_only: false,
        };
        let (config, mut channels, notice) = TabChannels::plan(&wanted, off);
        assert_eq!(config, ChannelConfig::default());
        assert!(!channels.shares_drive() && notice.is_none());
        assert!(!channels.shares_smartcard());
        assert!(!channels.wants_local(&[click()]));
    }

    #[test]
    fn a_read_only_folder_is_shared_read_only_and_the_admin_gate_still_applies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut wanted = settings(Some(dir.path().to_owned()));
        let (config, _, _) = TabChannels::plan(&wanted, RdpChannelGate::default());
        assert!(!config.drive.expect("shared").is_read_only());

        if let Some(drive) = wanted.drive.as_mut() {
            drive.read_only = true;
        }
        let (config, channels, _) = TabChannels::plan(&wanted, RdpChannelGate::default());
        assert!(config.drive.expect("shared").is_read_only() && channels.shares_drive());

        let no_drive = RdpChannelGate {
            drive_redirection: false,
            ..RdpChannelGate::default()
        };
        let (config, channels, _) = TabChannels::plan(&wanted, no_drive);
        assert!(config.drive.is_none() && !channels.shares_drive());
    }

    #[test]
    fn a_folder_that_cannot_be_shared_is_left_out_with_the_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (config, channels, notice) = TabChannels::plan(
            &settings(Some(dir.path().join("gone"))),
            RdpChannelGate::default(),
        );
        assert!(config.drive.is_none() && !channels.shares_drive());
        assert!(notice.is_some());
        assert_eq!(
            config.clipboard,
            ClipboardSharing::Both,
            "the rest still connects"
        );
    }

    fn click() -> RemoteInputEvent {
        RemoteInputEvent::PointerButton {
            button: PointerButton::Left,
            pressed: true,
            x: 1,
            y: 1,
        }
    }

    #[test]
    fn only_a_click_with_sending_on_reads_the_local_clipboard() {
        let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
        assert!(channels.wants_local(&[click()]));
        let release = RemoteInputEvent::PointerButton {
            button: PointerButton::Left,
            pressed: false,
            x: 1,
            y: 1,
        };
        assert!(!channels.wants_local(&[release]));
        channels.clipboard = ClipboardSharing::FromRemote;
        assert!(!channels.wants_local(&[click()]));
    }

    #[test]
    fn a_refocus_right_after_a_click_does_not_read_again() {
        let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
        let start = Instant::now();
        assert!(channels.read_due(start));
        assert!(
            !channels.read_due(start + READ_DEBOUNCE / 2),
            "same gesture"
        );
        assert!(
            channels.read_due(start + READ_DEBOUNCE),
            "a later one reads"
        );

        let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
        assert!(channels.wants_local(&[click()]));
        assert!(!channels.wants_refocus(), "the click just read it");
    }

    #[test]
    fn a_refocus_reads_only_with_sending_on() {
        let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
        assert!(channels.wants_refocus());
        for sharing in [ClipboardSharing::FromRemote, ClipboardSharing::Off] {
            let (_, mut channels, _) =
                TabChannels::plan(&settings(None), RdpChannelGate::default());
            channels.clipboard = sharing;
            assert!(!channels.wants_refocus(), "{sharing:?}");
        }
    }
}
