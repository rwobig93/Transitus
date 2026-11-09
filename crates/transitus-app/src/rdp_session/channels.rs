//! RDP virtual channels of one tab: what the session shares and its clipboard.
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
//!   when it pastes. A paste chord typed in the display ([`PasteBarrier`]) holds the input from
//!   that key on until the offer is answered, so the server pastes the current text, not the
//!   one before.
//!
//! - **Smart card:** the one reader the session names is redirected, the same way (off by
//!   default, the admin policy wins); the server then asks for the PIN itself.
//! - **Smart card sign-in:** a session may turn NLA off for itself so its card signs in at
//!   the server's sign-in screen (smart card NLA is a no-go). The admin policy can forbid that;
//!   then the session keeps NLA and its reader, and a session that turned NLA off by itself
//!   keeps its reader too.
//! - **RD Gateway limits:** a gateway may turn the clipboard and the shared folder off for its
//!   connection ([`TabChannels::limit`]); they stay off for the tab's session, with a standing
//!   warning each. A gateway that disables all device redirection also turns WebAuthn off. Smart
//!   cards are never turned off.
//! - **WebAuthn ([`TabChannels::redirect_webauthn`]):** off by default; the server's browser
//!   signs in with a local authenticator after the Allow question, unless the user turned it off
//!   and no policy forces it.
//! - **Audio output:** off by default; the server's sound plays on the default output device
//!   (the admin policy wins). An RD Gateway does not turn it off.
//! - **H.264 graphics ([`TabChannels::offer_h264`]):** off by default; the server may draw through
//!   the graphics pipeline with H.264 when Cisco's OpenH264 library is found (the admin policy
//!   wins and may name the library). Without it the session draws as before, with a standing
//!   warning naming the reason.
//!
//! Directions that are off are refused again by `transitus_rdp` itself. Clipboard text is never
//! logged.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use iced::Task;
use transitus_core::model::{ClipboardSharing, RdpChannelGate, RdpChannelSettings};
use transitus_core::settings::Tightened;
use transitus_display::{
    ClipboardBridge, ClipboardContent, ClipboardError, KeyEvent, RemoteInputEvent, Scancode,
};
use transitus_rdp::{
    ChannelConfig, DriveShare, GatewayLimits, H264Library, H264Unavailable, RdpSession,
    SmartCardShare, WebAuthnRedirect,
};

use super::Message;
use super::webauthn::WebAuthnWiring;
use crate::strings;
use crate::workspace::TabId;

/// Clipboard reads closer together than this count as one.
const READ_DEBOUNCE: Duration = Duration::from_millis(300);

/// The longest a paste chord holds the input back when the clipboard offer is not answered.
pub const PASTE_FALLBACK: Duration = Duration::from_secs(1);

/// The channels of one RDP tab; nothing is shared until [`TabChannels::plan`] says so.
#[derive(Debug, Default)]
pub struct TabChannels {
    clipboard: ClipboardSharing,
    drive: bool,
    drive_read_only: bool,
    smartcard: bool,
    /// The session turns NLA off to sign in with the card.
    card_sign_in: bool,
    /// WebAuthn requests of the server go to a local authenticator.
    webauthn: bool,
    /// Every WebAuthn request asks the user first.
    webauthn_prompt: bool,
    /// The session asked for WebAuthn but this computer has no authenticator access for it.
    webauthn_unavailable: bool,
    /// The server sent requests this computer cannot answer.
    webauthn_unsupported: bool,
    /// The server's sound plays on this computer.
    audio_output: bool,
    /// The server may draw with H.264.
    h264: bool,
    /// Why the connection draws without H.264 although the session asked for it.
    h264_unavailable: Option<H264Unavailable>,
    /// What an RD Gateway turned off that the session would have shared.
    gateway_off: GatewayLimits,
    bridge: ClipboardBridge,
    /// The text exchanged last, either way: not offered back to where it came from.
    last: Option<String>,
    /// When the local clipboard was last read for an offer.
    read_at: Option<Instant>,
    paste: PasteBarrier,
}

/// Holds the input from a paste chord (Ctrl+V, Ctrl+Shift+V, Shift+Insert) on until the local
/// clipboard reached the server, which then pastes the current text instead of the one before.
/// Input is held only from the chord's key to the answer of the offer (or the
/// [`PASTE_FALLBACK`], or a [`release`](Self::release)) and always goes out in its order, so
/// keys never stick and nothing is held without a paste.
#[derive(Debug, Default)]
pub struct PasteBarrier {
    /// The Ctrl and Shift keys down, as far as the input seen here says.
    modifiers: BTreeSet<Scancode>,
    hold: Option<Hold>,
    /// Offers of local text the server has not answered yet.
    offers: usize,
    /// Numbers the holds, so the fallback of an earlier one does nothing.
    holds: u64,
}

#[derive(Debug)]
struct Hold {
    id: u64,
    events: Vec<RemoteInputEvent>,
    /// The local clipboard was read for this paste and offered, unless unchanged or empty.
    read: bool,
}

/// What [`PasteBarrier::admit`] lets through.
#[derive(Debug, Default, PartialEq)]
pub struct Admitted {
    /// The input to send now.
    pub send: Vec<RemoteInputEvent>,
    /// A paste chord started the hold with this number: read the local clipboard for it and
    /// schedule its fallback.
    pub hold: Option<u64>,
}

impl PasteBarrier {
    const V: Scancode = Scancode::new(0x2F);
    const INSERT: Scancode = Scancode::extended(0x52);
    const CONTROLS: [Scancode; 2] = [Scancode::CONTROL_LEFT, Scancode::CONTROL_RIGHT];
    const SHIFTS: [Scancode; 2] = [Scancode::SHIFT_LEFT, Scancode::SHIFT_RIGHT];

    /// Passes `input` on, holding it from a paste chord on when `armed` (text may go to the
    /// server) and behind a hold that is still waiting.
    pub fn admit(&mut self, input: Vec<RemoteInputEvent>, armed: bool) -> Admitted {
        let mut admitted = Admitted::default();
        for event in input {
            let paste = self.note(&event);
            match &mut self.hold {
                Some(hold) => hold.events.push(event),
                None if paste && armed => {
                    self.holds += 1;
                    self.hold = Some(Hold {
                        id: self.holds,
                        events: vec![event],
                        read: false,
                    });
                    admitted.hold = Some(self.holds);
                }
                None => admitted.send.push(event),
            }
        }
        admitted
    }

    /// Follows the modifiers; whether `event` presses the key of a paste chord.
    fn note(&mut self, event: &RemoteInputEvent) -> bool {
        let RemoteInputEvent::Key(key) = event else {
            return false;
        };
        if let Some(code) = key.scancode
            && (Self::CONTROLS.contains(&code) || Self::SHIFTS.contains(&code))
        {
            if key.pressed {
                self.modifiers.insert(code);
            } else {
                self.modifiers.remove(&code);
            }
            return false;
        }
        let held = |keys: [Scancode; 2]| keys.iter().any(|code| self.modifiers.contains(code));
        key.pressed
            && ((held(Self::CONTROLS) && Self::is_v(key))
                || (held(Self::SHIFTS) && key.scancode == Some(Self::INSERT)))
    }

    /// The V key by the text it types (the local layout), else by its position.
    fn is_v(key: &KeyEvent) -> bool {
        match key.text {
            Some(text) => text.eq_ignore_ascii_case(&'v'),
            None => key.scancode == Some(Self::V),
        }
    }

    /// Whether input is held now.
    pub fn is_holding(&self) -> bool {
        self.hold.is_some()
    }

    /// An offer of local text went to the server.
    pub fn offered(&mut self) {
        self.offers += 1;
    }

    /// The server answered an offer (or it failed): the held input when nothing is pending.
    pub fn answered(&mut self) -> Vec<RemoteInputEvent> {
        self.offers = self.offers.saturating_sub(1);
        self.settle()
    }

    /// The local clipboard was read (and offered when it changed) for hold `hold`: the held
    /// input when no offer is pending.
    pub fn read(&mut self, hold: u64) -> Vec<RemoteInputEvent> {
        match &mut self.hold {
            Some(current) if current.id == hold => current.read = true,
            _ => return Vec::new(),
        }
        self.settle()
    }

    /// The fallback of hold `hold` is due: its input, when it is still held.
    pub fn expired(&mut self, hold: u64) -> Vec<RemoteInputEvent> {
        if self.hold.as_ref().is_some_and(|current| current.id == hold) {
            self.release()
        } else {
            Vec::new()
        }
    }

    /// Everything held, at once (the display lost the keyboard, the session ends).
    pub fn release(&mut self) -> Vec<RemoteInputEvent> {
        self.hold.take().map(|hold| hold.events).unwrap_or_default()
    }

    fn settle(&mut self) -> Vec<RemoteInputEvent> {
        if self.offers == 0 && self.hold.as_ref().is_some_and(|hold| hold.read) {
            self.release()
        } else {
            Vec::new()
        }
    }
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
        // The reader is looked for when the server asks; a missing one is simply empty.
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
            drive_read_only: drive.as_ref().is_some_and(DriveShare::is_read_only),
            smartcard: smartcard.is_some(),
            card_sign_in: smartcard
                .as_ref()
                .is_some_and(SmartCardShare::signs_in_without_nla),
            webauthn: allowed.webauthn,
            webauthn_prompt: allowed.webauthn_prompt,
            audio_output: allowed.audio_output,
            h264: allowed.h264,
            ..Self::default()
        };
        let config = ChannelConfig {
            clipboard: allowed.clipboard,
            drive,
            smartcard,
            webauthn: None,
            audio_output: allowed.audio_output,
            // The library is named by `offer_h264`.
            h264: None,
        };
        (config, channels, notice)
    }

    /// Lets the server draw with H.264 through `library` when the session turned it on and the
    /// policy allows it (as [`Self::plan`] decided). Without a library (no data folder and no
    /// policy path, or a platform Cisco publishes none for) the session draws as before.
    pub fn offer_h264(&mut self, config: &mut ChannelConfig, library: Option<H264Library>) {
        if !self.h264 {
            return;
        }
        match library {
            Some(library) => config.h264 = Some(library),
            None => {
                self.h264 = false;
                self.h264_unavailable = Some(H264Unavailable::UnsupportedPlatform);
            }
        }
    }

    /// The connection drew without H.264 for this reason, or with it (`None`).
    pub fn connected_h264(&mut self, unavailable: Option<H264Unavailable>) {
        self.h264_unavailable = unavailable;
    }

    /// Why the session asked for H.264 and draws without it (a standing warning).
    pub fn h264_unavailable(&self) -> Option<&H264Unavailable> {
        self.h264_unavailable.as_ref()
    }

    /// Registers WebAuthn redirection in `config` when the session has it on: the platform's
    /// authenticator access, the Allow question when it is on, and the administrator's site
    /// list. Without an authenticator on this computer redirection stays off (a standing
    /// warning). A session with WebAuthn off never asks for the backend.
    pub fn redirect_webauthn(&mut self, config: &mut ChannelConfig, wiring: WebAuthnWiring) {
        if !self.webauthn {
            return;
        }
        let Some(backend) = (wiring.backend)() else {
            self.webauthn = false;
            self.webauthn_unavailable = true;
            return;
        };
        let mut redirect = WebAuthnRedirect::new(backend, wiring.prompter, wiring.remote_host)
            .with_prompt(self.webauthn_prompt);
        if let Some(sites) = wiring.sites {
            redirect = redirect.with_site_filter(sites);
        }
        config.webauthn = Some(redirect);
    }

    /// Whether the server's WebAuthn requests go to a local authenticator.
    #[cfg(test)]
    pub fn redirects_webauthn(&self) -> bool {
        self.webauthn
    }

    /// Whether the session wanted WebAuthn but this computer cannot provide it.
    pub fn webauthn_unavailable(&self) -> bool {
        self.webauthn_unavailable
    }

    /// The server sent WebAuthn requests this computer cannot answer.
    pub fn note_webauthn_unsupported(&mut self) {
        self.webauthn_unsupported = true;
    }

    /// Whether the server sent WebAuthn requests this computer cannot answer.
    pub fn webauthn_unsupported(&self) -> bool {
        self.webauthn_unsupported
    }

    /// Whether a local folder is shared (a standing warning).
    pub fn shares_drive(&self) -> bool {
        self.drive
    }

    /// Whether the shared local folder is read-only (false when no folder is shared).
    pub fn shares_drive_read_only(&self) -> bool {
        self.drive_read_only
    }

    /// Whether a local smart card reader is redirected (a standing warning).
    pub fn shares_smartcard(&self) -> bool {
        self.smartcard
    }

    /// Whether the session turns NLA off to sign in with its smart card (standing warnings,
    /// smart card sign-in without NLA).
    pub fn signs_in_with_card(&self) -> bool {
        self.card_sign_in
    }

    /// The RD Gateway of a connection turned off what `limits` says (`transitus_rdp` already
    /// left those channels out): the clipboard and the shared folder stay off for this tab's
    /// session, and input a paste holds goes on to `session` at once.
    pub fn limit(&mut self, limits: GatewayLimits, session: Option<&RdpSession>) {
        let clipboard = self.clipboard != ClipboardSharing::Off;
        if limits.clipboard_off && clipboard {
            self.clipboard = ClipboardSharing::Off;
            self.gateway_off.clipboard_off = true;
            self.release(session);
        }
        if limits.drive_off && self.drive {
            self.drive = false;
            self.drive_read_only = false;
            self.gateway_off.drive_off = true;
        }
        if limits.webauthn_off && self.webauthn {
            self.webauthn = false;
            self.gateway_off.webauthn_off = true;
        }
    }

    /// What an RD Gateway turned off that this session would have shared (standing warnings).
    pub fn gateway_limits(&self) -> GatewayLimits {
        self.gateway_off
    }

    /// Whether this tab shares what `tightened` forbids; gates that are not a channel say no.
    pub fn uses(&self, tightened: Tightened) -> bool {
        match tightened {
            Tightened::RdpClipboard => self.clipboard.to_remote() || self.clipboard.from_remote(),
            Tightened::RdpDrive => self.drive,
            Tightened::RdpSmartCard => self.smartcard,
            Tightened::RdpSmartCardSignIn => self.card_sign_in,
            Tightened::RdpWebAuthn | Tightened::RdpWebAuthnSites => self.webauthn,
            Tightened::RdpWebAuthnPrompt => self.webauthn && !self.webauthn_prompt,
            Tightened::RdpAudioOutput => self.audio_output,
            Tightened::RdpH264 => self.h264,
            _ => false,
        }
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

    /// Offers the local clipboard's `text` unless it is empty or what was exchanged last; the
    /// task ends with the server's answer. `paste` is the hold the text was read for.
    pub fn local(
        &mut self,
        session: &RdpSession,
        text: Option<String>,
        paste: Option<u64>,
    ) -> Task<Result<(), ClipboardError>> {
        let task = self.offer(session, text);
        if let Some(hold) = paste {
            Self::forward(Some(session), self.paste.read(hold));
        }
        task
    }

    fn offer(
        &mut self,
        session: &RdpSession,
        text: Option<String>,
    ) -> Task<Result<(), ClipboardError>> {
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
        self.paste.offered();
        Task::perform(sent, std::convert::identity)
    }

    /// Input from the display for the server: what goes now, and the hold a paste chord
    /// started (read the clipboard for it, schedule its fallback). A paste reads at once
    /// whatever the debounce says.
    pub fn admit(&mut self, input: Vec<RemoteInputEvent>) -> Admitted {
        let admitted = self.paste.admit(input, self.clipboard.to_remote());
        if admitted.hold.is_some() {
            self.read_at = Some(Instant::now());
        }
        admitted
    }

    /// Whether a paste chord holds input now.
    pub fn holds_input(&self) -> bool {
        self.paste.is_holding()
    }

    /// The server answered an offer of local text (or it failed).
    pub fn answered(&mut self, session: Option<&RdpSession>) {
        Self::forward(session, self.paste.answered());
    }

    /// The fallback of paste hold `hold` is due.
    pub fn expired(&mut self, session: Option<&RdpSession>, hold: u64) {
        Self::forward(session, self.paste.expired(hold));
    }

    /// Sends whatever a paste chord holds now.
    pub fn release(&mut self, session: Option<&RdpSession>) {
        Self::forward(session, self.paste.release());
    }

    fn forward(session: Option<&RdpSession>, input: Vec<RemoteInputEvent>) {
        if let Some(session) = session.filter(|_| !input.is_empty()) {
            session.send_input(input);
        }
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
            ..RdpChannelSettings::default()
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

    /// Acceptance: a session asking for smart card sign-in gets a reader that turns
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
    fn only_the_clipboard_is_shared_unless_the_session_asks() {
        let (config, channels, notice) =
            TabChannels::plan(&RdpChannelSettings::default(), RdpChannelGate::default());
        assert_eq!(
            config,
            ChannelConfig {
                clipboard: ClipboardSharing::Both,
                ..ChannelConfig::default()
            }
        );
        assert!(!channels.shares_drive() && notice.is_none());
        assert!(!channels.shares_smartcard());

        let no_clipboard = RdpChannelGate {
            clipboard: false,
            ..RdpChannelGate::default()
        };
        let (config, _, _) = TabChannels::plan(&RdpChannelSettings::default(), no_clipboard);
        assert_eq!(config, ChannelConfig::default(), "the admin lock wins");
    }

    /// Acceptance: a channel the admin policy turns off stays off whatever the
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
            ..RdpChannelGate::default()
        };
        let (config, mut channels, notice) = TabChannels::plan(&wanted, off);
        assert_eq!(config, ChannelConfig::default());
        assert!(!channels.shares_drive() && notice.is_none());
        assert!(!channels.shares_smartcard());
        assert!(!channels.wants_local(&[click()]));
    }

    /// Audio output is off unless the session turns it on, and the admin lock turns it off
    /// whatever the session says.
    #[test]
    fn audio_output_follows_the_session_and_the_admin_lock_forces_it_off() {
        let (config, channels, _) =
            TabChannels::plan(&RdpChannelSettings::default(), RdpChannelGate::default());
        assert!(!config.audio_output && !channels.uses(Tightened::RdpAudioOutput));

        let playing = RdpChannelSettings {
            audio_output: true,
            ..RdpChannelSettings::default()
        };
        let (config, channels, _) = TabChannels::plan(&playing, RdpChannelGate::default());
        assert!(config.audio_output && channels.uses(Tightened::RdpAudioOutput));

        let locked = RdpChannelGate {
            audio_output: false,
            ..RdpChannelGate::default()
        };
        let (config, channels, notice) = TabChannels::plan(&playing, locked);
        assert!(!config.audio_output, "the admin lock wins");
        assert!(!channels.uses(Tightened::RdpAudioOutput) && notice.is_none());
        assert_eq!(
            config.clipboard,
            ClipboardSharing::Both,
            "only audio is off"
        );
    }

    /// H.264 reaches the connection only when the session turns it on and the policy allows
    /// it; the library place comes from the caller, and none leaves the classic codecs.
    #[test]
    fn h264_follows_the_session_and_the_admin_lock_forces_it_off() {
        let library = || Some(H264Library::at("/data/openh264/libopenh264.so"));
        let (mut config, mut channels, _) =
            TabChannels::plan(&RdpChannelSettings::default(), RdpChannelGate::default());
        channels.offer_h264(&mut config, library());
        assert_eq!(config.h264, None, "off by default");
        assert!(!channels.uses(Tightened::RdpH264));

        let drawing = RdpChannelSettings {
            h264: true,
            ..RdpChannelSettings::default()
        };
        let (mut config, mut channels, _) = TabChannels::plan(&drawing, RdpChannelGate::default());
        assert_eq!(config.h264, None, "named by offer_h264 only");
        channels.offer_h264(&mut config, library());
        assert_eq!(config.h264, library());
        assert!(channels.uses(Tightened::RdpH264));
        assert_eq!(channels.h264_unavailable(), None);

        let locked = RdpChannelGate {
            h264: false,
            ..RdpChannelGate::default()
        };
        let (mut config, mut channels, _) = TabChannels::plan(&drawing, locked);
        channels.offer_h264(&mut config, library());
        assert_eq!(config.h264, None, "the admin lock wins");
        assert!(!channels.uses(Tightened::RdpH264));
        assert_eq!(
            config.clipboard,
            ClipboardSharing::Both,
            "only H.264 is off"
        );

        let (mut config, mut channels, _) = TabChannels::plan(&drawing, RdpChannelGate::default());
        channels.offer_h264(&mut config, None);
        assert_eq!(config.h264, None);
        assert_eq!(
            channels.h264_unavailable(),
            Some(&H264Unavailable::UnsupportedPlatform)
        );
        channels.connected_h264(Some(H264Unavailable::Missing {
            path: "/data/openh264/libopenh264.so".into(),
        }));
        assert!(matches!(
            channels.h264_unavailable(),
            Some(H264Unavailable::Missing { .. })
        ));
    }

    #[test]
    fn a_read_only_folder_is_shared_read_only_and_the_admin_gate_still_applies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut wanted = settings(Some(dir.path().to_owned()));
        let (config, channels, _) = TabChannels::plan(&wanted, RdpChannelGate::default());
        assert!(!config.drive.expect("shared").is_read_only());
        assert!(channels.shares_drive() && !channels.shares_drive_read_only());

        if let Some(drive) = wanted.drive.as_mut() {
            drive.read_only = true;
        }
        let (config, channels, _) = TabChannels::plan(&wanted, RdpChannelGate::default());
        assert!(config.drive.expect("shared").is_read_only() && channels.shares_drive());
        assert!(channels.shares_drive_read_only());

        let no_drive = RdpChannelGate {
            drive_redirection: false,
            ..RdpChannelGate::default()
        };
        let (config, channels, _) = TabChannels::plan(&wanted, no_drive);
        assert!(config.drive.is_none() && !channels.shares_drive());
        assert!(!channels.shares_drive_read_only());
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

    fn key(scancode: Scancode, text: Option<char>, pressed: bool) -> RemoteInputEvent {
        RemoteInputEvent::Key(KeyEvent {
            scancode: Some(scancode),
            text,
            altgraph: false,
            pressed,
        })
    }

    const CTRL: Scancode = Scancode::CONTROL_LEFT;
    const A: Scancode = Scancode::new(0x1E);

    fn ctrl_v() -> [RemoteInputEvent; 2] {
        [key(CTRL, None, true), key(PasteBarrier::V, Some('v'), true)]
    }

    /// Acceptance: the keys of a paste wait for the server to take the local text, then go
    /// in their order, followed by what was typed meanwhile.
    #[test]
    fn a_paste_chord_holds_its_input_until_the_offer_is_answered() {
        let mut barrier = PasteBarrier::default();
        let [ctrl, v] = ctrl_v();
        let admitted = barrier.admit(vec![ctrl, v], true);
        assert_eq!(admitted.send, [ctrl], "keys before the chord go at once");
        let hold = admitted.hold.expect("a hold");

        let later = vec![
            key(PasteBarrier::V, Some('v'), false),
            key(CTRL, None, false),
            key(A, Some('a'), true),
        ];
        assert_eq!(barrier.admit(later.clone(), true), Admitted::default());
        barrier.offered();
        assert!(
            barrier.read(hold).is_empty(),
            "the offer is not answered yet"
        );
        assert!(barrier.is_holding());

        let mut expected = vec![v];
        expected.extend(later);
        assert_eq!(barrier.answered(), expected);
        assert!(!barrier.is_holding());
        let up = key(A, Some('a'), false);
        assert_eq!(barrier.admit(vec![up], true).send, [up]);
        assert!(
            barrier.answered().is_empty(),
            "nothing held, nothing pending"
        );
    }

    #[test]
    fn an_unchanged_clipboard_releases_on_the_read_and_an_earlier_offer_is_awaited() {
        let mut barrier = PasteBarrier::default();
        let [ctrl, v] = ctrl_v();
        let hold = barrier.admit(vec![ctrl, v], true).hold.expect("a hold");
        assert_eq!(barrier.read(hold), [v], "nothing to offer: go");

        // A click offered the text just before; the paste waits for that answer.
        barrier.offered();
        let v_again = key(PasteBarrier::V, Some('v'), true);
        let hold = barrier
            .admit(vec![v_again], true)
            .hold
            .expect("ctrl still down");
        assert!(barrier.read(hold).is_empty());
        assert_eq!(barrier.answered(), [v_again]);
    }

    #[test]
    fn every_paste_chord_holds_and_nothing_else_does() {
        let insert = key(PasteBarrier::INSERT, None, true);
        let shift = key(Scancode::SHIFT_RIGHT, None, true);
        let ctrl_right = key(Scancode::CONTROL_RIGHT, None, true);
        let v = key(PasteBarrier::V, Some('V'), true);
        let pastes = [
            vec![shift, insert],
            vec![ctrl_right, shift, v],
            // A layout with V elsewhere: the typed text decides.
            vec![
                key(CTRL, None, true),
                key(Scancode::new(0x34), Some('v'), true),
            ],
            // No text (an IME, a dead key state): the key position decides.
            vec![key(CTRL, None, true), key(PasteBarrier::V, None, true)],
        ];
        for input in pastes {
            let mut barrier = PasteBarrier::default();
            let last = *input.last().expect("a key");
            let admitted = barrier.admit(input.clone(), true);
            assert!(admitted.hold.is_some(), "{input:?}");
            assert_eq!(barrier.release(), [last]);
        }

        let typing = [
            vec![v],
            vec![ctrl_right, insert],
            vec![shift, key(A, Some('A'), true)],
            vec![key(CTRL, None, true), key(PasteBarrier::V, Some('k'), true)],
            vec![key(CTRL, None, true), key(CTRL, None, false), v],
            vec![
                key(CTRL, None, true),
                key(PasteBarrier::V, Some('v'), false),
            ],
            vec![
                key(CTRL, None, true),
                click(),
                RemoteInputEvent::PointerMove { x: 2, y: 2 },
            ],
        ];
        for input in typing {
            let mut barrier = PasteBarrier::default();
            let admitted = barrier.admit(input.clone(), true);
            assert_eq!(admitted.send, input);
            assert!(admitted.hold.is_none() && !barrier.is_holding());
        }

        let mut barrier = PasteBarrier::default();
        let admitted = barrier.admit(ctrl_v().to_vec(), false);
        assert_eq!(admitted.send, ctrl_v(), "sending is off: never held");
        assert!(admitted.hold.is_none());
    }

    /// Keys never stick: the fallback and a release let the held input go, and a stale
    /// fallback or read does not touch a later hold.
    #[test]
    fn the_fallback_and_a_release_let_the_held_input_go() {
        let mut barrier = PasteBarrier::default();
        let [ctrl, v] = ctrl_v();
        let first = barrier.admit(vec![ctrl, v], true).hold.expect("a hold");
        barrier.offered();
        assert!(barrier.expired(first + 1).is_empty(), "not this hold");
        assert_eq!(barrier.expired(first), [v]);
        assert!(barrier.read(first).is_empty() && barrier.answered().is_empty());

        let v_again = key(PasteBarrier::V, Some('v'), true);
        let second = barrier.admit(vec![v_again], true).hold.expect("a new hold");
        assert_ne!(first, second);
        assert!(barrier.expired(first).is_empty() && barrier.read(first).is_empty());
        assert!(barrier.is_holding());
        assert_eq!(barrier.release(), [v_again]);
        assert!(barrier.release().is_empty() && barrier.expired(second).is_empty());
    }

    #[test]
    fn a_paste_holds_only_with_sending_on_and_counts_as_the_read_of_a_refocus() {
        let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
        let admitted = channels.admit(ctrl_v().to_vec());
        assert!(admitted.hold.is_some() && channels.holds_input());
        assert!(!channels.wants_refocus(), "the paste just read it");
        channels.release(None);
        assert!(!channels.holds_input());

        let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
        channels.clipboard = ClipboardSharing::FromRemote;
        let admitted = channels.admit(ctrl_v().to_vec());
        assert_eq!(admitted.send, ctrl_v());
        assert!(admitted.hold.is_none() && !channels.holds_input());
    }
}
