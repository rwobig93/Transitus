//! RDP virtual channels of one tab: what the session shares and its clipboard.
//!
//! - **What is shared** ([`TabChannels::plan`]): the stored session's channel settings with
//!   everything the admin policy turns off removed (`RdpChannelGate`), decided when the session
//!   starts, so a policy applies to every connect whatever the session says. A folder that
//!   cannot be shared (gone, not a folder, a whole disk) is left out and reported; the session
//!   still connects.
//! - **Clipboard from the server:** `RdpEvent::ClipboardOffered` asks for the text through the
//!   `ClipboardBridge` (timeout, 16 MiB cap), and it lands on the local clipboard. Only while
//!   the tab is in use (its display holds the keyboard, or did a moment ago); another copy is
//!   dropped, never fetched later.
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
//! - **H.264 graphics:** off by default; the server may draw through the graphics pipeline with
//!   H.264 (the admin policy wins).
//!
//! Directions that are off are refused again by `transitus_rdp` itself. Clipboard text is never
//! logged.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use iced::Task;
use transitus_core::model::{ClipboardSharing, RdpChannelGate, RdpChannelSettings};
use transitus_core::settings::Tightened;
use transitus_core::sync::MutexExt;
use transitus_display::{
    ClipboardBridge, ClipboardContent, ClipboardError, KeyEvent, RemoteInputEvent, Scancode,
};
use transitus_rdp::{
    ChannelConfig, ClipboardFailure, DriveShare, GatewayLimits, RdpInput, RdpSession,
    SmartCardShare, WebAuthnRedirect,
};

use super::Message;
use super::webauthn::WebAuthnWiring;
use crate::strings;
use crate::workspace::TabId;

/// Clipboard reads closer together than this count as one.
const READ_DEBOUNCE: Duration = Duration::from_millis(300);

/// How long a copy on the server is left alone: a local offer in this time would make this
/// computer the clipboard owner and supersede it.
const REMOTE_SETTLE: Duration = Duration::from_secs(1);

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
    /// The server may draw through the graphics pipeline even without H.264.
    graphics_pipeline: bool,
    /// What an RD Gateway turned off that the session would have shared.
    gateway_off: GatewayLimits,
    bridge: ClipboardBridge,
    /// The text exchanged last, either way: not offered back to where it came from.
    last: Option<String>,
    /// When the local clipboard was last read for an offer.
    read_at: Option<Instant>,
    /// When the server last copied text.
    remote_at: Option<Instant>,
    /// The server's current copy may still be requested once more after a refusal.
    retry: bool,
    paste: SharedBarrier,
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

    /// Passes typed `events` on unless a hold is waiting, which they join in order. Typed input
    /// never starts a hold, so no paste chord is looked for in it.
    pub fn queue(&mut self, events: Vec<RemoteInputEvent>) -> Option<Vec<RemoteInputEvent>> {
        match &mut self.hold {
            Some(hold) => {
                hold.events.extend(events);
                None
            }
            None => Some(events),
        }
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

/// A [`PasteBarrier`] that the tab's body shares with its channels, so text a send types goes
/// out in order with the input of the display instead of past what a paste holds.
#[derive(Clone, Debug, Default)]
pub struct SharedBarrier(Arc<Mutex<PasteBarrier>>);

impl SharedBarrier {
    pub fn barrier(&self) -> MutexGuard<'_, PasteBarrier> {
        self.0.lock_recover()
    }

    /// Queues `events` for the session behind `input`: behind what a paste holds, else at once.
    /// False when the session's queue is full.
    pub fn send(&self, input: &RdpInput, events: Vec<RemoteInputEvent>) -> bool {
        match self.barrier().queue(events) {
            Some(events) => input.send(events),
            None => true,
        }
    }
}

impl PartialEq for SharedBarrier {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for SharedBarrier {}

/// Drops pointer moves a later move of the same batch makes pointless, so a display that
/// is busy (or ignoring input) does not queue one server round trip per mouse sample.
struct PointerCoalescer;

impl PointerCoalescer {
    /// `input` with each run of consecutive pointer moves cut to its last one; every other
    /// event keeps its place.
    fn coalesce(input: Vec<RemoteInputEvent>) -> Vec<RemoteInputEvent> {
        let mut kept: Vec<RemoteInputEvent> = Vec::with_capacity(input.len());
        for event in input {
            let replaces = matches!(event, RemoteInputEvent::PointerMove { .. })
                && matches!(kept.last(), Some(RemoteInputEvent::PointerMove { .. }));
            if replaces {
                kept.pop();
            }
            kept.push(event);
        }
        kept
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
            graphics_pipeline: allowed.graphics_pipeline,
            ..Self::default()
        };
        let config = ChannelConfig {
            clipboard: allowed.clipboard,
            drive,
            smartcard,
            webauthn: None,
            audio_output: allowed.audio_output,
            h264: allowed.h264,
        };
        (config, channels, notice)
    }

    /// Whether the session asks the server to draw through the graphics pipeline even without
    /// H.264 (the pipeline then also carries H.264 when that is on).
    pub fn graphics_pipeline(&self) -> bool {
        self.graphics_pipeline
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
        self.note_offer(Instant::now());
        self.request(session, tab, generation)
    }

    /// A fresh remote copy: it gets one retry and shields itself from a local offer.
    fn note_offer(&mut self, now: Instant) {
        self.remote_at = Some(now);
        self.retry = true;
    }

    fn request(&mut self, session: &RdpSession, tab: TabId, generation: u64) -> Task<Message> {
        let request = session.request_clipboard();
        let received = self.bridge.receive_classified(
            async move { request.await.map(ClipboardContent::Text) },
            |failure| *failure == ClipboardFailure::Refused,
        );
        Task::perform(received, move |result| Message::ClipboardReceived {
            tab,
            generation,
            result: result.map(|ClipboardContent::Text(text)| text),
        })
    }

    /// The server's text arrived (or failed): put it on the local clipboard.
    /// A server that refused is asked once more for the same copy.
    pub fn received(
        &mut self,
        session: Option<&RdpSession>,
        tab: TabId,
        generation: u64,
        result: Result<String, ClipboardError>,
    ) -> Task<Message> {
        match result {
            Ok(text) => {
                self.retry = false;
                self.last = Some(text.clone());
                iced::clipboard::write(text)
            }
            Err(err) => {
                tracing::warn!(error = %strings::rdp_clipboard_failed(&err), "RDP clipboard");
                match session {
                    Some(session) if self.take_retry(&err) => {
                        self.request(session, tab, generation)
                    }
                    _ => Task::none(),
                }
            }
        }
    }

    /// Whether `err` is a refusal of a copy that has not been retried yet; spends the retry.
    fn take_retry(&mut self, err: &ClipboardError) -> bool {
        matches!(err, ClipboardError::Refused) && std::mem::take(&mut self.retry)
    }

    /// Whether the server copied text so recently that a local offer would take the clipboard
    /// from it.
    fn remote_recent(&self, now: Instant) -> bool {
        self.remote_at
            .is_some_and(|at| now.saturating_duration_since(at) < REMOTE_SETTLE)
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
        if !self.clipboard.to_remote() || recent || self.remote_recent(now) {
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
            Self::forward(Some(session), self.paste.barrier().read(hold));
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
        if !self.clipboard.to_remote()
            || self.last.as_deref() == Some(text.as_str())
            || self.remote_recent(Instant::now())
        {
            return Task::none();
        }
        self.last = Some(text.clone());
        let offer = |content| {
            let ClipboardContent::Text(text) = content;
            session.send_clipboard(text)
        };
        let sent = self.bridge.send(ClipboardContent::Text(text), offer);
        self.paste.barrier().offered();
        Task::perform(sent, std::convert::identity)
    }

    /// Input from the display for the server: what goes now, and the hold a paste chord
    /// started (read the clipboard for it, schedule its fallback). A paste reads at once
    /// whatever the debounce says.
    pub fn admit(&mut self, input: Vec<RemoteInputEvent>) -> Admitted {
        let started = Instant::now();
        let received = input.len();
        let input = PointerCoalescer::coalesce(input);
        let admitted = self
            .paste
            .barrier()
            .admit(input, self.clipboard.to_remote());
        if admitted.hold.is_some() {
            self.read_at = Some(Instant::now());
        }
        tracing::debug!(
            received,
            sent = admitted.send.len(),
            micros = started.elapsed().as_micros(),
            "RDP input admitted"
        );
        admitted
    }

    /// The barrier typed text queues behind, shared with the tab's body.
    pub fn typing(&self) -> SharedBarrier {
        self.paste.clone()
    }

    /// Whether a paste chord holds input now.
    pub fn holds_input(&self) -> bool {
        self.paste.barrier().is_holding()
    }

    /// The server answered an offer of local text (or it failed).
    pub fn answered(&mut self, session: Option<&RdpSession>) {
        Self::forward(session, self.paste.barrier().answered());
    }

    /// The fallback of paste hold `hold` is due.
    pub fn expired(&mut self, session: Option<&RdpSession>, hold: u64) {
        Self::forward(session, self.paste.barrier().expired(hold));
    }

    /// Sends whatever a paste chord holds now.
    pub fn release(&mut self, session: Option<&RdpSession>) {
        Self::forward(session, self.paste.barrier().release());
    }

    fn forward(session: Option<&RdpSession>, input: Vec<RemoteInputEvent>) {
        if let Some(session) = session.filter(|_| !input.is_empty()) {
            session.send_input(input);
        }
    }
}

#[cfg(test)]
mod tests;
