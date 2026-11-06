//! Desktop size and scale negotiation (MS-RDPEDISP): what to ask the server for when the
//! widget asks for a [`DisplayRequest`] ([`DesktopLayout`]), when to send it
//! ([`ResizeNegotiator`]: debounced, only while the display control channel is open) and which
//! desktop scale is in effect.
//!
//! # The negotiated scale is the server's
//!
//! RDP has no "scale applied" reply. The server announcing the display control channel (its
//! capabilities PDU, Windows 8.1 / Server 2012 R2 and later) is the signal that it applies
//! the desktop scale factor of a monitor layout (and, on those versions, of the connect-time
//! core data). Until then, and for servers that never announce it, the negotiated scale is
//! 100 % and the widget scales the image instead (HiDPI blur design-around, known-issues.md).
//! A per-session scale override replaces the OS scale in every request (xrdp and other
//! servers that ignore the factor are the reason it exists).

use std::time::Duration;

use tokio::time::Instant;
use transitus_display::DisplayRequest;

/// How long the requested size must stay the same before it is sent.
pub const RESIZE_DEBOUNCE: Duration = Duration::from_millis(300);

/// A desktop size and scale as RDP allows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DesktopLayout {
    pub width: u16,
    pub height: u16,
    /// Desktop scale factor in percent.
    pub scale_percent: u32,
}

impl Default for DesktopLayout {
    fn default() -> Self {
        Self {
            width: 1024,
            height: 768,
            scale_percent: 100,
        }
    }
}

impl DesktopLayout {
    /// Smallest and largest side (MS-RDPEDISP 2.2.2.2.1).
    pub const MIN_SIDE: u32 = 200;
    pub const MAX_SIDE: u32 = 8192;
    /// Scale factors outside this range are ignored by the server.
    pub const MIN_SCALE: u32 = 100;
    pub const MAX_SCALE: u32 = 500;

    /// The layout to ask for when the widget asks for `request`: an even width, both sides
    /// within 200..=8192, the scale from `scale_override` (percent) or the request, within
    /// 100..=500 %.
    pub fn from_request(request: DisplayRequest, scale_override: Option<u32>) -> Self {
        let side = |value: u32| value.clamp(Self::MIN_SIDE, Self::MAX_SIDE);
        let width = side(request.width) & !1;
        let scale = scale_override.unwrap_or_else(|| request.scale_percent());
        Self {
            width: u16::try_from(width).unwrap_or(u16::MAX),
            height: u16::try_from(side(request.height)).unwrap_or(u16::MAX),
            scale_percent: scale.clamp(Self::MIN_SCALE, Self::MAX_SCALE),
        }
    }

    /// The scale as a factor (1.0 = 100 %).
    pub fn scale(&self) -> f32 {
        self.scale_percent as f32 / 100.0
    }
}

/// Decides when a new layout goes to the server. Plain state driven by the session loop.
#[derive(Debug)]
pub struct ResizeNegotiator {
    /// What the server was last asked for (the connect-time layout at first).
    sent: DesktopLayout,
    pending: Option<(DesktopLayout, Instant)>,
    scale_override: Option<u32>,
    /// The display control channel is open (capabilities received).
    dynamic: bool,
    debounce: Duration,
    /// The layout never follows the widget (multi-monitor sessions, `multimonitor`).
    fixed: bool,
}

impl ResizeNegotiator {
    pub fn new(initial: DesktopLayout, scale_override: Option<u32>) -> Self {
        Self {
            sent: initial,
            pending: None,
            scale_override,
            dynamic: false,
            debounce: RESIZE_DEBOUNCE,
            fixed: false,
        }
    }

    /// Keeps `initial` for good: widget requests are ignored (RDP multi-monitor monitor windows have the
    /// size of their monitors; the monitor layout is sent separately).
    #[must_use]
    pub fn fixed(mut self) -> Self {
        self.fixed = true;
        self
    }

    /// The per-session scale override in percent.
    pub fn scale_override(&self) -> Option<u32> {
        self.scale_override
    }

    /// The layout to connect (or reconnect) with: the newest request, sent or not.
    pub fn connect_layout(&self) -> DesktopLayout {
        self.pending.map_or(self.sent, |(layout, _)| layout)
    }

    /// A new connection starts: the display control channel is closed again and the layout
    /// it connects with counts as sent.
    pub fn reset(&mut self, connected_with: DesktopLayout) {
        self.sent = connected_with;
        self.pending = None;
        self.dynamic = false;
    }

    /// The widget asked for `request` at `now`.
    pub fn request(&mut self, request: DisplayRequest, now: Instant) {
        if self.fixed {
            return;
        }
        let layout = DesktopLayout::from_request(request, self.scale_override);
        self.pending = (layout != self.sent).then_some((layout, now + self.debounce));
    }

    /// The server opened the display control channel.
    pub fn set_dynamic(&mut self) {
        self.dynamic = true;
    }

    pub fn is_dynamic(&self) -> bool {
        self.dynamic
    }

    /// When the pending layout is due, if it can be sent at all.
    pub fn deadline(&self) -> Option<Instant> {
        self.pending
            .filter(|_| self.dynamic)
            .map(|(_, deadline)| deadline)
    }

    /// The layout to send now, if one is due; it then counts as sent.
    pub fn take_due(&mut self, now: Instant) -> Option<DesktopLayout> {
        let deadline = self.deadline()?;
        if now < deadline {
            return None;
        }
        let (layout, _) = self.pending.take()?;
        self.sent = layout;
        Some(layout)
    }

    /// The desktop scale in effect (see the module docs).
    pub fn negotiated_scale(&self) -> f32 {
        if self.dynamic { self.sent.scale() } else { 1.0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(width: u32, height: u32, scale: f32) -> DisplayRequest {
        DisplayRequest {
            width,
            height,
            scale,
        }
    }

    #[test]
    fn requests_are_rounded_to_what_rdp_allows() {
        let l = DesktopLayout::from_request(request(1921, 1081, 1.5), None);
        assert_eq!((l.width, l.height, l.scale_percent), (1920, 1081, 150));
        let l = DesktopLayout::from_request(request(10, 9000, 9.0), None);
        assert_eq!((l.width, l.height, l.scale_percent), (200, 8192, 500));
        let l = DesktopLayout::from_request(request(8193, 300, 0.5), None);
        assert_eq!((l.width, l.scale_percent), (8192, 100));
        let l = DesktopLayout::from_request(request(800, 600, 2.0), Some(125));
        assert_eq!(l.scale_percent, 125, "the override wins over the OS scale");
    }

    #[test]
    fn resizes_are_debounced_and_only_the_last_one_is_sent() {
        let start = Instant::now();
        let mut n = ResizeNegotiator::new(DesktopLayout::default(), None);
        n.set_dynamic();
        n.request(request(1000, 700, 1.0), start);
        n.request(request(1200, 800, 1.0), start + Duration::from_millis(100));

        assert_eq!(n.take_due(start + Duration::from_millis(399)), None);
        let sent = n.take_due(start + Duration::from_millis(400)).expect("due");
        assert_eq!((sent.width, sent.height), (1200, 800));
        assert_eq!(
            n.take_due(start + Duration::from_secs(5)),
            None,
            "sent once"
        );
    }

    #[test]
    fn nothing_is_sent_before_the_display_control_channel_opens() {
        let start = Instant::now();
        let mut n = ResizeNegotiator::new(DesktopLayout::default(), None);
        n.request(request(1600, 900, 2.0), start);
        assert_eq!(n.deadline(), None);
        assert_eq!(n.take_due(start + Duration::from_secs(1)), None);
        assert_eq!(n.connect_layout().width, 1600, "a reconnect uses it");

        n.set_dynamic();
        assert_eq!(
            n.take_due(start + Duration::from_secs(1)).map(|l| l.width),
            Some(1600)
        );
    }

    #[test]
    fn a_fixed_layout_ignores_widget_requests() {
        let start = Instant::now();
        let initial = DesktopLayout {
            width: 3840,
            height: 1080,
            scale_percent: 150,
        };
        let mut n = ResizeNegotiator::new(initial, Some(125)).fixed();
        n.set_dynamic();
        n.request(request(800, 600, 1.0), start);
        assert_eq!(n.deadline(), None);
        assert_eq!(n.connect_layout(), initial, "reconnects keep it too");
        assert_eq!(n.scale_override(), Some(125));
    }

    #[test]
    fn asking_for_the_current_layout_sends_nothing() {
        let start = Instant::now();
        let mut n = ResizeNegotiator::new(DesktopLayout::default(), None);
        n.set_dynamic();
        n.request(request(1024, 768, 1.0), start);
        assert_eq!(n.deadline(), None);
    }

    #[test]
    fn the_scale_is_the_servers_only_once_it_can_apply_it() {
        let start = Instant::now();
        let initial = DesktopLayout {
            scale_percent: 200,
            ..DesktopLayout::default()
        };
        let mut n = ResizeNegotiator::new(initial, None);
        assert_eq!(n.negotiated_scale(), 1.0);
        n.set_dynamic();
        assert_eq!(n.negotiated_scale(), 2.0);
        n.request(request(1024, 768, 1.5), start);
        n.take_due(start + RESIZE_DEBOUNCE).expect("due");
        assert_eq!(n.negotiated_scale(), 1.5);

        n.reset(initial);
        assert_eq!(n.negotiated_scale(), 1.0, "a new connection starts over");
    }
}
