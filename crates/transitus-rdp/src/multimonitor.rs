//! Multi-monitor sessions (7-3): the desktop spread over several local monitors, one monitor
//! window each ([`MultiMonitor`]).
//!
//! # Spike findings (IronRDP 2026-07 release train, versions pinned in Cargo.toml)
//!
//! - **Supported:** `ironrdp-displaycontrol` 0.8 builds the MS-RDPEDISP monitor layout PDU for
//!   up to 16 monitors, each with its position, size, orientation and desktop scale factor
//!   (exactly one primary, at (0, 0)). `ActiveStage::encode_resize` only sends one primary
//!   monitor, so the layout is encoded here and sent with `ActiveStage::encode_dvc_messages`
//!   once the server opened the display control channel.
//! - **Not supported:** the connect-time monitor data (TS_UD_CS_MONITOR and _EX): the connector
//!   (`vendor/ironrdp-connector`) always sends none. A multi-monitor session therefore connects
//!   with the primary monitor alone and switches to the layout as soon as display control
//!   opens: the desktop grows to the layout's bounding box in a Deactivate-Reactivate
//!   sequence. The size has to change: xrdp 0.9 ignores a layout of the current desktop size,
//!   so connecting at the bounding box would never apply the monitors there.
//! - **Until then** (and for good on a server without display control: before Windows 8.1 /
//!   Server 2012 R2, or with it disabled) the server's desktop is the primary monitor only. It
//!   is drawn in the primary's window at its place in the layout ([`MultiMonitor::server_origin`];
//!   pointer positions are shifted back the same way) and the other windows stay black. Span
//!   mode connects at the bounding box directly, so it needs no display control.
//! - The server's own Monitor Layout PDU is not surfaced by `ironrdp-session`, and the maximum
//!   monitor count of the display control capabilities is private in
//!   `ironrdp-displaycontrol`: the layout asked for is the one shown locally, and a server
//!   that picks another desktop size leaves the part of a monitor it does not cover black.
//!
//! # Scale
//!
//! Each monitor asks for its own OS scale as its desktop scale factor (mixed-DPI layouts,
//! known-issues.md), or the session's scale override for all of them. Sizes are physical
//! pixels, so the windows draw the desktop 1:1. The device scale factor stays 100 %, as
//! IronRDP's own single-monitor PDU sends it.

use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_displaycontrol::pdu::{
    DeviceScaleFactor, DisplayControlMonitorLayout, DisplayControlPdu, MonitorLayoutEntry,
    MonitorOrientation,
};
use ironrdp_session::{ActiveStage, SessionError, SessionErrorExt as _, SessionResult};
use ironrdp_svc::ChannelFlags;
use transitus_display::{Monitor, MonitorLayout, RemoteInputEvent};

use crate::display::DesktopLayout;
use crate::error::RdpError;

/// How a multi-monitor session shows its desktop.
#[derive(Clone, Debug, PartialEq)]
pub struct MultiMonitor {
    layout: MonitorLayout,
    span: bool,
}

impl MultiMonitor {
    /// One remote monitor per monitor of `layout`; with `span`, one remote monitor covering
    /// them all (the server sees a single wide desktop, as `mstsc /span` does).
    pub fn new(layout: MonitorLayout, span: bool) -> Self {
        Self { layout, span }
    }

    pub fn layout(&self) -> &MonitorLayout {
        &self.layout
    }

    pub fn is_span(&self) -> bool {
        self.span
    }

    /// The desktop to connect with (see the module docs): the primary monitor (the bounding
    /// box in span mode), at the primary monitor's scale.
    pub fn connect_desktop(&self, scale_override: Option<u32>) -> DesktopLayout {
        let primary = self.layout.primary();
        let (width, height) = if self.span {
            self.layout.size()
        } else {
            (primary.width, primary.height)
        };
        let side = |value: u32| {
            u16::try_from(value.clamp(DesktopLayout::MIN_SIDE, DesktopLayout::MAX_SIDE))
                .unwrap_or(u16::MAX)
        };
        DesktopLayout {
            width: side(width) & !1,
            height: side(height),
            scale_percent: scale_of(self.layout.primary(), scale_override),
        }
    }

    /// Where the top-left of a server desktop of `size` lies in the layout's desktop: at the
    /// primary monitor's place while the server shows the primary alone (the connect-time
    /// desktop, see the module docs), else at (0, 0).
    pub fn server_origin(&self, size: (u32, u32)) -> (u32, u32) {
        let connected = self.connect_desktop(None);
        let primary_only = (u32::from(connected.width), u32::from(connected.height));
        if self.span || self.layout.len() < 2 || size != primary_only {
            return (0, 0);
        }
        self.layout
            .desktop_rect(0)
            .map_or((0, 0), |rect| (rect.x, rect.y))
    }

    /// The monitor layout PDU: positions relative to the primary, even widths within
    /// 200..=8192, each monitor's scale (or `scale_override`) within 100..=500 %.
    pub fn monitor_layout(
        &self,
        scale_override: Option<u32>,
    ) -> Result<DisplayControlMonitorLayout, RdpError> {
        let encode = |e: ironrdp_core::EncodeError| RdpError::Protocol(e.to_string());
        let entries = if self.span {
            let (width, height) = self.layout.size();
            vec![
                entry(
                    width,
                    height,
                    true,
                    scale_of(self.layout.primary(), scale_override),
                )
                .map_err(encode)?,
            ]
        } else {
            let mut entries = Vec::with_capacity(self.layout.len());
            for (index, monitor) in self.layout.monitors().iter().enumerate() {
                let entry = entry(
                    monitor.width,
                    monitor.height,
                    index == 0,
                    scale_of(monitor, scale_override),
                )
                .map_err(encode)?;
                let entry = match self.layout.offset_from_primary(index) {
                    Some((left, top)) if index > 0 => {
                        entry.with_position(left, top).map_err(encode)?
                    }
                    _ => entry,
                };
                entries.push(entry);
            }
            entries
        };
        DisplayControlMonitorLayout::new(&entries).map_err(encode)
    }
}

/// `events` with their pointer positions (layout desktop pixels) moved into a server desktop
/// whose top-left is at `origin` of the layout ([`MultiMonitor::server_origin`]); positions
/// left of or above it are clamped to its edge, so no button release is lost.
pub(crate) fn to_server(
    mut events: Vec<RemoteInputEvent>,
    origin: (u32, u32),
) -> Vec<RemoteInputEvent> {
    if origin == (0, 0) {
        return events;
    }
    for event in &mut events {
        match event {
            RemoteInputEvent::PointerMove { x, y }
            | RemoteInputEvent::PointerButton { x, y, .. }
            | RemoteInputEvent::Wheel { x, y, .. } => {
                *x = x.saturating_sub(origin.0);
                *y = y.saturating_sub(origin.1);
            }
            RemoteInputEvent::Key(_) => {}
        }
    }
    events
}

/// A monitor's desktop scale in percent, within what the server accepts.
fn scale_of(monitor: &Monitor, scale_override: Option<u32>) -> u32 {
    scale_override
        .unwrap_or_else(|| monitor.scale_percent())
        .clamp(DesktopLayout::MIN_SCALE, DesktopLayout::MAX_SCALE)
}

fn entry(
    width: u32,
    height: u32,
    primary: bool,
    scale_percent: u32,
) -> ironrdp_core::EncodeResult<MonitorLayoutEntry> {
    let (width, height) = MonitorLayoutEntry::adjust_display_size(width, height);
    let entry = if primary {
        MonitorLayoutEntry::new_primary(width, height)?
    } else {
        MonitorLayoutEntry::new_secondary(width, height)?
    };
    let orientation = if width >= height {
        MonitorOrientation::Landscape
    } else {
        MonitorOrientation::Portrait
    };
    Ok(entry
        .with_orientation(orientation)
        .with_desktop_scale_factor(scale_percent)?
        .with_device_scale_factor(DeviceScaleFactor::Scale100Percent))
}

/// The frame carrying `layout` on the display control channel; `None` while the channel is
/// not open.
pub(crate) fn encode(
    stage: &mut ActiveStage,
    layout: DisplayControlMonitorLayout,
) -> Option<SessionResult<Vec<u8>>> {
    let channel_id = stage
        .get_dvc::<DisplayControlClient>()
        .and_then(|channel| channel.channel_id())?;
    tracing::debug!(
        monitors = layout.monitors().len(),
        "requesting an RDP monitor layout"
    );
    let pdu = DisplayControlPdu::from(layout);
    let messages = match ironrdp_dvc::encode_dvc_messages(
        channel_id,
        vec![Box::new(pdu)],
        ChannelFlags::empty(),
    ) {
        Ok(messages) => messages,
        Err(err) => return Some(Err(SessionError::encode(err))),
    };
    Some(stage.encode_dvc_messages(messages))
}

#[cfg(test)]
mod tests {
    use ironrdp_core::{Decode as _, ReadCursor, encode_vec};

    use super::*;

    fn monitor(x: i32, y: i32, width: u32, height: u32, scale: f32, primary: bool) -> Monitor {
        Monitor {
            name: String::new(),
            x,
            y,
            width,
            height,
            scale,
            primary,
        }
    }

    /// A 150 % primary, a 100 % monitor to its left sitting 200 px lower (odd width), and a
    /// portrait 125 % monitor to the right, 300 px higher.
    fn mixed() -> MonitorLayout {
        MonitorLayout::new([
            monitor(2880, -300, 1440, 2560, 1.25, false),
            monitor(0, 0, 2880, 1800, 1.5, true),
            monitor(-1921, 200, 1921, 1080, 1.0, false),
        ])
        .expect("layout")
    }

    /// One monitor as decoded from the wire: primary, position, size, desktop scale.
    type Wire = (bool, (i32, i32), (u32, u32), u32);

    /// What goes on the wire, decoded back (the device scale is checked to be 100 %).
    fn wire(layout: &DisplayControlMonitorLayout) -> Vec<Wire> {
        let bytes = encode_vec(layout).expect("encode");
        let decoded =
            DisplayControlMonitorLayout::decode(&mut ReadCursor::new(&bytes)).expect("decode");
        decoded
            .monitors()
            .iter()
            .map(|m| {
                assert_eq!(
                    m.device_scale_factor(),
                    Some(DeviceScaleFactor::Scale100Percent)
                );
                (
                    m.is_primary(),
                    m.position().expect("valid position"),
                    m.dimensions(),
                    m.desktop_scale_factor().expect("valid scale"),
                )
            })
            .collect()
    }

    #[test]
    fn a_mixed_dpi_offset_layout_encodes_positions_relative_to_the_primary_and_each_scale() {
        let pdu = MultiMonitor::new(mixed(), false)
            .monitor_layout(None)
            .expect("layout pdu");
        assert_eq!(
            wire(&pdu),
            [
                (true, (0, 0), (2880, 1800), 150),
                // The odd width is rounded down; the position stays.
                (false, (-1921, 200), (1920, 1080), 100),
                (false, (2880, -300), (1440, 2560), 125),
            ]
        );
        let orientations: Vec<_> = pdu.monitors().iter().map(|m| m.orientation()).collect();
        assert_eq!(
            orientations,
            [
                Some(MonitorOrientation::Landscape),
                Some(MonitorOrientation::Landscape),
                Some(MonitorOrientation::Portrait)
            ]
        );
    }

    #[test]
    fn the_scale_override_applies_to_every_monitor_within_range() {
        let pdu = MultiMonitor::new(mixed(), false)
            .monitor_layout(Some(900))
            .expect("layout pdu");
        assert!(wire(&pdu).iter().all(|m| m.3 == 500));
        let low = MonitorLayout::new([monitor(0, 0, 800, 600, 0.5, true)]).expect("layout");
        let pdu = MultiMonitor::new(low, false)
            .monitor_layout(None)
            .expect("pdu");
        assert_eq!(wire(&pdu)[0].3, 100);
    }

    #[test]
    fn span_mode_sends_one_primary_monitor_covering_the_bounding_box() {
        let span = MultiMonitor::new(mixed(), true);
        let pdu = span.monitor_layout(None).expect("layout pdu");
        // Bounds: x -1921..4320, y -300..2260; the width is capped at 8192 and even.
        assert_eq!(wire(&pdu), [(true, (0, 0), (6240, 2560), 150)]);
        assert!(span.is_span());
    }

    #[test]
    fn separate_monitors_connect_with_the_primary_and_span_with_the_bounding_box() {
        let multi = MultiMonitor::new(mixed(), false);
        assert_eq!(
            multi.connect_desktop(None),
            DesktopLayout {
                width: 2880,
                height: 1800,
                scale_percent: 150
            }
        );
        assert_eq!(
            MultiMonitor::new(mixed(), true).connect_desktop(None),
            DesktopLayout {
                width: 6240,
                height: 2560,
                scale_percent: 150
            }
        );
        let wide =
            MonitorLayout::new((0..3).map(|i| monitor(i * 3841, 0, 3841, 2160, 1.0, i == 0)))
                .expect("layout");
        let desktop = MultiMonitor::new(wide, true).connect_desktop(Some(125));
        assert_eq!(
            (desktop.width, desktop.height, desktop.scale_percent),
            (8192, 2160, 125),
            "capped and even"
        );
    }

    #[test]
    fn a_primary_only_desktop_sits_at_the_primarys_place_in_the_layout() {
        let multi = MultiMonitor::new(mixed(), false);
        // Connected (or no display control): the primary alone, 1921 px right, 300 px down.
        assert_eq!(multi.server_origin((2880, 1800)), (1921, 300));
        // The layout was applied: the server desktop is the bounding box.
        assert_eq!(multi.server_origin((6240, 2560)), (0, 0));
        assert_eq!(
            MultiMonitor::new(mixed(), true).server_origin((2880, 1800)),
            (0, 0)
        );
        let single = MonitorLayout::new([monitor(-500, 0, 1024, 768, 1.0, true)]).expect("one");
        assert_eq!(
            MultiMonitor::new(single, false).server_origin((1024, 768)),
            (0, 0)
        );
    }

    #[test]
    fn pointer_positions_move_into_the_server_desktop_and_clamp_at_its_edge() {
        use transitus_display::{KeyEvent, PointerButton, Scancode};

        let key = RemoteInputEvent::Key(KeyEvent {
            scancode: Some(Scancode::new(0x1E)),
            text: Some('a'),
            pressed: true,
        });
        let events = vec![
            RemoteInputEvent::PointerMove { x: 2000, y: 400 },
            RemoteInputEvent::PointerButton {
                button: PointerButton::Left,
                pressed: false,
                x: 10,
                y: 10,
            },
            RemoteInputEvent::Wheel {
                x: 1921,
                y: 300,
                delta_x: 0,
                delta_y: -120,
            },
            key,
        ];
        assert_eq!(
            to_server(events.clone(), (1921, 300)),
            [
                RemoteInputEvent::PointerMove { x: 79, y: 100 },
                RemoteInputEvent::PointerButton {
                    button: PointerButton::Left,
                    pressed: false,
                    x: 0,
                    y: 0,
                },
                RemoteInputEvent::Wheel {
                    x: 0,
                    y: 0,
                    delta_x: 0,
                    delta_y: -120,
                },
                key,
            ]
        );
        assert_eq!(to_server(events.clone(), (0, 0)), events);
    }
}
