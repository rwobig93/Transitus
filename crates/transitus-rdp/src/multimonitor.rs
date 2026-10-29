//! Multi-monitor sessions (7-3): the desktop spread over several local monitors, one monitor
//! window each ([`MultiMonitor`]).
//!
//! # Spike findings (IronRDP 2026-10 release train, versions pinned in Cargo.toml)
//!
//! - **Supported:** `ironrdp-displaycontrol` 0.10 builds the MS-RDPEDISP monitor layout PDU,
//!   each monitor with its position, size, orientation and desktop scale factor (exactly one
//!   primary, at (0, 0), no overlaps, every monitor touching another). `ActiveStage::encode_resize`
//!   only sends one primary monitor, so the layout is sent with
//!   `ActiveStage::encode_monitor_layout` once the server opened the display control channel,
//!   after [`ServerLimits`] fitted it to the capabilities the server advertised: monitors
//!   beyond its maximum count are dropped (the primary stays) and stay black like any part of
//!   the desktop the server does not cover. A local layout with gaps between its monitors (possible on Linux) is not a valid display
//!   control layout: the primary monitor is then sent alone.
//! - **Connect-time monitor data** (TS_UD_CS_MONITOR and _EX): the connector's
//!   `Config::monitor_layout` and `Config::monitor_extended_layout`, built and checked by
//!   [`ConnectMonitors`] ([`MultiMonitor::connect_monitors`]; the connector itself only checks
//!   the count). A layout of two or more monitors connects at its bounding box with the
//!   monitors announced, so the server starts with the real layout: no display control and no
//!   Deactivate-Reactivate sequence is needed (the layout is not sent again once display
//!   control opens). The monitors are the ones the display control layout would carry, so both
//!   agree. xrdp 0.9 ignores a display control layout of the current desktop size, which is why
//!   the monitors have to travel with the connect.
//! - **Fallback:** a layout whose bounding box exceeds 8192 px sends no monitor data, and
//!   neither does a connection to a server that did not set EXTENDED_CLIENT_DATA_SUPPORTED in
//!   its RDP Negotiation Response (MS-RDPBCGR 2.2.1.2.1; a client must not send extended client
//!   data to it, 2.2.1.3.6). The connector keeps that flag to itself, so
//!   `negotiation::ResponseFlagsProbe` reads it from the Connection Confirm, and the session
//!   drops the monitors and shrinks the connect desktop right after it
//!   (`RdpConfig::settle_monitors`; the connector gates the blocks on the same flag). The
//!   session then connects with the primary monitor alone and switches to the layout as soon
//!   as display control opens: the desktop grows to the bounding box in a Deactivate-Reactivate
//!   sequence. Until then (and for good on a server without display control: before Windows
//!   8.1 / Server 2012 R2, or with it disabled) the server's desktop is the primary monitor
//!   only. It is drawn in the primary's window at its place in the layout
//!   ([`MultiMonitor::server_origin`]; pointer positions are shifted back the same way) and
//!   the other windows stay black. Span mode connects at the bounding box directly, so it
//!   needs no display control.
//! - A server given monitor data may answer the Demand Active PDU with its own Monitor Layout
//!   PDU (xrdp does); the connector accepts it during activation and the session only logs a
//!   later one: the layout asked for is the one shown locally, and a server that picks another
//!   desktop size leaves the part of a monitor it does not cover black.
//!
//! # Scale
//!
//! Each monitor asks for its own OS scale as its desktop scale factor (mixed-DPI layouts,
//! known-issues.md), or the session's scale override for all of them. Sizes are physical
//! pixels, so the windows draw the desktop 1:1. The device scale factor stays 100 %, as
//! IronRDP's own single-monitor PDU sends it.

use ironrdp_displaycontrol::pdu::{
    DeviceScaleFactor, DisplayControlCapabilities, DisplayControlMonitorLayout, MonitorLayoutEntry,
    MonitorOrientation,
};
use ironrdp_pdu::gcc::{
    ClientMonitorData, ClientMonitorExtendedData, ExtendedMonitorInfo, Monitor as GccMonitor,
    MonitorFlags, MonitorOrientation as GccOrientation,
};
use ironrdp_session::{ActiveStage, SessionResult};
use transitus_display::{Monitor, MonitorLayout, RemoteInputEvent};

use crate::display::DesktopLayout;
use crate::error::RdpError;

/// One monitor of the desktop announced in the connection sequence. Positions are relative to
/// the primary monitor, whose top-left corner is (0, 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopMonitor {
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
    /// Desktop scale factor in percent (100 to 500).
    pub desktop_scale_factor: u32,
}

/// The monitors announced in the connection sequence (TS_UD_CS_MONITOR and _EX); empty when the
/// session connects with one desktop.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectMonitors(Vec<DesktopMonitor>);

impl ConnectMonitors {
    /// The most monitors the client monitor data may hold (MS-RDPBCGR 2.2.1.3.6).
    pub const MAX: usize = 16;

    pub fn new(monitors: Vec<DesktopMonitor>) -> Self {
        Self(monitors)
    }

    pub fn monitors(&self) -> &[DesktopMonitor] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The size of the desktop holding the monitors: their bounding box, the width rounded up
    /// to an even number.
    pub fn bounding_box(&self) -> (u32, u32) {
        let (mut left, mut top, mut right, mut bottom) = (i64::MAX, i64::MAX, i64::MIN, i64::MIN);
        for monitor in &self.0 {
            left = left.min(i64::from(monitor.left));
            top = top.min(i64::from(monitor.top));
            right = right.max(i64::from(monitor.left) + i64::from(monitor.width));
            bottom = bottom.max(i64::from(monitor.top) + i64::from(monitor.height));
        }
        let extent = |from: i64, to: i64| u32::try_from(to.saturating_sub(from)).unwrap_or(0);
        (
            extent(left, right).saturating_add(1) & !1,
            extent(top, bottom),
        )
    }

    /// The client monitor data blocks: 1 to [`Self::MAX`] monitors, exactly one primary at
    /// (0, 0), none with an empty area. The right and bottom edges are inclusive.
    pub fn blocks(&self) -> Result<(ClientMonitorData, ClientMonitorExtendedData), RdpError> {
        let invalid =
            |reason: String| RdpError::Protocol(format!("invalid monitor list: {reason}"));
        if !(1..=Self::MAX).contains(&self.0.len()) {
            return Err(invalid(format!(
                "{} monitors (1 to {})",
                self.0.len(),
                Self::MAX
            )));
        }
        let primary_at_origin = self
            .0
            .iter()
            .filter(|monitor| monitor.primary)
            .map(|monitor| (monitor.left, monitor.top))
            .eq([(0, 0)]);
        if !primary_at_origin {
            return Err(invalid("not exactly one primary, at (0, 0)".to_owned()));
        }
        let mut monitors = Vec::with_capacity(self.0.len());
        let mut extended = Vec::with_capacity(self.0.len());
        for monitor in &self.0 {
            let edge = |origin: i32, extent: u32| {
                i32::try_from(extent)
                    .ok()
                    .filter(|extent| *extent > 0)
                    .and_then(|extent| origin.checked_add(extent - 1))
            };
            let (Some(right), Some(bottom)) = (
                edge(monitor.left, monitor.width),
                edge(monitor.top, monitor.height),
            ) else {
                return Err(invalid(format!(
                    "area {}x{} at ({}, {})",
                    monitor.width, monitor.height, monitor.left, monitor.top
                )));
            };
            monitors.push(GccMonitor {
                left: monitor.left,
                top: monitor.top,
                right,
                bottom,
                flags: if monitor.primary {
                    MonitorFlags::PRIMARY
                } else {
                    MonitorFlags::empty()
                },
            });
            extended.push(ExtendedMonitorInfo {
                physical_width: 0,
                physical_height: 0,
                orientation: if monitor.width >= monitor.height {
                    GccOrientation::Landscape
                } else {
                    GccOrientation::Portrait
                },
                desktop_scale_factor: monitor.desktop_scale_factor,
                device_scale_factor: if (100..=500).contains(&monitor.desktop_scale_factor) {
                    100
                } else {
                    0
                },
            });
        }
        Ok((
            ClientMonitorData { monitors },
            ClientMonitorExtendedData {
                extended_monitors_info: extended,
            },
        ))
    }
}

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

    /// The monitors to announce in the connection sequence (see the module docs); empty when
    /// the session connects with one desktop (a single monitor, span mode, or a layout whose
    /// bounding box the connect-time desktop cannot hold).
    pub fn connect_monitors(&self, scale_override: Option<u32>) -> ConnectMonitors {
        if self.span || self.layout.len() < 2 {
            return ConnectMonitors::default();
        }
        let Ok(entries) = self.entries(scale_override) else {
            return ConnectMonitors::default();
        };
        let monitors = ConnectMonitors::new(
            entries
                .iter()
                .filter_map(|monitor| {
                    let (left, top) = monitor.position()?;
                    let (width, height) = monitor.dimensions();
                    Some(DesktopMonitor {
                        left,
                        top,
                        width,
                        height,
                        primary: monitor.is_primary(),
                        desktop_scale_factor: monitor.desktop_scale_factor()?,
                    })
                })
                .collect(),
        );
        let (width, height) = monitors.bounding_box();
        let fits = |side: u32| side <= DesktopLayout::MAX_SIDE;
        if monitors.monitors().len() == self.layout.len() && fits(width) && fits(height) {
            monitors
        } else {
            ConnectMonitors::default()
        }
    }

    /// The desktop to connect with (see the module docs): the bounding box of the announced
    /// monitors, else [`Self::fallback_desktop`], at the primary monitor's scale.
    pub fn connect_desktop(&self, scale_override: Option<u32>) -> DesktopLayout {
        let monitors = self.connect_monitors(scale_override);
        if monitors.is_empty() {
            self.fallback_desktop(scale_override)
        } else {
            self.desktop_of(monitors.bounding_box(), scale_override)
        }
    }

    /// The desktop of a connection that announces no monitors: the primary monitor (the
    /// bounding box in span mode). It is also the one to connect with when the server did not
    /// accept extended client data, and the display control layout then follows.
    pub fn fallback_desktop(&self, scale_override: Option<u32>) -> DesktopLayout {
        let size = if self.span {
            self.layout.size()
        } else {
            let primary = self.layout.primary();
            (primary.width, primary.height)
        };
        self.desktop_of(size, scale_override)
    }

    /// A connect-time desktop of `size` at the primary monitor's scale.
    fn desktop_of(&self, size: (u32, u32), scale_override: Option<u32>) -> DesktopLayout {
        let side = |value: u32| {
            u16::try_from(value.clamp(DesktopLayout::MIN_SIDE, DesktopLayout::MAX_SIDE))
                .unwrap_or(u16::MAX)
        };
        DesktopLayout {
            width: side(size.0) & !1,
            height: side(size.1),
            scale_percent: scale_of(self.layout.primary(), scale_override),
        }
    }

    /// Where the top-left of a server desktop of `size` lies in the layout's desktop: at the
    /// primary monitor's place while the server shows the primary alone (a server that took
    /// no monitor data, see the module docs), else at (0, 0).
    pub fn server_origin(&self, size: (u32, u32)) -> (u32, u32) {
        let primary = self.layout.primary();
        let alone = self.desktop_of((primary.width, primary.height), None);
        let primary_only = (u32::from(alone.width), u32::from(alone.height));
        if self.span || self.layout.len() < 2 || size != primary_only {
            return (0, 0);
        }
        self.layout
            .desktop_rect(0)
            .map_or((0, 0), |rect| (rect.x, rect.y))
    }

    /// The monitor layout PDU: positions relative to the primary, even widths within
    /// 200..=8192, each monitor's scale (or `scale_override`) within 100..=500 %. A layout
    /// with gaps or overlaps sends the primary monitor alone (see the module docs).
    pub fn monitor_layout(
        &self,
        scale_override: Option<u32>,
    ) -> Result<DisplayControlMonitorLayout, RdpError> {
        let entries = self.entries(scale_override)?;
        DisplayControlMonitorLayout::new(&entries).or_else(|err| {
            tracing::warn!(error = %err, "the monitors do not form one desktop, the server gets the primary monitor alone");
            DisplayControlMonitorLayout::new(&entries[..1]).map_err(encode_error)
        })
    }

    /// The entries of [`Self::monitor_layout`], the primary first.
    fn entries(&self, scale_override: Option<u32>) -> Result<Vec<MonitorLayoutEntry>, RdpError> {
        if self.span {
            let (width, height) = self.layout.size();
            return Ok(vec![
                entry(
                    width,
                    height,
                    true,
                    scale_of(self.layout.primary(), scale_override),
                )
                .map_err(encode_error)?,
            ]);
        }
        let mut entries = Vec::with_capacity(self.layout.len());
        for (index, monitor) in self.layout.monitors().iter().enumerate() {
            let entry = entry(
                monitor.width,
                monitor.height,
                index == 0,
                scale_of(monitor, scale_override),
            )
            .map_err(encode_error)?;
            let entry = match self.layout.offset_from_primary(index) {
                Some((left, top)) if index > 0 => {
                    entry.with_position(left, top).map_err(encode_error)?
                }
                _ => entry,
            };
            entries.push(entry);
        }
        Ok(entries)
    }
}

fn encode_error(err: ironrdp_core::EncodeError) -> RdpError {
    RdpError::Protocol(err.to_string())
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

/// What the server's display control capabilities allow a monitor layout to be.
pub(crate) struct ServerLimits(DisplayControlCapabilities);

impl ServerLimits {
    pub(crate) fn new(capabilities: DisplayControlCapabilities) -> Self {
        Self(capabilities)
    }

    /// `layout` within the limits: monitors beyond the maximum count are dropped (the primary
    /// stays), an oversized single monitor is scaled down. A multi-monitor layout over the
    /// maximum area is reduced to the primary monitor; `None` when not even that fits, in
    /// which case nothing should be sent.
    pub(crate) fn fit(
        &self,
        layout: &DisplayControlMonitorLayout,
    ) -> Option<DisplayControlMonitorLayout> {
        let fitted = layout.fit_to_capabilities(&self.0).or_else(|err| {
            tracing::warn!(error = %err, "the monitors exceed the server's limits, the server gets the primary monitor alone");
            let [primary, ..] = layout.monitors() else {
                return Err(err);
            };
            DisplayControlMonitorLayout::new(std::slice::from_ref(primary))
                .and_then(|primary| primary.fit_to_capabilities(&self.0))
        });
        let fitted = fitted
            .inspect_err(|err| tracing::warn!(error = %err, "no monitor layout fits the server's limits, none is sent"))
            .ok()?;
        let (requested, accepted) = (layout.monitors().len(), fitted.monitors().len());
        if accepted < requested {
            tracing::info!(
                requested,
                accepted,
                "the server takes fewer monitors than requested, the others stay black"
            );
        }
        Some(fitted)
    }
}

/// The frame carrying `layout`, within the server's limits, on the display control channel;
/// `None` while the channel is not open or when no layout fits.
pub(crate) fn encode(
    stage: &mut ActiveStage,
    layout: &DisplayControlMonitorLayout,
) -> Option<SessionResult<Vec<u8>>> {
    let limits = ServerLimits::new(stage.display_control_capabilities()?);
    let layout = limits.fit(layout)?;
    tracing::debug!(
        monitors = layout.monitors().len(),
        "requesting an RDP monitor layout"
    );
    stage.encode_monitor_layout(&layout)
}

/// The monitors a server reports in its Monitor Layout PDU (MS-RDPBCGR 2.2.12.1).
pub(crate) fn log_server_layout(monitors: &[GccMonitor]) {
    let (width, height) = server_extent(monitors);
    tracing::debug!(
        monitors = monitors.len(),
        width,
        height,
        "the server reported its monitor layout"
    );
}

/// The size of the bounding box of `monitors` (edges inclusive); (0, 0) for none.
fn server_extent(monitors: &[GccMonitor]) -> (i64, i64) {
    let span = |low: fn(&GccMonitor) -> i32, high: fn(&GccMonitor) -> i32| {
        let from = monitors.iter().map(low).min();
        let to = monitors.iter().map(high).max();
        from.zip(to)
            .map_or(0, |(from, to)| i64::from(to) - i64::from(from) + 1)
    };
    (span(|m| m.left, |m| m.right), span(|m| m.top, |m| m.bottom))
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

    /// A 150 % primary, a 100 % monitor to its left sitting 200 px lower, and a portrait 125 %
    /// monitor to the right, 300 px higher (odd width).
    fn mixed() -> MonitorLayout {
        MonitorLayout::new([
            monitor(2880, -300, 1441, 2560, 1.25, false),
            monitor(0, 0, 2880, 1800, 1.5, true),
            monitor(-1920, 200, 1920, 1080, 1.0, false),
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
                (false, (-1920, 200), (1920, 1080), 100),
                // The odd width is rounded down; the position stays.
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
        // Bounds: x -1920..4321, y -300..2260; the width is capped at 8192 and even.
        assert_eq!(wire(&pdu), [(true, (0, 0), (6240, 2560), 150)]);
        assert!(span.is_span());
    }

    #[test]
    fn separate_monitors_connect_at_their_bounding_box_and_span_too() {
        let multi = MultiMonitor::new(mixed(), false);
        // x -1920..4320 (the odd width rounded down first), y -300..2260.
        assert_eq!(
            multi.connect_desktop(None),
            DesktopLayout {
                width: 6240,
                height: 2560,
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

    /// What the announced monitors say: area (left, top, width, height), primary, scale.
    type Announced = ((i32, i32, u32, u32), bool, u32);

    fn announced(monitors: &ConnectMonitors) -> Vec<Announced> {
        monitors
            .monitors()
            .iter()
            .map(|m| {
                (
                    (m.left, m.top, m.width, m.height),
                    m.primary,
                    m.desktop_scale_factor,
                )
            })
            .collect()
    }

    #[test]
    fn the_announced_monitors_are_the_display_control_layout() {
        let multi = MultiMonitor::new(mixed(), false);
        // The primary is at (0, 0), the others relative to it, the odd width is rounded down,
        // and each monitor keeps its own scale.
        assert_eq!(
            announced(&multi.connect_monitors(None)),
            [
                ((0, 0, 2880, 1800), true, 150),
                ((-1920, 200, 1920, 1080), false, 100),
                ((2880, -300, 1440, 2560), false, 125),
            ]
        );
        let layout: Vec<_> = wire(&multi.monitor_layout(None).expect("layout pdu"))
            .into_iter()
            .map(|(primary, (x, y), (width, height), scale)| {
                ((x, y, width, height), primary, scale)
            })
            .collect();
        assert_eq!(announced(&multi.connect_monitors(None)), layout);
        assert!(
            announced(&multi.connect_monitors(Some(900)))
                .iter()
                .all(|m| m.2 == 500),
            "the scale override applies to every monitor, within range"
        );
    }

    #[test]
    fn one_monitor_span_and_oversized_layouts_announce_nothing() {
        assert!(
            MultiMonitor::new(mixed(), true)
                .connect_monitors(None)
                .is_empty()
        );
        let single = MonitorLayout::new([monitor(-500, 0, 1024, 768, 1.0, true)]).expect("one");
        assert!(
            MultiMonitor::new(single, false)
                .connect_monitors(None)
                .is_empty()
        );

        // 3 x 3841 px is wider than the 8192 px a desktop can be: the primary connects alone.
        let wide =
            MonitorLayout::new((0..3).map(|i| monitor(i * 3841, 0, 3841, 2160, 1.0, i == 0)))
                .expect("layout");
        let wide = MultiMonitor::new(wide, false);
        assert!(wide.connect_monitors(None).is_empty());
        let desktop = wide.connect_desktop(None);
        assert_eq!((desktop.width, desktop.height), (3840, 2160));
    }

    #[test]
    fn sixteen_monitors_are_announced() {
        let row = MonitorLayout::new((0..16).map(|i| monitor(i * 512, 0, 512, 300, 1.0, i == 0)))
            .expect("layout");
        let multi = MultiMonitor::new(row, false);
        let monitors = multi.connect_monitors(None);
        assert_eq!(monitors.monitors().len(), 16);
        assert_eq!(monitors.monitors().iter().filter(|m| m.primary).count(), 1);
        let desktop = multi.connect_desktop(None);
        assert_eq!((desktop.width, desktop.height), (8192, 300));
    }

    /// The GCC blocks the connector builds for `config` toward a server that set
    /// EXTENDED_CLIENT_DATA_SUPPORTED, decoded from its Connect Initial.
    fn client_blocks(
        config: ironrdp_connector::Config,
    ) -> ironrdp_connector::ConnectorResult<ironrdp_pdu::gcc::ClientGccBlocks> {
        client_blocks_for(config, true)
    }

    /// The same toward a server that did (`extended_client_data`) or did not set the flag.
    fn client_blocks_for(
        config: ironrdp_connector::Config,
        extended_client_data: bool,
    ) -> ironrdp_connector::ConnectorResult<ironrdp_pdu::gcc::ClientGccBlocks> {
        use ironrdp_connector::{ClientConnector, Sequence as _};
        use ironrdp_core::{WriteBuf, decode};
        use ironrdp_pdu::nego::{ConnectionConfirm, ResponseFlags, SecurityProtocol};
        use ironrdp_pdu::x224::{X224, X224Data};

        let mut connector = ClientConnector::new(config, "127.0.0.1:3389".parse().expect("addr"));
        let mut probe = crate::negotiation::ResponseFlagsProbe::new(&mut connector);
        let mut out = WriteBuf::new();
        probe.step(&[], None, &mut out)?;
        let confirm = encode_vec(&X224(ConnectionConfirm::Response {
            flags: if extended_client_data {
                ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED
            } else {
                ResponseFlags::empty()
            },
            protocol: SecurityProtocol::SSL,
        }))
        .expect("confirm");
        probe.step(&confirm, None, &mut out)?;
        assert_eq!(
            probe
                .flags()
                .contains(ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED),
            extended_client_data
        );
        connector.mark_security_upgrade_as_done();
        out.clear();
        connector.step(&[], None, &mut out)?;
        let packet = decode::<X224<X224Data<'_>>>(out.filled()).expect("x224");
        let initial = decode::<ironrdp_pdu::mcs::ConnectInitial>(packet.0.data.as_ref())
            .expect("connect initial");
        Ok(initial.conference_create_request.gcc_blocks().clone())
    }

    fn tls_config(monitors: Option<MultiMonitor>) -> crate::RdpConfig {
        let account =
            crate::Credentials::new("u", transitus_core::logging::Secret::new("pw".into()));
        let mut config = crate::RdpConfig::new("h", 3389, account);
        config.security = transitus_core::model::RdpSecurity::TlsOnly;
        config.monitors = monitors;
        config
    }

    #[test]
    fn the_connect_request_carries_the_monitor_data_of_a_multi_monitor_session() {
        use ironrdp_pdu::gcc::{MonitorFlags, MonitorOrientation as Orientation};

        let multi = MultiMonitor::new(mixed(), false);
        let desktop = multi.connect_desktop(None);
        let config = tls_config(Some(multi))
            .connector_config(desktop, None)
            .expect("config");
        let blocks = client_blocks(config).expect("blocks");

        assert_eq!(
            (
                blocks.core.desktop_width,
                blocks.core.desktop_height,
                blocks.core.optional_data.desktop_scale_factor
            ),
            (6240, 2560, Some(150))
        );
        let monitors = blocks.monitor.expect("monitor data").monitors;
        let areas: Vec<_> = monitors
            .iter()
            .map(|m| (m.left, m.top, m.right, m.bottom, m.flags))
            .collect();
        // The right and bottom edges are inclusive.
        assert_eq!(
            areas,
            [
                (0, 0, 2879, 1799, MonitorFlags::PRIMARY),
                (-1920, 200, -1, 1279, MonitorFlags::empty()),
                (2880, -300, 4319, 2259, MonitorFlags::empty()),
            ]
        );
        let extended = blocks
            .monitor_extended
            .expect("extended data")
            .extended_monitors_info;
        let info: Vec<_> = extended
            .iter()
            .map(|m| (m.orientation, m.desktop_scale_factor, m.device_scale_factor))
            .collect();
        assert_eq!(
            info,
            [
                (Orientation::Landscape, 150, 100),
                (Orientation::Landscape, 100, 100),
                (Orientation::Portrait, 125, 100),
            ]
        );
    }

    fn announces_layout_support(blocks: &ironrdp_pdu::gcc::ClientGccBlocks) -> bool {
        use ironrdp_pdu::gcc::ClientEarlyCapabilityFlags;

        blocks
            .core
            .optional_data
            .early_capability_flags
            .expect("early capability flags")
            .contains(ClientEarlyCapabilityFlags::SUPPORT_MONITOR_LAYOUT_PDU)
    }

    #[test]
    fn the_monitor_layout_early_capability_flag_follows_extended_client_data() {
        let multi = MultiMonitor::new(mixed(), false);
        let desktop = multi.connect_desktop(None);
        let config = tls_config(Some(multi))
            .connector_config(desktop, None)
            .expect("config");
        let blocks = client_blocks_for(config, true).expect("blocks");
        assert!(blocks.monitor.is_some() && blocks.monitor_extended.is_some());
        assert!(announces_layout_support(&blocks));

        // The connector announces it to every server that takes extended client data.
        let plain = || {
            tls_config(None)
                .connector_config(DesktopLayout::default(), None)
                .expect("config")
        };
        let blocks = client_blocks_for(plain(), true).expect("blocks");
        assert!(blocks.monitor.is_none());
        assert!(announces_layout_support(&blocks));
        let blocks = client_blocks_for(plain(), false).expect("blocks");
        assert!(!announces_layout_support(&blocks));
    }

    #[test]
    fn a_server_without_extended_client_data_gets_no_monitor_blocks() {
        let multi = MultiMonitor::new(mixed(), false);
        let desktop = multi.connect_desktop(None);
        let config = tls_config(Some(multi))
            .connector_config(desktop, None)
            .expect("config");
        assert_eq!(
            config
                .monitor_layout
                .as_ref()
                .map(|data| data.monitors.len()),
            Some(3)
        );

        // Even with the monitors still in the config, nothing goes out.
        let blocks = client_blocks_for(config, false).expect("blocks");
        assert!(blocks.monitor.is_none() && blocks.monitor_extended.is_none());
        assert!(!announces_layout_support(&blocks));
    }

    fn announces_autodetect(blocks: &ironrdp_pdu::gcc::ClientGccBlocks) -> bool {
        use ironrdp_pdu::gcc::ClientEarlyCapabilityFlags;

        blocks
            .core
            .optional_data
            .early_capability_flags
            .expect("early capability flags")
            .contains(ClientEarlyCapabilityFlags::SUPPORT_NET_CHAR_AUTODETECT)
    }

    fn multitransport_config() -> ironrdp_connector::Config {
        let mut config = tls_config(None)
            .connector_config(DesktopLayout::default(), None)
            .expect("config");
        config.multitransport_flags =
            Some(ironrdp_pdu::gcc::MultiTransportFlags::TRANSPORT_TYPE_UDP_FECR);
        config
    }

    #[test]
    fn a_server_with_extended_client_data_gets_the_message_channel_and_multitransport_blocks() {
        let blocks = client_blocks_for(multitransport_config(), true).expect("blocks");
        assert!(blocks.message_channel.is_some());
        assert_eq!(
            blocks
                .multi_transport_channel
                .as_ref()
                .expect("multitransport")
                .flags,
            ironrdp_pdu::gcc::MultiTransportFlags::TRANSPORT_TYPE_UDP_FECR
        );
        assert!(announces_autodetect(&blocks));
    }

    #[test]
    fn a_server_without_extended_client_data_gets_no_message_channel_or_multitransport_blocks() {
        let blocks = client_blocks_for(multitransport_config(), false).expect("blocks");
        assert!(blocks.message_channel.is_none());
        assert!(blocks.multi_transport_channel.is_none());
        // The connector announces network auto-detect whatever the server supports.
        assert!(announces_autodetect(&blocks));
    }

    #[test]
    fn without_extended_client_data_the_session_connects_with_the_primary_alone() {
        let multi = MultiMonitor::new(mixed(), false);
        let desktop = multi.connect_desktop(None);
        let session = tls_config(Some(multi));
        let announced = session.connector_config(desktop, None).expect("config");
        assert_eq!(
            (announced.desktop_size.width, announced.desktop_size.height),
            (6240, 2560)
        );

        // The server took extended client data: the monitors and the bounding box stay.
        let mut kept = announced.clone();
        assert!(session.settle_monitors(&mut kept, true, None));
        assert_eq!(kept.monitor_layout, announced.monitor_layout);
        assert_eq!(
            kept.monitor_extended_layout,
            announced.monitor_extended_layout
        );
        assert_eq!(kept.desktop_size, announced.desktop_size);
        let blocks = client_blocks_for(kept, true).expect("blocks");
        assert!(blocks.monitor.is_some() && announces_layout_support(&blocks));

        // It did not: the pre-announcement path, the primary alone and the display control
        // layout once that channel opens.
        let mut fallback = announced;
        assert!(!session.settle_monitors(&mut fallback, false, None));
        assert!(fallback.monitor_layout.is_none() && fallback.monitor_extended_layout.is_none());
        assert_eq!(
            (fallback.desktop_size.width, fallback.desktop_size.height),
            (2880, 1800)
        );
        assert_eq!(fallback.desktop_scale_factor, 150);
        let blocks = client_blocks_for(fallback, false).expect("blocks");
        assert!(blocks.monitor.is_none() && blocks.monitor_extended.is_none());
        assert_eq!(
            (blocks.core.desktop_width, blocks.core.desktop_height),
            (2880, 1800)
        );
        assert!(!announces_layout_support(&blocks));
    }

    #[test]
    fn sessions_without_announced_monitors_leave_the_settings_alone() {
        let mut config = tls_config(None)
            .connector_config(DesktopLayout::default(), None)
            .expect("config");
        let before = config.desktop_size;
        assert!(!tls_config(None).settle_monitors(&mut config, false, None));
        assert_eq!(config.desktop_size, before);
    }

    #[test]
    fn sessions_without_announced_monitors_send_no_monitor_data() {
        let single = MonitorLayout::new([monitor(0, 0, 1024, 768, 1.0, true)]).expect("one");
        for monitors in [
            None,
            Some(MultiMonitor::new(mixed(), true)),
            Some(MultiMonitor::new(single, false)),
        ] {
            let config = tls_config(monitors)
                .connector_config(DesktopLayout::default(), None)
                .expect("config");
            assert!(config.monitor_layout.is_none() && config.monitor_extended_layout.is_none());
            let blocks = client_blocks(config).expect("blocks");
            assert!(blocks.monitor.is_none() && blocks.monitor_extended.is_none());
        }
    }

    fn at(left: i32, top: i32, primary: bool) -> DesktopMonitor {
        DesktopMonitor {
            left,
            top,
            width: 800,
            height: 600,
            primary,
            desktop_scale_factor: 100,
        }
    }

    #[test]
    fn an_invalid_monitor_list_is_refused() {
        let build = |monitors: Vec<DesktopMonitor>| ConnectMonitors::new(monitors).blocks();
        assert!(build(vec![at(0, 0, true), at(800, 0, false)]).is_ok());
        assert!(build(Vec::new()).is_err(), "no monitors");
        assert!(
            build(vec![at(0, 0, false), at(800, 0, false)]).is_err(),
            "no primary"
        );
        assert!(
            build(vec![at(0, 0, true), at(800, 0, true)]).is_err(),
            "two primaries"
        );
        assert!(
            build(vec![at(5, 0, true), at(800, 0, false)]).is_err(),
            "primary off (0, 0)"
        );
        let empty = DesktopMonitor {
            width: 0,
            ..at(800, 0, false)
        };
        assert!(build(vec![at(0, 0, true), empty]).is_err(), "empty area");
        let many: Vec<_> = (0..17).map(|i| at(i * 800, 0, i == 0)).collect();
        assert!(build(many).is_err(), "more than 16 monitors");
    }

    #[test]
    fn the_basic_and_extended_blocks_describe_the_same_monitors() {
        use ironrdp_pdu::gcc::MonitorOrientation as Orientation;

        let portrait = DesktopMonitor {
            width: 600,
            height: 800,
            desktop_scale_factor: 150,
            ..at(-600, -100, false)
        };
        let (basic, extended) =
            ConnectMonitors::new(vec![at(0, 0, true), at(800, 0, false), portrait])
                .blocks()
                .expect("blocks");
        let areas: Vec<_> = basic
            .monitors
            .iter()
            .map(|m| (m.left, m.top, m.right, m.bottom, m.flags))
            .collect();
        assert_eq!(
            areas,
            [
                (0, 0, 799, 599, MonitorFlags::PRIMARY),
                (800, 0, 1599, 599, MonitorFlags::empty()),
                (-600, -100, -1, 699, MonitorFlags::empty()),
            ]
        );
        let info: Vec<_> = extended
            .extended_monitors_info
            .iter()
            .map(|m| (m.orientation, m.desktop_scale_factor, m.device_scale_factor))
            .collect();
        assert_eq!(
            info,
            [
                (Orientation::Landscape, 100, 100),
                (Orientation::Landscape, 100, 100),
                (Orientation::Portrait, 150, 100),
            ]
        );
    }

    #[test]
    fn a_layout_with_a_gap_sends_the_primary_alone_to_display_control() {
        let gapped = MonitorLayout::new([
            monitor(0, 0, 1920, 1080, 1.0, true),
            monitor(2000, 0, 1280, 1024, 1.25, false),
        ])
        .expect("layout");
        let multi = MultiMonitor::new(gapped, false);
        assert_eq!(
            wire(&multi.monitor_layout(None).expect("layout pdu")),
            [(true, (0, 0), (1920, 1080), 100)]
        );
        // The connect-time monitor data has no such rule: both monitors are announced.
        assert_eq!(
            announced(&multi.connect_monitors(None)),
            [
                ((0, 0, 1920, 1080), true, 100),
                ((2000, 0, 1280, 1024), false, 125),
            ]
        );
    }

    #[test]
    fn a_primary_only_desktop_sits_at_the_primarys_place_in_the_layout() {
        let multi = MultiMonitor::new(mixed(), false);
        // Connected (or no display control): the primary alone, 1920 px right, 300 px down.
        assert_eq!(multi.server_origin((2880, 1800)), (1920, 300));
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

        let key = RemoteInputEvent::Key(KeyEvent::new(Some(Scancode::new(0x1E)), Some('a'), true));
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

    const SERVER_CHANNEL: u16 = 1002;
    const IO_CHANNEL: u16 = 1003;
    const USER_CHANNEL: u16 = 1007;
    const SHARE_ID: u32 = 0x0001_03EA;

    /// `user_data` (from the Share Control Header on) in an MCS Send Data Indication on the
    /// I/O channel, as the connector reads a server PDU.
    fn indication(user_data: Vec<u8>) -> Vec<u8> {
        use ironrdp_pdu::mcs::{McsMessage, SendDataIndication};

        encode_vec(&ironrdp_pdu::x224::X224(McsMessage::SendDataIndication(
            SendDataIndication {
                initiator_id: SERVER_CHANNEL,
                channel_id: IO_CHANNEL,
                user_data: user_data.into(),
            },
        )))
        .expect("send data indication")
    }

    fn share_data(pdu: ironrdp_pdu::rdp::headers::ShareDataPdu) -> Vec<u8> {
        use ironrdp_pdu::rdp::client_info::CompressionType;
        use ironrdp_pdu::rdp::headers::{
            CompressionFlags, ShareControlHeader, ShareControlPdu, ShareDataHeader, StreamPriority,
        };

        indication(
            encode_vec(&ShareControlHeader {
                share_control_pdu: ShareControlPdu::Data(ShareDataHeader {
                    share_data_pdu: pdu,
                    stream_priority: StreamPriority::Medium,
                    compression_flags: CompressionFlags::empty(),
                    compression_type: CompressionType::K8,
                }),
                pdu_source: SERVER_CHANNEL,
                share_id: SHARE_ID,
            })
            .expect("share data"),
        )
    }

    /// The Monitor Layout PDU (MS-RDPBCGR 2.2.12.1) from its fields, byte by byte: monitors
    /// as (left, top, right, bottom, primary), the right and bottom edges inclusive.
    fn monitor_layout_pdu(monitors: &[(i32, i32, i32, i32, bool)]) -> Vec<u8> {
        let mut body = u32::try_from(monitors.len())
            .expect("monitorCount")
            .to_le_bytes()
            .to_vec();
        for &(left, top, right, bottom, primary) in monitors {
            for edge in [left, top, right, bottom] {
                body.extend_from_slice(&edge.to_le_bytes());
            }
            // TS_MONITOR_PRIMARY
            body.extend_from_slice(&u32::from(primary).to_le_bytes());
        }
        let length = |extra: usize| u16::try_from(extra + body.len()).expect("length");
        let mut pdu = Vec::new();
        // Share Control Header: totalLength, PDUTYPE_DATAPDU | TS_PROTOCOL_VERSION, pduSource 0.
        pdu.extend_from_slice(&length(18).to_le_bytes());
        pdu.extend_from_slice(&0x0017_u16.to_le_bytes());
        pdu.extend_from_slice(&0_u16.to_le_bytes());
        // Share Data Header: shareId, pad1, STREAM_MED, uncompressedLength,
        // PDUTYPE2_MONITOR_LAYOUT_PDU (55), compressedType, compressedLength.
        pdu.extend_from_slice(&SHARE_ID.to_le_bytes());
        pdu.extend_from_slice(&[0, 2]);
        pdu.extend_from_slice(&length(0).to_le_bytes());
        pdu.extend_from_slice(&[55, 0, 0, 0]);
        pdu.extend(body);
        indication(pdu)
    }

    #[test]
    fn the_connection_finalization_accepts_the_servers_monitor_layout() {
        use ironrdp_connector::{ConnectionFinalizationSequence, Sequence as _};
        use ironrdp_core::WriteBuf;
        use ironrdp_pdu::gcc::{Monitor as Def, MonitorFlags};
        use ironrdp_pdu::rdp::finalization_messages::{
            ControlAction, ControlPdu, FontPdu, MonitorLayoutPdu, SynchronizePdu,
        };
        use ironrdp_pdu::rdp::headers::{ShareDataPdu, decode_share_data};

        // What xrdp sends for the two monitors of the e2e test.
        let layout = monitor_layout_pdu(&[(0, 0, 1023, 767, true), (-800, -100, -1, 499, false)]);
        let decoded = decode_share_data(
            ironrdp_pdu::mcs::decode_send_data_indication(&layout).expect("indication"),
        )
        .expect("share data");
        assert_eq!(
            decoded.pdu,
            ShareDataPdu::MonitorLayout(MonitorLayoutPdu {
                monitors: vec![
                    Def {
                        left: 0,
                        top: 0,
                        right: 1023,
                        bottom: 767,
                        flags: MonitorFlags::PRIMARY
                    },
                    Def {
                        left: -800,
                        top: -100,
                        right: -1,
                        bottom: 499,
                        flags: MonitorFlags::empty()
                    },
                ]
            }),
            "the bytes are the PDU IronRDP knows"
        );

        let mut sequence = ConnectionFinalizationSequence::new(IO_CHANNEL, USER_CHANNEL, SHARE_ID);
        let mut out = WriteBuf::new();
        // Synchronize, Control (Cooperate), Control (Request Control), Font List.
        for _ in 0..4 {
            out.clear();
            sequence.step(&[], None, &mut out).expect("client pdu");
        }
        let control = |action, grant_id, control_id| {
            share_data(ShareDataPdu::Control(ControlPdu {
                action,
                grant_id,
                control_id,
            }))
        };
        // The layout follows the Demand Active PDU, so it comes before the server's own
        // finalization PDUs.
        let server = [
            layout,
            share_data(ShareDataPdu::Synchronize(SynchronizePdu {
                target_user_id: USER_CHANNEL,
            })),
            control(ControlAction::Cooperate, 0, 0),
            control(
                ControlAction::GrantedControl,
                USER_CHANNEL,
                u32::from(SERVER_CHANNEL),
            ),
            share_data(ShareDataPdu::FontMap(FontPdu::default())),
        ];
        for frame in server {
            out.clear();
            sequence.step(&frame, None, &mut out).expect("server pdu");
        }
        assert_eq!(sequence.state().name(), "Finished");
    }

    fn limits(max_monitors: u32, factor_a: u32, factor_b: u32) -> ServerLimits {
        ServerLimits::new(
            DisplayControlCapabilities::new(max_monitors, factor_a, factor_b).expect("caps"),
        )
    }

    fn full_layout() -> DisplayControlMonitorLayout {
        MultiMonitor::new(mixed(), false)
            .monitor_layout(None)
            .expect("layout")
    }

    #[test]
    fn a_server_limit_of_two_monitors_drops_the_third_and_keeps_the_primary() {
        let full = full_layout();
        assert_eq!(full.monitors().len(), 3);

        let fitted = limits(2, 8192, 8192).fit(&full).expect("fits");

        let sent = wire(&fitted);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent.iter().filter(|m| m.0).count(), 1, "the primary stays");
        assert_eq!(
            sent,
            wire(&full)[..2],
            "the others keep their order and place"
        );
    }

    #[test]
    fn a_server_limit_above_the_monitor_count_sends_every_monitor() {
        let full = full_layout();

        let fitted = limits(16, 8192, 8192).fit(&full).expect("fits");

        assert_eq!(wire(&fitted), wire(&full));
    }

    #[test]
    fn a_layout_over_the_servers_area_limit_is_reduced_to_the_primary_within_it() {
        let full = full_layout();

        let fitted = limits(3, 1024, 768).fit(&full).expect("primary fits");

        let monitors = fitted.monitors();
        assert_eq!(monitors.len(), 1);
        assert!(monitors[0].is_primary());
        let (width, height) = monitors[0].dimensions();
        assert!(u64::from(width) * u64::from(height) <= 3 * 1024 * 768);
    }

    #[test]
    fn a_server_that_accepts_no_monitors_gets_no_layout() {
        assert!(limits(0, 8192, 8192).fit(&full_layout()).is_none());
    }

    #[test]
    fn the_servers_monitor_layout_is_measured_by_its_inclusive_edges() {
        let monitor = |left, top, right, bottom| GccMonitor {
            left,
            top,
            right,
            bottom,
            flags: MonitorFlags::empty(),
        };

        assert_eq!(
            server_extent(&[monitor(0, 0, 1023, 767), monitor(-800, -100, -1, 499)]),
            (1824, 868)
        );
        assert_eq!(server_extent(&[]), (0, 0));
    }
}
