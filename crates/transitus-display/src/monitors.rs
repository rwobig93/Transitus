//! Multi-monitor remote desktops (7-3 RDP, 7-6 VNC): which local monitors show the remote
//! desktop ([`MonitorLayout`]) and how one remote desktop's pixels reach one framebuffer per
//! monitor window ([`DesktopSurfaces`]).
//!
//! # Coordinates
//!
//! - A [`Monitor`] is in *physical* pixels of the OS virtual screen, where the OS primary
//!   monitor's top-left is usually (0, 0) and others may be negative. Physical, not logical:
//!   with mixed scale factors only physical pixels describe the arrangement without gaps or
//!   overlaps.
//! - The remote desktop is the layout's bounding box with its top-left at (0, 0) (RDP and VNC
//!   both draw that way). [`MonitorLayout::desktop_rect`] is a monitor's rectangle in it: the
//!   slice its window shows, and the origin its display's `InputMapper::set_desktop_origin`
//!   adds to pointer positions.
//! - RDP wants positions relative to the primary monitor instead
//!   ([`MonitorLayout::offset_from_primary`]); VNC's `SetDesktopSize` screens use the desktop
//!   rectangles.
//!
//! # Order and primary
//!
//! The first monitor of a layout is the remote primary (RDP's taskbar goes there): the OS
//! primary when it is part of the layout, otherwise the leftmost (then topmost) monitor. The
//! others follow left to right, then top to bottom. Indices into the layout are what
//! [`DesktopSurfaces::framebuffers`] and the monitor windows use.

use crate::framebuffer::{BYTES_PER_PIXEL, FramebufferError, SharedFramebuffer};
use crate::rect::Rect;
use crate::{Framebuffer, scale};

/// Most monitors a layout takes (the RDP display control limit).
pub const MAX_MONITORS: usize = 16;

/// A local monitor. See the module docs for its coordinates.
#[derive(Clone, Debug, PartialEq)]
pub struct Monitor {
    /// The OS name (Windows `\\.\DISPLAY2`, an X RandR monitor name), for the picker only.
    pub name: String,
    /// Top-left corner in the OS virtual screen, physical pixels.
    pub x: i32,
    pub y: i32,
    /// Size in physical pixels.
    pub width: u32,
    pub height: u32,
    /// The OS scale factor of this monitor (1.0 = 100 %).
    pub scale: f32,
    /// The OS primary monitor.
    pub primary: bool,
}

impl Monitor {
    /// The OS scale in percent (RDP DesktopScaleFactor), 100 when unknown.
    pub fn scale_percent(&self) -> u32 {
        (scale::positive(self.scale) * 100.0).round() as u32
    }

    /// The monitor's centre in physical pixels of the virtual screen: a point to open a window
    /// on it.
    pub fn center(&self) -> (f64, f64) {
        (
            f64::from(self.x) + f64::from(self.width) / 2.0,
            f64::from(self.y) + f64::from(self.height) / 2.0,
        )
    }

    fn right(&self) -> i64 {
        i64::from(self.x) + i64::from(self.width)
    }

    fn bottom(&self) -> i64 {
        i64::from(self.y) + i64::from(self.height)
    }

    fn same_area(&self, other: &Monitor) -> bool {
        (self.x, self.y, self.width, self.height) == (other.x, other.y, other.width, other.height)
    }
}

/// The monitors a remote desktop is shown on, in layout order (see the module docs).
#[derive(Clone, Debug, PartialEq)]
pub struct MonitorLayout {
    monitors: Vec<Monitor>,
    /// Top-left of the bounding box in the virtual screen.
    origin: (i32, i32),
    size: (u32, u32),
}

impl MonitorLayout {
    /// The layout of `monitors`: empty ones dropped, mirrored ones (same area) kept once,
    /// ordered as the module docs say. `None` when nothing is left or there are more than
    /// [`MAX_MONITORS`].
    pub fn new(monitors: impl IntoIterator<Item = Monitor>) -> Option<Self> {
        let mut unique: Vec<Monitor> = Vec::new();
        for monitor in monitors {
            if monitor.width > 0
                && monitor.height > 0
                && !unique.iter().any(|m| m.same_area(&monitor))
            {
                unique.push(monitor);
            }
        }
        if unique.is_empty() || unique.len() > MAX_MONITORS {
            return None;
        }
        unique.sort_by_key(|m| (m.x, m.y));
        let primary = unique.iter().position(|m| m.primary).unwrap_or(0);
        let first = unique.remove(primary);
        unique.insert(0, first);

        let left = unique.iter().map(|m| m.x).min().unwrap_or(0);
        let top = unique.iter().map(|m| m.y).min().unwrap_or(0);
        let right = unique.iter().map(Monitor::right).max().unwrap_or(0);
        let bottom = unique.iter().map(Monitor::bottom).max().unwrap_or(0);
        let extent = |from: i32, to: i64| u32::try_from(to - i64::from(from)).unwrap_or(u32::MAX);
        Some(Self {
            size: (extent(left, right), extent(top, bottom)),
            origin: (left, top),
            monitors: unique,
        })
    }

    pub fn monitors(&self) -> &[Monitor] {
        &self.monitors
    }

    pub fn len(&self) -> usize {
        self.monitors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.monitors.is_empty()
    }

    /// The remote primary monitor (the first).
    pub fn primary(&self) -> &Monitor {
        &self.monitors[0]
    }

    /// The remote desktop size: the bounding box of all monitors.
    pub fn size(&self) -> (u32, u32) {
        self.size
    }

    /// Monitor `index`'s rectangle in the remote desktop (see the module docs).
    pub fn desktop_rect(&self, index: usize) -> Option<Rect> {
        let m = self.monitors.get(index)?;
        let offset = |value: i32, origin: i32| {
            u32::try_from(i64::from(value) - i64::from(origin)).unwrap_or(u32::MAX)
        };
        Some(Rect::new(
            offset(m.x, self.origin.0),
            offset(m.y, self.origin.1),
            m.width,
            m.height,
        ))
    }

    /// Monitor `index`'s top-left relative to the primary's (RDP monitor positions).
    pub fn offset_from_primary(&self, index: usize) -> Option<(i32, i32)> {
        let m = self.monitors.get(index)?;
        let primary = self.primary();
        let offset = |value: i32, from: i32| {
            let delta = i64::from(value) - i64::from(from);
            i32::try_from(delta).unwrap_or(if delta < 0 { i32::MIN } else { i32::MAX })
        };
        Some((offset(m.x, primary.x), offset(m.y, primary.y)))
    }
}

/// Where a remote desktop's pixels go: one framebuffer for the whole desktop (a tab), or one
/// per monitor of a [`MonitorLayout`], each holding its [`MonitorLayout::desktop_rect`].
/// Protocol crates decode into this instead of a single [`SharedFramebuffer`]; cloning shares
/// the framebuffers.
#[derive(Clone, Debug)]
pub struct DesktopSurfaces {
    surfaces: Vec<Surface>,
}

#[derive(Clone, Debug)]
struct Surface {
    /// The part of the desktop it shows; `None` for the whole desktop.
    area: Option<Rect>,
    framebuffer: SharedFramebuffer,
}

impl From<SharedFramebuffer> for DesktopSurfaces {
    fn from(framebuffer: SharedFramebuffer) -> Self {
        Self::whole(framebuffer)
    }
}

impl DesktopSurfaces {
    /// One framebuffer showing the whole desktop, resized with it.
    pub fn whole(framebuffer: SharedFramebuffer) -> Self {
        Self {
            surfaces: vec![Surface {
                area: None,
                framebuffer,
            }],
        }
    }

    /// One black framebuffer per monitor of `layout`, the size of that monitor.
    pub fn per_monitor(layout: &MonitorLayout) -> Result<Self, FramebufferError> {
        let surfaces = (0..layout.len())
            .filter_map(|index| layout.desktop_rect(index))
            .map(|area| {
                Ok(Surface {
                    area: Some(area),
                    framebuffer: SharedFramebuffer::new(Framebuffer::new(area.width, area.height)?),
                })
            })
            .collect::<Result<_, FramebufferError>>()?;
        Ok(Self { surfaces })
    }

    /// The framebuffers, in layout order (one for [`whole`](Self::whole)).
    pub fn framebuffers(&self) -> impl Iterator<Item = &SharedFramebuffer> {
        self.surfaces.iter().map(|surface| &surface.framebuffer)
    }

    /// The desktop is now `width` x `height`: the whole-desktop framebuffer takes that size,
    /// monitor framebuffers keep theirs and go black until redrawn (the part of a monitor the
    /// desktop does not reach stays black).
    pub fn resize(&self, width: u32, height: u32) -> Result<(), FramebufferError> {
        for surface in &self.surfaces {
            let (w, h) = surface
                .area
                .map_or((width, height), |area| (area.width, area.height));
            surface.framebuffer.lock().resize(w, h)?;
        }
        Ok(())
    }

    /// Writes `pixels` (RGBA8, rows tightly packed) at `rect` of the desktop into every
    /// framebuffer it overlaps, each at its own coordinates.
    pub fn apply_update(&self, rect: Rect, pixels: &[u8]) -> Result<(), FramebufferError> {
        let expected = rect.width as usize * rect.height as usize * BYTES_PER_PIXEL;
        if pixels.len() != expected {
            return Err(FramebufferError::PixelLength {
                expected,
                actual: pixels.len(),
            });
        }
        for surface in &self.surfaces {
            let Some(area) = surface.area else {
                surface.framebuffer.lock().apply_update(rect, pixels)?;
                continue;
            };
            let Some(cut) = rect.intersection(&area) else {
                continue;
            };
            let target = Rect::new(cut.x - area.x, cut.y - area.y, cut.width, cut.height);
            if cut == rect {
                surface.framebuffer.lock().apply_update(target, pixels)?;
                continue;
            }
            let (row_bytes, cut_bytes) = (
                rect.width as usize * BYTES_PER_PIXEL,
                cut.width as usize * BYTES_PER_PIXEL,
            );
            let left = (cut.x - rect.x) as usize * BYTES_PER_PIXEL;
            let mut part = Vec::with_capacity(cut_bytes * cut.height as usize);
            for row in (cut.y - rect.y)..(cut.y - rect.y + cut.height) {
                let start = row as usize * row_bytes + left;
                part.extend_from_slice(&pixels[start..start + cut_bytes]);
            }
            surface.framebuffer.lock().apply_update(target, &part)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor(name: &str, x: i32, y: i32, width: u32, height: u32, scale: f32) -> Monitor {
        Monitor {
            name: name.into(),
            x,
            y,
            width,
            height,
            scale,
            primary: false,
        }
    }

    fn primary(mut m: Monitor) -> Monitor {
        m.primary = true;
        m
    }

    /// A 150 % laptop panel as OS primary, a 100 % monitor to its left sitting 200 px lower,
    /// and a portrait 125 % monitor to the right, 300 px higher.
    fn mixed() -> Vec<Monitor> {
        vec![
            monitor("right", 2880, -300, 1440, 2560, 1.25),
            primary(monitor("laptop", 0, 0, 2880, 1800, 1.5)),
            monitor("left", -1920, 200, 1920, 1080, 1.0),
        ]
    }

    #[test]
    fn the_os_primary_comes_first_then_left_to_right() {
        let layout = MonitorLayout::new(mixed()).expect("layout");
        let names: Vec<_> = layout.monitors().iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["laptop", "left", "right"]);
        assert_eq!(layout.primary().name, "laptop");
    }

    #[test]
    fn without_the_os_primary_the_leftmost_monitor_is_primary() {
        let others = mixed().into_iter().filter(|m| !m.primary);
        let layout = MonitorLayout::new(others).expect("layout");
        assert_eq!(layout.primary().name, "left");
        assert_eq!(layout.offset_from_primary(1), Some((4800, -500)));
    }

    #[test]
    fn desktop_rects_are_relative_to_the_bounding_box() {
        let layout = MonitorLayout::new(mixed()).expect("layout");
        // Bounds: x -1920..4320, y -300..2260.
        assert_eq!(layout.size(), (6240, 2560));
        assert_eq!(
            layout.desktop_rect(0),
            Some(Rect::new(1920, 300, 2880, 1800))
        );
        assert_eq!(layout.desktop_rect(1), Some(Rect::new(0, 500, 1920, 1080)));
        assert_eq!(layout.desktop_rect(2), Some(Rect::new(4800, 0, 1440, 2560)));
        assert_eq!(layout.desktop_rect(3), None);
    }

    #[test]
    fn offsets_from_the_primary_may_be_negative() {
        let layout = MonitorLayout::new(mixed()).expect("layout");
        assert_eq!(layout.offset_from_primary(0), Some((0, 0)));
        assert_eq!(layout.offset_from_primary(1), Some((-1920, 200)));
        assert_eq!(layout.offset_from_primary(2), Some((2880, -300)));
    }

    #[test]
    fn empty_mirrored_and_too_many_monitors() {
        assert_eq!(MonitorLayout::new([]), None);
        assert_eq!(
            MonitorLayout::new([monitor("zero", 0, 0, 0, 768, 1.0)]),
            None
        );
        let mirrored = [
            primary(monitor("a", 0, 0, 1920, 1080, 1.0)),
            monitor("b", 0, 0, 1920, 1080, 1.0),
        ];
        assert_eq!(MonitorLayout::new(mirrored).map(|l| l.len()), Some(1));
        let many = (0..=MAX_MONITORS as i32).map(|i| monitor("m", i * 800, 0, 800, 600, 1.0));
        assert_eq!(MonitorLayout::new(many), None);
    }

    #[test]
    fn scale_percent_rounds_and_ignores_nonsense() {
        assert_eq!(monitor("m", 0, 0, 1, 1, 1.25).scale_percent(), 125);
        assert_eq!(monitor("m", 0, 0, 1, 1, 1.749).scale_percent(), 175);
        assert_eq!(monitor("m", 0, 0, 1, 1, f32::NAN).scale_percent(), 100);
        assert_eq!(monitor("m", -100, 50, 200, 100, 1.0).center(), (0.0, 100.0));
    }

    /// A `width` x `height` RGBA update whose pixel (x, y) is `[x, y, tag, 255]`.
    fn gradient(rect: Rect, tag: u8) -> Vec<u8> {
        let mut pixels = Vec::new();
        for y in rect.y..rect.y + rect.height {
            for x in rect.x..rect.x + rect.width {
                pixels.extend([x as u8, y as u8, tag, 255]);
            }
        }
        pixels
    }

    /// Locked once: a second `lock()` in the same expression would deadlock.
    fn size(framebuffer: &SharedFramebuffer) -> (u32, u32) {
        let fb = framebuffer.lock();
        (fb.width(), fb.height())
    }

    fn pixel(framebuffer: &SharedFramebuffer, x: u32, y: u32) -> [u8; 4] {
        let fb = framebuffer.lock();
        let at = ((y * fb.width() + x) * 4) as usize;
        fb.pixels()[at..at + 4].try_into().expect("4 bytes")
    }

    #[test]
    fn updates_are_split_into_each_monitors_framebuffer_at_its_offset() {
        // 40x30 primary at (0,0), a 20x20 monitor to its right 10 px lower: desktop 60x30.
        let layout = MonitorLayout::new([
            primary(monitor("a", 0, 0, 40, 30, 1.0)),
            monitor("b", 40, 10, 20, 20, 1.0),
        ])
        .expect("layout");
        let surfaces = DesktopSurfaces::per_monitor(&layout).expect("surfaces");
        let fbs: Vec<_> = surfaces.framebuffers().cloned().collect();
        assert_eq!(
            fbs.iter().map(size).collect::<Vec<_>>(),
            [(40, 30), (20, 20)]
        );
        for fb in &fbs {
            fb.lock().take_dirty();
        }

        // Straddles both monitors and the empty corner above the second one.
        let rect = Rect::new(35, 5, 10, 10);
        surfaces
            .apply_update(rect, &gradient(rect, 7))
            .expect("update");

        assert_eq!(pixel(&fbs[0], 35, 5), [35, 5, 7, 255]);
        assert_eq!(pixel(&fbs[0], 39, 14), [39, 14, 7, 255]);
        // Desktop (40, 10) is the second monitor's (0, 0).
        assert_eq!(pixel(&fbs[1], 0, 0), [40, 10, 7, 255]);
        assert_eq!(pixel(&fbs[1], 4, 4), [44, 14, 7, 255]);
        assert_eq!(pixel(&fbs[1], 5, 0), [0, 0, 0, 255], "outside the update");
        assert_eq!(fbs[0].lock().take_dirty(), [Rect::new(35, 5, 5, 10)]);
        assert_eq!(fbs[1].lock().take_dirty(), [Rect::new(0, 0, 5, 5)]);
    }

    #[test]
    fn an_update_inside_one_monitor_touches_only_that_one() {
        let layout = MonitorLayout::new([
            primary(monitor("a", 0, 0, 40, 30, 1.0)),
            monitor("b", 40, 10, 20, 20, 1.0),
        ])
        .expect("layout");
        let surfaces = DesktopSurfaces::per_monitor(&layout).expect("surfaces");
        let fbs: Vec<_> = surfaces.framebuffers().cloned().collect();
        for fb in &fbs {
            fb.lock().take_dirty();
        }
        let rect = Rect::new(50, 20, 4, 3);
        surfaces
            .apply_update(rect, &gradient(rect, 1))
            .expect("update");
        assert!(!fbs[0].lock().is_dirty());
        assert_eq!(pixel(&fbs[1], 10, 10), [50, 20, 1, 255]);
        assert_eq!(
            surfaces.apply_update(rect, &[0; 4]),
            Err(FramebufferError::PixelLength {
                expected: 48,
                actual: 4
            })
        );
    }

    #[test]
    fn a_resize_keeps_monitor_sizes_and_resizes_the_whole_desktop() {
        let whole = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("fb"));
        DesktopSurfaces::from(whole.clone())
            .resize(800, 600)
            .expect("resize");
        assert_eq!(size(&whole), (800, 600));

        let layout = MonitorLayout::new([primary(monitor("a", 0, 0, 40, 30, 1.0))]).expect("l");
        let surfaces = DesktopSurfaces::per_monitor(&layout).expect("surfaces");
        let rect = Rect::new(0, 0, 2, 2);
        surfaces
            .apply_update(rect, &gradient(rect, 9))
            .expect("update");
        surfaces.resize(20, 20).expect("resize");
        let fb = surfaces.framebuffers().next().expect("fb").clone();
        assert_eq!(size(&fb), (40, 30));
        assert_eq!(pixel(&fb, 1, 1), [0, 0, 0, 255], "cleared for the redraw");
    }
}
