//! VNC multi-monitor (7-6, 7-17): a VNC tab's desktop split into one window per remote screen.
//!
//! # Model
//!
//! RFB has one framebuffer however many screens the server has, so every mode renders the same
//! way: the session decodes into the tab's framebuffer (the span view) and [`SplitSink`] copies
//! what each update touched into one framebuffer per screen rectangle ([`MonitorSplit`]). That
//! also covers CopyRect between screens and from areas no screen shows, which the spec allows.
//! Where the rectangles come from is only a label ([`SplitSource`]): the server's
//! ExtendedDesktopSize layout when it reports more than one head (TigerVNC; wayvnc 0.7 serves
//! one head per port), otherwise side-by-side columns the client infers for x11vnc/RealVNC-style
//! single framebuffers ([`SplitPlan`]).
//!
//! The per-screen framebuffers are not `DesktopSurfaces`: those cut a desktop into the local
//! monitors' rectangles, while a screen here is a rectangle of the remote desktop that need not
//! match any monitor, can overlap another, and is filled by copying from the tab's framebuffer
//! (which CopyRect needs), so [`SplitSink`] keeps its own framebuffers.
//!
//! # Windows
//!
//! [`VncSplits`] opens the windows through `WindowModes::open_screen_windows`, like RDP's
//! (`monitor_windows`): screen `i` goes full screen on the local monitor at position `i` of the
//! enumerated layout (`monitors::local_monitors`, primary first then left to right); screens
//! beyond the local monitors (or all of them where the platform cannot enumerate) open as
//! ordinary windows. Each window shows its screen with the tab's scale mode and an `InputMapper`
//! origin at the screen's position, so its input reaches the VNC tab's session in desktop
//! coordinates. Closing any window, Exit full screen on its action bar or Ctrl+Alt+Enter closes
//! the group and the tab spans again; closing the VNC tab closes the windows.
//!
//! # Mixed DPI
//!
//! RFB has no per-screen scale factor, so each window scales its crop locally from its own
//! monitor's scale factor (the display's scale mode, `Smart` by default: whole multiples or
//! fractions, never blurred). This is a client-side approximation, not a negotiated value.
//! "Fit remote to monitors" asks the server (SetDesktopSize) for screens of each window's
//! monitor size in physical pixels (the enumerated sizes), side by side and top-aligned,
//! keeping the screen ids; a total above the client's ceiling is refused with an error before
//! anything is sent.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use iced::Task;
use transitus_display::{Framebuffer, Monitor, MonitorLayout, Rect, ScaleMode, SharedFramebuffer};
use transitus_rfb::multimonitor::{
    LayoutError, MAX_DESKTOP_SIDE, Screen, ScreenLayout, SetDesktopSize,
};
use transitus_rfb::session::{DrawOp, FramebufferSink};

use super::connect::DisplaySink;
use crate::monitor_windows::{MonitorGroup, ScreenWindow, assign_monitors};
use crate::monitors;
use crate::window_modes::WindowModes;
use crate::workspace::TabId;

/// Most monitor windows a split opens for a server-reported layout.
pub const MAX_SPLIT_SCREENS: usize = 16;

/// What a VNC tab asks the app to do with its monitor windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// One window per screen.
    Split,
    /// Back to the tab alone.
    Span,
    /// Ask the server for screens matching the windows' monitors.
    FitToMonitors,
}

/// Where the split rectangles came from; only the label differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitSource {
    /// The server's ExtendedDesktopSize layout (real multi-head).
    ServerReported,
    /// Columns the client inferred for a single-framebuffer server.
    Inferred,
}

/// The screens a split shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitPlan {
    pub source: SplitSource,
    pub screens: Vec<Screen>,
}

impl SplitPlan {
    /// The server's heads when its layout has several and matches the framebuffer `size`,
    /// otherwise inferred columns. `None` for an empty framebuffer. A server layout is
    /// untrusted: more than [`MAX_SPLIT_SCREENS`] screens, or screens adding up to more than
    /// twice the framebuffer (heavy overlap), would cost a window and a framebuffer each, so
    /// such a layout is split by inference instead.
    pub fn new(server: Option<&ScreenLayout>, size: (u16, u16)) -> Option<Self> {
        let area = |width: u16, height: u16| u64::from(width) * u64::from(height);
        let usable = |layout: &&ScreenLayout| {
            let screens = layout.screens();
            layout.is_multi_head()
                && (layout.width(), layout.height()) == size
                && screens.len() <= MAX_SPLIT_SCREENS
                && screens.iter().map(|s| area(s.width, s.height)).sum::<u64>()
                    <= 2 * area(size.0, size.1)
        };
        if let Some(layout) = server.filter(usable) {
            return Some(Self {
                source: SplitSource::ServerReported,
                screens: layout.screens().to_vec(),
            });
        }
        Self::inferred(size, ScreenLayout::inferred_column_count(size.0, size.1))
    }

    /// `count` inferred columns of a `size` framebuffer.
    pub fn inferred(size: (u16, u16), count: usize) -> Option<Self> {
        let screens = ScreenLayout::inferred_columns(size.0, size.1, count)
            .screens()
            .to_vec();
        (!screens.is_empty()).then_some(Self {
            source: SplitSource::Inferred,
            screens,
        })
    }

    fn ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.screens.iter().map(|screen| screen.id)
    }
}

/// The SetDesktopSize request giving every screen the physical size of the monitor its window
/// is on (`None`: unknown, the screen keeps its size), side by side left to right in the
/// current order and top-aligned, ids kept. Refused above [`MAX_DESKTOP_SIDE`].
pub fn fit_to_monitors(
    screens: &[(Screen, Option<(u32, u32)>)],
) -> Result<SetDesktopSize, LayoutError> {
    let mut ordered: Vec<_> = screens.to_vec();
    ordered.sort_by_key(|(screen, _)| (screen.x, screen.y));
    let sizes: Vec<(u32, u32)> = ordered
        .iter()
        .map(|(screen, monitor)| {
            monitor.unwrap_or((u32::from(screen.width), u32::from(screen.height)))
        })
        .collect();
    let width: u64 = sizes.iter().map(|(w, _)| u64::from(*w)).sum();
    let height = sizes.iter().map(|(_, h)| *h).max().unwrap_or(0);
    let max = u64::from(MAX_DESKTOP_SIDE);
    if width > max || u64::from(height) > max {
        return Err(LayoutError::TooLarge {
            width: u32::try_from(width).unwrap_or(u32::MAX),
            height,
        });
    }
    // Within the ceiling, so every value fits in u16.
    let mut x = 0u16;
    let fitted = ordered
        .iter()
        .zip(&sizes)
        .map(|((screen, _), (w, h))| {
            let placed = Screen {
                x,
                y: 0,
                width: *w as u16,
                height: *h as u16,
                ..*screen
            };
            x += *w as u16;
            placed
        })
        .collect();
    SetDesktopSize::enclosing(fitted)
}

// ---------------------------------------------------------------------------------------------
// Pixels
// ---------------------------------------------------------------------------------------------

/// One screen's framebuffer and where it is in the desktop.
#[derive(Clone, Debug)]
pub struct MonitorTarget {
    pub screen: Screen,
    pub framebuffer: SharedFramebuffer,
}

impl MonitorTarget {
    fn area(&self) -> Rect {
        screen_rect(&self.screen)
    }

    /// Copies the parts of `touched` inside this screen from `master`.
    fn copy_from(&self, master: &Framebuffer, touched: &[Rect]) {
        let area = self.area();
        let mut target = self.framebuffer.lock();
        for rect in touched {
            let Some(part) = rect
                .intersection(&area)
                .and_then(|part| part.intersection(&master.bounds()))
            else {
                continue;
            };
            let local = Rect::new(part.x - area.x, part.y - area.y, part.width, part.height);
            if let Err(err) = target.apply_update(local, &crop(master, part)) {
                tracing::debug!(error = %err, "VNC monitor crop skipped");
            }
        }
    }
}

/// The monitor framebuffers a session also draws into; empty when the tab spans. Shared by the
/// tab and its session's [`SplitSink`].
#[derive(Clone, Debug, Default)]
pub struct MonitorSplit(Arc<Mutex<Vec<MonitorTarget>>>);

impl MonitorSplit {
    fn lock(&self) -> MutexGuard<'_, Vec<MonitorTarget>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces the targets, sizing each to its screen and filling it from `master` (lock
    /// order: master, then the targets, as in [`SplitSink`]).
    pub fn set(&self, master: &SharedFramebuffer, targets: Vec<MonitorTarget>) {
        let master = master.lock();
        let mut current = self.lock();
        for target in &targets {
            let size = (
                u32::from(target.screen.width),
                u32::from(target.screen.height),
            );
            {
                let mut framebuffer = target.framebuffer.lock();
                if (framebuffer.width(), framebuffer.height()) != size
                    && let Err(err) = framebuffer.resize(size.0, size.1)
                {
                    tracing::debug!(error = %err, "VNC monitor framebuffer not resized");
                }
            }
            target.copy_from(&master, &[master.bounds()]);
        }
        *current = targets;
    }

    pub fn clear(&self) {
        self.lock().clear();
    }
}

/// The session's sink: the tab's framebuffer, then every monitor framebuffer's part of what
/// the update touched.
pub struct SplitSink {
    master: SharedFramebuffer,
    split: MonitorSplit,
}

impl SplitSink {
    pub fn new(master: SharedFramebuffer, split: MonitorSplit) -> Self {
        Self { master, split }
    }
}

impl FramebufferSink for SplitSink {
    fn apply(&mut self, ops: &[DrawOp]) -> Result<(), String> {
        let mut master = self.master.lock();
        DisplaySink::apply_to(&mut master, ops)?;
        let targets = self.split.lock();
        if !targets.is_empty() {
            let touched = touched(ops, master.bounds());
            for target in targets.iter() {
                target.copy_from(&master, &touched);
            }
        }
        Ok(())
    }
}

/// The rectangles an update changed: drawn and copied-to areas, everything after a resize.
fn touched(ops: &[DrawOp], bounds: Rect) -> Vec<Rect> {
    let mut rects = Vec::with_capacity(ops.len());
    for op in ops {
        let rect = match *op {
            DrawOp::Resize { .. } => return vec![bounds],
            DrawOp::Pixels {
                x,
                y,
                width,
                height,
                ..
            }
            | DrawOp::Copy {
                x,
                y,
                width,
                height,
                ..
            } => Rect::new(x.into(), y.into(), width.into(), height.into()),
        };
        rects.push(rect);
    }
    rects
}

fn screen_rect(screen: &Screen) -> Rect {
    Rect::new(
        screen.x.into(),
        screen.y.into(),
        screen.width.into(),
        screen.height.into(),
    )
}

/// `rect`'s pixels (inside `master`), rows packed.
fn crop(master: &Framebuffer, rect: Rect) -> Vec<u8> {
    let stride = master.width() as usize * 4;
    let row = rect.width as usize * 4;
    let mut out = Vec::with_capacity(row * rect.height as usize);
    for y in rect.y..rect.y + rect.height {
        let start = y as usize * stride + rect.x as usize * 4;
        out.extend_from_slice(&master.pixels()[start..start + row]);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------------------------

/// The monitor windows of one split tab: the group `MonitorWindows` opened and what it shows.
#[derive(Debug)]
struct Split {
    group: MonitorGroup,
    source: SplitSource,
    /// The framebuffer size the screens were planned for.
    size: (u16, u16),
    targets: Vec<MonitorTarget>,
    /// Physical size of the local monitor each screen's window is full screen on, if it has one.
    monitors: Vec<Option<(u32, u32)>>,
}

/// What [`VncSplits::resync`] did.
#[derive(Debug)]
pub enum Resync {
    /// Nothing split, or nothing changed.
    Unchanged,
    /// The same screens moved or resized: the new targets for the tab's [`MonitorSplit`].
    Updated(Vec<MonitorTarget>),
    /// The screens changed: the windows are closing (the task) and the tab spans again.
    Ended,
}

/// The split each VNC tab has, if any. The windows belong to `WindowModes`' `MonitorWindows`;
/// this keeps the screens they show. See the module docs.
#[derive(Debug, Default)]
pub struct VncSplits {
    splits: HashMap<TabId, Split>,
}

impl VncSplits {
    /// The monitor window group of `parent`'s split.
    pub fn group_of(&self, parent: TabId) -> Option<MonitorGroup> {
        self.splits.get(&parent).map(|split| split.group)
    }

    /// How many screens `parent`'s split shows.
    pub fn screen_count(&self, parent: TabId) -> usize {
        self.splits
            .get(&parent)
            .map_or(0, |split| split.targets.len())
    }

    /// The size the split of `parent` was planned for.
    pub fn planned_size(&self, parent: TabId) -> Option<(u16, u16)> {
        self.splits.get(&parent).map(|split| split.size)
    }

    /// Opens one window per screen of `plan` for VNC tab `parent` of framebuffer `size`,
    /// drawing with `scale`, on the local `monitors` in order (see
    /// `monitor_windows::assign_monitors`). Returns the targets for the tab's [`MonitorSplit`]
    /// and the task opening the windows.
    pub fn open<M: Send + 'static>(
        &mut self,
        parent: TabId,
        plan: &SplitPlan,
        size: (u16, u16),
        scale: ScaleMode,
        monitors: &[Monitor],
        windows: &mut WindowModes,
    ) -> (Vec<MonitorTarget>, Task<M>) {
        let close = self.close(parent, windows);
        let targets: Vec<_> = plan
            .screens
            .iter()
            .filter_map(|screen| {
                let framebuffer =
                    Framebuffer::new(u32::from(screen.width), u32::from(screen.height)).ok()?;
                Some(MonitorTarget {
                    screen: *screen,
                    framebuffer: SharedFramebuffer::new(framebuffer),
                })
            })
            .collect();
        if targets.is_empty() {
            return (targets, close);
        }
        let layout = MonitorLayout::new(monitors.iter().cloned());
        let assigned = assign_monitors(layout.as_ref(), targets.len());
        let sizes = assigned
            .iter()
            .map(|monitor| monitor.map(|m| (m.width, m.height)))
            .collect();
        let screens = targets
            .iter()
            .zip(assigned)
            .map(|(target, monitor)| ScreenWindow {
                monitor: monitor.cloned(),
                origin: (target.screen.x.into(), target.screen.y.into()),
                scale,
                framebuffer: target.framebuffer.clone(),
            })
            .collect();
        let (group, task) =
            windows.open_screen_windows(parent, screens, monitors::placement_scale(monitors));
        self.splits.insert(
            parent,
            Split {
                group,
                source: plan.source,
                size,
                targets: targets.clone(),
                monitors: sizes,
            },
        );
        (targets, Task::batch([close, task.discard()]))
    }

    /// Closes the monitor windows of `parent`.
    pub fn close<M: Send + 'static>(
        &mut self,
        parent: TabId,
        windows: &mut WindowModes,
    ) -> Task<M> {
        match self.splits.remove(&parent) {
            Some(split) => windows.close_monitor_windows(split.group).discard(),
            None => Task::none(),
        }
    }

    /// Follows a new `plan` for `parent` (a changed layout or framebuffer size): in place when
    /// it has the same screen ids (taking its source), otherwise the windows close.
    pub fn resync<M: Send + 'static>(
        &mut self,
        parent: TabId,
        plan: Option<SplitPlan>,
        size: (u16, u16),
        windows: &mut WindowModes,
    ) -> (Resync, Task<M>) {
        let Some(split) = self.splits.get_mut(&parent) else {
            return (Resync::Unchanged, Task::none());
        };
        // The same screen ids are the same screens (the spec's rule), whatever the source: an
        // inferred split the server adopted through "Fit remote to monitors" stays open.
        let same = plan
            .as_ref()
            .is_some_and(|plan| plan.ids().eq(split.targets.iter().map(|t| t.screen.id)));
        let Some(plan) = plan.filter(|_| same) else {
            return (Resync::Ended, self.close(parent, windows));
        };
        split.size = size;
        if plan.source == split.source
            && plan
                .screens
                .iter()
                .eq(split.targets.iter().map(|t| &t.screen))
        {
            return (Resync::Unchanged, Task::none());
        }
        split.source = plan.source;
        for (target, screen) in split.targets.iter_mut().zip(&plan.screens) {
            target.screen = *screen;
        }
        for (display, screen) in windows
            .monitor_displays_mut(split.group)
            .into_iter()
            .zip(&plan.screens)
        {
            display
                .input_mut()
                .set_desktop_origin(screen.x.into(), screen.y.into());
        }
        (Resync::Updated(split.targets.clone()), Task::none())
    }

    /// Monitor window groups closed (by the user, the OS, Exit full screen, Ctrl+Alt+Enter or
    /// [`Self::close`]): the VNC tabs whose split ended with them, which span again.
    pub fn groups_closed(&mut self, groups: &[MonitorGroup]) -> Vec<TabId> {
        let ended: Vec<_> = self
            .splits
            .iter()
            .filter(|(_, split)| groups.contains(&split.group))
            .map(|(parent, _)| *parent)
            .collect();
        for parent in &ended {
            self.splits.remove(parent);
        }
        ended
    }

    /// Each screen of `parent`'s split with the physical size of the local monitor its window
    /// is full screen on, when it has one, for [`fit_to_monitors`].
    pub fn monitor_sizes(&self, parent: TabId) -> Vec<(Screen, Option<(u32, u32)>)> {
        self.splits
            .get(&parent)
            .map(|split| {
                split
                    .targets
                    .iter()
                    .map(|target| target.screen)
                    .zip(split.monitors.iter().copied())
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::settings::WindowMode;
    use transitus_display::{LocalInput, Placement, RemoteInputEvent};

    use super::*;
    use crate::session::test_support::policy;
    use crate::windows::WindowRole;

    fn screen(id: u32, x: u16, y: u16, width: u16, height: u16) -> Screen {
        Screen {
            id,
            x,
            y,
            width,
            height,
            flags: 0,
        }
    }

    fn shared(width: u32, height: u32) -> SharedFramebuffer {
        SharedFramebuffer::new(Framebuffer::new(width, height).unwrap())
    }

    /// A pixel whose bytes encode its desktop position.
    fn pixel(x: u32, y: u32) -> [u8; 4] {
        [x as u8, y as u8, 7, 255]
    }

    fn pixels(rect: Rect) -> Vec<u8> {
        let mut out = Vec::new();
        for y in rect.y..rect.y + rect.height {
            for x in rect.x..rect.x + rect.width {
                out.extend_from_slice(&pixel(x, y));
            }
        }
        out
    }

    fn draw(x: u16, y: u16, width: u16, height: u16) -> DrawOp {
        DrawOp::Pixels {
            x,
            y,
            width,
            height,
            encoding: 0,
            rgba: pixels(Rect::new(x.into(), y.into(), width.into(), height.into())),
        }
    }

    /// Whether `target` shows exactly `master`'s pixels of its screen.
    fn shows_its_crop(master: &SharedFramebuffer, target: &MonitorTarget) -> bool {
        let master = master.lock();
        let crop = crop(
            &master,
            target.area().intersection(&master.bounds()).unwrap(),
        );
        target.framebuffer.lock().pixels() == crop.as_slice()
    }

    /// Two screens of a 20x10 desktop, the second one 2 rows lower and 4 short (offset).
    fn split_of_two() -> (
        SharedFramebuffer,
        MonitorSplit,
        Vec<MonitorTarget>,
        SplitSink,
    ) {
        let master = shared(20, 10);
        let split = MonitorSplit::default();
        let targets = vec![
            MonitorTarget {
                screen: screen(1, 0, 0, 12, 10),
                framebuffer: shared(1, 1),
            },
            MonitorTarget {
                screen: screen(2, 12, 2, 8, 6),
                framebuffer: shared(1, 1),
            },
        ];
        let sink = SplitSink::new(master.clone(), split.clone());
        (master, split, targets, sink)
    }

    #[test]
    fn a_rectangle_spanning_two_screens_lands_in_both_crops_and_nowhere_else() {
        let (master, split, targets, mut sink) = split_of_two();
        split.set(&master, targets.clone());
        assert_eq!(
            targets[1].framebuffer.lock().width(),
            8,
            "sized to its screen"
        );
        for target in &targets {
            target.framebuffer.lock().take_dirty();
        }

        // Columns 10..14 of rows 1..9 cross the boundary at x=12 and the second screen's top.
        sink.apply(&[draw(10, 1, 4, 8)]).unwrap();
        for target in &targets {
            assert!(shows_its_crop(&master, target));
        }
        assert_eq!(
            targets[0].framebuffer.lock().take_dirty(),
            [Rect::new(10, 1, 2, 8)]
        );
        assert_eq!(
            targets[1].framebuffer.lock().take_dirty(),
            [Rect::new(0, 0, 2, 6)],
            "only the rows inside the offset screen, in its own coordinates"
        );
        let second = targets[1].framebuffer.lock();
        assert_eq!(
            &second.pixels()[..4],
            &pixel(12, 2),
            "origin maps to (12, 2)"
        );
        drop(second);

        // Rows 0..2 right of x=12 are in no screen: nothing is copied.
        sink.apply(&[draw(14, 0, 6, 2)]).unwrap();
        assert!(targets[1].framebuffer.lock().take_dirty().is_empty());
    }

    #[test]
    fn copies_across_screens_and_resizes_reach_every_crop() {
        let (master, split, targets, mut sink) = split_of_two();
        sink.apply(&[draw(0, 0, 20, 10)]).unwrap();
        split.set(&master, targets.clone());
        // CopyRect from the first screen into the second one.
        sink.apply(&[DrawOp::Copy {
            src_x: 0,
            src_y: 0,
            x: 14,
            y: 4,
            width: 3,
            height: 3,
        }])
        .unwrap();
        assert!(shows_its_crop(&master, &targets[1]));
        assert_eq!(
            &targets[1].framebuffer.lock().pixels()[(2 * 8 + 2) * 4..][..4],
            &pixel(0, 0),
            "the copied block came from the other screen"
        );
        // A resize reset the master; every crop follows (black), and later draws still land.
        sink.apply(&[
            DrawOp::Resize {
                width: 20,
                height: 10,
            },
            draw(19, 9, 1, 1),
        ])
        .unwrap();
        sink.apply(&[DrawOp::Resize {
            width: 24,
            height: 12,
        }])
        .unwrap();
        for target in &targets {
            assert!(shows_its_crop(&master, target));
        }
        // Back to spanning: the monitors are left alone.
        split.clear();
        sink.apply(&[draw(0, 0, 2, 2)]).unwrap();
        assert!(!shows_its_crop(&master, &targets[0]));
    }

    #[test]
    fn a_split_uses_server_heads_when_reported_and_inferred_columns_otherwise() {
        let heads = ScreenLayout::new(
            3200,
            1080,
            vec![screen(7, 0, 0, 1920, 1080), screen(9, 1920, 56, 1280, 1024)],
        )
        .unwrap();
        let plan = SplitPlan::new(Some(&heads), (3200, 1080)).unwrap();
        assert_eq!(plan.source, SplitSource::ServerReported);
        assert_eq!(plan.screens, heads.screens());

        // One head, no layout at all, or a layout for another size: inferred.
        let single = ScreenLayout::single(3840, 1080);
        for server in [Some(&single), None, Some(&heads)] {
            let plan = SplitPlan::new(server, (3840, 1080)).unwrap();
            assert_eq!(plan.source, SplitSource::Inferred);
            assert_eq!(
                plan.screens,
                [screen(0, 0, 0, 1920, 1080), screen(1, 1920, 0, 1920, 1080)]
            );
        }
        assert!(SplitPlan::new(None, (0, 10)).is_none());

        // Hostile layouts are not trusted with windows: too many heads, or full-size heads
        // stacked on each other.
        let many = (0..17).map(|i| screen(i, i as u16, 0, 1, 1)).collect();
        let many = ScreenLayout::new(100, 10, many).unwrap();
        let stacked = (0..3).map(|i| screen(i, 0, 0, 100, 10)).collect();
        let stacked = ScreenLayout::new(100, 10, stacked).unwrap();
        for server in [&many, &stacked] {
            let plan = SplitPlan::new(Some(server), (100, 10)).unwrap();
            assert_eq!(plan.source, SplitSource::Inferred);
        }
    }

    #[test]
    fn fitting_mixed_dpi_monitors_asks_for_physical_sizes_side_by_side_within_the_ceiling() {
        // A 100% 1080p monitor and a 200% 4K monitor, as enumerated (physical pixels).
        let physical = |m: Monitor| Some((m.width, m.height));
        let hd = physical(monitor(0, 1920, 1080, true));
        let uhd = physical(Monitor {
            scale: 2.0,
            ..monitor(1920, 3840, 2160, false)
        });
        assert_eq!((hd, uhd), (Some((1920, 1080)), Some((3840, 2160))));

        // Listed right screen first: the order follows the desktop, ids stay.
        let request = fit_to_monitors(&[
            (screen(9, 1920, 56, 1280, 1024), uhd),
            (screen(7, 0, 0, 1920, 1080), hd),
            (screen(4, 3200, 0, 640, 480), None),
        ])
        .unwrap();
        let layout = request.layout();
        assert_eq!((layout.width(), layout.height()), (6400, 2160));
        assert_eq!(
            layout.screens(),
            [
                screen(7, 0, 0, 1920, 1080),
                screen(9, 1920, 0, 3840, 2160),
                screen(4, 5760, 0, 640, 480),
            ]
        );

        // Each fitted screen is drawn 1:1 on its own monitor, whatever that monitor's scale:
        // no resampling, so no blur (TigerVNC #1617/#870 pattern).
        for (screen, monitor, scale) in [(0, hd, 1.0), (1, uhd, 2.0)] {
            let (w, h) = monitor.unwrap();
            let s = layout.screens()[screen];
            let placement = Placement::new(
                ScaleMode::Smart,
                (w as f32, h as f32),
                (s.width.into(), s.height.into()),
                scale,
                1.0,
            );
            assert!(placement.is_pixel_exact());
            assert_eq!(placement.scale, 1.0);
        }
        // Unfitted, the local scale still picks a whole factor per window: a 1920x1080 screen on
        // the 200% monitor is doubled, on the 100% monitor drawn 1:1.
        let doubled = Placement::new(ScaleMode::Smart, (3840.0, 2160.0), (1920, 1080), 2.0, 1.0);
        assert_eq!((doubled.scale, doubled.is_pixel_exact()), (2.0, true));

        // Three 4K monitors are 11520 wide: refused before sending, with the reason.
        let error = fit_to_monitors(&[
            (screen(1, 0, 0, 10, 10), uhd),
            (screen(2, 10, 0, 10, 10), uhd),
            (screen(3, 20, 0, 10, 10), uhd),
        ])
        .unwrap_err();
        assert_eq!(
            error,
            LayoutError::TooLarge {
                width: 11_520,
                height: 2160
            }
        );
    }

    fn windows() -> WindowModes {
        let (mut windows, _) = WindowModes::new(WindowMode::Central, policy());
        windows.take_events();
        windows
    }

    fn monitor(x: i32, width: u32, height: u32, primary: bool) -> Monitor {
        Monitor {
            name: String::new(),
            x,
            y: 0,
            width,
            height,
            scale: 1.0,
            primary,
        }
    }

    /// A 1920x1080 primary with a 1280x1024 monitor to its right.
    fn two_monitors() -> Vec<Monitor> {
        vec![
            monitor(0, 1920, 1080, true),
            monitor(1920, 1280, 1024, false),
        ]
    }

    #[test]
    fn screens_open_on_the_enumerated_monitors_in_order_and_extra_screens_have_none() {
        let mut windows = windows();
        let mut splits = VncSplits::default();
        let parent = TabId::test(902);
        let plan = SplitPlan::inferred((48, 16), 3).unwrap();
        let (targets, _task) = splits.open::<()>(
            parent,
            &plan,
            (48, 16),
            ScaleMode::Smart,
            &two_monitors(),
            &mut windows,
        );
        assert_eq!(targets.len(), 3);
        assert_eq!(
            windows
                .registry()
                .ids_with_role(WindowRole::RemoteMonitor)
                .count(),
            3,
            "one monitor window per screen, all through MonitorWindows"
        );
        assert_eq!(
            splits
                .monitor_sizes(parent)
                .iter()
                .map(|(_, m)| *m)
                .collect::<Vec<_>>(),
            [Some((1920, 1080)), Some((1280, 1024)), None],
            "the third screen has no monitor left"
        );

        // Without enumeration (or with no monitors) every screen is a plain window.
        let (_, _task) =
            splits.open::<()>(parent, &plan, (48, 16), ScaleMode::Smart, &[], &mut windows);
        assert_eq!(splits.monitor_sizes(parent).len(), 3);
        assert!(
            splits
                .monitor_sizes(parent)
                .iter()
                .all(|(_, m)| m.is_none())
        );
    }

    #[test]
    fn split_windows_offset_the_pointer_follow_layouts_and_end_with_their_group() {
        let mut windows = windows();
        let mut splits = VncSplits::default();
        let parent = TabId::test(900);
        let plan = SplitPlan {
            source: SplitSource::ServerReported,
            screens: vec![screen(7, 0, 0, 16, 16), screen(9, 16, 4, 8, 8)],
        };
        let (targets, _task) = splits.open::<()>(
            parent,
            &plan,
            (24, 16),
            ScaleMode::Smart,
            &two_monitors(),
            &mut windows,
        );
        assert_eq!(targets.len(), 2);
        assert_eq!(splits.screen_count(parent), 2);
        assert_eq!(
            windows.registry().len(),
            3,
            "the main window and one per screen"
        );
        let group = splits.group_of(parent).expect("a group");

        // The second screen's window maps its pointer into the desktop at (16, 4).
        let point = |windows: &mut WindowModes, screen: usize, x, y| {
            windows.monitor_displays_mut(group)[screen]
                .input_mut()
                .map(LocalInput::PointerMoved { x, y })
        };
        assert_eq!(
            point(&mut windows, 1, 3, 5),
            vec![RemoteInputEvent::PointerMove { x: 19, y: 9 }]
        );

        // The server moved screen 9: same ids, updated in place with a new origin.
        let moved = SplitPlan {
            screens: vec![screen(7, 0, 0, 16, 16), screen(9, 16, 0, 8, 8)],
            ..plan.clone()
        };
        let (resync, _) = splits.resync::<()>(parent, Some(moved), (24, 16), &mut windows);
        assert!(matches!(resync, Resync::Updated(ref t) if t[1].screen.y == 0));
        assert_eq!(
            point(&mut windows, 1, 1, 1),
            vec![RemoteInputEvent::PointerMove { x: 17, y: 1 }]
        );

        // A new screen set ends the split and closes its group.
        let (resync, _) = splits.resync::<()>(
            parent,
            SplitPlan::inferred((24, 16), 2),
            (24, 16),
            &mut windows,
        );
        assert!(matches!(resync, Resync::Ended));
        assert_eq!(splits.screen_count(parent), 0);

        // The group closing (a window closed, or Ctrl+Alt+Enter) ends the split, once.
        let (targets, _) = splits.open::<()>(
            parent,
            &plan,
            (24, 16),
            ScaleMode::Smart,
            &two_monitors(),
            &mut windows,
        );
        assert_eq!(targets.len(), 2);
        let reopened = splits.group_of(parent).unwrap();
        assert_ne!(
            reopened, group,
            "the old group's report does not end the new split"
        );
        assert!(splits.groups_closed(&[group]).is_empty());
        assert_eq!(splits.groups_closed(&[reopened]), [parent]);
        assert_eq!(splits.screen_count(parent), 0);
    }

    #[test]
    fn an_inferred_split_the_server_adopts_stays_open_with_the_server_rectangles() {
        let mut windows = windows();
        let mut splits = VncSplits::default();
        let parent = TabId::test(901);
        let inferred = SplitPlan::inferred((40, 10), 2).unwrap();
        let _ = splits.open::<()>(
            parent,
            &inferred,
            (40, 10),
            ScaleMode::Smart,
            &two_monitors(),
            &mut windows,
        );
        // "Fit remote to monitors" kept ids 0 and 1; the server now reports unequal heads.
        let fitted = SplitPlan {
            source: SplitSource::ServerReported,
            screens: vec![screen(0, 0, 0, 30, 20), screen(1, 30, 0, 60, 40)],
        };
        let (resync, _) = splits.resync::<()>(parent, Some(fitted), (90, 40), &mut windows);
        let Resync::Updated(targets) = resync else {
            panic!("updated in place");
        };
        assert_eq!(targets[1].screen, screen(1, 30, 0, 60, 40));
        assert_eq!(splits.splits[&parent].source, SplitSource::ServerReported);
        assert_eq!(splits.planned_size(parent), Some((90, 40)));
    }

    /// 7-6 against a real server, configured like `transitus-rfb`'s live test (the
    /// `ci/vnc-interop.yml` environment contract; `none` and `vncauth` cases only), run by
    /// `scripts/vnc-e2e.sh`. TigerVNC is first given two heads (the second one offset) with
    /// SetDesktopSize and split along the server-reported screens; other servers are split into
    /// inferred columns. Either way every monitor framebuffer must equal its crop of the
    /// desktop after a full refresh. TigerVNC's layout is restored afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs a live VNC server; see scripts/vnc-e2e.sh"]
    async fn vnc_e2e_split_crops_a_live_desktop() {
        use std::time::Duration;

        use transitus_rfb::multimonitor::{ExtendedDesktopSize, LayoutReason};
        use transitus_rfb::security::{
            Credentials, MemoryPinStore, NoIdentityPrompter, NoneSecurity, SecurityNegotiator,
            SecurityRegistry, ServerTrust, VncAuthSecurity,
        };
        use transitus_rfb::session::{
            LinkState, ReconnectPolicy, RfbConnection, SessionEvent, SessionOptions,
        };

        let var = |name: &str| std::env::var(name).unwrap_or_default();
        assert_eq!(var("TRANSITUS_VNC_E2E"), "1", "see scripts/vnc-e2e.sh");
        let (server, host) = (var("TRANSITUS_VNC_SERVER"), var("TRANSITUS_VNC_HOST"));
        let port: u16 = var("TRANSITUS_VNC_PORT").parse().expect("numeric port");
        let mut registry = SecurityRegistry::new();
        let mut credentials = Credentials::new();
        match var("TRANSITUS_VNC_SECURITY").as_str() {
            "none" => {
                registry.register(Arc::new(NoneSecurity));
            }
            "vncauth" => {
                registry.register(Arc::new(VncAuthSecurity));
                credentials = credentials.with_password(var("TRANSITUS_VNC_PASSWORD"));
            }
            other => panic!("the split e2e runs the none and vncauth cases, not {other}"),
        }
        let negotiator = SecurityNegotiator::new(host.clone(), port)
            .with_registry(registry)
            .with_credentials(credentials)
            .with_trust(ServerTrust::new(
                Arc::new(MemoryPinStore::new()),
                Arc::new(NoIdentityPrompter),
            ));
        let master = shared(1, 1);
        let split = MonitorSplit::default();
        let address = (host.clone(), port);
        let mut connection = RfbConnection::spawn(
            move || {
                let address = address.clone();
                async move { tokio::net::TcpStream::connect(address).await }
            },
            negotiator,
            SessionOptions::default(),
            ReconnectPolicy {
                max_attempts: 0,
                ..ReconnectPolicy::default()
            },
            Box::new(SplitSink::new(master.clone(), split.clone())),
        );

        // Handles events for `time`, keeping the layouts.
        async fn settle(
            connection: &mut RfbConnection,
            layouts: &mut Vec<ExtendedDesktopSize>,
            time: Duration,
        ) {
            let deadline = tokio::time::Instant::now() + time;
            while let Ok(event) = tokio::time::timeout_at(deadline, connection.events.recv()).await
            {
                match event.expect("the connection task is alive") {
                    SessionEvent::Redraw => connection.handle.redraw_taken(),
                    SessionEvent::DesktopLayout(layout) => layouts.push(layout),
                    SessionEvent::Link(LinkState::Closed { error }) => {
                        panic!("{error:?}")
                    }
                    _ => {}
                }
            }
        }
        let size = |master: &SharedFramebuffer| {
            let framebuffer = master.lock();
            (framebuffer.width() as u16, framebuffer.height() as u16)
        };

        let mut layouts = Vec::new();
        settle(&mut connection, &mut layouts, Duration::from_secs(3)).await;
        let original = size(&master);
        let initial = layouts.last().map(|layout| layout.layout.clone());
        if server == "tigervnc" {
            let first = initial
                .as_ref()
                .and_then(|layout| layout.screens().first())
                .map_or(0, |screen| screen.id);
            let request = SetDesktopSize::enclosing(vec![
                screen(first, 0, 0, 800, 600),
                screen(first.wrapping_add(1), 800, 64, 640, 480),
            ])
            .unwrap();
            assert!(connection.handle.set_desktop_size(request));
            settle(&mut connection, &mut layouts, Duration::from_secs(3)).await;
        }
        let layout = layouts
            .iter()
            .rev()
            .find(|layout| !layout.is_refusal())
            .map(|layout| layout.layout.clone());
        let plan = SplitPlan::new(layout.as_ref(), size(&master)).expect("a desktop");
        eprintln!(
            "{server}:{port}: {:?} split of {:?}: {:?}",
            plan.source,
            size(&master),
            plan.screens
        );
        let expected = if server == "tigervnc" {
            SplitSource::ServerReported
        } else {
            SplitSource::Inferred
        };
        assert_eq!(plan.source, expected);

        let targets: Vec<_> = plan
            .screens
            .iter()
            .map(|screen| MonitorTarget {
                screen: *screen,
                framebuffer: shared(1, 1),
            })
            .collect();
        split.set(&master, targets.clone());
        assert!(connection.handle.refresh());
        settle(&mut connection, &mut layouts, Duration::from_secs(3)).await;
        for target in &targets {
            assert!(
                shows_its_crop(&master, target),
                "{server}: screen {} shows its crop",
                target.screen.id
            );
        }
        // How telling the comparison is: a uniform desktop would match trivially.
        let colours = master
            .lock()
            .pixels()
            .as_chunks::<4>()
            .0
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len();
        eprintln!(
            "{server}:{port}: {} screen crops match ({colours} distinct colours on the desktop)",
            targets.len()
        );

        if server == "tigervnc"
            && let Some(initial) = initial
        {
            let original = ScreenLayout::new(original.0, original.1, initial.screens().to_vec())
                .unwrap_or_else(|_| ScreenLayout::single(original.0, original.1));
            layouts.clear();
            assert!(
                connection
                    .handle
                    .set_desktop_size(SetDesktopSize::new(original).unwrap())
            );
            settle(&mut connection, &mut layouts, Duration::from_secs(3)).await;
            assert!(
                layouts
                    .iter()
                    .any(|l| l.reason == LayoutReason::ThisClient && !l.is_refusal()),
                "restored"
            );
        }
        assert!(connection.handle.close());
    }
}
