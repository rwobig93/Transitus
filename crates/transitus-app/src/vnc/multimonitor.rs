//! VNC multi-monitor: a VNC tab's desktop split into one window per remote screen.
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
mod tests;
