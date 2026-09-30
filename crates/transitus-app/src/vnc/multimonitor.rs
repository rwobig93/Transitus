//! VNC multi-monitor (7-6): a VNC tab's desktop split into one window per remote screen.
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
//! # Windows
//!
//! [`VncMonitors`] opens one tab-bar-less window per screen through
//! `WindowModes::open_display_window`; each shows a [`MonitorChrome`] remote display whose
//! `InputMapper` origin is the screen's position, so its input goes to the VNC tab's session
//! in desktop coordinates. iced 0.14 cannot list monitors, so the windows open at the default
//! position sized to their screen; the user moves each to a monitor and presses Ctrl+Alt+Enter
//! (full screen on that monitor). Closing a monitor window drops that screen; closing the VNC tab
//! (or Span) closes them all.
//!
//! # Mixed DPI
//!
//! RFB has no per-screen scale factor, so each window scales its crop locally from its own
//! monitor's scale factor (the display's scale mode, `Smart` by default: whole multiples or
//! fractions, never blurred). This is a client-side approximation, not a negotiated value.
//! "Fit remote to monitors" asks the server (SetDesktopSize) for screens of each window's
//! monitor size in physical pixels, side by side and top-aligned, keeping the screen ids;
//! a total above the client's ceiling is refused with an error before anything is sent.
//!
//! # Seam for a shared manager (7-3)
//!
//! Everything protocol-specific is the [`SplitPlan`] and the session calls in `super`;
//! [`VncMonitors`] only needs a list of rectangles and hands out [`MonitorTarget`]s, so a
//! protocol-neutral monitor-window manager (with real monitor enumeration and
//! `WindowRequest::borderless_fullscreen_at` placement) can replace it without touching the
//! pixel path.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use iced::{Element, Size, Task, window};
use transitus_display::{Framebuffer, Rect, ScaleMode, SharedFramebuffer};
use transitus_rfb::multimonitor::{
    LayoutError, MAX_DESKTOP_SIDE, Screen, ScreenLayout, SetDesktopSize,
};
use transitus_rfb::session::{DrawOp, FramebufferSink};

use super::connect::DisplaySink;
use crate::strings;
use crate::widgets::remote_display::RemoteDisplay;
use crate::window_modes::WindowModes;
use crate::windows::{WindowRegistry, WindowRequest};
use crate::workspace::{self, Chrome, ChromeMessage, Content, TabId};

/// The saved-layout name of a monitor window's tab.
pub const MONITOR_KIND: &str = "vnc-monitor";

/// Smallest monitor window.
const MIN_WINDOW: Size = Size::new(320.0, 200.0);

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

/// Physical size of the monitor `window` is on, once the registry knows its size and scale.
pub fn monitor_physical_size(registry: &WindowRegistry, window: window::Id) -> Option<(u32, u32)> {
    let size = registry.monitor_size(window)?;
    let scale = registry.scale_factor(window)?;
    let physical = |v: f32| (v * scale).round().clamp(1.0, f32::from(u16::MAX)) as u32;
    Some((physical(size.width), physical(size.height)))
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

/// The chrome of a monitor window's tab: the display alone. Its input is routed to the VNC
/// tab by `VncSessions::on_workspace_event`.
#[derive(Debug, Default)]
pub struct MonitorChrome;

impl Chrome for MonitorChrome {
    fn kind(&self) -> &str {
        MONITOR_KIND
    }

    fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, workspace::Message> {
        display.view().map(workspace::Message::RemoteDisplay)
    }

    fn update(&mut self, _message: &ChromeMessage) -> Task<workspace::Message> {
        Task::none()
    }
}

#[derive(Debug)]
struct MonitorWindow {
    screen: Screen,
    tab: TabId,
    window: window::Id,
    framebuffer: SharedFramebuffer,
}

impl MonitorWindow {
    fn target(&self) -> MonitorTarget {
        MonitorTarget {
            screen: self.screen,
            framebuffer: self.framebuffer.clone(),
        }
    }
}

#[derive(Debug)]
struct Split {
    source: SplitSource,
    /// The framebuffer size the screens were planned for.
    size: (u16, u16),
    monitors: Vec<MonitorWindow>,
}

/// What [`VncMonitors::resync`] did.
#[derive(Debug)]
pub enum Resync {
    /// Nothing split, or nothing changed.
    Unchanged,
    /// The same screens moved or resized: the new targets for the tab's [`MonitorSplit`].
    Updated(Vec<MonitorTarget>),
    /// The screens changed: the windows are closing (the task) and the tab spans again.
    Ended,
}

/// The monitor windows of every split VNC tab. See the module docs.
#[derive(Debug, Default)]
pub struct VncMonitors {
    splits: HashMap<TabId, Split>,
    /// Monitor tab -> the VNC tab it shows.
    parents: HashMap<TabId, TabId>,
}

impl VncMonitors {
    /// The VNC tab a monitor tab belongs to.
    pub fn parent_of(&self, tab: TabId) -> Option<TabId> {
        self.parents.get(&tab).copied()
    }

    /// The monitor tabs of `parent`.
    pub fn monitor_tabs(&self, parent: TabId) -> Vec<TabId> {
        self.splits
            .get(&parent)
            .map(|split| split.monitors.iter().map(|m| m.tab).collect())
            .unwrap_or_default()
    }

    /// The size the split of `parent` was planned for.
    pub fn planned_size(&self, parent: TabId) -> Option<(u16, u16)> {
        self.splits.get(&parent).map(|split| split.size)
    }

    /// Opens one window per screen of `plan` for VNC tab `parent` of framebuffer `size`,
    /// titled after `title`, drawing with `scale`. Returns the targets for the tab's
    /// [`MonitorSplit`] and the task opening the windows.
    pub fn open<M: Send + 'static>(
        &mut self,
        parent: TabId,
        title: &str,
        plan: &SplitPlan,
        size: (u16, u16),
        scale: ScaleMode,
        windows: &mut WindowModes,
    ) -> (Vec<MonitorTarget>, Task<M>) {
        let mut tasks = vec![self.close(parent, windows)];
        // Logical window size from the VNC tab's window scale (monitors are unknown, 7-3).
        let os_scale = windows
            .find_tab(parent)
            .and_then(|window| windows.registry().scale_factor(window))
            .unwrap_or(1.0);
        let count = plan.screens.len();
        let mut monitors = Vec::with_capacity(count);
        for (index, screen) in plan.screens.iter().enumerate() {
            let Ok(framebuffer) =
                Framebuffer::new(u32::from(screen.width), u32::from(screen.height))
            else {
                continue;
            };
            let framebuffer = SharedFramebuffer::new(framebuffer);
            let mut display = RemoteDisplay::new(framebuffer.clone());
            display.set_scale_mode(scale);
            display.set_negotiated_scale(1.0);
            display
                .input_mut()
                .set_desktop_origin(screen.x.into(), screen.y.into());
            let request = WindowRequest::sized(
                Size::new(
                    f32::from(screen.width) / os_scale,
                    f32::from(screen.height) / os_scale,
                ),
                MIN_WINDOW,
            );
            let (placement, task) = windows.open_display_window(
                strings::vnc_monitor_title(title, index + 1, count),
                &request,
                Content::RemoteDisplay(Box::new(display)),
            );
            windows.attach_chrome(placement.tab, Box::new(MonitorChrome));
            tasks.push(task.discard());
            self.parents.insert(placement.tab, parent);
            monitors.push(MonitorWindow {
                screen: *screen,
                tab: placement.tab,
                window: placement.window,
                framebuffer,
            });
        }
        let targets = monitors.iter().map(MonitorWindow::target).collect();
        self.splits.insert(
            parent,
            Split {
                source: plan.source,
                size,
                monitors,
            },
        );
        (targets, Task::batch(tasks))
    }

    /// Closes the monitor windows of `parent`.
    pub fn close<M: Send + 'static>(
        &mut self,
        parent: TabId,
        windows: &mut WindowModes,
    ) -> Task<M> {
        let Some(split) = self.splits.remove(&parent) else {
            return Task::none();
        };
        let tasks: Vec<_> = split
            .monitors
            .iter()
            .map(|monitor| {
                self.parents.remove(&monitor.tab);
                windows.close_window(monitor.window)
            })
            .collect();
        Task::batch(tasks)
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
            .is_some_and(|plan| plan.ids().eq(split.monitors.iter().map(|m| m.screen.id)));
        let Some(plan) = plan.filter(|_| same) else {
            return (Resync::Ended, self.close(parent, windows));
        };
        split.size = size;
        if plan.source == split.source
            && plan
                .screens
                .iter()
                .eq(split.monitors.iter().map(|m| &m.screen))
        {
            return (Resync::Unchanged, Task::none());
        }
        split.source = plan.source;
        for (monitor, screen) in split.monitors.iter_mut().zip(&plan.screens) {
            monitor.screen = *screen;
            if let Some((display, _)) = windows.display_tab_mut::<MonitorChrome>(monitor.tab) {
                display
                    .input_mut()
                    .set_desktop_origin(screen.x.into(), screen.y.into());
            }
        }
        let targets = split.monitors.iter().map(MonitorWindow::target).collect();
        (Resync::Updated(targets), Task::none())
    }

    /// A tab closed. A VNC tab takes its monitor windows with it (the task); a monitor tab
    /// leaves its VNC tab's split, which gets the remaining targets (empty: spanning again).
    pub fn on_tab_closed<M: Send + 'static>(
        &mut self,
        tab: TabId,
        windows: &mut WindowModes,
    ) -> (Task<M>, Option<(TabId, Vec<MonitorTarget>)>) {
        if self.splits.contains_key(&tab) {
            return (self.close(tab, windows), None);
        }
        let Some(parent) = self.parents.remove(&tab) else {
            return (Task::none(), None);
        };
        let Some(split) = self.splits.get_mut(&parent) else {
            return (Task::none(), None);
        };
        split.monitors.retain(|monitor| monitor.tab != tab);
        let targets: Vec<_> = split.monitors.iter().map(MonitorWindow::target).collect();
        if targets.is_empty() {
            self.splits.remove(&parent);
        }
        (Task::none(), Some((parent, targets)))
    }

    /// Each screen of `parent`'s split with the physical size of its window's monitor, when
    /// known, for [`fit_to_monitors`].
    pub fn monitor_sizes(
        &self,
        parent: TabId,
        registry: &WindowRegistry,
    ) -> Vec<(Screen, Option<(u32, u32)>)> {
        self.splits
            .get(&parent)
            .map(|split| {
                split
                    .monitors
                    .iter()
                    .map(|m| (m.screen, monitor_physical_size(registry, m.window)))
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
        // A 100% 1080p monitor and a 200% 4K monitor (1920x1080 logical).
        let registry_size = |logical: (f32, f32), scale: f32| {
            let mut registry = WindowRegistry::default();
            let id = window::Id::unique();
            registry.insert(id, crate::windows::WindowRole::Workspace);
            registry.set_monitor_size(id, Some(Size::new(logical.0, logical.1)));
            assert!(registry.set_scale_factor(id, scale));
            monitor_physical_size(&registry, id)
        };
        let hd = registry_size((1920.0, 1080.0), 1.0);
        let uhd = registry_size((1920.0, 1080.0), 2.0);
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

    #[test]
    fn split_windows_offset_the_pointer_follow_layouts_and_close_with_their_tab() {
        let mut windows = windows();
        let mut monitors = VncMonitors::default();
        let parent = TabId::test(900);
        let plan = SplitPlan {
            source: SplitSource::ServerReported,
            screens: vec![screen(7, 0, 0, 16, 16), screen(9, 16, 4, 8, 8)],
        };
        let (targets, _task) = monitors.open::<()>(
            parent,
            "desk",
            &plan,
            (24, 16),
            ScaleMode::Smart,
            &mut windows,
        );
        assert_eq!(targets.len(), 2);
        let tabs = monitors.monitor_tabs(parent);
        assert_eq!(tabs.len(), 2);
        assert_eq!(
            windows.registry().len(),
            3,
            "the main window and one per screen"
        );
        assert_eq!(monitors.parent_of(tabs[1]), Some(parent));

        // The second screen's window maps its pointer into the desktop at (16, 4).
        let (display, _) = windows
            .display_tab_mut::<MonitorChrome>(tabs[1])
            .expect("a monitor tab");
        assert_eq!(
            display
                .input_mut()
                .map(LocalInput::PointerMoved { x: 3, y: 5 }),
            vec![RemoteInputEvent::PointerMove { x: 19, y: 9 }]
        );
        assert!(
            windows
                .title(windows.find_tab(tabs[1]).unwrap())
                .contains("desk")
        );

        // The server moved screen 9: same ids, updated in place with a new origin.
        let moved = SplitPlan {
            screens: vec![screen(7, 0, 0, 16, 16), screen(9, 16, 0, 8, 8)],
            ..plan.clone()
        };
        let (resync, _) = monitors.resync::<()>(parent, Some(moved), (24, 16), &mut windows);
        assert!(matches!(resync, Resync::Updated(ref t) if t[1].screen.y == 0));
        let (display, _) = windows.display_tab_mut::<MonitorChrome>(tabs[1]).unwrap();
        assert_eq!(
            display
                .input_mut()
                .map(LocalInput::PointerMoved { x: 1, y: 1 }),
            vec![RemoteInputEvent::PointerMove { x: 17, y: 1 }]
        );

        // Closing one monitor tab leaves the other screen in the split.
        let (_, left) = monitors.on_tab_closed::<()>(tabs[0], &mut windows);
        let (owner, remaining) = left.expect("the VNC tab's new targets");
        assert_eq!(owner, parent);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].screen.id, 9);

        // A new screen set ends the split; so does closing the VNC tab.
        let (resync, _) = monitors.resync::<()>(
            parent,
            SplitPlan::inferred((24, 16), 2),
            (24, 16),
            &mut windows,
        );
        assert!(matches!(resync, Resync::Ended));
        assert!(monitors.monitor_tabs(parent).is_empty());
        let (targets, _) = monitors.open::<()>(
            parent,
            "desk",
            &plan,
            (24, 16),
            ScaleMode::Smart,
            &mut windows,
        );
        assert_eq!(targets.len(), 2);
        let (_, none) = monitors.on_tab_closed::<()>(parent, &mut windows);
        assert!(none.is_none());
        assert!(monitors.monitor_tabs(parent).is_empty());
        assert!(monitors.parents.is_empty());
    }

    #[test]
    fn an_inferred_split_the_server_adopts_stays_open_with_the_server_rectangles() {
        let mut windows = windows();
        let mut monitors = VncMonitors::default();
        let parent = TabId::test(901);
        let inferred = SplitPlan::inferred((40, 10), 2).unwrap();
        let _ = monitors.open::<()>(
            parent,
            "desk",
            &inferred,
            (40, 10),
            ScaleMode::Smart,
            &mut windows,
        );
        // "Fit remote to monitors" kept ids 0 and 1; the server now reports unequal heads.
        let fitted = SplitPlan {
            source: SplitSource::ServerReported,
            screens: vec![screen(0, 0, 0, 30, 20), screen(1, 30, 0, 60, 40)],
        };
        let (resync, _) = monitors.resync::<()>(parent, Some(fitted), (90, 40), &mut windows);
        let Resync::Updated(targets) = resync else {
            panic!("updated in place");
        };
        assert_eq!(targets[1].screen, screen(1, 30, 0, 60, 40));
        assert_eq!(monitors.splits[&parent].source, SplitSource::ServerReported);
        assert_eq!(monitors.planned_size(parent), Some((90, 40)));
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
