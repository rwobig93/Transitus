//! Window primitives every feature that opens windows shares: the [`WindowRegistry`] (which
//! windows exist, what each is for, its scale factor and the focus order), [`WindowRequest`]
//! (how a window is opened) and [`FromWindow`] (scoping subscription messages to one window).
//!
//! Nothing here knows about terminals, tabs or protocols. `window_modes` builds the Central and
//! Session-list modes on it. Windows showing a remote desktop (RDP and VNC multi-monitor) all
//! go through `monitor_windows::MonitorWindows` (owned by `WindowModes`, role
//! [`WindowRole::RemoteMonitor`]); that is the one pattern for them.
//!
//! # For other items
//!
//! 1. Add a [`WindowRole`] variant for your windows and its arm in `WindowModes::view`,
//!    `title` and `window_closed` (the compiler lists every place). A dialog window also
//!    gets a `child_window::ChildKind`, which opens it over the main window at its remembered
//!    size.
//! 2. Open with [`WindowRegistry::open`] and a [`WindowRequest`], for example
//!    [`WindowRequest::borderless_fullscreen_at`] with a point on the target monitor. Keep your
//!    per-window state in your own map keyed by `window::Id`, and drop it when `window_closed`
//!    reports the window gone. Close with [`WindowRegistry::close`].
//! 3. Read [`WindowRegistry::scale_factor`] and [`WindowRegistry::monitor_size`] for the local
//!    layout you negotiate; both are filled in after the window opens and follow `Rescaled`.
//!
//! # What iced 0.14 provides (and what it does not)
//!
//! - Opening, closing and focusing windows (`window::open`, `close`, `gain_focus`), per-window
//!   `Opened`, `Closed`, `Focused`, `Unfocused`, `Rescaled`, `Resized` and `Moved` events
//!   (logical sizes and positions, kept in [`WindowInfo`]; Wayland reports no position), a
//!   scale-factor query and the size of the monitor a window is on (`window::monitor_size`).
//! - No monitor enumeration (no list of monitors, positions or per-monitor scale): `monitors`
//!   asks the platform directly (RDP multi-monitor; no window handle needed).
//! - No maximize event: the registry asks `window::is_maximized` after each `Opened`,
//!   `Resized` and `Moved` of a window with a title bar ([`WindowInfo::maximized`]), which the
//!   app's own title bar needs. Only the bounds seen while the answer is "not maximized" (and
//!   the window is not minimized) become [`WindowInfo::restored`], so maximizing never replaces
//!   the bounds to remember.
//! - No hook into the native window's messages: Snap Layouts on the app's own maximize button
//!   subclass the window on Windows ([`WindowRegistry::snap_layouts`], `snap_layouts`).
//! - No z-order query and no "which window is focused" query: focus is known only from
//!   `Focused`/`Unfocused` events, which the registry records. Stacking is the OS's; the
//!   registry only chooses which window gets focus after the focused one closes.
//! - Fullscreen (`Mode::Fullscreen`) is borderless on the window's current monitor; placing a
//!   window on a given monitor means positioning it there first, which Wayland does not allow
//!   clients to do.
//!
//! # Focus after a close
//!
//! When the focused window closes, focus moves to the remaining window that had focus most
//! recently (the main window if none of them ever had focus, then the oldest). If the OS
//! already reported focus somewhere else, or the app was not focused at all, nothing is
//! requested: the registry never steals focus from another application.

// Registry queries RDP and VNC monitor windows use (roles, monitor size) have no caller yet.
#![allow(
    dead_code,
    reason = "window primitives for RDP multi-monitor and VNC monitor windows"
)]

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::OnceLock;

use iced::window::{self, Position};
use iced::{Point, Rectangle, Size, Subscription, Task, event};
use transitus_core::settings::TitleBarStyle;

use crate::child_window::ChildKind;
use crate::snap_layouts::{HitArea, Hookup};
use crate::title_bar;
use crate::window_state::{Geometry, Placement};

/// A subscription message and the window whose event produced it. `None` marks a message that
/// belongs to no single window (a timer) or that any window may deliver (the pointer release
/// ending a drag).
pub type FromWindow<M> = (Option<window::Id>, M);

/// Whether a message from `source` is for the window `owner` (see [`FromWindow`]).
pub fn belongs_to(owner: window::Id, source: Option<window::Id>) -> bool {
    source.is_none_or(|source| source == owner)
}

/// Narrows a tagged subscription to the messages for `owner`, paired with it. Each owner gets
/// its own subscription instance, so the same listener used for two windows is not merged.
pub fn scoped<M>(
    subscription: Subscription<FromWindow<M>>,
    owner: window::Id,
) -> Subscription<(window::Id, M)>
where
    M: Send + 'static,
{
    subscription
        .with(owner)
        .filter_map(|(owner, (source, message))| {
            belongs_to(owner, source).then_some((owner, message))
        })
}

/// Scale factors outside this range are ignored as bogus.
const SCALE_RANGE: std::ops::RangeInclusive<f32> = 0.25..=16.0;

/// Physical pixels shaved off each edge of a window when testing whether a point is inside it.
const HIT_MARGIN: f32 = 4.0;

/// What a window is for. Items that open their own windows add a variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WindowRole {
    /// The main window: toolbar, panels and the workspace or the session list. Closing it
    /// exits the app.
    Main,
    /// A window with its own tabs: a tab dragged out of another window, or a session opened
    /// in Session-list mode.
    Workspace,
    /// A borderless full-screen window showing one monitor of a remote desktop (VNC monitor windows;
    /// `monitor_windows`).
    RemoteMonitor,
    /// The properties of one saved session, or of a new one, in a window of its own
    /// (`dialogs::session_editor::SessionEditors`); its close button asks the app first.
    SessionProperties,
    /// The settings, in a window of its own; at most one is open. The OS or the title bar
    /// closes it directly.
    Settings,
    /// The credential manager, in a window of its own; at most one is open. Its close button
    /// asks the app first.
    Credentials,
    /// The profile editors, in a window of their own; at most one is open. Its close button
    /// asks the app first.
    Profiles,
    /// The properties of several saved sessions at once, in a window of its own; its close
    /// button asks the app first.
    BulkProperties,
    /// Import and export, in a window of its own; at most one is open. Its close button asks
    /// the app first.
    ImportExport,
    /// The custom theme editor, in a window of its own; at most one is open. Its close button
    /// asks the app first.
    ThemeEditor,
    /// A read-only view of one file, in a window of its own (`viewer::Viewers`); any number are
    /// open. The OS or the title bar closes it directly.
    FileViewer,
    /// The update window (`updates`); at most one is open. The OS or the title bar closes it
    /// directly.
    Update,
    /// The full output of one failed session, in a window of its own (`failure_detail`); one per
    /// tab. The OS or the title bar closes it directly.
    FailureDetail,
    /// The properties of one script, in a window of its own (`automation::script_windows`); one
    /// per script. The OS or the title bar closes it directly.
    ScriptProperties,
    /// The result of one script run, in a window of its own (`automation::script_windows`); one
    /// per run. The OS or the title bar closes it directly.
    ScriptRun,
    /// The settings of several scripts at once, in a window of its own
    /// (`automation::script_windows`); at most one is open. The OS or the title bar closes it
    /// directly.
    ScriptBulk,
    /// The standing warnings of one session, in a window of its own (`session_warnings`); one per
    /// tab. The OS or the title bar closes it directly.
    SessionWarnings,
    /// What one session says about itself, in a window of its own (`session_details_window`); one
    /// per tab. The OS or the title bar closes it directly.
    SessionDetails,
    /// The forwards of one connected SSH session, to add and stop (`dialogs::live_forwards`); one
    /// per tab. The OS or the title bar closes it directly.
    LiveForwards,
    /// The session log file name formats and tokens (`dialogs::log_format_help`); at most one is
    /// open. The OS or the title bar closes it directly.
    LogFormatHelp,
    /// Every keyboard shortcut (`dialogs::keymaps`); at most one is open. The OS or the title bar
    /// closes it directly.
    Keymaps,
    /// What a button text can contain, to insert into one button's text
    /// (`dialogs::profile_editors::send_options`); at most one is open. The OS or the title bar
    /// closes it directly.
    SendOptions,
    /// The failed automatic script runs (`automation::script_windows::failures`); at most one is
    /// open. The OS or the title bar closes it directly.
    TriggerFailures,
}

impl WindowRole {
    /// Whether the app draws this window's title bar when the style is
    /// [`TitleBarStyle::Custom`]; remote monitor windows never have one.
    pub fn has_title_bar(self) -> bool {
        matches!(self, Self::Main | Self::Workspace) || self.child_kind().is_some()
    }

    /// The dialog window kind this role is for (see `child_window`).
    pub fn child_kind(self) -> Option<ChildKind> {
        match self {
            Self::SessionProperties => Some(ChildKind::SessionProperties),
            Self::Settings => Some(ChildKind::Settings),
            Self::ImportExport => Some(ChildKind::ImportExport),
            Self::Credentials => Some(ChildKind::Credentials),
            Self::Profiles => Some(ChildKind::Profiles),
            Self::BulkProperties => Some(ChildKind::BulkProperties),
            Self::ThemeEditor => Some(ChildKind::ThemeEditor),
            Self::FileViewer => Some(ChildKind::FileViewer),
            Self::Update => Some(ChildKind::Update),
            Self::FailureDetail => Some(ChildKind::FailureDetail),
            Self::ScriptProperties => Some(ChildKind::ScriptProperties),
            Self::ScriptRun => Some(ChildKind::ScriptRun),
            Self::ScriptBulk => Some(ChildKind::ScriptBulk),
            Self::SessionWarnings => Some(ChildKind::SessionWarnings),
            Self::SessionDetails => Some(ChildKind::SessionDetails),
            Self::LiveForwards => Some(ChildKind::LiveForwards),
            Self::LogFormatHelp => Some(ChildKind::LogFormatHelp),
            Self::Keymaps => Some(ChildKind::Keymaps),
            Self::SendOptions => Some(ChildKind::SendOptions),
            Self::TriggerFailures => Some(ChildKind::TriggerFailures),
            Self::Main | Self::Workspace | Self::RemoteMonitor => None,
        }
    }
}

/// Where a window is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifecycle {
    /// Requested; iced has not reported it open yet.
    Opening,
    Open,
    /// A close was requested; the window is gone once iced reports it closed.
    Closing,
}

/// What the registry knows about one window.
#[derive(Clone, Debug, PartialEq)]
pub struct WindowInfo {
    pub role: WindowRole,
    pub lifecycle: Lifecycle,
    /// The OS scale factor of the window's monitor; `None` until the first query answers.
    pub scale_factor: Option<f32>,
    /// Logical size of the monitor the window is on, when the platform reports it.
    pub monitor_size: Option<Size>,
    /// Maximized, as last asked after a resize (iced reports no maximize event).
    pub maximized: bool,
    /// Logical position of the top-left corner, as last reported; `None` where the platform
    /// reports none (Wayland).
    pub position: Option<Point>,
    /// Logical size, as last reported (zero while minimized on Windows).
    pub size: Option<Size>,
    /// The latest bounds the window had while neither maximized nor minimized: the size and
    /// position to remember. `None` until the window is confirmed to be in its normal state.
    pub restored: Option<Geometry>,
    /// Focus clock value when the window last gained focus; 0 if it never had focus.
    last_focused: u64,
}

impl WindowInfo {
    /// Where the window is and how big, as last reported; `None` until a size is.
    fn bounds(&self) -> Option<Geometry> {
        Some(Geometry {
            size: self.size?,
            position: self.position,
            maximized: self.maximized,
            scale: self.scale_factor,
        })
    }

    /// The window's rectangle in global physical pixels; `None` while its position, size or
    /// scale is unknown, or while it is minimized (zero size).
    fn physical_bounds(&self) -> Option<Rectangle> {
        let (position, size, scale) = (self.position?, self.size?, self.scale_factor?);
        (size.width > 0.0 && size.height > 0.0).then(|| {
            Rectangle::new(
                Point::new(position.x * scale, position.y * scale),
                Size::new(size.width * scale, size.height * scale),
            )
        })
    }

    /// The restored bounds, measured with the scale the window has now.
    fn restored_geometry(&self) -> Option<Geometry> {
        self.restored.map(|restored| Geometry {
            maximized: self.maximized,
            scale: self.scale_factor,
            ..restored
        })
    }
}

/// A window that closed: what it was for and which window should get focus now.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClosedWindow {
    pub id: window::Id,
    pub role: WindowRole,
    /// The window to focus because the closed one had focus (see the module docs).
    pub refocus: Option<window::Id>,
    /// Its restored bounds with its maximized state; `None` when the window was never
    /// confirmed in its normal state (see [`WindowInfo::restored`]).
    pub restored: Option<Geometry>,
}

/// The Linux window class (X11 class and Wayland app id); the launcher entry's `StartupWMClass`
/// must equal it so a window groups under that entry.
const APPLICATION_ID: &str = "transitus";

/// How to open a window.
#[derive(Clone, Debug)]
pub struct WindowRequest {
    settings: window::Settings,
}

impl WindowRequest {
    /// What every window shares: the application icon on top of the iced defaults.
    fn base_settings() -> window::Settings {
        window::Settings {
            icon: app_icon(),
            #[cfg(target_os = "linux")]
            platform_specific: window::settings::PlatformSpecific {
                application_id: APPLICATION_ID.to_owned(),
                ..Default::default()
            },
            ..window::Settings::default()
        }
    }

    /// A normal decorated window of `size` that cannot shrink below `min_size`.
    pub fn sized(size: Size, min_size: Size) -> Self {
        Self {
            settings: window::Settings {
                size,
                min_size: Some(min_size),
                ..Self::base_settings()
            },
        }
    }

    /// Places the window's top-left corner at `position` (logical desktop coordinates).
    /// Ignored on Wayland.
    pub fn at(mut self, position: Point) -> Self {
        self.settings.position = Position::Specific(position);
        self
    }

    /// A window that opens as `placement` says (see [`Geometry::resolve`]), unable to shrink
    /// below `min_size`. Without a position the OS places it.
    pub fn restored(placement: Placement, min_size: Size) -> Self {
        let mut request = Self::sized(placement.size, min_size);
        request.settings.maximized = placement.maximized;
        match placement.position {
            Some(position) => request.at(position),
            None => request,
        }
    }

    /// Centers the window on the monitor the OS opens it on.
    pub fn centered(mut self) -> Self {
        self.settings.position = Position::Centered;
        self
    }

    /// A borderless fullscreen window on the monitor containing `position`, for per-monitor
    /// remote displays. Unverified with real monitors, and not possible on Wayland
    /// (see the module docs).
    pub fn borderless_fullscreen_at(position: Point) -> Self {
        Self {
            settings: window::Settings {
                position: Position::Specific(position),
                decorations: false,
                fullscreen: true,
                ..Self::base_settings()
            },
        }
    }

    /// The OS close button only reports a close request (`window::close_requests`) and leaves
    /// the window open, so the app can ask first and close it with [`WindowRegistry::close`].
    pub fn asking_before_close(mut self) -> Self {
        self.settings.exit_on_close_request = false;
        self
    }

    pub fn settings(&self) -> &window::Settings {
        &self.settings
    }

    /// The settings a window of `role` opens with under title bar `style`: a window the app
    /// draws the title bar of has no OS decorations. On Windows such a window keeps the drop
    /// shadow and rounded corners whatever the style, so switching it live looks the same.
    pub fn settings_for(&self, role: WindowRole, style: TitleBarStyle) -> window::Settings {
        let mut settings = self.settings.clone();
        if role.has_title_bar() {
            settings.decorations = style == TitleBarStyle::Native;
            #[cfg(windows)]
            {
                settings.platform_specific.undecorated_shadow = true;
                settings.platform_specific.corner_preference =
                    window::settings::platform::CornerPreference::Round;
            }
        }
        settings
    }
}

/// Window lifecycle events the registry follows.
#[derive(Clone, Debug)]
pub enum Message {
    /// A window event (only the kinds the registry uses are subscribed).
    Event(window::Id, window::Event),
    /// The answer to the scale-factor query made when a window opened.
    ScaleFactor(window::Id, f32),
    /// The answer to the monitor-size query made when a window opened.
    MonitorSize(window::Id, Option<Size>),
    /// The answer to the maximized query made after a window resized.
    Maximized(window::Id, bool),
}

/// What [`WindowRegistry::update`] hands back.
pub struct Update<M> {
    pub task: Task<M>,
    /// Set when a window closed; its owner drops the window's state.
    pub closed: Option<ClosedWindow>,
}

/// Every window of the app. See the module docs.
#[derive(Debug, Default)]
pub struct WindowRegistry {
    /// Keyed by id, which iced hands out in increasing order, so iteration is oldest first.
    windows: BTreeMap<window::Id, WindowInfo>,
    focused: Option<window::Id>,
    clock: u64,
    /// Who draws the title bar of the windows whose role has one.
    title_bar: TitleBarStyle,
    /// A window opened to not keep the keyboard, until it has had focus once.
    hand_back: Option<HandBack>,
}

/// The focus to give back once a window opened with [`WindowRegistry::open_returning_focus`]
/// has taken it: iced cannot open a window unfocused.
#[derive(Clone, Copy, Debug)]
struct HandBack {
    /// The window that had focus when the new one was requested.
    previous: window::Id,
    /// The window to wait for.
    opened: window::Id,
}

impl WindowRegistry {
    /// A registry whose windows open with title bar `style`.
    pub fn with_title_bar(style: TitleBarStyle) -> Self {
        Self {
            title_bar: style,
            ..Self::default()
        }
    }

    /// Opens a window and registers it. The task completes when the window exists.
    pub fn open(
        &mut self,
        role: WindowRole,
        request: &WindowRequest,
    ) -> (window::Id, Task<window::Id>) {
        let (id, task) = window::open(request.settings_for(role, self.title_bar));
        self.insert(id, role);
        (id, task)
    }

    /// Like [`Self::open`], and hands focus back to the window that has it now once the new one
    /// has taken it: the OS activates a new window, which iced cannot prevent. Nothing is handed
    /// back when no window of the app has focus, so another application is never given focus
    /// by this.
    pub fn open_returning_focus(
        &mut self,
        role: WindowRole,
        request: &WindowRequest,
    ) -> (window::Id, Task<window::Id>) {
        let previous = self.focused;
        let (id, task) = self.open(role, request);
        self.hand_back = previous.map(|previous| HandBack {
            previous,
            opened: id,
        });
        (id, task)
    }

    /// The focus task the hand-back owes now that `id` has focus: the first focus of the window
    /// opened for it, while the window it came from is still open.
    fn hand_back_for<M: Send + 'static>(&mut self, id: window::Id) -> Task<M> {
        let Some(back) = self.hand_back.filter(|back| back.opened == id) else {
            return Task::none();
        };
        self.hand_back = None;
        let open = self
            .info(back.previous)
            .is_some_and(|info| info.lifecycle != Lifecycle::Closing);
        if open {
            self.focus(back.previous)
        } else {
            Task::none()
        }
    }

    pub fn title_bar(&self) -> TitleBarStyle {
        self.title_bar
    }

    /// Switches the title bar style of every open window with a title bar (their decorations
    /// flip, see [`WindowRequest::settings_for`]) and of the windows opened from now on.
    pub fn set_title_bar<M: Send + 'static>(&mut self, style: TitleBarStyle) -> Task<M> {
        if style == self.title_bar {
            return Task::none();
        }
        self.title_bar = style;
        let ids: Vec<_> = self.decorated_ids().collect();
        Task::batch(
            ids.into_iter().map(|id| {
                Task::batch([window::toggle_decorations(id), self.snap_layouts_task(id)])
            }),
        )
    }

    /// The windows a title bar style change applies to: those with a title bar not closing.
    fn decorated_ids(&self) -> impl Iterator<Item = window::Id> + '_ {
        self.windows
            .iter()
            .filter(|(_, info)| info.role.has_title_bar() && info.lifecycle != Lifecycle::Closing)
            .map(|(id, _)| *id)
    }

    /// Whether the app draws the title bar of window `id` now.
    pub fn draws_title_bar(&self, id: window::Id) -> bool {
        self.title_bar == TitleBarStyle::Custom
            && self.role(id).is_some_and(WindowRole::has_title_bar)
    }

    /// What Snap Layouts on window `id`'s maximize button should become (`snap_layouts`):
    /// attached while the app draws the title bar, detached while the OS does. `None` until the
    /// window's scale factor is known (nothing is attached before), and for windows without a
    /// title bar.
    pub fn snap_layouts(&self, id: window::Id) -> Option<Hookup> {
        let info = self.info(id)?;
        let scale = info.scale_factor?;
        if self.draws_title_bar(id) {
            let button = title_bar::maximize_button(info.role);
            Some(Hookup::Attach(HitArea::new(button, scale)))
        } else {
            info.role.has_title_bar().then_some(Hookup::Detach)
        }
    }

    fn snap_layouts_task<M: Send + 'static>(&self, id: window::Id) -> Task<M> {
        self.snap_layouts(id)
            .map_or_else(Task::none, |hookup| hookup.task(id))
    }

    pub fn is_maximized(&self, id: window::Id) -> bool {
        self.info(id).is_some_and(|info| info.maximized)
    }

    /// Records the answer to the maximized query that follows a resize or a move. Only the
    /// bounds the window has while not maximized (and not minimized) become its restored ones.
    pub fn set_maximized(&mut self, id: window::Id, maximized: bool) {
        if let Some(info) = self.windows.get_mut(&id) {
            info.maximized = maximized;
            if !maximized && let Some(normal) = info.bounds().filter(|bounds| !bounds.minimized()) {
                info.restored = Some(normal);
            }
        }
    }

    /// Registers a window opened elsewhere (or a simulated one in tests).
    pub fn insert(&mut self, id: window::Id, role: WindowRole) {
        self.windows.insert(
            id,
            WindowInfo {
                role,
                lifecycle: Lifecycle::Opening,
                scale_factor: None,
                monitor_size: None,
                maximized: false,
                position: None,
                size: None,
                restored: None,
                last_focused: 0,
            },
        );
    }

    /// Asks iced to close `id`; its state goes when the close is reported. Asking twice, or
    /// for an unknown window, does nothing.
    pub fn close<M: Send + 'static>(&mut self, id: window::Id) -> Task<M> {
        match self.windows.get_mut(&id) {
            Some(info) if info.lifecycle != Lifecycle::Closing => {
                info.lifecycle = Lifecycle::Closing;
                window::close(id)
            }
            _ => Task::none(),
        }
    }

    /// Asks the OS to focus `id`.
    pub fn focus<M: Send + 'static>(&self, id: window::Id) -> Task<M> {
        if self.windows.contains_key(&id) {
            window::gain_focus(id)
        } else {
            Task::none()
        }
    }

    // ---- Queries ----

    pub fn len(&self) -> usize {
        self.windows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    pub fn contains(&self, id: window::Id) -> bool {
        self.windows.contains_key(&id)
    }

    pub fn info(&self, id: window::Id) -> Option<&WindowInfo> {
        self.windows.get(&id)
    }

    pub fn role(&self, id: window::Id) -> Option<WindowRole> {
        self.info(id).map(|info| info.role)
    }

    /// Every window, oldest first.
    pub fn ids(&self) -> impl Iterator<Item = window::Id> + '_ {
        self.windows.keys().copied()
    }

    /// The windows with `role`, oldest first.
    pub fn ids_with_role(&self, role: WindowRole) -> impl Iterator<Item = window::Id> + '_ {
        self.windows
            .iter()
            .filter(move |(_, info)| info.role == role)
            .map(|(id, _)| *id)
    }

    pub fn scale_factor(&self, id: window::Id) -> Option<f32> {
        self.info(id)?.scale_factor
    }

    pub fn monitor_size(&self, id: window::Id) -> Option<Size> {
        self.info(id)?.monitor_size
    }

    /// Where window `id` is and how big it is now; `None` until a size is reported.
    pub fn geometry(&self, id: window::Id) -> Option<Geometry> {
        self.info(id)?.bounds()
    }

    /// The bounds window `id` restores to with its maximized state, for remembering across
    /// runs; `None` until it was confirmed in its normal state.
    pub fn restored_geometry(&self, id: window::Id) -> Option<Geometry> {
        self.info(id)?.restored_geometry()
    }

    /// The window that has focus, as last reported; `None` while another application has it.
    pub fn focused(&self) -> Option<window::Id> {
        self.focused
    }

    // ---- State changes (plain, called by `update` and by tests) ----

    pub fn opened(&mut self, id: window::Id) {
        if let Some(info) = self.windows.get_mut(&id)
            && info.lifecycle == Lifecycle::Opening
        {
            info.lifecycle = Lifecycle::Open;
        }
    }

    /// Records the scale factor of `id`; false if it is not a plausible scale factor or the
    /// window is unknown.
    pub fn set_scale_factor(&mut self, id: window::Id, scale: f32) -> bool {
        if !scale.is_finite() || !SCALE_RANGE.contains(&scale) {
            return false;
        }
        match self.windows.get_mut(&id) {
            Some(info) => {
                info.scale_factor = Some(scale);
                true
            }
            None => false,
        }
    }

    /// Records the size of `id`; true when the window has a title bar, whose maximized state
    /// then needs asking (see [`Self::set_maximized`]).
    pub fn resized(&mut self, id: window::Id, size: Size) -> bool {
        match self.windows.get_mut(&id) {
            Some(info) => {
                info.size = Some(size);
                info.role.has_title_bar()
            }
            None => false,
        }
    }

    /// Records the position of `id`; true when the window has a title bar (see
    /// [`Self::resized`]).
    pub fn moved(&mut self, id: window::Id, position: Option<Point>) -> bool {
        match self.windows.get_mut(&id) {
            Some(info) => {
                if info.role == WindowRole::Main {
                    tracing::debug!(?position, scale = ?info.scale_factor, "main window moved");
                }
                info.position = position;
                info.role.has_title_bar()
            }
            None => false,
        }
    }

    /// The maximized query that settles whether the bounds just reported are the window's normal
    /// ones; nothing when `ask` is false.
    fn ask_maximized<M: Send + 'static>(
        id: window::Id,
        ask: bool,
        wrap: fn(Message) -> M,
    ) -> Task<M> {
        if ask {
            window::is_maximized(id).map(move |maximized| wrap(Message::Maximized(id, maximized)))
        } else {
            Task::none()
        }
    }

    pub fn set_monitor_size(&mut self, id: window::Id, size: Option<Size>) {
        if let Some(info) = self.windows.get_mut(&id) {
            info.monitor_size = size;
        }
    }

    pub fn focus_gained(&mut self, id: window::Id) {
        if let Some(info) = self.windows.get_mut(&id) {
            self.clock += 1;
            info.last_focused = self.clock;
            self.focused = Some(id);
        }
    }

    pub fn focus_lost(&mut self, id: window::Id) {
        if self.focused == Some(id) {
            self.focused = None;
        }
    }

    /// Forgets `id` and decides where focus goes (see the module docs). `None` if the window
    /// was not registered.
    pub fn closed(&mut self, id: window::Id) -> Option<ClosedWindow> {
        let info = self.windows.remove(&id)?;
        if self
            .hand_back
            .is_some_and(|back| back.previous == id || back.opened == id)
        {
            self.hand_back = None;
        }
        let refocus = if self.focused == Some(id) {
            self.focused = None;
            let next = self.next_focus();
            if let Some(next) = next {
                // Optimistic: the OS confirms with a `Focused` event (or reports otherwise).
                self.focus_gained(next);
            }
            next
        } else {
            None
        };
        Some(ClosedWindow {
            id,
            role: info.role,
            refocus,
            restored: info.restored_geometry(),
        })
    }

    /// The most recently focused window that is not closing; failing that the main window,
    /// then the oldest.
    fn next_focus(&self) -> Option<window::Id> {
        let candidates = || {
            self.windows
                .iter()
                .filter(|(_, info)| info.lifecycle != Lifecycle::Closing)
        };
        candidates()
            .filter(|(_, info)| info.last_focused > 0)
            .max_by_key(|(_, info)| info.last_focused)
            .or_else(|| candidates().find(|(_, info)| info.role == WindowRole::Main))
            .or_else(|| candidates().next())
            .map(|(id, _)| *id)
    }

    /// The windows that are not closing, most recently focused first; windows that never had
    /// focus follow in opening order.
    pub fn recent_first(&self) -> Vec<window::Id> {
        let mut open: Vec<_> = self
            .windows
            .iter()
            .filter(|(_, info)| info.lifecycle != Lifecycle::Closing)
            .collect();
        open.sort_by_key(|(_, info)| std::cmp::Reverse(info.last_focused));
        open.into_iter().map(|(id, _)| *id).collect()
    }

    /// A point given in `source`'s logical coordinates as a logical desktop point (the
    /// coordinates [`WindowRequest::at`] takes); `None` while the window's position is unknown
    /// (always on Wayland).
    pub fn desktop_point(&self, source: window::Id, local: Point) -> Option<Point> {
        let position = self.info(source)?.position?;
        Some(Point::new(position.x + local.x, position.y + local.y))
    }

    /// Whether a point given in `id`'s logical coordinates lies inside that window's content;
    /// false while its size is unknown.
    pub fn contains_point(&self, id: window::Id, local: Point) -> bool {
        self.info(id)
            .and_then(|info| info.size)
            .is_some_and(|size| {
                (0.0..size.width).contains(&local.x) && (0.0..size.height).contains(&local.y)
            })
    }

    /// The application window under a cursor given in `source`'s logical coordinates, whose role
    /// `accept` allows; `None` when no such window lies there or where a position or scale is
    /// not known (Wayland reports no window position).
    ///
    /// Windows are compared in global physical pixels, so windows on monitors with different
    /// scale factors line up. iced does not expose the stacking order: where windows overlap the
    /// most recently focused one wins, which may differ from the one drawn on top. The
    /// position of a window with a system title bar is its outer position, so the answer can be
    /// off by about a title bar height; each window's edge is shrunk by [`HIT_MARGIN`] to favour
    /// a miss over the wrong window.
    pub fn window_at(
        &self,
        source: window::Id,
        local_cursor: Point,
        accept: impl Fn(WindowRole) -> bool,
    ) -> Option<window::Id> {
        let scale = self.info(source)?.scale_factor?;
        let desktop = self.desktop_point(source, local_cursor)?;
        let cursor = Point::new(desktop.x * scale, desktop.y * scale);
        self.recent_first().into_iter().find(|id| {
            let Some(info) = self
                .info(*id)
                .filter(|info| *id != source && accept(info.role))
            else {
                return false;
            };
            info.physical_bounds().is_some_and(|bounds| {
                cursor.x >= bounds.x + HIT_MARGIN
                    && cursor.x < bounds.x + bounds.width - HIT_MARGIN
                    && cursor.y >= bounds.y + HIT_MARGIN
                    && cursor.y < bounds.y + bounds.height - HIT_MARGIN
            })
        })
    }

    // ---- iced glue ----

    /// Applies a lifecycle message. Opening a window queries its scale factor and monitor;
    /// closing the focused window focuses the next one.
    pub fn update<M: Send + 'static>(
        &mut self,
        message: Message,
        wrap: fn(Message) -> M,
    ) -> Update<M> {
        let mut closed = None;
        let task = match message {
            Message::Event(id, window::Event::Opened { position, size }) => {
                self.opened(id);
                self.moved(id, position);
                let titled = self.resized(id, size);
                Task::batch([
                    window::scale_factor(id)
                        .map(move |scale| wrap(Message::ScaleFactor(id, scale))),
                    window::monitor_size(id).map(move |size| wrap(Message::MonitorSize(id, size))),
                    Self::ask_maximized(id, titled, wrap),
                ])
            }
            Message::Event(id, window::Event::Rescaled(scale))
            | Message::ScaleFactor(id, scale) => {
                if self.set_scale_factor(id, scale) {
                    tracing::debug!(?id, scale, "window scale factor");
                    self.snap_layouts_task(id)
                } else {
                    Task::none()
                }
            }
            Message::MonitorSize(id, size) => {
                self.set_monitor_size(id, size);
                Task::none()
            }
            Message::Event(id, window::Event::Resized(size)) => {
                Self::ask_maximized(id, self.resized(id, size), wrap)
            }
            Message::Event(id, window::Event::Moved(position)) => {
                Self::ask_maximized(id, self.moved(id, Some(position)), wrap)
            }
            Message::Maximized(id, maximized) => {
                self.set_maximized(id, maximized);
                Task::none()
            }
            Message::Event(id, window::Event::Focused) => {
                self.focus_gained(id);
                self.hand_back_for(id)
            }
            Message::Event(id, window::Event::Unfocused) => {
                self.focus_lost(id);
                Task::none()
            }
            Message::Event(id, window::Event::Closed) => {
                closed = self.closed(id);
                match closed.and_then(|closed| closed.refocus) {
                    Some(next) => self.focus(next),
                    None => Task::none(),
                }
            }
            Message::Event(..) => Task::none(),
        };
        Update { task, closed }
    }

    /// The window events the registry follows, for every window.
    pub fn subscription() -> Subscription<Message> {
        event::listen_with(lifecycle_event)
    }
}

fn lifecycle_event(event: iced::Event, _status: event::Status, id: window::Id) -> Option<Message> {
    match event {
        iced::Event::Window(
            event @ (window::Event::Opened { .. }
            | window::Event::Closed
            | window::Event::Focused
            | window::Event::Unfocused
            | window::Event::Rescaled(_)
            | window::Event::Resized(_)
            | window::Event::Moved(_)),
        ) => Some(Message::Event(id, event)),
        _ => None,
    }
}

/// Pixels of an image: RGBA, 8 bits per channel, rows top to bottom.
#[derive(Debug)]
pub struct Rgba {
    pub pixels: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

/// The application icon (the source art of `packaging/icons/transitus.ico`), decoded once for the
/// window icons and the app's own title bar. `None` (logged) if the embedded PNG cannot be
/// decoded, which leaves the platform default icon.
pub fn app_icon_rgba() -> Option<&'static Rgba> {
    static PIXELS: OnceLock<Option<Rgba>> = OnceLock::new();
    PIXELS
        .get_or_init(|| {
            let pixels = decode_rgba(include_bytes!("../../../packaging/appimage/transitus.png"));
            if let Err(error) = &pixels {
                tracing::warn!(%error, "the application icon could not be decoded");
            }
            pixels.ok()
        })
        .as_ref()
}

/// The window icon every window shares (see [`app_icon_rgba`]).
fn app_icon() -> Option<window::Icon> {
    let rgba = app_icon_rgba()?;
    window::icon::from_rgba(rgba.pixels.clone(), rgba.width, rgba.height)
        .inspect_err(|error| tracing::warn!(%error, "the application icon was refused"))
        .ok()
}

#[cfg(test)]
fn decode_icon(png_bytes: &[u8]) -> Result<window::Icon, String> {
    let rgba = decode_rgba(png_bytes)?;
    window::icon::from_rgba(rgba.pixels, rgba.width, rgba.height).map_err(|error| error.to_string())
}

fn decode_rgba(png_bytes: &[u8]) -> Result<Rgba, String> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND);
    let mut reader = decoder.read_info().map_err(|error| error.to_string())?;
    let mut buffer = vec![0; reader.output_buffer_size().ok_or("icon too large")?];
    let frame = reader
        .next_frame(&mut buffer)
        .map_err(|error| error.to_string())?;
    buffer.truncate(frame.buffer_size());
    let rgba = match (frame.color_type, frame.bit_depth) {
        (png::ColorType::Rgba, png::BitDepth::Eight) => buffer,
        (png::ColorType::Rgb, png::BitDepth::Eight) => buffer
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|pixel| [pixel[0], pixel[1], pixel[2], 255])
            .collect(),
        other => return Err(format!("unsupported icon format {other:?}")),
    };
    Ok(Rgba {
        pixels: rgba,
        width: frame.width,
        height: frame.height,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_with(roles: &[WindowRole]) -> (WindowRegistry, Vec<window::Id>) {
        let mut registry = WindowRegistry::default();
        let ids = roles
            .iter()
            .map(|role| {
                let id = window::Id::unique();
                registry.insert(id, *role);
                registry.opened(id);
                id
            })
            .collect();
        (registry, ids)
    }

    fn event(
        registry: &mut WindowRegistry,
        id: window::Id,
        event: window::Event,
    ) -> Update<Message> {
        registry.update(Message::Event(id, event), std::convert::identity)
    }

    #[test]
    fn the_launcher_entry_matches_the_window_class() {
        let desktop = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/appimage/transitus.desktop");
        let text = std::fs::read_to_string(desktop).unwrap();

        let class = text
            .lines()
            .find_map(|line| line.strip_prefix("StartupWMClass="));

        assert_eq!(class, Some(APPLICATION_ID));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn every_window_carries_the_application_id() {
        let request = WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0));

        assert_eq!(
            request.settings().platform_specific.application_id,
            APPLICATION_ID
        );
    }

    #[test]
    fn opening_registers_the_window_until_it_closes() {
        let mut registry = WindowRegistry::default();
        let (id, _task) = registry.open(
            WindowRole::Workspace,
            &WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0)),
        );
        assert_eq!(registry.role(id), Some(WindowRole::Workspace));
        assert_eq!(
            registry.info(id).map(|i| i.lifecycle),
            Some(Lifecycle::Opening)
        );

        let _ = event(
            &mut registry,
            id,
            window::Event::Opened {
                position: None,
                size: Size::new(800.0, 600.0),
            },
        );
        assert_eq!(
            registry.info(id).map(|i| i.lifecycle),
            Some(Lifecycle::Open)
        );

        let _: Task<()> = registry.close(id);
        assert_eq!(
            registry.info(id).map(|i| i.lifecycle),
            Some(Lifecycle::Closing)
        );
        assert!(registry.contains(id), "gone only once iced reports it");

        let update = event(&mut registry, id, window::Event::Closed);
        assert_eq!(
            update.closed.map(|c| (c.id, c.role)),
            Some((id, WindowRole::Workspace))
        );
        assert!(registry.is_empty());
        assert!(
            event(&mut registry, id, window::Event::Closed)
                .closed
                .is_none()
        );
    }

    /// A registry of open windows, each placed at (x, y) with `size` on a monitor of `scale`.
    fn placed(placements: &[(WindowRole, Point, Size, f32)]) -> (WindowRegistry, Vec<window::Id>) {
        let roles: Vec<_> = placements.iter().map(|p| p.0).collect();
        let (mut registry, ids) = registry_with(&roles);
        for (id, (_, position, size, scale)) in ids.iter().zip(placements) {
            assert!(registry.set_scale_factor(*id, *scale));
            let _ = event(&mut registry, *id, window::Event::Resized(*size));
            let _ = event(&mut registry, *id, window::Event::Moved(*position));
        }
        (registry, ids)
    }

    fn any_role(_: WindowRole) -> bool {
        true
    }

    #[test]
    fn a_cursor_over_another_window_resolves_to_it_and_between_windows_to_none() {
        let size = Size::new(800.0, 600.0);
        let (registry, ids) = placed(&[
            (WindowRole::Main, Point::new(0.0, 0.0), size, 1.0),
            (WindowRole::Workspace, Point::new(1000.0, 0.0), size, 1.0),
        ]);

        // The second window starts at x 1000 of the desktop, which is 1000 in the main
        // window's coordinates.
        let over = registry.window_at(ids[0], Point::new(1100.0, 100.0), any_role);
        let gap = registry.window_at(ids[0], Point::new(900.0, 100.0), any_role);
        let below = registry.window_at(ids[0], Point::new(1100.0, 700.0), any_role);

        assert_eq!(over, Some(ids[1]));
        assert_eq!(gap, None);
        assert_eq!(below, None);
    }

    #[test]
    fn the_source_window_and_unaccepted_roles_never_resolve() {
        let size = Size::new(800.0, 600.0);
        let (registry, ids) = placed(&[
            (WindowRole::Main, Point::new(0.0, 0.0), size, 1.0),
            (WindowRole::Settings, Point::new(100.0, 100.0), size, 1.0),
        ]);

        let inside_source = Point::new(10.0, 10.0);
        let over_settings = Point::new(300.0, 300.0);

        assert_eq!(registry.window_at(ids[0], inside_source, any_role), None);
        assert_eq!(
            registry.window_at(ids[0], over_settings, any_role),
            Some(ids[1])
        );
        assert_eq!(
            registry.window_at(ids[0], over_settings, |role| matches!(
                role,
                WindowRole::Main | WindowRole::Workspace
            )),
            None
        );
    }

    #[test]
    fn a_monitor_left_of_the_primary_resolves_through_negative_coordinates() {
        let size = Size::new(800.0, 600.0);
        let (registry, ids) = placed(&[
            (WindowRole::Main, Point::new(100.0, 100.0), size, 1.0),
            (WindowRole::Workspace, Point::new(-900.0, 100.0), size, 1.0),
        ]);

        let over = registry.window_at(ids[0], Point::new(-500.0, 50.0), any_role);

        assert_eq!(over, Some(ids[1]));
    }

    #[test]
    fn windows_on_monitors_of_different_scale_compare_in_physical_pixels() {
        // The main window sits at 100% from x 0. The second is on a 150% monitor that starts at
        // physical x 2000, so its logical position is 2000 / 1.5.
        let (registry, ids) = placed(&[
            (
                WindowRole::Main,
                Point::new(0.0, 0.0),
                Size::new(1000.0, 700.0),
                1.0,
            ),
            (
                WindowRole::Workspace,
                Point::new(2000.0 / 1.5, 0.0),
                Size::new(400.0, 300.0),
                1.5,
            ),
        ]);

        // Physical x 2300 is inside the second window (2000..2600) but logical 2300 is not.
        let inside = registry.window_at(ids[0], Point::new(2300.0, 100.0), any_role);
        let past = registry.window_at(ids[0], Point::new(2700.0, 100.0), any_role);
        // From the second window (scale 1.5) back into the first: logical (-1000, 50) is
        // physical (2000 - 1500, 75), inside the main window.
        let back = registry.window_at(ids[1], Point::new(-1000.0, 50.0), any_role);

        assert_eq!(inside, Some(ids[1]));
        assert_eq!(past, None);
        assert_eq!(back, Some(ids[0]));
    }

    #[test]
    fn overlapping_windows_resolve_to_the_most_recently_focused() {
        let size = Size::new(800.0, 600.0);
        let (mut registry, ids) = placed(&[
            (WindowRole::Main, Point::new(0.0, 0.0), size, 1.0),
            (WindowRole::Workspace, Point::new(1000.0, 0.0), size, 1.0),
            (WindowRole::Workspace, Point::new(1100.0, 0.0), size, 1.0),
        ]);
        let cursor = Point::new(1300.0, 100.0);

        let _ = event(&mut registry, ids[1], window::Event::Focused);
        assert_eq!(registry.window_at(ids[0], cursor, any_role), Some(ids[1]));

        let _ = event(&mut registry, ids[2], window::Event::Focused);
        assert_eq!(registry.window_at(ids[0], cursor, any_role), Some(ids[2]));
    }

    #[test]
    fn an_unknown_position_or_a_minimized_window_resolves_to_none() {
        let size = Size::new(800.0, 600.0);
        let (mut registry, ids) = placed(&[
            (WindowRole::Main, Point::new(0.0, 0.0), size, 1.0),
            (WindowRole::Workspace, Point::new(1000.0, 0.0), size, 1.0),
        ]);
        let cursor = Point::new(1100.0, 100.0);
        assert_eq!(registry.window_at(ids[0], cursor, any_role), Some(ids[1]));

        let _ = event(&mut registry, ids[1], window::Event::Resized(Size::ZERO));
        assert_eq!(registry.window_at(ids[0], cursor, any_role), None);

        let _ = event(&mut registry, ids[1], window::Event::Resized(size));
        assert_eq!(registry.window_at(ids[0], cursor, any_role), Some(ids[1]));
        registry.windows.get_mut(&ids[0]).expect("source").position = None;
        assert_eq!(
            registry.window_at(ids[0], cursor, any_role),
            None,
            "the source position is unknown"
        );
        registry.windows.get_mut(&ids[0]).expect("source").position = Some(Point::ORIGIN);
        registry.windows.get_mut(&ids[1]).expect("target").position = None;
        assert_eq!(
            registry.window_at(ids[0], cursor, any_role),
            None,
            "the target position is unknown"
        );
    }

    #[test]
    fn a_window_point_maps_to_the_desktop_and_inside_tests_the_content_area() {
        let (mut registry, ids) = placed(&[(
            WindowRole::Main,
            Point::new(200.0, 50.0),
            Size::new(800.0, 600.0),
            1.5,
        )]);
        let main = ids[0];

        assert_eq!(
            registry.desktop_point(main, Point::new(-30.0, 10.0)),
            Some(Point::new(170.0, 60.0))
        );
        assert!(registry.contains_point(main, Point::new(799.0, 0.0)));
        assert!(!registry.contains_point(main, Point::new(800.0, 10.0)));
        assert!(!registry.contains_point(main, Point::new(10.0, -1.0)));

        registry.windows.get_mut(&main).expect("main").position = None;
        assert_eq!(registry.desktop_point(main, Point::ORIGIN), None);
    }

    #[test]
    fn each_window_keeps_its_own_scale_factor() {
        let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::Workspace]);
        let (main, other) = (ids[0], ids[1]);
        assert_eq!(registry.scale_factor(main), None, "unknown until reported");

        let _ = registry.update(Message::ScaleFactor(main, 1.0), std::convert::identity);
        let _ = registry.update(Message::ScaleFactor(other, 1.5), std::convert::identity);
        assert_eq!(registry.scale_factor(main), Some(1.0));
        assert_eq!(registry.scale_factor(other), Some(1.5));

        // The second window moves to a 200% monitor; the first is unaffected.
        let _ = event(&mut registry, other, window::Event::Rescaled(2.0));
        assert_eq!(registry.scale_factor(main), Some(1.0));
        assert_eq!(registry.scale_factor(other), Some(2.0));
    }

    #[test]
    fn implausible_scale_factors_are_ignored() {
        let (mut registry, ids) = registry_with(&[WindowRole::Main]);
        assert!(registry.set_scale_factor(ids[0], 1.25));
        for bogus in [0.0, -1.0, f32::NAN, f32::INFINITY, 100.0] {
            assert!(!registry.set_scale_factor(ids[0], bogus), "{bogus}");
        }
        assert_eq!(registry.scale_factor(ids[0]), Some(1.25));
        assert!(!registry.set_scale_factor(window::Id::unique(), 1.0));
    }

    #[test]
    fn monitor_sizes_are_recorded_per_window() {
        let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::Workspace]);
        let size = Size::new(2560.0, 1440.0);
        let _ = registry.update(
            Message::MonitorSize(ids[1], Some(size)),
            std::convert::identity,
        );
        assert_eq!(registry.monitor_size(ids[1]), Some(size));
        assert_eq!(registry.monitor_size(ids[0]), None);
    }

    fn small_request() -> WindowRequest {
        WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0))
    }

    /// A registry whose main window has focus and that then opens a window returning focus.
    fn returning_focus() -> (WindowRegistry, window::Id, window::Id) {
        let (mut registry, ids) = registry_with(&[WindowRole::Main]);
        let _ = event(&mut registry, ids[0], window::Event::Focused);
        let (opened, _task) =
            registry.open_returning_focus(WindowRole::ScriptRun, &small_request());
        (registry, ids[0], opened)
    }

    #[test]
    fn a_window_opened_returning_focus_hands_focus_back_once_it_has_taken_it() {
        let (mut registry, main, opened) = returning_focus();

        let _ = event(&mut registry, main, window::Event::Unfocused);
        let first = event(&mut registry, opened, window::Event::Focused);
        let again = event(&mut registry, opened, window::Event::Focused);

        assert_eq!(
            first.task.units(),
            1,
            "one gain_focus for the window it came from"
        );
        assert_eq!(again.task.units(), 0, "only once");
    }

    #[test]
    fn nothing_is_handed_back_before_the_new_window_has_focus_or_for_another_window() {
        let (mut registry, main, opened) = returning_focus();

        let other = event(&mut registry, main, window::Event::Focused);

        assert_eq!(other.task.units(), 0);
        assert_eq!(
            event(&mut registry, opened, window::Event::Focused)
                .task
                .units(),
            1,
            "the pending hand-back survived the other window's event"
        );
    }

    #[test]
    fn no_focus_is_handed_back_when_no_window_of_the_app_had_it() {
        let (mut registry, ids) = registry_with(&[WindowRole::Main]);
        let _ = event(&mut registry, ids[0], window::Event::Unfocused);
        let (opened, _task) =
            registry.open_returning_focus(WindowRole::ScriptRun, &small_request());

        let update = event(&mut registry, opened, window::Event::Focused);

        assert_eq!(update.task.units(), 0);
    }

    #[test]
    fn a_plain_open_hands_nothing_back() {
        let (mut registry, ids) = registry_with(&[WindowRole::Main]);
        let _ = event(&mut registry, ids[0], window::Event::Focused);
        let (opened, _task) = registry.open(WindowRole::ScriptRun, &small_request());

        let update = event(&mut registry, opened, window::Event::Focused);

        assert_eq!(update.task.units(), 0);
    }

    #[test]
    fn closing_either_window_forgets_the_hand_back() {
        for close_first in [true, false] {
            let (mut registry, main, opened) = returning_focus();
            let gone = if close_first { main } else { opened };
            let _ = event(&mut registry, gone, window::Event::Closed);

            let update = event(&mut registry, opened, window::Event::Focused);

            assert_eq!(update.task.units(), 0, "closed the first: {close_first}");
        }
    }

    #[test]
    fn a_window_that_is_closing_is_not_given_focus_back() {
        let (mut registry, main, opened) = returning_focus();
        let _: Task<()> = registry.close(main);

        let update = event(&mut registry, opened, window::Event::Focused);

        assert_eq!(update.task.units(), 0);
    }

    #[test]
    fn closing_the_focused_window_focuses_the_most_recently_used_one() {
        let (mut registry, ids) = registry_with(&[
            WindowRole::Main,
            WindowRole::Workspace,
            WindowRole::Workspace,
        ]);
        let (main, a, b) = (ids[0], ids[1], ids[2]);
        for id in [a, main, b] {
            let _ = event(&mut registry, id, window::Event::Focused);
        }
        assert_eq!(registry.focused(), Some(b));

        let closed = event(&mut registry, b, window::Event::Closed).closed;
        assert_eq!(
            closed.and_then(|c| c.refocus),
            Some(main),
            "main was used last"
        );
        assert_eq!(registry.focused(), Some(main));

        // Now `a` is used, then closed: focus goes back to main, not to the oldest window.
        let _ = event(&mut registry, a, window::Event::Focused);
        let closed = event(&mut registry, a, window::Event::Closed).closed;
        assert_eq!(closed.and_then(|c| c.refocus), Some(main));
    }

    #[test]
    fn windows_are_listed_by_recent_focus_then_opening_order() {
        let (mut registry, ids) = registry_with(&[
            WindowRole::Main,
            WindowRole::Workspace,
            WindowRole::Workspace,
            WindowRole::Workspace,
        ]);
        for id in [ids[2], ids[1]] {
            let _ = event(&mut registry, id, window::Event::Focused);
        }
        assert_eq!(
            registry.recent_first(),
            [ids[1], ids[2], ids[0], ids[3]],
            "never-focused windows keep their opening order"
        );

        let _ = event(&mut registry, ids[1], window::Event::Closed);
        let _ = event(&mut registry, ids[3], window::Event::Focused);
        assert_eq!(registry.recent_first(), [ids[3], ids[2], ids[0]]);
    }

    #[test]
    fn with_no_focus_history_the_main_window_gets_focus() {
        let (mut registry, ids) = registry_with(&[
            WindowRole::Workspace,
            WindowRole::Main,
            WindowRole::Workspace,
        ]);
        let _ = event(&mut registry, ids[2], window::Event::Focused);

        let closed = event(&mut registry, ids[2], window::Event::Closed).closed;

        assert_eq!(closed.and_then(|c| c.refocus), Some(ids[1]));
    }

    #[test]
    fn a_window_that_is_closing_is_never_chosen() {
        let (mut registry, ids) = registry_with(&[
            WindowRole::Main,
            WindowRole::Workspace,
            WindowRole::Workspace,
        ]);
        for id in [ids[0], ids[1], ids[2]] {
            let _ = event(&mut registry, id, window::Event::Focused);
        }
        let _: Task<()> = registry.close(ids[1]);

        let closed = event(&mut registry, ids[2], window::Event::Closed).closed;

        assert_eq!(closed.and_then(|c| c.refocus), Some(ids[0]));
    }

    #[test]
    fn focus_is_not_moved_when_the_closed_window_did_not_have_it() {
        let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::Workspace]);
        let (main, other) = (ids[0], ids[1]);
        let _ = event(&mut registry, other, window::Event::Focused);
        let _ = event(&mut registry, main, window::Event::Focused);

        // A background window closes: the focused window keeps focus.
        let closed = event(&mut registry, other, window::Event::Closed).closed;
        assert_eq!(closed.and_then(|c| c.refocus), None);
        assert_eq!(registry.focused(), Some(main));

        // Another application has focus: closing ours never steals it back.
        let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::Workspace]);
        let _ = event(&mut registry, ids[1], window::Event::Focused);
        let _ = event(&mut registry, ids[1], window::Event::Unfocused);
        let closed = event(&mut registry, ids[1], window::Event::Closed).closed;
        assert_eq!(closed.and_then(|c| c.refocus), None);
        assert_eq!(registry.focused(), None);
    }

    #[test]
    fn events_for_unknown_windows_change_nothing() {
        let (mut registry, ids) = registry_with(&[WindowRole::Main]);
        let stranger = window::Id::unique();
        let _ = event(&mut registry, stranger, window::Event::Focused);
        let _ = event(&mut registry, stranger, window::Event::Rescaled(2.0));
        assert_eq!(registry.focused(), None);
        assert_eq!(registry.ids().collect::<Vec<_>>(), ids);
    }

    #[test]
    fn roles_are_listed_oldest_first() {
        let (registry, ids) = registry_with(&[
            WindowRole::Main,
            WindowRole::Workspace,
            WindowRole::Workspace,
        ]);
        assert_eq!(
            registry
                .ids_with_role(WindowRole::Workspace)
                .collect::<Vec<_>>(),
            [ids[1], ids[2]]
        );
    }

    #[test]
    fn only_lifecycle_events_are_subscribed() {
        let id = window::Id::unique();
        let status = event::Status::Ignored;
        let window_event = |e| iced::Event::Window(e);
        assert!(lifecycle_event(window_event(window::Event::Focused), status, id).is_some());
        assert!(lifecycle_event(window_event(window::Event::Rescaled(1.5)), status, id).is_some());
        assert!(
            lifecycle_event(window_event(window::Event::Resized(Size::ZERO)), status, id).is_some(),
            "a resize may be a maximize or restore"
        );
        assert!(
            lifecycle_event(
                window_event(window::Event::Moved(Point::ORIGIN)),
                status,
                id
            )
            .is_some(),
            "dialogs open over the main window's position"
        );
        assert!(lifecycle_event(window_event(window::Event::CloseRequested), status, id).is_none());
    }

    #[test]
    fn opening_and_moving_keep_the_windows_position_and_size() {
        let mut registry = WindowRegistry::default();
        let id = window::Id::unique();
        registry.insert(id, WindowRole::Main);
        assert_eq!(registry.geometry(id), None, "nothing reported yet");

        let _ = event(
            &mut registry,
            id,
            window::Event::Opened {
                position: Some(Point::new(10.0, 20.0)),
                size: Size::new(800.0, 600.0),
            },
        );
        let _ = event(
            &mut registry,
            id,
            window::Event::Moved(Point::new(-1500.0, 40.0)),
        );
        let _ = event(
            &mut registry,
            id,
            window::Event::Resized(Size::new(900.0, 700.0)),
        );

        assert_eq!(
            registry.geometry(id),
            Some(Geometry {
                size: Size::new(900.0, 700.0),
                position: Some(Point::new(-1500.0, 40.0)),
                maximized: false,
                scale: None,
            })
        );
        assert_eq!(registry.geometry(window::Id::unique()), None);
    }

    fn restored(registry: &WindowRegistry, id: window::Id) -> Option<Geometry> {
        registry.info(id).and_then(|info| info.restored)
    }

    /// Reports a move and a resize, then the answer to the maximized query they trigger.
    fn settle(
        registry: &mut WindowRegistry,
        id: window::Id,
        bounds: (Point, Size),
        maximized: bool,
    ) {
        let _ = event(registry, id, window::Event::Moved(bounds.0));
        let _ = event(registry, id, window::Event::Resized(bounds.1));
        let _ = registry.update(Message::Maximized(id, maximized), std::convert::identity);
    }

    #[test]
    fn only_bounds_confirmed_not_maximized_become_the_restored_bounds() {
        let (mut registry, ids) = registry_with(&[WindowRole::Main]);
        let id = ids[0];
        let normal = (Point::new(120.0, 80.0), Size::new(900.0, 700.0));
        let expected = Geometry {
            size: normal.1,
            position: Some(normal.0),
            maximized: false,
            scale: None,
        };
        let maximized = (Point::new(-8.0, -8.0), Size::new(1936.0, 1048.0));

        settle(&mut registry, id, normal, false);
        assert_eq!(restored(&registry, id), Some(expected));

        settle(&mut registry, id, maximized, true);
        assert_eq!(
            restored(&registry, id),
            Some(expected),
            "the maximized rectangle is not remembered"
        );

        let minimized = (Point::new(-32_000.0, -32_000.0), Size::ZERO);
        settle(&mut registry, id, minimized, false);
        assert_eq!(
            restored(&registry, id),
            Some(expected),
            "nor a minimized one"
        );

        let parked_with_old_size = (Point::new(-32_000.0, -32_000.0), normal.1);
        settle(&mut registry, id, parked_with_old_size, false);
        assert_eq!(
            restored(&registry, id),
            Some(expected),
            "the parked corner alone is enough to ignore it"
        );

        let moved = (Point::new(300.0, 200.0), Size::new(1000.0, 800.0));
        settle(&mut registry, id, moved, false);
        assert_eq!(
            restored(&registry, id).map(|g| (g.position, g.size)),
            Some((Some(moved.0), moved.1)),
            "a move or resize in the normal state replaces them"
        );

        settle(&mut registry, id, maximized, true);
        let closed = event(&mut registry, id, window::Event::Closed).closed;
        assert_eq!(
            closed.and_then(|c| c.restored),
            Some(Geometry {
                size: moved.1,
                position: Some(moved.0),
                maximized: true,
                scale: None,
            }),
            "closed while maximized: the bounds it restores to"
        );
    }

    #[test]
    fn a_move_asks_whether_the_window_is_maximized_and_the_restored_bounds_carry_the_scale() {
        let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::RemoteMonitor]);
        assert!(registry.moved(ids[0], Some(Point::ORIGIN)), "titled");
        assert!(!registry.moved(ids[1], Some(Point::ORIGIN)), "no title bar");
        assert!(!registry.moved(window::Id::unique(), None), "unknown");

        assert!(registry.set_scale_factor(ids[0], 1.5));
        settle(
            &mut registry,
            ids[0],
            (Point::new(10.0, 20.0), Size::new(800.0, 600.0)),
            false,
        );
        assert_eq!(
            registry.restored_geometry(ids[0]).and_then(|g| g.scale),
            Some(1.5)
        );
    }

    #[test]
    fn a_window_never_resized_closes_with_no_restored_size() {
        let (mut registry, ids) = registry_with(&[WindowRole::Settings]);
        let _ = event(
            &mut registry,
            ids[0],
            window::Event::Opened {
                position: None,
                size: Size::new(720.0, 640.0),
            },
        );
        let closed = event(&mut registry, ids[0], window::Event::Closed).closed;
        assert_eq!(closed.map(|c| c.restored), Some(None));
    }

    #[test]
    fn scoping_keeps_own_and_windowless_messages_only() {
        let (mine, other) = (window::Id::unique(), window::Id::unique());
        assert!(belongs_to(mine, Some(mine)));
        assert!(belongs_to(mine, None));
        assert!(!belongs_to(mine, Some(other)));
    }

    #[test]
    fn requests_carry_their_settings() {
        let request = WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0))
            .at(Point::new(10.0, 20.0));
        assert_eq!(request.settings().size, Size::new(800.0, 600.0));
        assert!(matches!(
            request.settings().position,
            Position::Specific(p) if p == Point::new(10.0, 20.0)
        ));

        let fullscreen = WindowRequest::borderless_fullscreen_at(Point::new(1920.0, 0.0));
        assert!(fullscreen.settings().fullscreen && !fullscreen.settings().decorations);
    }

    #[test]
    fn every_request_constructor_sets_the_application_icon() {
        let sized = WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0));
        let fullscreen = WindowRequest::borderless_fullscreen_at(Point::ORIGIN);
        assert!(sized.settings().icon.is_some());
        assert!(fullscreen.settings().icon.is_some());
    }

    #[test]
    fn only_a_window_that_asks_before_closing_keeps_its_close_button_from_closing_it() {
        let sized = WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0));
        let fullscreen = WindowRequest::borderless_fullscreen_at(Point::ORIGIN);
        assert!(sized.settings().exit_on_close_request);
        assert!(fullscreen.settings().exit_on_close_request);

        let asking = sized.asking_before_close();
        assert!(!asking.settings().exit_on_close_request);
        assert!(
            asking.settings().icon.is_some(),
            "the base settings are kept"
        );
    }

    #[test]
    fn decorations_follow_the_role_and_the_title_bar_style() {
        let request = WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0));
        let titled = [
            WindowRole::Main,
            WindowRole::Workspace,
            WindowRole::SessionProperties,
            WindowRole::Settings,
            WindowRole::ImportExport,
            WindowRole::Credentials,
            WindowRole::Profiles,
            WindowRole::BulkProperties,
            WindowRole::ThemeEditor,
            WindowRole::FileViewer,
            WindowRole::Update,
            WindowRole::FailureDetail,
            WindowRole::ScriptProperties,
            WindowRole::ScriptRun,
            WindowRole::ScriptBulk,
            WindowRole::SessionWarnings,
            WindowRole::SessionDetails,
            WindowRole::LiveForwards,
            WindowRole::LogFormatHelp,
            WindowRole::Keymaps,
            WindowRole::SendOptions,
            WindowRole::TriggerFailures,
        ];
        for role in titled {
            assert!(
                !request
                    .settings_for(role, TitleBarStyle::Custom)
                    .decorations
            );
            assert!(
                request
                    .settings_for(role, TitleBarStyle::Native)
                    .decorations
            );
        }
        for style in [TitleBarStyle::Custom, TitleBarStyle::Native] {
            assert!(
                request
                    .settings_for(WindowRole::RemoteMonitor, style)
                    .decorations,
                "an ordinary monitor window keeps the OS bar"
            );
            let fullscreen = WindowRequest::borderless_fullscreen_at(Point::ORIGIN)
                .settings_for(WindowRole::RemoteMonitor, style);
            assert!(fullscreen.fullscreen && !fullscreen.decorations);
        }
        let asking = request
            .clone()
            .asking_before_close()
            .settings_for(WindowRole::SessionProperties, TitleBarStyle::Custom);
        assert!(!asking.exit_on_close_request && asking.icon.is_some());
    }

    #[test]
    fn switching_the_style_flips_the_decorations_of_titled_windows_only() {
        let (mut registry, ids) = registry_with(&[
            WindowRole::Main,
            WindowRole::Workspace,
            WindowRole::RemoteMonitor,
            WindowRole::SessionProperties,
            WindowRole::Workspace,
        ]);
        let _: Task<()> = registry.close(ids[4]);
        assert_eq!(registry.title_bar(), TitleBarStyle::Custom);
        assert!(registry.draws_title_bar(ids[0]));
        assert!(!registry.draws_title_bar(ids[2]));

        let task: Task<()> = registry.set_title_bar(TitleBarStyle::Native);
        assert_eq!(
            task.units(),
            3,
            "main, workspace and properties; not closing"
        );
        assert!(!registry.draws_title_bar(ids[0]));
        let again: Task<()> = registry.set_title_bar(TitleBarStyle::Native);
        assert_eq!(again.units(), 0, "already native");
        let back: Task<()> = registry.set_title_bar(TitleBarStyle::Custom);
        assert_eq!(back.units(), 3);
    }

    #[test]
    fn snap_layouts_follow_the_scale_factor_and_the_title_bar_style() {
        let (mut registry, ids) = registry_with(&[
            WindowRole::Main,
            WindowRole::Workspace,
            WindowRole::RemoteMonitor,
        ]);
        let (main, other, monitor) = (ids[0], ids[1], ids[2]);
        assert_eq!(registry.snap_layouts(main), None, "no scale factor yet");

        for id in ids.iter().copied() {
            let _ = registry.update(Message::ScaleFactor(id, 1.5), std::convert::identity);
        }
        let attached = |role| {
            Some(Hookup::Attach(HitArea::new(
                title_bar::maximize_button(role),
                1.5,
            )))
        };
        assert_eq!(registry.snap_layouts(main), attached(WindowRole::Main));
        assert_eq!(
            registry.snap_layouts(other),
            attached(WindowRole::Workspace)
        );
        assert_eq!(registry.snap_layouts(monitor), None, "no title bar");
        assert_eq!(registry.snap_layouts(window::Id::unique()), None);

        let _ = event(&mut registry, main, window::Event::Rescaled(2.0));
        assert_eq!(
            registry.snap_layouts(main),
            Some(Hookup::Attach(HitArea::new(
                title_bar::maximize_button(WindowRole::Main),
                2.0
            )))
        );

        let _: Task<()> = registry.set_title_bar(TitleBarStyle::Native);
        assert_eq!(registry.snap_layouts(main), Some(Hookup::Detach));
        assert_eq!(registry.snap_layouts(monitor), None);
    }

    #[test]
    fn a_resize_asks_whether_a_titled_window_is_maximized() {
        let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::RemoteMonitor]);
        let resized = |registry: &mut WindowRegistry, id| {
            event(registry, id, window::Event::Resized(Size::new(1.0, 1.0)))
                .task
                .units()
        };
        assert_eq!(resized(&mut registry, ids[0]), 1);
        assert_eq!(resized(&mut registry, ids[1]), 0, "no title bar to update");
        assert!(!registry.is_maximized(ids[0]));

        let _ = registry.update(Message::Maximized(ids[0], true), std::convert::identity);
        assert!(registry.is_maximized(ids[0]));
        let _ = registry.update(Message::Maximized(ids[0], false), std::convert::identity);
        assert!(!registry.is_maximized(ids[0]));
    }

    #[test]
    fn a_broken_icon_is_reported_not_unwrapped() {
        assert!(decode_icon(b"not a png").is_err());
    }
}
