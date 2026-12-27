//! One recipe for the app's dialog windows: [`ChildKind`] gives each kind its default and
//! minimum size, and [`ChildWindows`] builds the request that opens one at the size and position
//! last used for that kind, remembers them when one closes and frames the content under the
//! slim title bar.
//!
//! A remembered position is used only when the whole window still lies inside one monitor at
//! the size it opens with; otherwise (a monitor was unplugged, a resolution dropped, no
//! monitors can be listed, nothing remembered yet) the window opens centered over the main
//! window. A dialog never opens maximized. Every window of a kind shares one place; with
//! several windows of a kind open, the last one closed wins, and a new one is offset from an
//! open one of its kind so it does not hide it.
//!
//! [`ChildWindows`] also holds the main window's remembered geometry (size, position and
//! maximized state), because the whole `window-state.toml` has one owner.
//!
//! To add a kind: a [`ChildKind`] variant (the compiler lists its sizes and key), a
//! `WindowRole` variant mapped back in `WindowRole::child_kind`, then open it with
//! `App::open_child` and draw it with [`ChildWindows::frame`].

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use iced::widget::column;
use iced::{Element, Length, Point, Size, Vector};
use transitus_display::Monitor;

use crate::strings;
use crate::window_state::{Geometry, WindowKey, WindowStateStore, WindowStates};
use crate::windows::{ClosedWindow, WindowRequest, WindowRole};

/// How far a window is moved from an open one of its kind, in logical pixels, per step.
const CASCADE_STEP: f32 = 32.0;
/// Steps tried before a window is left where it is.
const CASCADE_STEPS: usize = 5;
/// Logical pixels within which two windows count as on the same spot.
const CASCADE_REACH: f32 = 8.0;

/// A kind of dialog window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChildKind {
    /// The settings; at most one is open. The OS or the title bar closes it directly.
    Settings,
    /// Import and export; at most one is open. Its close button asks the app first, so a
    /// running export is not stopped by accident.
    ImportExport,
    /// The properties of one saved session, or of a new one; its close button asks the app
    /// first.
    SessionProperties,
    /// The credential manager; at most one is open. Its close button asks the app first, so a
    /// form with typed text is not lost.
    Credentials,
    /// The profile editors; at most one is open. Its close button asks the app first, so an
    /// open profile with unsaved changes is not lost.
    Profiles,
    /// The properties of several saved sessions at once; its close button asks the app first,
    /// so typed changes are not lost.
    BulkProperties,
    /// The custom theme editor; at most one is open. Its close button asks the app first, so
    /// unsaved edits are not lost.
    ThemeEditor,
    /// A read-only view of one file; any number are open, and closing is never asked about.
    FileViewer,
    /// The update window: details, progress, questions and results of the whole update flow;
    /// at most one is open. The OS or the title bar closes it directly.
    Update,
    /// The full output of one failed session; one window per tab. The OS or the title bar
    /// closes it directly.
    FailureDetail,
    /// The properties of one script; one window per script. The OS or the title bar closes it
    /// directly.
    ScriptProperties,
    /// The result of one script run; one window per run. The OS or the title bar closes it
    /// directly.
    ScriptRun,
    /// The settings of several scripts at once; at most one is open. The OS or the title bar
    /// closes it directly.
    ScriptBulk,
    /// The standing warnings of one session; one window per tab. The OS or the title bar closes
    /// it directly.
    SessionWarnings,
    /// What one session says about itself, in full; one window per tab. The OS or the title bar
    /// closes it directly.
    SessionDetails,
    /// The forwards of one connected SSH session, to add and stop; one window per tab. The OS or
    /// the title bar closes it directly.
    LiveForwards,
    /// The session log file name formats and tokens; at most one is open. The OS or the title bar
    /// closes it directly.
    LogFormatHelp,
    /// Every keyboard shortcut; at most one is open, and the View menu entry that opens it closes
    /// it again. The OS or the title bar closes it directly.
    Keymaps,
    /// The variables, control characters and keys a button text can contain, to insert into one
    /// button's text; at most one is open and it closes with the profile editors. The OS or the
    /// title bar closes it directly.
    SendOptions,
    /// The failed automatic script runs; at most one is open. The OS or the title bar closes it
    /// directly.
    TriggerFailures,
}

impl ChildKind {
    /// Every kind, in the order the settings list them.
    pub const ALL: [Self; 20] = [
        Self::Settings,
        Self::ImportExport,
        Self::SessionProperties,
        Self::BulkProperties,
        Self::Credentials,
        Self::Profiles,
        Self::ThemeEditor,
        Self::FileViewer,
        Self::Update,
        Self::FailureDetail,
        Self::ScriptProperties,
        Self::ScriptRun,
        Self::ScriptBulk,
        Self::SessionWarnings,
        Self::SessionDetails,
        Self::LiveForwards,
        Self::LogFormatHelp,
        Self::Keymaps,
        Self::SendOptions,
        Self::TriggerFailures,
    ];

    /// Every kind ordered by its label, ignoring case.
    pub fn sorted_by_label() -> [Self; 20] {
        let mut kinds = Self::ALL;
        kinds.sort_by_cached_key(|kind| kind.label().to_lowercase());
        kinds
    }

    /// What the settings call windows of this kind.
    pub fn label(self) -> &'static str {
        match self {
            Self::Settings => strings::WINDOW_SETTINGS,
            Self::ImportExport => strings::WINDOW_IMPORT_EXPORT,
            Self::SessionProperties => strings::WINDOW_SESSION_PROPERTIES,
            Self::Credentials => strings::WINDOW_CREDENTIALS,
            Self::Profiles => strings::WINDOW_PROFILES,
            Self::BulkProperties => strings::WINDOW_BULK_PROPERTIES,
            Self::ThemeEditor => strings::WINDOW_THEME_EDITOR,
            Self::FileViewer => strings::WINDOW_FILE_VIEWER,
            Self::Update => strings::WINDOW_UPDATE,
            Self::FailureDetail => strings::WINDOW_FAILURE_DETAIL,
            Self::ScriptProperties => strings::WINDOW_SCRIPT_PROPERTIES,
            Self::ScriptRun => strings::WINDOW_SCRIPT_RUN,
            Self::ScriptBulk => strings::WINDOW_SCRIPT_BULK,
            Self::SessionWarnings => strings::WINDOW_SESSION_WARNINGS,
            Self::SessionDetails => strings::WINDOW_SESSION_DETAILS,
            Self::LiveForwards => strings::WINDOW_LIVE_FORWARDS,
            Self::LogFormatHelp => strings::WINDOW_LOG_FORMAT_HELP,
            Self::Keymaps => strings::WINDOW_KEYMAPS,
            Self::SendOptions => strings::WINDOW_SEND_OPTIONS,
            Self::TriggerFailures => strings::WINDOW_TRIGGER_FAILURES,
        }
    }

    pub fn role(self) -> WindowRole {
        match self {
            Self::Settings => WindowRole::Settings,
            Self::ImportExport => WindowRole::ImportExport,
            Self::SessionProperties => WindowRole::SessionProperties,
            Self::Credentials => WindowRole::Credentials,
            Self::Profiles => WindowRole::Profiles,
            Self::BulkProperties => WindowRole::BulkProperties,
            Self::ThemeEditor => WindowRole::ThemeEditor,
            Self::FileViewer => WindowRole::FileViewer,
            Self::Update => WindowRole::Update,
            Self::FailureDetail => WindowRole::FailureDetail,
            Self::ScriptProperties => WindowRole::ScriptProperties,
            Self::ScriptRun => WindowRole::ScriptRun,
            Self::ScriptBulk => WindowRole::ScriptBulk,
            Self::SessionWarnings => WindowRole::SessionWarnings,
            Self::SessionDetails => WindowRole::SessionDetails,
            Self::LiveForwards => WindowRole::LiveForwards,
            Self::LogFormatHelp => WindowRole::LogFormatHelp,
            Self::Keymaps => WindowRole::Keymaps,
            Self::SendOptions => WindowRole::SendOptions,
            Self::TriggerFailures => WindowRole::TriggerFailures,
        }
    }

    pub fn key(self) -> WindowKey {
        match self {
            Self::Settings => WindowKey::Settings,
            Self::ImportExport => WindowKey::ImportExport,
            Self::SessionProperties => WindowKey::SessionProperties,
            Self::Credentials => WindowKey::Credentials,
            Self::Profiles => WindowKey::Profiles,
            Self::BulkProperties => WindowKey::BulkProperties,
            Self::ThemeEditor => WindowKey::ThemeEditor,
            Self::FileViewer => WindowKey::FileViewer,
            Self::Update => WindowKey::Update,
            Self::FailureDetail => WindowKey::FailureDetail,
            Self::ScriptProperties => WindowKey::ScriptProperties,
            Self::ScriptRun => WindowKey::ScriptRun,
            Self::ScriptBulk => WindowKey::ScriptBulk,
            Self::SessionWarnings => WindowKey::SessionWarnings,
            Self::SessionDetails => WindowKey::SessionDetails,
            Self::LiveForwards => WindowKey::LiveForwards,
            Self::LogFormatHelp => WindowKey::LogFormatHelp,
            Self::Keymaps => WindowKey::Keymaps,
            Self::SendOptions => WindowKey::SendOptions,
            Self::TriggerFailures => WindowKey::TriggerFailures,
        }
    }

    /// The size the first window of this kind opens at.
    pub fn default_size(self) -> Size {
        match self {
            Self::Settings => Size::new(1200.0, 860.0),
            Self::ImportExport => Size::new(1040.0, 780.0),
            Self::SessionProperties | Self::BulkProperties => Size::new(900.0, 760.0),
            Self::Credentials => Size::new(760.0, 640.0),
            Self::Profiles => Size::new(1120.0, 820.0),
            Self::ThemeEditor => Size::new(1000.0, 800.0),
            Self::FileViewer => Size::new(1040.0, 780.0),
            Self::Update => Size::new(820.0, 680.0),
            Self::FailureDetail => Size::new(760.0, 520.0),
            Self::ScriptProperties => Size::new(720.0, 620.0),
            Self::ScriptRun => Size::new(920.0, 680.0),
            Self::ScriptBulk => Size::new(1000.0, 780.0),
            Self::SessionWarnings => Size::new(560.0, 360.0),
            Self::SessionDetails => Size::new(560.0, 520.0),
            Self::LiveForwards => Size::new(640.0, 640.0),
            Self::LogFormatHelp => Size::new(720.0, 620.0),
            Self::Keymaps => Size::new(640.0, 700.0),
            Self::SendOptions => Size::new(520.0, 640.0),
            Self::TriggerFailures => Size::new(720.0, 520.0),
        }
    }

    /// The smallest the window can be made.
    pub fn min_size(self) -> Size {
        match self {
            Self::Settings => Size::new(720.0, 500.0),
            Self::ImportExport => Size::new(640.0, 480.0),
            Self::Credentials => Size::new(480.0, 360.0),
            Self::SessionProperties | Self::BulkProperties => Size::new(560.0, 420.0),
            Self::Profiles => Size::new(720.0, 480.0),
            Self::ThemeEditor => Size::new(680.0, 420.0),
            Self::FileViewer => Size::new(520.0, 360.0),
            Self::Update => Size::new(640.0, 520.0),
            Self::FailureDetail => Size::new(520.0, 360.0),
            Self::ScriptProperties => Size::new(480.0, 360.0),
            Self::ScriptRun => Size::new(560.0, 400.0),
            Self::ScriptBulk => Size::new(640.0, 480.0),
            Self::SessionWarnings => Size::new(400.0, 240.0),
            Self::SessionDetails => Size::new(400.0, 320.0),
            Self::LiveForwards => Size::new(480.0, 360.0),
            Self::LogFormatHelp => Size::new(520.0, 400.0),
            Self::Keymaps => Size::new(480.0, 360.0),
            Self::SendOptions => Size::new(400.0, 360.0),
            Self::TriggerFailures => Size::new(480.0, 320.0),
        }
    }

    /// Whether the window's close button only asks the app (see
    /// [`WindowRequest::asking_before_close`]).
    pub fn asks_before_close(self) -> bool {
        matches!(
            self,
            Self::SessionProperties
                | Self::ImportExport
                | Self::Credentials
                | Self::Profiles
                | Self::BulkProperties
                | Self::ThemeEditor
                | Self::ScriptProperties
                | Self::ScriptBulk
        )
    }

    /// Whether several windows of this kind can be open at once.
    pub fn allows_several(self) -> bool {
        matches!(
            self,
            Self::SessionProperties
                | Self::BulkProperties
                | Self::FileViewer
                | Self::FailureDetail
                | Self::ScriptProperties
                | Self::ScriptRun
                | Self::SessionWarnings
                | Self::SessionDetails
                | Self::LiveForwards
        )
    }

    /// `size` no larger than `monitor` and no smaller than the minimum, which wins on a
    /// monitor smaller than it.
    fn fit(self, size: Size, monitor: Option<Size>) -> Size {
        let size = monitor.map_or(size, |monitor| size.min(monitor));
        size.max(self.min_size())
    }
}

/// What a new dialog window opens into: the main window and the monitors it sits on, and where
/// windows of the same kind already are.
#[derive(Clone, Copy, Default)]
pub struct Surroundings<'a> {
    /// The main window's geometry, when known.
    pub main: Option<Geometry>,
    /// Logical size of the monitor the main window is on.
    pub monitor: Option<Size>,
    /// The monitors in physical pixels; empty where the platform cannot list them.
    pub monitors: &'a [Monitor],
    /// The positions of the open windows of the kind being opened.
    pub occupied: &'a [Point],
}

/// `at`, moved down and right while an `occupied` window sits within reach of it.
fn cascaded(mut at: Point, occupied: &[Point]) -> Point {
    let taken = |at: Point| {
        occupied.iter().any(|other| {
            (other.x - at.x).abs() <= CASCADE_REACH && (other.y - at.y).abs() <= CASCADE_REACH
        })
    };
    for _ in 0..CASCADE_STEPS {
        if !taken(at) {
            break;
        }
        at += Vector::new(CASCADE_STEP, CASCADE_STEP);
    }
    at
}

/// The remembered geometry of the dialog windows. See the module docs.
#[derive(Default)]
pub struct ChildWindows {
    states: WindowStates,
    /// Kinds the user keeps out of the memory: they open at their default and their geometry
    /// is neither read nor written, so a stored entry waits for the switch to go back on.
    unremembered: HashSet<ChildKind>,
    /// `None` until [`ChildWindows::load`], and in tests that never touch the disk.
    store: Option<WindowStateStore>,
    /// Geometry changed since the last successful save.
    dirty: bool,
}

impl ChildWindows {
    /// Reads the sizes saved in `config_dir` and saves there from now on. Returns a notice for
    /// the user when the saved file could not be used.
    pub fn load(&mut self, config_dir: &Path) -> Option<String> {
        match WindowStateStore::open(config_dir) {
            Ok(store) => {
                let outcome = store.load();
                self.states = outcome.states;
                self.store = Some(store);
                outcome.notice
            }
            Err(err) => {
                tracing::warn!(error = %err, "window sizes cannot be stored");
                None
            }
        }
    }

    /// How a window of `kind` opens: at its remembered size (else the default) fitted to the
    /// main window's monitor. At its remembered position when the window still fits on one
    /// monitor there; else centered over the main window when its position is known and on the
    /// monitor otherwise.
    pub fn request(&self, kind: ChildKind, around: &Surroundings) -> WindowRequest {
        let saved = self.saved(kind);
        let size = saved.map_or_else(|| kind.default_size(), |geometry| geometry.size);
        let size = kind.fit(size, around.monitor);
        let kept = saved
            .filter(|geometry| geometry.size == size)
            .and_then(|geometry| geometry.on_screen(around.monitors));
        let over_main = || {
            let center = around.main?.center()?;
            Some(center - Vector::from(size / 2.0))
        };
        let request = WindowRequest::sized(size, kind.min_size());
        let request = match kept.or_else(over_main) {
            Some(at) if kind.allows_several() => request.at(cascaded(at, around.occupied)),
            Some(at) => request.at(at),
            None => request.centered(),
        };
        if kind.asks_before_close() {
            request.asking_before_close()
        } else {
            request
        }
    }

    /// Remembers the size and position a dialog window closed with, never maximized; anything
    /// else is ignored. A window that was never resized or moved reports nothing and leaves the
    /// remembered geometry.
    pub fn remember(&mut self, closed: &ClosedWindow) {
        let Some(kind) = closed.role.child_kind() else {
            return;
        };
        let Some(restored) = closed.restored.filter(|_| self.remembers(kind)) else {
            return;
        };
        let geometry = Geometry {
            maximized: false,
            ..restored
        };
        if self.states.remember(kind.key(), geometry) {
            self.dirty = true;
            self.save();
        }
    }

    /// Sets the kinds that are not remembered, by their `window-state.toml` names; names that
    /// match no kind are ignored.
    pub fn set_remembered(&mut self, not_remembered: &BTreeSet<String>) {
        self.unremembered = ChildKind::ALL
            .into_iter()
            .filter(|kind| not_remembered.contains(kind.key().name()))
            .collect();
    }

    fn remembers(&self, kind: ChildKind) -> bool {
        !self.unremembered.contains(&kind)
    }

    /// The geometry remembered for `kind`, none while the kind is not remembered.
    fn saved(&self, kind: ChildKind) -> Option<Geometry> {
        self.states.get(kind.key()).filter(|_| self.remembers(kind))
    }

    /// The main window's remembered geometry; `None` on the first run.
    pub fn saved_main(&self) -> Option<Geometry> {
        self.states.get(WindowKey::Main)
    }

    /// Keeps `geometry` as the main window's, for [`Self::save`] to write.
    pub fn remember_main(&mut self, geometry: Geometry) {
        self.dirty |= self.states.remember(WindowKey::Main, geometry);
    }

    /// Writes the remembered geometry when it changed since the last save.
    pub fn save(&mut self) {
        let Some(store) = self.store.as_ref().filter(|_| self.dirty) else {
            return;
        };
        match store.save(&self.states) {
            Ok(()) => self.dirty = false,
            Err(err) => tracing::warn!(error = %err, "window sizes could not be saved"),
        }
    }

    /// A dialog window's content: `slim` (the title bar the app draws, or an empty slot) over
    /// `body`, filling the window.
    pub fn frame<'a, M: 'a>(slim: Element<'a, M>, body: Element<'a, M>) -> Element<'a, M> {
        column![slim, body].height(Length::Fill).into()
    }
}

#[cfg(test)]
mod tests {
    use iced::Point;
    use iced::window::{self, Position};

    use super::*;

    #[test]
    fn the_settings_guide_names_every_window_kind() {
        let guide = include_str!("../../../docs/user/settings.md");
        let row = guide
            .lines()
            .find(|line| line.starts_with("| Size and position |"))
            .expect("the Size and position row");

        for kind in ChildKind::ALL {
            assert!(row.contains(kind.label()), "{}", kind.label());
        }
    }

    const KINDS: [ChildKind; 18] = [
        ChildKind::Settings,
        ChildKind::SessionProperties,
        ChildKind::Credentials,
        ChildKind::Profiles,
        ChildKind::BulkProperties,
        ChildKind::ThemeEditor,
        ChildKind::FileViewer,
        ChildKind::Update,
        ChildKind::FailureDetail,
        ChildKind::ScriptProperties,
        ChildKind::ScriptRun,
        ChildKind::ScriptBulk,
        ChildKind::SessionWarnings,
        ChildKind::SessionDetails,
        ChildKind::LogFormatHelp,
        ChildKind::Keymaps,
        ChildKind::SendOptions,
        ChildKind::TriggerFailures,
    ];
    const MONITOR: Size = Size::new(1920.0, 1080.0);

    fn main_at(x: f32, y: f32) -> Geometry {
        Geometry {
            size: Size::new(1200.0, 800.0),
            position: Some(Point::new(x, y)),
            maximized: false,
            scale: None,
        }
    }

    fn closed(kind: ChildKind, size: Option<Size>) -> ClosedWindow {
        closed_as(kind, size.map(Geometry::sized))
    }

    fn closed_as(kind: ChildKind, restored: Option<Geometry>) -> ClosedWindow {
        ClosedWindow {
            id: window::Id::unique(),
            role: kind.role(),
            refocus: None,
            restored,
        }
    }

    fn on(monitor: Option<Size>) -> Surroundings<'static> {
        Surroundings {
            monitor,
            ..Surroundings::default()
        }
    }

    fn display(x: i32, width: u32, primary: bool) -> Monitor {
        Monitor {
            name: String::new(),
            x,
            y: 0,
            width,
            height: 1080,
            scale: 1.0,
            primary,
        }
    }

    /// A dialog closed at `x`, 100 with the given size and scale.
    fn placed(x: f32, size: Size, scale: Option<f32>) -> Geometry {
        Geometry {
            size,
            position: Some(Point::new(x, 100.0)),
            maximized: false,
            scale,
        }
    }

    const SIZE: Size = Size::new(900.0, 700.0);

    fn position(request: &WindowRequest) -> Position {
        request.settings().position
    }

    #[test]
    fn every_kind_maps_to_its_own_role_and_key() {
        for kind in KINDS {
            assert_eq!(kind.role().child_kind(), Some(kind));
            assert!(kind.role().has_title_bar(), "{kind:?}");
        }
        assert_ne!(KINDS[0].key(), KINDS[1].key());
        assert_eq!(WindowRole::Workspace.child_kind(), None);
    }

    #[test]
    fn every_default_size_fits_its_minimum_and_the_script_windows_have_their_own_keys() {
        for kind in KINDS {
            let (default, min) = (kind.default_size(), kind.min_size());
            assert!(
                default.width >= min.width && default.height >= min.height,
                "{kind:?}"
            );
        }
        assert_eq!(
            ChildKind::ScriptProperties.key().name(),
            "script-properties"
        );
        assert_eq!(ChildKind::ScriptRun.key().name(), "script-run");
        assert_eq!(
            ChildKind::ScriptProperties.default_size(),
            Size::new(720.0, 620.0)
        );
        assert_eq!(ChildKind::ScriptRun.default_size(), Size::new(920.0, 680.0));
        assert_eq!(
            ChildKind::ScriptProperties.min_size(),
            Size::new(480.0, 360.0)
        );
        assert_eq!(ChildKind::ScriptRun.min_size(), Size::new(560.0, 400.0));
        assert_eq!(ChildKind::SessionWarnings.key().name(), "session-warnings");
        assert_eq!(ChildKind::SessionDetails.key().name(), "session-details");
        assert_eq!(ChildKind::LogFormatHelp.key().name(), "log-format-help");
        assert!(!ChildKind::LogFormatHelp.asks_before_close());
        assert!(!ChildKind::LogFormatHelp.allows_several());
        assert_eq!(ChildKind::Keymaps.key().name(), "keymaps");
        assert!(!ChildKind::Keymaps.asks_before_close());
        assert!(!ChildKind::Keymaps.allows_several());
        assert_eq!(ChildKind::Keymaps.default_size(), Size::new(640.0, 700.0));
        assert_eq!(ChildKind::Keymaps.min_size(), Size::new(480.0, 360.0));
        assert_eq!(ChildKind::SendOptions.key().name(), "send-options");
        assert!(!ChildKind::SendOptions.asks_before_close());
        assert!(!ChildKind::SendOptions.allows_several());
        assert_eq!(
            ChildKind::SendOptions.default_size(),
            Size::new(520.0, 640.0)
        );
        assert_eq!(ChildKind::SendOptions.min_size(), Size::new(400.0, 360.0));
    }

    #[test]
    fn the_import_export_window_has_its_own_role_and_key_and_asks_before_closing() {
        let kind = ChildKind::ImportExport;
        assert_eq!(kind.role().child_kind(), Some(kind));
        assert!(kind.role().has_title_bar());
        assert!(KINDS.iter().all(|other| other.key() != kind.key()));
        assert_eq!(kind.default_size(), Size::new(1040.0, 780.0));
        let request = ChildWindows::default().request(kind, &on(Some(MONITOR)));
        assert!(!request.settings().exit_on_close_request);
        assert_eq!(request.settings().min_size, Some(kind.min_size()));
    }

    #[test]
    fn the_update_window_is_wider_than_the_old_dialog_and_remembers_its_own_size() {
        let kind = ChildKind::Update;
        assert_eq!(kind.default_size(), Size::new(820.0, 680.0));
        assert_eq!(kind.key().name(), "update");
        assert_eq!(
            KINDS
                .iter()
                .filter(|other| other.key() == kind.key())
                .count(),
            1
        );
        let request = ChildWindows::default().request(kind, &on(Some(MONITOR)));
        assert!(request.settings().exit_on_close_request);
        assert_eq!(request.settings().min_size, Some(kind.min_size()));
    }

    #[test]
    fn a_child_opens_centered_over_the_main_window_wherever_it_is() {
        let children = ChildWindows::default();
        for main in [main_at(100.0, 50.0), main_at(-1700.0, 300.0)] {
            let request = children.request(
                ChildKind::Settings,
                &Surroundings {
                    main: Some(main),
                    monitor: Some(MONITOR),
                    ..Surroundings::default()
                },
            );
            let size = request.settings().size;
            assert_eq!(size, ChildKind::Settings.default_size());
            let center = main.center().expect("a center");
            assert!(
                matches!(position(&request), Position::Specific(at)
                    if at == Point::new(center.x - size.width / 2.0, center.y - size.height / 2.0)),
                "{:?}",
                position(&request)
            );
        }
    }

    #[test]
    fn without_the_main_windows_position_a_child_is_centered_on_the_monitor() {
        let children = ChildWindows::default();
        let wayland = Geometry::sized(Size::new(1200.0, 800.0));
        for main in [None, Some(wayland)] {
            let request = children.request(
                ChildKind::Settings,
                &Surroundings {
                    main,
                    ..Surroundings::default()
                },
            );
            assert!(matches!(position(&request), Position::Centered));
        }
    }

    #[test]
    fn a_remembered_size_is_kept_within_the_minimum_and_the_monitor() {
        let mut children = ChildWindows::default();
        let min = ChildKind::SessionProperties.min_size();
        let reopened = |children: &ChildWindows| {
            children
                .request(ChildKind::SessionProperties, &on(Some(MONITOR)))
                .settings()
                .size
        };

        children.remember(&closed(
            ChildKind::SessionProperties,
            Some(Size::new(900.0, 700.0)),
        ));
        assert_eq!(reopened(&children), Size::new(900.0, 700.0));

        children.remember(&closed(
            ChildKind::SessionProperties,
            Some(Size::new(100.0, 2000.0)),
        ));
        assert_eq!(reopened(&children), Size::new(min.width, MONITOR.height));

        let tiny = Size::new(400.0, 300.0);
        let request = children.request(ChildKind::SessionProperties, &on(Some(tiny)));
        assert_eq!(
            request.settings().size,
            min,
            "the minimum wins on a tiny monitor"
        );
        assert_eq!(request.settings().min_size, Some(min));
    }

    #[test]
    fn the_settings_window_is_wide_enough_for_its_section_list_and_fits_a_small_monitor() {
        assert_eq!(ChildKind::Settings.default_size(), Size::new(1200.0, 860.0));
        assert_eq!(ChildKind::Settings.min_size(), Size::new(720.0, 500.0));
        assert_eq!(
            ChildKind::SessionProperties.default_size(),
            Size::new(900.0, 760.0),
            "the other windows keep their size"
        );
        let children = ChildWindows::default();

        let size = |monitor| {
            children
                .request(ChildKind::Settings, &on(Some(monitor)))
                .settings()
                .size
        };

        assert_eq!(size(MONITOR), ChildKind::Settings.default_size());
        assert_eq!(
            size(Size::new(1366.0, 768.0)),
            Size::new(1200.0, 768.0),
            "taller than the monitor: shortened to it"
        );
    }

    #[test]
    fn only_the_editing_windows_ask_before_closing() {
        let children = ChildWindows::default();
        let asks = |kind| {
            !children
                .request(kind, &on(None))
                .settings()
                .exit_on_close_request
        };
        assert!(asks(ChildKind::SessionProperties));
        assert!(asks(ChildKind::Credentials));
        assert!(asks(ChildKind::Profiles));
        assert!(asks(ChildKind::BulkProperties));
        assert!(asks(ChildKind::ThemeEditor));
        assert!(asks(ChildKind::ScriptProperties));
        assert!(asks(ChildKind::ScriptBulk));
        assert!(!asks(ChildKind::Settings));
        assert!(!asks(ChildKind::FileViewer));
        assert!(!asks(ChildKind::Update));

        assert!(!asks(ChildKind::ScriptRun));
        assert!(!asks(ChildKind::SessionWarnings));
        assert!(!asks(ChildKind::SessionDetails));
    }

    #[test]
    fn each_kind_remembers_its_own_size_and_a_window_never_resized_changes_nothing() {
        let mut children = ChildWindows::default();
        let size_of =
            |children: &ChildWindows, kind| children.request(kind, &on(None)).settings().size;
        children.remember(&closed(ChildKind::Settings, Some(Size::new(1000.0, 900.0))));
        assert_eq!(
            size_of(&children, ChildKind::Settings),
            Size::new(1000.0, 900.0)
        );
        assert_eq!(
            size_of(&children, ChildKind::SessionProperties),
            ChildKind::SessionProperties.default_size()
        );

        children.remember(&closed(ChildKind::Settings, None));
        assert_eq!(
            size_of(&children, ChildKind::Settings),
            Size::new(1000.0, 900.0)
        );

        let workspace = ClosedWindow {
            role: WindowRole::Workspace,
            ..closed(ChildKind::Settings, Some(Size::new(500.0, 500.0)))
        };
        children.remember(&workspace);
        assert_eq!(
            size_of(&children, ChildKind::Settings),
            Size::new(1000.0, 900.0)
        );
    }

    #[test]
    fn remembered_sizes_are_saved_and_read_back_by_the_next_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut children = ChildWindows::default();
        assert_eq!(children.load(dir.path()), None, "first run");
        children.remember(&closed(ChildKind::Settings, Some(Size::new(1000.0, 900.0))));

        let mut next = ChildWindows::default();
        assert_eq!(next.load(dir.path()), None);

        assert_eq!(
            next.request(ChildKind::Settings, &on(None)).settings().size,
            Size::new(1000.0, 900.0)
        );
    }

    #[test]
    fn the_main_geometry_is_written_only_by_a_save_and_never_costs_a_child_its_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut children = ChildWindows::default();
        assert_eq!(children.load(dir.path()), None);
        children.remember(&closed(ChildKind::Settings, Some(Size::new(1000.0, 900.0))));
        let main = Geometry {
            maximized: true,
            scale: Some(1.25),
            ..main_at(-1700.0, 300.0)
        };

        children.remember_main(main);
        let mut unsaved = ChildWindows::default();
        assert_eq!(unsaved.load(dir.path()), None);
        assert_eq!(
            unsaved.saved_main(),
            None,
            "remembering alone writes nothing"
        );

        children.save();
        let mut next = ChildWindows::default();
        assert_eq!(next.load(dir.path()), None);
        assert_eq!(next.saved_main(), Some(main));
        assert_eq!(
            next.request(ChildKind::Settings, &on(None)).settings().size,
            Size::new(1000.0, 900.0),
            "the child's size is in the same file"
        );
    }

    fn monitors() -> [Monitor; 2] {
        [display(0, 1920, true), display(-1920, 1920, false)]
    }

    fn surroundings<'a>(monitors: &'a [Monitor], occupied: &'a [Point]) -> Surroundings<'a> {
        Surroundings {
            main: Some(main_at(100.0, 50.0)),
            monitor: Some(MONITOR),
            monitors,
            occupied,
        }
    }

    fn opened(children: &ChildWindows, kind: ChildKind, around: &Surroundings) -> (Size, Position) {
        let request = children.request(kind, around);
        (request.settings().size, request.settings().position)
    }

    fn specific(position: Position) -> Point {
        match position {
            Position::Specific(at) => at,
            other => panic!("not a specific position: {other:?}"),
        }
    }

    #[test]
    fn a_kind_reopens_at_its_own_size_and_position_and_nothing_else_moves() {
        let monitors = monitors();
        let around = surroundings(&monitors, &[]);
        let mut children = ChildWindows::default();
        let main = main_at(300.0, 40.0);
        children.remember_main(main);
        children.remember(&closed_as(
            ChildKind::Profiles,
            Some(placed(-1500.0, SIZE, Some(1.0))),
        ));

        let (size, position) = opened(&children, ChildKind::Profiles, &around);
        assert_eq!(size, SIZE);
        assert_eq!(specific(position), Point::new(-1500.0, 100.0));
        let (size, position) = opened(&children, ChildKind::Settings, &around);
        assert_eq!(size, ChildKind::Settings.default_size());
        assert_eq!(
            specific(position),
            Point::new(100.0, 20.0),
            "another kind opens over main"
        );
        assert_eq!(
            children.saved_main(),
            Some(main),
            "the main window is untouched"
        );
    }

    #[test]
    fn a_remembered_position_survives_a_save_and_a_size_only_entry_opens_over_main() {
        let dir = tempfile::tempdir().expect("tempdir");
        let monitors = monitors();
        let around = surroundings(&monitors, &[]);
        let mut children = ChildWindows::default();
        assert_eq!(children.load(dir.path()), None);
        children.remember(&closed_as(
            ChildKind::Settings,
            Some(placed(-1500.0, SIZE, Some(1.0))),
        ));
        children.remember(&closed(ChildKind::Credentials, Some(SIZE)));

        let mut next = ChildWindows::default();
        assert_eq!(next.load(dir.path()), None);
        let (_, position) = opened(&next, ChildKind::Settings, &around);
        assert_eq!(specific(position), Point::new(-1500.0, 100.0));
        let (size, position) = opened(&next, ChildKind::Credentials, &around);
        assert_eq!(size, SIZE);
        assert_eq!(
            specific(position),
            Point::new(250.0, 100.0),
            "an old size-only entry opens over main"
        );
    }

    #[test]
    fn a_position_that_is_no_longer_on_a_monitor_opens_over_main_at_a_fitted_size() {
        let all = monitors();
        let only_primary = [display(0, 1920, true)];
        let straddling = [display(0, 1920, true), display(1920, 1920, false)];
        let cases: [(Geometry, &[Monitor]); 6] = [
            (placed(-1500.0, SIZE, Some(1.0)), &only_primary),
            (placed(1500.0, SIZE, Some(1.0)), &straddling),
            (placed(0.0, Size::new(3000.0, 700.0), Some(1.0)), &all),
            (placed(-32_000.0, SIZE, Some(1.0)), &all),
            (placed(f32::NAN, SIZE, Some(1.0)), &all),
            (placed(100.0, SIZE, Some(1.5)), &only_primary),
        ];
        let min = ChildKind::Settings.min_size();
        for (geometry, monitors) in cases {
            let mut children = ChildWindows::default();
            children.remember(&closed_as(ChildKind::Settings, Some(geometry)));

            let (size, position) =
                opened(&children, ChildKind::Settings, &surroundings(monitors, &[]));

            assert!(size.width <= MONITOR.width && size.height <= MONITOR.height);
            assert!(size.width >= min.width && size.height >= min.height);
            assert_eq!(
                specific(position),
                Point::new(700.0 - size.width / 2.0, 450.0 - size.height / 2.0),
                "{geometry:?}"
            );
        }
    }

    #[test]
    fn a_position_saved_at_one_scale_is_judged_at_that_scale() {
        // A 150 % monitor: 1800 x 1000 logical is 2700 x 1500 physical.
        let monitors = [Monitor {
            width: 2880,
            height: 1800,
            scale: 1.5,
            ..display(0, 0, true)
        }];
        let mut children = ChildWindows::default();
        children.remember(&closed_as(
            ChildKind::Settings,
            Some(placed(100.0, Size::new(1800.0, 1000.0), Some(1.5))),
        ));
        let around = Surroundings {
            monitor: Some(Size::new(1920.0, 1200.0)),
            monitors: &monitors,
            ..Surroundings::default()
        };

        let (_, position) = opened(&children, ChildKind::Settings, &around);

        assert_eq!(specific(position), Point::new(100.0, 100.0));
    }

    #[test]
    fn without_listed_monitors_a_remembered_position_is_not_trusted() {
        let mut children = ChildWindows::default();
        children.remember(&closed_as(
            ChildKind::Credentials,
            Some(placed(100.0, Size::new(600.0, 400.0), Some(1.0))),
        ));

        let (size, position) = opened(&children, ChildKind::Credentials, &surroundings(&[], &[]));

        assert_eq!(size, Size::new(600.0, 400.0));
        assert_eq!(specific(position), Point::new(400.0, 250.0), "over main");
    }

    #[test]
    fn a_dialog_never_opens_maximized_and_never_stores_it() {
        let monitors = monitors();
        let mut children = ChildWindows::default();
        children.remember(&closed_as(
            ChildKind::Settings,
            Some(Geometry {
                maximized: true,
                ..placed(100.0, SIZE, Some(1.0))
            }),
        ));

        let request = children.request(ChildKind::Settings, &surroundings(&monitors, &[]));

        assert!(!request.settings().maximized);
        assert_eq!(
            children
                .states
                .get(ChildKind::Settings.key())
                .map(|geometry| geometry.maximized),
            Some(false)
        );
    }

    #[test]
    fn a_second_window_of_a_multi_window_kind_is_offset_and_a_single_one_never_is() {
        let monitors = monitors();
        let mut children = ChildWindows::default();
        for kind in [ChildKind::FileViewer, ChildKind::Settings] {
            children.remember(&closed_as(kind, Some(placed(100.0, SIZE, Some(1.0)))));
        }
        let at = |kind, occupied: &[Point]| {
            let (_, position) = opened(&children, kind, &surroundings(&monitors, occupied));
            specific(position)
        };
        let first = Point::new(100.0, 100.0);

        assert_eq!(at(ChildKind::FileViewer, &[]), first);
        assert_eq!(
            at(ChildKind::FileViewer, &[first]),
            Point::new(132.0, 132.0)
        );
        assert_eq!(at(ChildKind::Settings, &[first]), first, "one window only");
        let stacked = [first, Point::new(132.0, 132.0), Point::new(164.0, 164.0)];
        assert_eq!(
            at(ChildKind::FileViewer, &stacked),
            Point::new(196.0, 196.0)
        );
        assert_eq!(
            at(ChildKind::FileViewer, &[Point::new(109.0, 100.0)]),
            first,
            "9 px apart is not the same spot"
        );
    }

    /// A number per kind; the match is exhaustive, so a new kind fails to compile here until it
    /// is numbered, and then the length check below fails until it is in `ChildKind::ALL`.
    fn ordinal(kind: ChildKind) -> usize {
        match kind {
            ChildKind::Settings => 0,
            ChildKind::ImportExport => 1,
            ChildKind::SessionProperties => 2,
            ChildKind::Credentials => 3,
            ChildKind::Profiles => 4,
            ChildKind::BulkProperties => 5,
            ChildKind::ThemeEditor => 6,
            ChildKind::FileViewer => 7,
            ChildKind::Update => 8,
            ChildKind::FailureDetail => 9,
            ChildKind::ScriptProperties => 10,
            ChildKind::ScriptRun => 11,
            ChildKind::SessionWarnings => 12,
            ChildKind::LogFormatHelp => 13,
            ChildKind::Keymaps => 14,
            ChildKind::SendOptions => 15,
            ChildKind::LiveForwards => 16,
            ChildKind::TriggerFailures => 17,
            ChildKind::ScriptBulk => 18,
            ChildKind::SessionDetails => 19,
        }
    }

    #[test]
    fn every_kind_is_listed_once_with_its_own_key_and_label() {
        let mut ordinals: Vec<usize> = ChildKind::ALL.into_iter().map(ordinal).collect();
        ordinals.sort_unstable();
        assert_eq!(ordinals, (0..ChildKind::ALL.len()).collect::<Vec<_>>());
        let keys: BTreeSet<&str> = ChildKind::ALL.iter().map(|k| k.key().name()).collect();
        let labels: BTreeSet<&str> = ChildKind::ALL.iter().map(|k| k.label()).collect();
        assert_eq!(keys.len(), ChildKind::ALL.len());
        assert_eq!(labels.len(), ChildKind::ALL.len());
        assert!(labels.iter().all(|label| !label.is_empty()));
    }

    #[test]
    fn sorted_by_label_lists_every_kind_once_in_label_order() {
        let sorted = ChildKind::sorted_by_label();
        let mut again = sorted.to_vec();
        again.sort_by_key(|kind| kind.label().to_lowercase());
        assert_eq!(sorted.to_vec(), again);
        let mut ordinals: Vec<usize> = sorted.into_iter().map(ordinal).collect();
        ordinals.sort_unstable();
        assert_eq!(ordinals, (0..ChildKind::ALL.len()).collect::<Vec<_>>());
        let labels: Vec<String> = sorted.iter().map(|k| k.label().to_lowercase()).collect();
        assert!(
            labels.windows(2).all(|pair| pair[0] < pair[1]),
            "{labels:?}"
        );
    }

    fn not_remembered(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn a_kind_that_is_not_remembered_opens_at_its_default_over_main() {
        let monitors = monitors();
        let around = surroundings(&monitors, &[]);
        let mut children = ChildWindows::default();
        for kind in [ChildKind::Settings, ChildKind::Profiles] {
            children.remember(&closed_as(kind, Some(placed(-1500.0, SIZE, Some(1.0)))));
        }

        children.set_remembered(&not_remembered(&["settings", "unknown-kind"]));

        let (size, position) = opened(&children, ChildKind::Settings, &around);
        assert_eq!(size, ChildKind::Settings.default_size());
        assert_eq!(specific(position), Point::new(100.0, 20.0));
        let (size, position) = opened(&children, ChildKind::Profiles, &around);
        assert_eq!(size, SIZE, "another kind keeps remembering");
        assert_eq!(specific(position), Point::new(-1500.0, 100.0));
    }

    #[test]
    fn a_kind_that_is_not_remembered_leaves_its_stored_place_alone_until_it_is_back_on() {
        let dir = tempfile::tempdir().expect("tempdir");
        let monitors = monitors();
        let around = surroundings(&monitors, &[]);
        let mut children = ChildWindows::default();
        assert_eq!(children.load(dir.path()), None);
        children.remember(&closed_as(
            ChildKind::Settings,
            Some(placed(-1500.0, SIZE, Some(1.0))),
        ));
        let file = dir.path().join("window-state.toml");
        let before = std::fs::read(&file).expect("saved");

        children.set_remembered(&not_remembered(&["settings"]));
        children.remember(&closed_as(
            ChildKind::Settings,
            Some(placed(300.0, Size::new(1000.0, 800.0), Some(1.0))),
        ));
        children.save();

        assert_eq!(std::fs::read(&file).expect("still saved"), before);
        children.set_remembered(&BTreeSet::new());
        let (size, position) = opened(&children, ChildKind::Settings, &around);
        assert_eq!(size, SIZE);
        assert_eq!(specific(position), Point::new(-1500.0, 100.0));

        children.remember(&closed_as(
            ChildKind::Settings,
            Some(placed(300.0, Size::new(1000.0, 800.0), Some(1.0))),
        ));
        let (size, position) = opened(&children, ChildKind::Settings, &around);
        assert_eq!(size, Size::new(1000.0, 800.0));
        assert_eq!(specific(position), Point::new(300.0, 100.0));
    }
}
