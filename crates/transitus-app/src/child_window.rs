//! One recipe for the app's dialog windows: [`ChildKind`] gives each kind its default and
//! minimum size, and [`ChildWindows`] builds the request that opens one centered over the main
//! window at the size last used for that kind, remembers that size when one closes and frames
//! the content under the slim title bar.
//!
//! Only the size is remembered, never the position: a child always opens over the main window.
//! Every window of a kind shares one size; with several session properties windows open, the
//! last one closed wins.
//!
//! [`ChildWindows`] also holds the main window's remembered geometry (size, position and
//! maximized state), because the whole `window-state.toml` has one owner.
//!
//! To add a kind: a [`ChildKind`] variant (the compiler lists its sizes and key), a
//! `WindowRole` variant mapped back in `WindowRole::child_kind`, then open it with
//! `App::open_child` and draw it with [`ChildWindows::frame`].

use std::path::Path;

use iced::widget::column;
use iced::{Element, Length, Size, Vector};

use crate::window_state::{Geometry, WindowKey, WindowStateStore, WindowStates};
use crate::windows::{ClosedWindow, WindowRequest, WindowRole};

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
    /// The standing warnings of one session; one window per tab. The OS or the title bar closes
    /// it directly.
    SessionWarnings,
}

impl ChildKind {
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
            Self::SessionWarnings => WindowRole::SessionWarnings,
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
            Self::SessionWarnings => WindowKey::SessionWarnings,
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
            Self::SessionWarnings => Size::new(560.0, 360.0),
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
            Self::SessionWarnings => Size::new(400.0, 240.0),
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
        )
    }

    /// `size` no larger than `monitor` and no smaller than the minimum, which wins on a
    /// monitor smaller than it.
    fn fit(self, size: Size, monitor: Option<Size>) -> Size {
        let size = monitor.map_or(size, |monitor| size.min(monitor));
        size.max(self.min_size())
    }
}

/// The remembered sizes of the dialog windows. See the module docs.
#[derive(Default)]
pub struct ChildWindows {
    states: WindowStates,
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

    /// How a window of `kind` opens: at its remembered size (else the default) fitted to
    /// `monitor`, centered over `main` when the main window's position is known and on the
    /// monitor otherwise.
    pub fn request(
        &self,
        kind: ChildKind,
        main: Option<Geometry>,
        monitor: Option<Size>,
    ) -> WindowRequest {
        let size = self
            .states
            .get(kind.key())
            .map_or_else(|| kind.default_size(), |geometry| geometry.size);
        let size = kind.fit(size, monitor);
        let request = WindowRequest::sized(size, kind.min_size());
        let request = match main.and_then(|main| main.center()) {
            Some(center) => request.at(center - Vector::from(size / 2.0)),
            None => request.centered(),
        };
        if kind.asks_before_close() {
            request.asking_before_close()
        } else {
            request
        }
    }

    /// Remembers the size a dialog window closed with; anything else is ignored. A window that
    /// was never resized reports no size and leaves the remembered one.
    pub fn remember(&mut self, closed: &ClosedWindow) {
        let Some(kind) = closed.role.child_kind() else {
            return;
        };
        let Some(restored) = closed.restored else {
            return;
        };
        if self
            .states
            .remember(kind.key(), Geometry::sized(restored.size))
        {
            self.dirty = true;
            self.save();
        }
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

    const KINDS: [ChildKind; 12] = [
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
        ChildKind::SessionWarnings,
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
        ClosedWindow {
            id: window::Id::unique(),
            role: kind.role(),
            refocus: None,
            restored: size.map(Geometry::sized),
        }
    }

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
    }

    #[test]
    fn the_import_export_window_has_its_own_role_and_key_and_asks_before_closing() {
        let kind = ChildKind::ImportExport;
        assert_eq!(kind.role().child_kind(), Some(kind));
        assert!(kind.role().has_title_bar());
        assert!(KINDS.iter().all(|other| other.key() != kind.key()));
        assert_eq!(kind.default_size(), Size::new(1040.0, 780.0));
        let request = ChildWindows::default().request(kind, None, Some(MONITOR));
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
        let request = ChildWindows::default().request(kind, None, Some(MONITOR));
        assert!(request.settings().exit_on_close_request);
        assert_eq!(request.settings().min_size, Some(kind.min_size()));
    }

    #[test]
    fn a_child_opens_centered_over_the_main_window_wherever_it_is() {
        let children = ChildWindows::default();
        for main in [main_at(100.0, 50.0), main_at(-1700.0, 300.0)] {
            let request = children.request(ChildKind::Settings, Some(main), Some(MONITOR));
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
            let request = children.request(ChildKind::Settings, main, None);
            assert!(matches!(position(&request), Position::Centered));
        }
    }

    #[test]
    fn a_remembered_size_is_kept_within_the_minimum_and_the_monitor() {
        let mut children = ChildWindows::default();
        let min = ChildKind::SessionProperties.min_size();
        let reopened = |children: &ChildWindows| {
            children
                .request(ChildKind::SessionProperties, None, Some(MONITOR))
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
        let request = children.request(ChildKind::SessionProperties, None, Some(tiny));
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
                .request(ChildKind::Settings, None, Some(monitor))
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
                .request(kind, None, None)
                .settings()
                .exit_on_close_request
        };
        assert!(asks(ChildKind::SessionProperties));
        assert!(asks(ChildKind::Credentials));
        assert!(asks(ChildKind::Profiles));
        assert!(asks(ChildKind::BulkProperties));
        assert!(asks(ChildKind::ThemeEditor));
        assert!(!asks(ChildKind::Settings));
        assert!(!asks(ChildKind::FileViewer));
        assert!(!asks(ChildKind::Update));
        assert!(!asks(ChildKind::ScriptProperties));
        assert!(!asks(ChildKind::ScriptRun));
        assert!(!asks(ChildKind::SessionWarnings));
    }

    #[test]
    fn each_kind_remembers_its_own_size_and_a_window_never_resized_changes_nothing() {
        let mut children = ChildWindows::default();
        let size_of =
            |children: &ChildWindows, kind| children.request(kind, None, None).settings().size;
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
            next.request(ChildKind::Settings, None, None)
                .settings()
                .size,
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
            next.request(ChildKind::Settings, None, None)
                .settings()
                .size,
            Size::new(1000.0, 900.0),
            "the child's size is in the same file"
        );
    }
}
