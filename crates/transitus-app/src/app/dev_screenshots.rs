//! Reproducible screenshots of the GUI, for the documentation. Only in a build with the
//! `screenshots` feature, which no release package has (the dev-only features check in
//! `xtask lint` keeps it out of every dependency list).
//!
//! `TRANSITUS_DEV_SCREENSHOT=<directory>,<scenario or all>` makes the app, which must run in
//! portable mode, seed a fake profile ([`fixture`]), open the scenarios' windows one after the
//! other at their fixed sizes, write each window to `<directory>/<scenario>.png`, list what
//! happened in `<directory>/results.txt` and exit. `TRANSITUS_DEV_SCREENSHOT_SCALE` sets the
//! pixels per logical pixel (default 1); `cargo xtask screenshots` sets all of it up.
//!
//! The scenarios are the rows of [`scenario::SCENARIOS`] and [`App::screenshot_open`] opens
//! their windows; [`run::Run`] decides when to size and capture them.

mod fixture;
mod local_view;
mod run;
mod scenario;
mod update_offer;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use iced::widget::pane_grid::Axis;
use iced::{Task, window};
use transitus_core::model::Session;
use transitus_core::paths::AppPaths;
use transitus_core::profiles::builtin_key_mapping;
use transitus_core::storage::TypedStore;
use transitus_ssh::sftp::{FsTransferBackend, RemoteFs};
use transitus_ssh::transfer::{TransferProtocol, TransferQueue};
use transitus_term::security_gate::SharedEscapePolicy;

pub use self::run::Run;
use self::run::{RESULTS_FILE, Step, TICK, WindowProbe, write_png};
use self::scenario::{Request, Scenario, Target};
pub use self::update_offer::update_fixture;
use super::{App, Message as AppMessage};
use crate::automation::panel::RunId;
use crate::automation::triggers::{TriggerFailures, TriggeredFailure};
use crate::dialogs::vault_manager;
use crate::file_browser::{LocalFs, OsFs, RemoteSide};
use crate::files::{FilesTab, Link};
use crate::panels::command_panel::CommandPanel;
use crate::session::spec::SessionKey;
use crate::session_lock::VaultAtStart;
use crate::settings_screen;
use crate::updates;
use crate::widgets::terminal::Terminal;
use crate::window_modes;
use crate::windows::WindowRole;
use crate::workspace::{self, ConnState, Message as WorkspaceMessage, TabId, TabSignal, Workspace};
use transitus_core::logging::GraphicsSignals;

/// Embedded in every build with this feature, so a scan of a binary tells whether it has the
/// hook (`tests/update_hooks_release_guard.rs`).
pub const MARKER: &str = "TRANSITUS-DEV-SCREENSHOTS-ENABLED";

/// The screenshot run's own messages.
#[derive(Clone, Debug)]
pub enum Message {
    /// Look at the windows and do the next thing.
    Tick,
    /// The window just asked for.
    Captured(window::Screenshot),
}

/// The graphics signals of a screenshot run: a fictional hardware adapter, whatever the capture
/// machine draws with.
pub fn graphics_signals() -> GraphicsSignals {
    GraphicsSignals::with_adapter(fixture::graphics_adapter())
}

/// A request in the environment starts a run: the fake profile is seeded into the portable
/// profile before the app reads it, and the fake vault replaces the one the app opened. A bad
/// request or a profile that is not portable ends the process, so no run can touch a real
/// profile or hang.
pub fn begin(paths: &AppPaths, vault: VaultAtStart) -> (Option<Run>, VaultAtStart) {
    let Some(request) = Request::from_env() else {
        return (None, vault);
    };
    tracing::warn!("{MARKER}: this build captures screenshots");
    match start(paths, request) {
        Ok((run, vault)) => (Some(run), vault),
        Err(reason) => {
            eprintln!("transitus: screenshots: {reason}");
            std::process::exit(2);
        }
    }
}

fn start(
    paths: &AppPaths,
    request: Result<Request, scenario::RequestError>,
) -> Result<(Run, VaultAtStart), String> {
    let request = request.map_err(|err| err.to_string())?;
    if !paths.is_portable() {
        return Err("only a portable install (a `portable` file next to the exe) may run".into());
    }
    std::fs::create_dir_all(&request.dir)
        .map_err(|err| format!("{}: {err}", request.dir.display()))?;
    fixture::seed(paths)?;
    let vault = VaultAtStart {
        vault: Some(fixture::vault(&paths.vault_dir())?),
        problem: None,
    };
    Ok((Run::new(request, Instant::now()), vault))
}

impl App {
    /// The first step of a run that [`begin`] started.
    pub(super) fn screenshot_start(&self) -> Task<AppMessage> {
        Self::screenshot_tick()
    }

    fn screenshot_tick() -> Task<AppMessage> {
        Task::perform(tokio::time::sleep(TICK), |()| {
            AppMessage::Screenshot(Message::Tick)
        })
    }

    /// The layout scale of `window`: a layout of N logical pixels renders as N times the run's
    /// scale pixels whatever the display's own scale is.
    pub(super) fn screenshot_scale(&self, window: window::Id) -> f32 {
        self.screenshots.as_ref().map_or(1.0, |run| {
            run.scale() / self.windows.registry().scale_factor(window).unwrap_or(1.0)
        })
    }

    pub(super) fn route_screenshot(&mut self, message: Message) -> Task<AppMessage> {
        let Some(mut run) = self.screenshots.take() else {
            return Task::none();
        };
        let task = match message {
            Message::Tick => self.screenshot_step(&mut run),
            Message::Captured(shot) => self.screenshot_saved(&mut run, &shot),
        };
        self.screenshots = Some(run);
        task
    }

    fn screenshot_step(&mut self, run: &mut Run) -> Task<AppMessage> {
        let now = Instant::now();
        let step = {
            let registry = self.windows.registry();
            let main = self.windows.main_window();
            let ready = registry
                .info(main)
                .is_some_and(|info| info.scale_factor.is_some() && info.size.is_some());
            run.step(now, ready, |id| {
                registry.info(id).map(|info| WindowProbe {
                    scale: info.scale_factor,
                    size: info.size,
                })
            })
        };
        let next = match step {
            Step::Wait => Task::none(),
            Step::Open(scenario) => {
                let (opened, task) = match self.screenshot_open(scenario) {
                    Ok((window, task)) => (Ok(window), task),
                    Err(reason) => (Err(reason), Task::none()),
                };
                run.opened(scenario, opened, now);
                task
            }
            Step::Resize(window, size) => Task::batch([
                window::set_min_size(window, None),
                window::resize(window, size),
            ]),
            Step::Capture(window) => window::screenshot(window)
                .map(|shot| AppMessage::Screenshot(Message::Captured(shot))),
            Step::Finished => {
                if let Err(err) = std::fs::write(run.dir().join(RESULTS_FILE), run.results_text()) {
                    tracing::error!(error = %err, "the screenshot results could not be written");
                }
                return iced::exit();
            }
        };
        Task::batch([next, Self::screenshot_tick()])
    }

    /// Writes the PNG of the window just captured and closes the window unless it is the main one.
    fn screenshot_saved(&mut self, run: &mut Run, shot: &window::Screenshot) -> Task<AppMessage> {
        let Some(scenario) = run.current_scenario() else {
            return Task::none();
        };
        let (width, height) = (shot.size.width, shot.size.height);
        let written = write_png(&run.png_path(scenario), &shot.rgba, width, height);
        let finished = match written {
            Ok(()) => run.captured((width, height)),
            Err(reason) => run.failed(&reason),
        };
        match finished {
            Some(window) if self.windows.role(window) != Some(WindowRole::Main) => {
                self.windows.close_window(window).map(AppMessage::Windows)
            }
            _ => Task::none(),
        }
    }

    /// Puts the app in the state `scenario` shows and opens its window; the reason when this
    /// build has no such window.
    fn screenshot_open(
        &mut self,
        scenario: &Scenario,
    ) -> Result<(window::Id, Task<AppMessage>), &'static str> {
        let reset = self.screenshot_reset();
        let theme = if self.settings.effective().theme == scenario.theme {
            Task::none()
        } else {
            self.route(AppMessage::Settings(
                settings_screen::Message::ThemeSelected(scenario.theme),
            ))
        };
        let (window, open) = match scenario.target {
            Target::Main => {
                self.screenshot_open_tabs(fixture::MAIN_LAYOUT);
                (Some(self.windows.main_window()), Task::none())
            }
            Target::MainTiled => {
                self.screenshot_open_tabs(fixture::TILED_LAYOUT);
                (Some(self.windows.main_window()), Task::none())
            }
            Target::StatusPills => {
                self.screenshot_open_tabs(fixture::MAIN_LAYOUT);
                let offered = self.screenshot_seed_pills();
                (Some(self.windows.main_window()), offered)
            }
            Target::SessionColor => {
                self.screenshot_save_colors(fixture::colored_sessions());
                self.screenshot_open_tabs(fixture::COLORED_LAYOUT);
                (Some(self.windows.main_window()), Task::none())
            }
            Target::Settings => {
                let open = self.open_settings();
                (self.settings_window(), open)
            }
            Target::ThemeEditor => {
                let open = self.open_theme_editor(None);
                (self.theme_editor_window(), open)
            }
            Target::SessionProperties => {
                let open = self.open_session_properties(fixture::EDITED_SESSION);
                (
                    self.session_editors.window_for(fixture::EDITED_SESSION),
                    open,
                )
            }
            Target::Credentials => {
                let open = self.open_vault_manager();
                (self.credentials_window(), open)
            }
            Target::ScriptSecrets => {
                let open = self.open_vault_manager();
                let tab = self.route(AppMessage::VaultManager(vault_manager::Message::Tab(
                    vault_manager::Tab::ScriptSecrets,
                )));
                (self.credentials_window(), open.chain(tab))
            }
            Target::Update => {
                let offer = updates::Message::Event(transitus_update::UpdateEvent::StateChanged(
                    update_offer::offer(),
                ));
                let offered = self.route(AppMessage::Updates(offer));
                let open = self.route(AppMessage::Updates(updates::Message::Open));
                (self.update_window(), Task::batch([offered, open]))
            }
            Target::UpdateInstalled => {
                self.updates
                    .set_installed_notes(update_offer::MARKDOWN_NOTES);
                let changed = updates::Message::Event(update_offer::installed());
                let noticed = self.route(AppMessage::Updates(changed));
                let open = self.route(AppMessage::Updates(updates::Message::Open));
                (self.update_window(), Task::batch([noticed, open]))
            }
            Target::ExtensibilityDrawer => {
                self.screenshot_open_tabs(fixture::MAIN_LAYOUT);
                let open = self.panels.open_drawer(&CommandPanel::panel_id());
                (Some(self.windows.main_window()), open)
            }
            Target::Sftp => {
                self.screenshot_open_tabs(fixture::MAIN_LAYOUT);
                let open = self.screenshot_open_sftp();
                (Some(self.windows.main_window()), open)
            }
            Target::KeyMappingBuiltin => {
                let open = self.screenshot_open_key_mapping(false);
                (self.profiles_window(), open)
            }
            Target::KeyMappingCopy => {
                let open = self.screenshot_open_key_mapping(true);
                (self.profiles_window(), open)
            }
        };
        let window = window.ok_or("the window did not open")?;
        // A capture shows the window the user works in, so it has the keyboard focus.
        let focus = window::gain_focus(window);
        Ok((window, Task::batch([reset, theme, open, focus])))
    }

    /// Puts everything a scenario can change back to what a fresh run shows - no tabs and one
    /// tile, no drawer, no update offer, no script failures, no session colors - so a scenario
    /// looks the same whether it runs alone or after the others.
    fn screenshot_reset(&mut self) -> Task<AppMessage> {
        let main = self.windows.main_window();
        let policy = self.escape_policy.clone();
        if let Some(workspace) = self.windows.workspace_mut(main) {
            let tracker = workspace.live_tracker().clone();
            *workspace = Workspace::with_tracker(policy, tracker);
        }
        self.screenshot_tabs.clear();
        self.trigger_failures = TriggerFailures::default();
        self.screenshot_save_colors(fixture::plain_sessions());
        let drawer = self.panels.close_drawer();
        let idle = updates::Message::Event(transitus_update::UpdateEvent::StateChanged(
            transitus_update::UpdateStatus::Idle { last_check: None },
        ));
        let dismiss = self.route(AppMessage::Updates(updates::Message::DismissNotice));
        Task::batch([drawer, dismiss, self.route(AppMessage::Updates(idle))])
    }

    /// Opens a file tab for the fixture's saved SFTP session, connected to the seeded server tree
    /// with its local pane showing the seeded folder of the staged profile under a neutral path.
    fn screenshot_open_sftp(&mut self) -> Task<AppMessage> {
        let local =
            self.sessions
                .data_dir()
                .and_then(|dir| match fixture::sftp_local_folder(dir) {
                    Ok(folder) => Some(local_view::NeutralFs::new(folder)),
                    Err(err) => {
                        tracing::error!(error = %err, "the local folder could not be seeded");
                        None
                    }
                });
        let (local_fs, local_start): (Arc<dyn LocalFs>, Option<PathBuf>) = match local {
            Some(fs) => {
                let start = fs.start();
                (Arc::new(fs), Some(start))
            }
            None => (Arc::new(OsFs), None),
        };
        let remote = fixture::sftp_remote();
        let queue = TransferQueue::current();
        let backend: Arc<dyn RemoteFs> = Arc::new(remote.clone());
        queue.register_backend(
            TransferProtocol::Sftp,
            Arc::new(FsTransferBackend::new(backend)),
        );
        let title = fixture::sftp_tab_title();
        let mut files = FilesTab::new(fixture::SFTP_HOST, "SFTP", local_fs, local_start);
        let connected = files.connected(Link {
            queue,
            remote: RemoteSide::Browse {
                fs: Arc::new(remote),
                protocol: TransferProtocol::Sftp,
            },
            warnings: Vec::new(),
            identity: None,
            ended: Box::pin(std::future::pending()),
            connection: Box::new(()),
        });
        let key = SessionKey::Saved(fixture::SFTP_SESSION).to_string();
        let (placement, opened) =
            self.windows
                .open_session(title, Some(key), workspace::Content::Files(Box::new(files)));
        let connected = connected.map(move |message| {
            AppMessage::Windows(window_modes::Message::Workspace(
                placement.window,
                workspace::Message::Files(message),
            ))
        });
        Task::batch([opened.map(AppMessage::Windows), connected])
    }

    /// Opens the profile editors on the built-in Network Gear key mapping profile, or on an
    /// unsaved copy of it when `copy` is set.
    fn screenshot_open_key_mapping(&mut self, copy: bool) -> Task<AppMessage> {
        use crate::dialogs::profile_editors::shell::ShellMessage;
        use crate::dialogs::profile_editors::{Message, ProfileType};

        let Some(id) = builtin_key_mapping::id_of("network-gear") else {
            return Task::none();
        };
        let mut steps = vec![
            Message::Open(ProfileType::KeyMapping),
            Message::KeyMapping(ShellMessage::Select(id)),
        ];
        if copy {
            steps.push(Message::KeyMapping(ShellMessage::Duplicate));
        }
        Task::batch(
            steps
                .into_iter()
                .map(|message| self.route(AppMessage::ProfileEditors(message))),
        )
    }

    /// Opens the fixture's terminal tabs in the main window, which [`screenshot_reset`] emptied.
    fn screenshot_open_tabs(&mut self, layout: fixture::Layout) {
        let main = self.windows.main_window();
        let policy = self.escape_policy.clone();
        let Some(workspace) = self.windows.workspace_mut(main) else {
            return;
        };
        let states = open_fixture_tabs(workspace, &policy, layout);
        self.screenshot_tabs.extend(states);
    }

    /// The connection state the fixture gave `tab`, which the signal sync keeps instead of the
    /// default a tab without a session would get.
    pub(super) fn screenshot_tab_states(&self) -> HashMap<TabId, ConnState> {
        self.screenshot_tabs.clone()
    }

    /// Announces the update offer and records two failed automatic script runs, so the status
    /// bar shows the update pill and a "2 script failures" pill.
    fn screenshot_seed_pills(&mut self) -> Task<AppMessage> {
        use transitus_core::model::{ScriptIdentity, TriggerKind};

        let offer = updates::Message::Event(transitus_update::UpdateEvent::StateChanged(
            update_offer::offer(),
        ));
        let offered = self.route(AppMessage::Updates(offer));
        for number in 1..=2 {
            self.record_trigger_failures(Some(TriggeredFailure {
                run: Some(RunId(number)),
                identity: ScriptIdentity::parse("nightly.lua").expect("script identity"),
                trigger: TriggerKind::FirstUnlockOfDay.id(),
                reason: "the script stopped with an error".to_owned(),
            }));
        }
        offered
    }

    /// Saves `sessions` (the fixture sessions with or without the colors of the `session-color`
    /// scenario), as the session editor does; the tree and the open tabs pick them up from the
    /// store.
    fn screenshot_save_colors(&self, sessions: Vec<Session>) {
        let Some(dir) = self.sessions.data_dir() else {
            return;
        };
        if let Err(err) = save_colors(dir, &sessions) {
            tracing::error!(error = %err, "the session colors could not be saved");
        }
    }
}

fn save_colors(dir: &Path, sessions: &[Session]) -> Result<(), String> {
    let store = TypedStore::<Session>::open(dir, 1).map_err(|err| err.to_string())?;
    for session in sessions {
        store.save(session).map_err(|err| err.to_string())?;
    }
    Ok(())
}

/// Opens `layout` in an empty `workspace` the way the live actions do: a split of the focused
/// tile for every tile after the first, then each tab in the focused tile. The first tile ends
/// up focused. Returns the connection state of every tab, also pushed as the tabs' signal, and
/// marks the tabs with new output.
fn open_fixture_tabs(
    workspace: &mut Workspace,
    policy: &SharedEscapePolicy,
    layout: fixture::Layout,
) -> HashMap<TabId, ConnState> {
    let first = workspace.focused_pane();
    let mut states = HashMap::new();
    let mut changed = Vec::new();
    for (index, tab_set) in layout.iter().enumerate() {
        if index > 0 {
            let pane = workspace.focused_pane();
            let _ = workspace.update(WorkspaceMessage::Split(pane, Axis::Vertical));
        }
        for tab in *tab_set {
            let mut terminal = Terminal::interim(policy.clone());
            terminal.feed(tab.text.as_bytes());
            let session = tab.session.map(|id| SessionKey::Saved(id).to_string());
            let id = workspace.open_terminal(tab.title, session, terminal);
            states.insert(id, tab.connection);
            if tab.changed {
                changed.push(id);
            }
        }
    }
    workspace.set_tab_signals(|id| TabSignal {
        connection: states.get(&id).copied().unwrap_or_default(),
        prompting: false,
    });
    for id in changed {
        workspace.mark_changed(id);
    }
    let _ = workspace.update(WorkspaceMessage::Focus(first));
    states
}

#[cfg(test)]
mod tests {
    use transitus_core::settings::{LockedFields, TitleBarStyle};

    use super::super::tests::app_in;
    use super::scenario::SCENARIOS;
    use super::*;

    /// A capture never shows the operating system's title bar, so every scenario must open its
    /// window with the app's own bar and leave the style at custom.
    #[tokio::test]
    async fn every_scenario_opens_with_the_custom_title_bar() {
        for scenario in SCENARIOS {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut app = app_in(&dir, LockedFields::default());
            // These windows need the fixture vault and update state of a real run to open.
            if matches!(
                scenario.target,
                Target::Credentials
                    | Target::ScriptSecrets
                    | Target::Update
                    | Target::UpdateInstalled
            ) {
                continue;
            }
            let (window, _) = app.screenshot_open(scenario).expect(scenario.name);
            assert_eq!(
                app.windows.registry().title_bar(),
                TitleBarStyle::Custom,
                "{}",
                scenario.name
            );
            let role = app.windows.role(window).expect(scenario.name);
            assert!(
                !role.has_title_bar() || app.windows.registry().draws_title_bar(window),
                "{}: its title bar would not be drawn",
                scenario.name
            );
        }
    }

    fn fixture_workspace(layout: fixture::Layout) -> (Workspace, Vec<TabId>) {
        let policy = SharedEscapePolicy::default();
        let mut workspace = Workspace::new(policy.clone());
        open_fixture_tabs(&mut workspace, &policy, layout);
        let ids = workspace.tabs().map(|tab| tab.id()).collect();
        (workspace, ids)
    }

    fn status_of(workspace: &Workspace, id: TabId) -> crate::theme::TabStatus {
        workspace
            .tabs()
            .find(|tab| tab.id() == id)
            .expect("tab")
            .status()
    }

    #[test]
    fn the_main_fixture_tabs_read_as_connected_sessions_with_one_showing_new_output() {
        use crate::theme::TabStatus;
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;
        use crate::widgets::terminal::TerminalTheme;

        let (workspace, ids) = fixture_workspace(fixture::MAIN_LAYOUT);

        let statuses: Vec<_> = ids.iter().map(|id| status_of(&workspace, *id)).collect();
        assert_eq!(
            statuses,
            [TabStatus::Active, TabStatus::Changed, TabStatus::Active]
        );
        let names: Vec<_> =
            collect::<ControlName, WorkspaceMessage>(workspace.view(TerminalTheme::default()))
                .into_iter()
                .map(|name| name.name)
                .collect();
        for hint in [
            crate::strings::TAB_STATUS_ACTIVE_HINT,
            crate::strings::TAB_STATUS_CHANGED_HINT,
        ] {
            assert!(names.iter().any(|name| name == hint), "{hint}: {names:?}");
        }
    }

    #[test]
    fn the_signal_sync_keeps_the_fixture_connection_of_tabs_without_a_session() {
        use crate::theme::TabStatus;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let workspace = app.windows.workspace_mut(main).expect("main workspace");
        let existing: Vec<_> = workspace.tabs().map(|tab| tab.id()).collect();
        for id in existing {
            workspace.close_tab(id);
        }

        app.screenshot_open_tabs(fixture::MAIN_LAYOUT);
        let _ = app.refresh_tab_status();

        let workspace = app.windows.workspace_mut(main).expect("main workspace");
        let statuses: Vec<_> = workspace.tabs().map(|tab| tab.status()).collect();
        assert_eq!(
            statuses,
            [TabStatus::Active, TabStatus::Changed, TabStatus::Active]
        );
    }

    #[test]
    fn status_pills_shows_the_update_pill_and_two_script_failures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let scenario = SCENARIOS
            .iter()
            .find(|scenario| scenario.target == Target::StatusPills)
            .expect("status-pills scenario");

        let data = dir.path().join("update-data");
        std::fs::create_dir_all(&data).expect("data dir");
        let paths = crate::test_support::PortableDir::paths_in(&data);
        app.updates.attach_fixture(update_fixture(), &paths);

        let (window, _) = app.screenshot_open(scenario).expect("opens");

        assert_eq!(app.trigger_failures.unread(), 2);
        let texts = crate::credential_origin::probe::texts(app.status_bar(window, true));
        assert!(
            texts.contains(&crate::strings::trigger_failures_pill(2)),
            "{texts:?}"
        );
        let transitus_update::UpdateStatus::Available { info, .. } = update_offer::offer() else {
            panic!("the fixture offers an update");
        };
        let pill = crate::strings::update_available_indicator(&info.version);
        assert!(texts.contains(&pill), "{texts:?}");
    }

    #[test]
    fn main_tiled_opens_two_tiles_with_the_left_one_focused() {
        let policy = SharedEscapePolicy::default();
        let mut workspace = Workspace::new(policy.clone());
        let first = workspace.focused_pane();

        open_fixture_tabs(&mut workspace, &policy, fixture::TILED_LAYOUT);

        assert_eq!(workspace.tile_count(), 2);
        assert_eq!(workspace.focused_pane(), first, "the left tile has focus");
        assert_eq!(workspace.tabs().count(), 3);
        let titles: Vec<_> = workspace
            .visible_tabs()
            .map(|tab| tab.title().to_owned())
            .collect();
        assert_eq!(titles, ["web-01", "db-01"], "one active tab in each tile");
    }

    #[test]
    fn session_color_tabs_belong_to_the_colored_sessions_and_the_colors_are_saved() {
        let (workspace, _) = fixture_workspace(fixture::COLORED_LAYOUT);
        let keys: Vec<_> = workspace
            .tabs()
            .filter_map(|tab| crate::session::spec::saved_session_id(tab.session()?))
            .collect();
        assert_eq!(keys.len(), 3, "every tab is a saved session");
        for (id, _) in fixture::COLORS {
            assert!(keys.contains(&id), "a tab for the colored session");
        }

        let dir = tempfile::tempdir().expect("tempdir");
        save_colors(dir.path(), &fixture::colored_sessions()).expect("saved");
        let store = TypedStore::<Session>::open(dir.path(), 1).expect("store");
        for (id, accent) in fixture::COLORS {
            let loaded = store.load(id).expect("session");
            let loaded = loaded.value();
            assert_eq!(loaded.accent, Some(accent));
        }
    }

    #[test]
    fn the_graphics_row_names_a_fictional_hardware_adapter() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.graphics = graphics_signals();

        let line = app.graphics_in_use().expect("an adapter is named");

        assert!(line.contains("Example Graphics Adapter"), "{line}");
        assert!(!line.contains("software"), "{line}");
    }

    #[test]
    fn plain_sessions_are_saved_without_the_colors_a_color_run_left() {
        let dir = tempfile::tempdir().expect("tempdir");
        save_colors(dir.path(), &fixture::colored_sessions()).expect("colored");
        save_colors(dir.path(), &fixture::plain_sessions()).expect("plain");

        let store = TypedStore::<Session>::open(dir.path(), 1).expect("store");
        for (id, _) in fixture::COLORS {
            assert_eq!(store.load(id).expect("session").value().accent, None);
        }
    }

    /// What a main-window capture shows of the state the scenarios share.
    #[derive(Debug, PartialEq)]
    struct SharedState {
        titles: Vec<String>,
        tiles: usize,
        focused_tile_first: bool,
        drawer: bool,
        failures: usize,
        update_pill: bool,
    }

    fn shared_state(app: &App, window: window::Id) -> SharedState {
        let main = app.windows.main_window();
        let workspace = app.windows.workspace(main).expect("main workspace");
        let texts = crate::credential_origin::probe::texts(app.status_bar(window, true));
        SharedState {
            titles: workspace.tabs().map(|tab| tab.title().to_owned()).collect(),
            tiles: workspace.tile_count(),
            focused_tile_first: workspace.visible_tabs().next().is_some(),
            drawer: app.panels.open_drawer_panel().is_some(),
            failures: app.trigger_failures.unread(),
            update_pill: texts.iter().any(|text| text.contains("1.4.0")),
        }
    }

    fn app_with_update_fixture(dir: &tempfile::TempDir) -> App {
        let mut app = app_in(dir, LockedFields::default());
        let data = dir.path().join("update-data");
        std::fs::create_dir_all(&data).expect("data dir");
        let paths = crate::test_support::PortableDir::paths_in(&data);
        app.updates.attach_fixture(update_fixture(), &paths);
        app
    }

    /// A plain run opens the scenarios one after the other in one app; each main-window
    /// scenario must come out as it does in a run of its own.
    #[tokio::test]
    async fn each_scenario_starts_from_a_defined_state_whatever_ran_before() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut sequence = app_with_update_fixture(&dir);
        let mut seen = Vec::new();
        for scenario in SCENARIOS {
            let Ok((window, _)) = sequence.screenshot_open(scenario) else {
                continue;
            };
            if window == sequence.windows.main_window() {
                seen.push((scenario.name, shared_state(&sequence, window)));
            }
        }
        assert!(seen.len() >= 6, "the main-window scenarios ran: {seen:?}");

        for (name, state) in seen {
            let alone_dir = tempfile::tempdir().expect("tempdir");
            let mut alone = app_with_update_fixture(&alone_dir);
            let scenario = SCENARIOS
                .iter()
                .find(|scenario| scenario.name == name)
                .expect("scenario");
            let (window, _) = alone.screenshot_open(scenario).expect(name);
            assert_eq!(state, shared_state(&alone, window), "{name}");
        }
    }

    #[tokio::test]
    async fn the_scenarios_show_their_own_tiles_drawer_and_pills() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_update_fixture(&dir);
        let by_name = |name: &str| {
            SCENARIOS
                .iter()
                .find(|scenario| scenario.name == name)
                .expect(name)
        };
        let mut state = |name: &str| {
            let (window, _) = app.screenshot_open(by_name(name)).expect(name);
            shared_state(&app, window)
        };

        let drawer = state("extensibility-drawer");
        let tiled = state("main-tiled");
        let pills = state("status-pills");
        let color = state("session-color");
        let sftp = state("sftp");
        let after = state("main-tiled");

        assert!(drawer.drawer && drawer.tiles == 1);
        assert!(
            sftp.titles.contains(&fixture::sftp_tab_title()) && !sftp.drawer,
            "{sftp:?}"
        );
        assert!(
            !after.titles.contains(&fixture::sftp_tab_title()),
            "the file tab is gone for the next scenario: {after:?}"
        );
        assert!(!tiled.drawer && tiled.tiles == 2, "{tiled:?}");
        assert!(!pills.drawer && pills.tiles == 1 && pills.failures == 2 && pills.update_pill);
        assert!(
            !color.drawer && color.failures == 0 && !color.update_pill,
            "{color:?}"
        );
    }

    #[tokio::test]
    async fn the_sftp_scenario_opens_a_file_tab_of_the_saved_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let scenario = SCENARIOS
            .iter()
            .find(|scenario| scenario.name == "sftp")
            .expect("sftp scenario");
        let _ = app.screenshot_open(scenario).expect("opens");

        let main = app.windows.main_window();
        let workspace = app.windows.workspace(main).expect("main workspace");
        let tab = workspace
            .tabs()
            .find(|tab| tab.title() == fixture::sftp_tab_title())
            .expect("the file tab");
        assert!(matches!(tab.content(), crate::workspace::Content::Files(_)));
        assert_eq!(
            tab.session(),
            Some(
                SessionKey::Saved(fixture::SFTP_SESSION)
                    .to_string()
                    .as_str()
            )
        );
        assert!(app.panels.open_drawer_panel().is_none());
    }
}
