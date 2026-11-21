//! The root of the GUI: [`App`] state, the [`Message`] enum and the `update`/`view` routing.
//!
//! # How to add a feature (read this before editing this file)
//!
//! Every UI item (panels, terminal widget, tabs, windows, dialogs, button bars, ...) plugs in
//! the same way, so this file changes by *addition* only and items never conflict:
//!
//! 1. Write your feature in its own module with its own `Message` enum, state struct, and
//!    `update`/`view` functions. Declare the module in `main.rs` with one `mod` line.
//! 2. Add one variant to [`Message`] that wraps your module's message, for example
//!    `Panels(panels::Message)`.
//! 3. Add one field to [`App`] holding your module's state, and initialise it in
//!    [`App::with_parts`].
//! 4. Add one arm to the `match` in [`App::route`] (called by [`App::update`]) that hands the
//!    message to your module and maps the returned `Task` back, for example
//!    `Message::Panels(m) => self.panels.update(m).map(Message::Panels)`.
//! 5. Render it by setting the region you own in [`App::view`]'s [`layout::Slots`], for example
//!    `left: Some(self.panels.view().map(Message::Panels))`; a region left unset shows a
//!    placeholder.
//! 6. Put every user-facing string in `strings.rs`, never inline.
//!
//! Do not restructure existing arms, and keep logic in your module: `app.rs` only routes.
//!
//! # Windows
//!
//! The app is an iced *daemon*: it opens no window by itself and keeps running when windows
//! close. `window_modes` owns every window ([`WindowModes`]): the main window (opened by
//! [`App::boot`]; closing it exits) and the workspace windows of dragged-out tabs and of
//! Session-list mode. [`App::view`] and [`App::title`] dispatch on the window's role: the main
//! window gets the toolbar, panels and status bar, a workspace window only its own workspace.
//! Everything window-related routes through [`Message::Windows`]. Session properties windows
//! (the session editor, one per saved session) are not modal: their state lives in
//! `session_editors` and their messages route through [`Message::SessionProperties`]; the bulk
//! properties windows of several sessions ([`App::open_bulk_properties`]) are the same, with
//! `bulk_editors` and [`Message::BulkProperties`]. The
//! settings are a window of their own too ([`App::open_settings`]), at most one at a time, and
//! so are the credential manager ([`App::open_vault_manager`]; its state is `session_lock`'s)
//! and the profile editors ([`App::route_profile_editors`]; their state is `profile_editors`)
//! and the theme editor ([`App::route_theme_editor`]; its state is `theme_editors`)
//! and the update window ([`App::open_update_window`]; its state is `updates`');
//! file viewers ([`App::open_viewer`], any number, state in `viewers`) are read-only windows
//! opened by a [`Message::ViewerRequest`]; [`App::update`] keeps each window and its state in
//! step. All of them are dialog windows
//! (`child_window`), opened by [`App::open_child`] over the main window at the size last used
//! for their kind.
//!
//! # Modal dialogs own the keyboard
//!
//! While any modal is open ([`App::modal_open`]: the folder picker, a session or an RDP
//! prompt, a vault dialog, a panel or mode-switch question popup, a multi-line paste review) every workspace in every window holds no keyboard (see the
//! `workspace` module docs). A prompt or the vault unlock is drawn in one window only
//! (`dialogs::home`); [`App::modal_in`] says whether a window draws a dialog, and the panel
//! and chrome shortcuts (`panels`, `chrome_keys`) are not listened for while the main window
//! does (a chrome chord already in flight is dropped too, in a window with a dialog).
//! Tab traversal is app-wide while any modal is open, and the windows without a dialog hide
//! their focusable widgets then, so Tab cannot leave the dialog for another window.
//! [`App::update`] re-derives this after every message, so no dialog has to remember to;
//! closing the last modal hands the keyboard back to the focused tile's terminal. iced's modal
//! backdrop stops mouse presses only, so this is what keeps keys typed into a dialog from a
//! live session.
//!
//! # Security
//!
//! Settings the administrator policy locks are shown read-only, but that is presentation. The
//! policy is enforced where settings are resolved (`transitus_core::settings`); no code here
//! may rely on a disabled control for protection.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use iced::theme::Mode;
use iced::widget::tooltip::Position;
use iced::widget::{column, mouse_area, row, space, stack};
use iced::{Element, Length, Subscription, Task, system, window};
use transitus_core::logging::{GraphicsSignals, LogHandle};
use transitus_core::model::{Session, SessionId};
use transitus_core::paths::AppPaths;
use transitus_core::profiles::PolicyBaseline;
use transitus_core::seed::ExampleSeed;
use transitus_core::settings::{TypographySettings, WindowMode};
use transitus_script::api::Event as StoreEvent;
use transitus_ssh::jump::ChainConnector;
use transitus_term::security_gate::SharedEscapePolicy;
use transitus_term::session_log::SessionLogPolicy;
use transitus_vault::Vault;

use crate::automation::drops::ScriptDrops;
use crate::automation::panel::{RunId, ScriptsPanel};
use crate::automation::script_windows::bulk::BulkWindow;
use crate::automation::script_windows::properties::PropertiesWindow;
use crate::automation::script_windows::run::RunWindow;
use crate::automation::script_windows::{self, ScriptWindow, ScriptWindows, Subject};
use crate::automation::triggers::{
    FAILURES_PILL, TriggerEvent, TriggerEvents, TriggerFailures, TriggeredFailure,
};
use crate::automation::{self, Automation};
use crate::child_window::{ChildKind, ChildWindows};
use crate::chrome_keys::{self, Chord};
use crate::dialogs::close_held::{self, PendingClose};
use crate::dialogs::folder_picker::{self, FolderPicker};
use crate::dialogs::keymaps::{self, KeymapsWindow};
use crate::dialogs::live_forwards::{self, LiveForwardWindows};
use crate::dialogs::log_format_help::{self, LogFormatHelp};
use crate::dialogs::paste_review::{self, Answer, PasteReviews};
use crate::dialogs::profile_editors::send_options::{self, SendOptions};
use crate::dialogs::profile_editors::{self, ProfileEditors};
use crate::dialogs::session_editor::{self, BulkEditors, FieldPolicy, SessionEditors};
use crate::dialogs::theme_editor::{self, ThemeEditors};
use crate::dialogs::{FocusKeys, FocusMove, KeyboardOwner, ModalKeys, focus, popup};
use crate::dialogs::{source_unlock, vault_manager, vault_setup, vault_unlock};
use crate::failure_detail::{self, FailureDetail, FailureDetails, Origin};
use crate::file_browser::{FileCache, FileSplits, HostEvent, MarkOfTheWeb};
use crate::files::{self, FileSessions};
use crate::gpu_relaunch::{GpuRelaunch, RelaunchGuard};
use crate::import_export::picker::{FilePicker, FileRequest, NativePicker, PickKind};
use crate::import_export::{self, ImportExportWindow};
use crate::layout;
use crate::os_contrast::ContrastWatch;
use crate::os_contrast::SystemContrast;
use crate::os_motion::SystemMotion;
use crate::panels::button_bar_panel::{self, ActiveSession, ButtonBarPanel};
use crate::panels::button_gate::NoTextTab;
use crate::panels::command_panel::{self, CommandPanel};
use crate::panels::send_sink::UserSendTabs;
use crate::panels::session_tree::{self, SessionTree};
use crate::panels::sftp_launcher::{self, SftpLauncher};
use crate::panels::sftp_panel::{self, SftpHost, SftpPanel};
use crate::panels::state::ViewItem;
use crate::panels::{self, PanelHost, Panels, Slot};
use crate::rdp_session::tab::TabAction as RdpTabAction;
use crate::rdp_session::{self, RdpSessions};
use crate::remote_profiles::ProfileInputs;
use crate::render_health::{HealthEvent, RecoverySnapshot, RelaunchReason, RenderHealth};
use crate::session::connect::ConnectionState;
use crate::session::sftp::SessionSftp;
use crate::session::spec::{SessionKey, saved_session_id};
use crate::session::status_bar::{self, BarAction};
use crate::session::{self, Sessions};
use crate::session_details_window::{self, SessionDetailsWindows};
use crate::session_lock::{self, Deferred, ManagerOpening, SessionLock, VaultAtStart};
use crate::session_warnings::{self, SessionWarningWindows};
use crate::settings_screen::{self, SettingsModel, SettingsRequest};
use crate::strings;
use crate::style;
use crate::theme::{self, ThemeCatalog};
use crate::theme_store::ThemeStore;
use crate::title_bar::{self, TitleBar};
use crate::updates::{self, Updates};
use crate::viewer::{self, ViewerRequest, Viewers};
use crate::vnc::tab::VncTab;
use crate::widgets::action_bar::KeyCombo;
use crate::widgets::chord_guard::chord_guard;
use crate::widgets::connect_bar::{self, ConnectBar, Placement};
use crate::widgets::context_menu::{ContextMenuState, MenuEntry, MenuItem, context_menu};
use crate::widgets::failure_panel::FailureReport;
use crate::widgets::focus_ops::unfocus_all;
use crate::widgets::focus_report::focus_report;
use crate::widgets::gpu_probe::GpuProbe;
use crate::widgets::named_button::{TipDelay, tip, tip_element};
use crate::widgets::terminal::{Fonts, InputConfig, TerminalTheme};
use crate::widgets::ui::{Pill, PillKind};
use crate::window_modes::{self, ModeDecision, MoveTarget, WindowModes};
use crate::windows::{self, Lifecycle, WindowRole};
use crate::workspace::{self, TabAction, TabId, TabMenuState};

mod auto_close;
#[cfg(feature = "screenshots")]
mod dev_screenshots;

/// Every event the app reacts to. See the module docs for how to add a variant.
#[derive(Clone, Debug)]
pub enum Message {
    /// The toolbar's Settings button: opens the settings window or focuses it.
    OpenSettings,
    /// The toolbar's View button or its chord: opens the View menu.
    OpenViewMenu,
    /// The View menu closed itself.
    CloseViewMenu,
    /// The settings window.
    Settings(settings_screen::Message),
    /// The vault's lock: the periodic check, user activity, the toolbar button and unlock
    /// requests from connections.
    SessionLock(session_lock::Message),
    /// The vault unlock dialog.
    VaultUnlock(vault_unlock::Message),
    /// The credential source unlock dialog.
    SourceUnlock(source_unlock::Message),
    /// The "Create vault" dialog.
    VaultSetup(vault_setup::Message),
    /// The credential manager.
    VaultManager(vault_manager::Message),
    /// The dockable panels: tabs, pin, collapse, resize, shortcuts.
    Panels(panels::Message),
    /// Dismiss visual focus in the panels; see `Panels::blur`. A window losing focus is checked
    /// again on arrival: it is no blur when an app window has focus by then.
    Blur(panels::BlurCause),
    /// The session tree panel (routed to it by id, see `route_session_tree`).
    SessionTree(session_tree::Message),
    /// The "move to folder" picker opened from the session tree's menu.
    FolderPicker(folder_picker::Message),
    /// The OS light/dark mode changed or was read.
    SystemThemeMode(Mode),
    /// The OS reduced-motion setting was read; blinking terminal text follows it.
    SystemMotion(SystemMotion),
    /// The watch of the OS high-contrast flag ticked.
    ContrastTick,
    /// The OS high-contrast flag was read by the watch.
    SystemContrastRead(SystemContrast),
    /// The session editor of a session properties window, and that window's close button.
    SessionProperties(window::Id, session_editor::Message),
    /// The bulk editor of a bulk properties window, and that window's close button.
    BulkProperties(window::Id, session_editor::Message),
    /// Windows and window modes: lifecycle, focus and scale events, every window's tabs and
    /// tiles (including their terminals' widget messages) and the mode-switch confirmation.
    Windows(window_modes::Message),
    /// The import and export window, opened from the settings.
    ImportExport(import_export::Message),
    /// The profile editors (color, highlight, keepalive, ...), a window opened from the toolbar.
    ProfileEditors(profile_editors::Message),
    /// The custom theme editor, a window opened from the settings.
    ThemeEditor(theme_editor::Message),
    /// The SFTP panels of connected sessions (one per session, see `sftp_panel`).
    Sftp(sftp_panel::Event),
    /// Terminal sessions: pump events, connect prompts and status bar actions.
    Session(session::Message),
    /// An SFTP panel of an SSH session tab finished opening (the session layer with the SFTP panel).
    SessionSftp(session::sftp::Message),
    /// The multi-session send panel.
    CommandPanel(command_panel::Message),
    /// The button bar panel: clicks, bar switching, prompts, import/export.
    ButtonBar(button_bar_panel::Message),
    /// The remote display widget; only its debug demo panel until RDP and VNC own displays.
    RemoteDisplay(crate::widgets::remote_display::Message),
    /// VNC sessions: connection events, routed to their tabs.
    Vnc(crate::vnc::Message),
    /// File-manager tabs of SFTP and SCP sessions: connection reports, routed to their tabs.
    Files(files::Message),
    /// The file-manager tabs' timer, drag release and file drops (with the window of a drop).
    FilesHost(Option<window::Id>, HostEvent),
    /// RDP sessions: session events, connect dialogs and status bar actions.
    Rdp(rdp_session::Message),
    /// Scripting: automation host calls, script runs and the scripts panel.
    Automation(automation::Message),
    /// Self-update: service events, the healthy-start timer and "Restart now".
    Updates(updates::Message),
    /// The status bar pill that counts failed automatic script runs was clicked.
    TriggerFailuresPillClicked,
    /// Tab or Shift+Tab pressed while a dialog or a panel owns the keyboard: moves focus
    /// between its fields.
    Focus(FocusMove),
    /// A chrome shortcut (Settings, Workspace, Profile editors, Reconnect, Disconnect, SFTP,
    /// connect bar) pressed in a window.
    Chrome(Option<window::Id>, Chord),
    /// The toolbar's connect bar.
    ConnectBar(connect_bar::Message),
    /// Keyboard focus entered or left the toolbar (connect bar and icon buttons).
    ToolbarFocused(bool),
    /// Opens the details window of a tab, or brings the open one forward.
    OpenSessionDetails(TabId),
    /// The content of a session details window.
    SessionDetails(window::Id, session_details_window::Message),
    /// The review popup of a multi-line paste: its editor, checkbox and answer.
    PasteReview(paste_review::Message),
    /// The answer to the question before tabs a script run holds are closed.
    CloseHeld(close_held::Answer),
    /// Opens a file viewer window for a local file (`viewer`).
    ViewerRequest(ViewerRequest),
    /// Redraws the connecting views while a tab is connecting.
    ConnectTick,
    /// Redraws the elapsed time of the script runs on show.
    ScriptsTick,
    /// While the app waits for the exit scripts: checks their progress and the time limit.
    ExitTick,
    /// Closes the app without waiting for the exit scripts any longer.
    ExitScriptsSkip,
    /// Moves the pulse of the application name's glow while an update is on offer.
    GlowTick(iced::time::Instant),
    /// Once per second: reads what the renderer rebuilds report (`render_health`).
    RenderHealthTick(iced::time::Instant),
    /// The renderer is gone for good: close without asking and start Transitus again.
    RelaunchAfterGpuLoss(RelaunchReason),
    /// The screenshot run (dev-only `screenshots` feature, `dev_screenshots`).
    #[cfg(feature = "screenshots")]
    Screenshot(dev_screenshots::Message),
    /// The content of a file viewer window.
    Viewer(window::Id, viewer::Message),
    /// The content of a failure detail window.
    FailureDetail(window::Id, failure_detail::Message),
    ScriptWindow(window::Id, script_windows::Message),
    /// Opens the warnings window of a tab, or brings the open one forward.
    OpenSessionWarnings(TabId),
    /// The content of a session warnings window.
    SessionWarnings(window::Id, session_warnings::Message),
    /// The content of a live forwards window.
    LiveForwards(window::Id, live_forwards::Message),
    /// The content of the session log file name help window.
    LogFormatHelp(window::Id, log_format_help::Message),
    /// The content of the failed automatic runs window.
    TriggerFailures(window::Id, script_windows::failures::Message),
    /// The View menu entry: opens the keyboard shortcuts window, or closes it when it is open.
    ToggleKeymaps,
    /// The content of the keyboard shortcuts window.
    Keymaps(window::Id, keymaps::Message),
    /// The content of the send text options window.
    SendOptions(window::Id, send_options::Message),
}

/// The widget id of the toolbar connect bar's input.
const TOOLBAR_CONNECT_ID: &str = "toolbar-connect-input";
/// How many backups the session store keeps of each session.
const SESSION_BACKUPS: usize = 5;
/// How often the renderer's rebuild state is read: a few atomic loads and one log summary.
/// It is also the once-a-second message that keeps the UI watchdog's heartbeat beating.
const RENDER_HEALTH_POLL: Duration = Duration::from_secs(1);
/// How often the wait for the exit scripts looks at its time limit.
const EXIT_POLL: Duration = Duration::from_millis(200);
/// How long after the main window loses focus the panels are blurred: by then the `Focused`
/// event of an app window that took the focus has arrived, and such a move is no blur.
const BLUR_SETTLE: Duration = Duration::from_millis(150);
/// The widget scope of the question shown while the exit scripts run.
const EXIT_SCRIPTS_POPUP: &str = "exit-scripts";

/// Who asked for a connect.
#[derive(Clone, Copy)]
enum Initiator {
    User,
    /// A script or the local API: never opens the vault unlock dialog.
    Automation,
}

/// Whether a window the app shows takes keyboard focus or hands it back to the window that had it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Take,
    Keep,
}

/// The folder picker and the move it answers.
struct MovePicker {
    picker: FolderPicker,
    request: session_tree::MoveRequest,
}

/// The application state.
pub struct App {
    settings: SettingsModel,
    themes: ThemeCatalog,
    /// Writes the user theme files; the catalog is reloaded after a change ([`App::reload_themes`]).
    theme_store: ThemeStore,
    system_mode: Mode,
    /// The OS high-contrast setting; read only while `ThemeChoice::SystemHighContrast` is chosen.
    system_contrast: SystemContrast,
    /// One clone per terminal; updated whenever the settings change so open terminals follow.
    escape_policy: SharedEscapePolicy,
    session_lock: SessionLock,
    /// Panel hosts register here in `with_parts`; see the `panels` module docs.
    panels: Panels<Message>,
    /// Every window, the window mode and each window's tabs and tiles; owns every terminal.
    windows: WindowModes,
    /// The create/edit session editors, one per session properties window.
    session_editors: SessionEditors,
    /// The bulk properties editors, one per bulk properties window.
    bulk_editors: BulkEditors,
    /// Import and export, drawn in its own window (`WindowRole::ImportExport`).
    import_export: ImportExportWindow,
    /// The profile editors, drawn in their own window (`WindowRole::Profiles`).
    profile_editors: ProfileEditors,
    /// The custom theme editor, drawn in its own window (`WindowRole::ThemeEditor`).
    theme_editors: ThemeEditors,
    /// The file viewers, one per `WindowRole::FileViewer` window.
    viewers: Viewers,
    /// The failure details, one per `WindowRole::FailureDetail` window.
    failure_details: FailureDetails,
    /// The script properties and run windows, one per `WindowRole::ScriptProperties` or
    /// `WindowRole::ScriptRun` window.
    script_windows: ScriptWindows,
    /// The session warnings windows, one per tab.
    session_warning_windows: SessionWarningWindows,
    session_detail_windows: SessionDetailsWindows,
    live_forward_windows: LiveForwardWindows,
    /// The "move to folder" picker, a modal over the main window while a move waits for its
    /// answer.
    folder_picker: Option<MovePicker>,
    /// The native dialog the settings window's Browse button opens.
    file_picker: Arc<dyn FilePicker>,
    /// Opens and routes the per-session SFTP panels (registered in `panels` as sessions
    /// connect).
    sftp: SftpHost,
    /// The SSH/Telnet/serial session behind every session tab, and the connect prompts.
    sessions: Sessions,
    /// Which session tabs have an SFTP panel open (opened on demand from the session bar).
    session_sftp: SessionSftp,
    /// VNC session tabs.
    vnc: crate::vnc::VncSessions,
    /// File-manager tabs of SFTP and SCP sessions.
    files: FileSessions,
    /// The RDP session behind every remote display tab, and its connect dialogs.
    rdp: RdpSessions,
    /// The automation host and script runs.
    automation: Automation,
    /// Sees the vault change state and tells the script triggers.
    trigger_events: TriggerEvents,
    /// The automatic script runs that failed this session.
    trigger_failures: TriggerFailures,
    /// The update service and what the app does with its outcomes.
    updates: Updates,
    /// The toolbar's connect bar; new tabs show their own in the tile.
    connect_bar: ConnectBar,
    /// Whether keyboard focus is on any toolbar control, not only the connect bar's own.
    toolbar_focused: bool,
    /// What the OS says about motion, which stops the glow pulse.
    system_motion: SystemMotion,
    /// The pulse of the application name's glow.
    glow: updates::GlowPulse,
    /// Multi-line pastes under review, one popup in the window of each tab.
    paste_reviews: PasteReviews,
    /// A close of tabs a script run holds, waiting for the user to confirm it.
    pending_close: Option<PendingClose>,
    /// Which session tabs were connected, for `close_tab_on_disconnect`.
    auto_close: auto_close::AutoClose,
    /// The toolbar's View menu: shows and hides the session list, the drawer and the status bar.
    view_menu: ContextMenuState,
    /// Whether the open View menu was opened by its chord, so closing it returns the keyboard to
    /// the workspace instead of the View button.
    view_menu_by_chord: bool,
    /// What the renderer's log lines say about the graphics device; no log means it never changes.
    graphics: GraphicsSignals,
    /// Changes the application log level while the program runs; `None` when logging is off.
    log: Option<LogHandle>,
    /// Whether the display was rebuilt after a lost graphics device or runs without one.
    render_health: RenderHealth,
    /// Times the update passes for the debug log.
    update_timing: crate::update_timing::UpdateTiming,
    /// The screenshot run, when the environment asks for one.
    #[cfg(feature = "screenshots")]
    screenshots: Option<dev_screenshots::Run>,
    /// The connection state the screenshot fixture gave its tabs, which have no session.
    #[cfg(feature = "screenshots")]
    screenshot_tabs: HashMap<TabId, workspace::ConnState>,
    /// How often [`App::after_windows_changed`] ran, for tests of what skips it.
    #[cfg(test)]
    window_passes: usize,
}

impl App {
    /// Loads the settings and themes, and opens the main window (with the vault unlock dialog
    /// over it when the vault waits for its master password).
    pub fn boot(
        paths: &AppPaths,
        vault: VaultAtStart,
        graphics: GraphicsSignals,
        log: Option<LogHandle>,
    ) -> (Self, Task<Message>) {
        #[cfg(feature = "screenshots")]
        let (screenshots, vault) = dev_screenshots::begin(paths, vault);
        let settings = SettingsModel::load(paths.config_dir());
        // Every profile store and resolver opened from now on lists the policy's profiles.
        settings
            .effective()
            .provided_protocol_profiles
            .clone()
            .install();
        // Before any other store opens: moves an older install to protocol profiles, once. A
        // logging default the admin policy manages stays the policy's and is not moved.
        let migration = transitus_core::profiles::protocol::MigrationRunner::for_paths(paths)
            .with_managed_logging(settings.locked().session_logging_default)
            .run();
        let themes = ThemeCatalog::load(paths.config_dir());
        // Read before the main window opens, which reopens where it was.
        let mut window_states = ChildWindows::default();
        let window_notice = window_states.load(paths.config_dir());
        let (mut app, open) = Self::with_parts(settings, themes, vault.vault, window_states);
        app.settings.set_paths(paths.clone());
        app.graphics = graphics;
        app.log = log;
        #[cfg(feature = "screenshots")]
        {
            app.screenshots = screenshots;
            if app.screenshots.is_some() {
                app.graphics = dev_screenshots::graphics_signals();
            }
        }
        if let Some(problem) = vault.problem {
            app.sessions.notify(strings::vault_open_failed(&problem));
        }
        if let Some(failure) = &migration.failure {
            app.sessions
                .notify(strings::protocol_profiles_upgrade_failed(
                    &failure.reason,
                    failure.snapshot.as_deref(),
                ));
        } else if (migration.sessions_rewritten > 0 || migration.profiles_seeded > 0)
            && let Some(snapshot) = &migration.snapshot
        {
            app.sessions
                .notify(strings::protocol_profiles_upgraded(snapshot));
        }
        // Before the session tree reads the store: an empty store starts with an example.
        ExampleSeed::run_at(
            paths.data_dir(),
            SESSION_BACKUPS,
            app.settings.effective().local_shells_allowed,
            &strings::EXAMPLE_SESSION,
        );
        // Read once: a change of the folder applies on the next start.
        let library_root = app.settings.effective().script_library_root(paths);
        app.session_lock.set_dirs(
            paths.config_dir(),
            paths.data_dir(),
            library_root.clone(),
            paths.vault_dir(),
        );
        app.session_lock.configure_sources(
            paths.config_dir(),
            paths.data_dir(),
            session_lock::SourcePolicy::of(app.settings.effective()),
        );
        let open = open.chain(app.session_lock.open_at_start().map(Message::VaultUnlock));
        let vault_requests = app.session_lock.request_task().map(Message::SessionLock);
        // Panels are registered by now, so the saved layout applies to all of them.
        app.panels.load_persisted(paths.config_dir());
        app.connect_bar.set_width(app.panels.connect_width());
        // One set of file browser sizes for every drawer and tab, so a resize shows in all.
        let file_splits = FileSplits::new(app.panels.files_split());
        app.files.use_splits(file_splits.clone());
        app.sftp.use_splits(file_splits);
        app.windows.load_persisted(paths.config_dir());
        let open = open.chain(app.windows.reopen_saved_windows().map(Message::Windows));
        if let Some(notice) = window_notice {
            app.sessions.notify(notice);
        }
        let panels_ready = app.panels.sync();
        app.restore_tree_folders(paths.config_dir());
        app.restore_tree_history(paths.config_dir());
        let session_tree_ready = app.open_session_tree(paths.data_dir());
        if let Some(bars) = app
            .panels
            .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
        {
            bars.open(
                paths.config_dir(),
                paths.data_dir(),
                app.session_lock.vault_slot(),
            );
            bars.set_unlock(app.session_lock.unlock_hub());
        }
        app.session_editors.set_data_dir(paths.data_dir());
        app.bulk_editors.set_data_dir(paths.data_dir());
        app.import_export
            .service_mut()
            .set_data_dir(paths.data_dir());
        app.import_export
            .service_mut()
            .set_library_root(&library_root);
        app.import_export
            .service_mut()
            .set_config_dir(paths.config_dir());
        app.profile_editors.set_data_dir(paths.data_dir());
        // Copies of server files opened from a browser; a killed run left its folders behind.
        let file_cache = FileCache::new(paths.data_dir().join("file-cache"));
        file_cache.clear_stale();
        app.files.use_cache(file_cache.clone());
        app.sftp.use_cache(file_cache);
        if let Some(panel) = app
            .panels
            .host_mut::<CommandPanel>(&CommandPanel::panel_id())
        {
            panel.open(paths.config_dir(), paths.data_dir());
        }
        app.sessions.open_system(
            paths.data_dir(),
            app.settings.effective(),
            app.session_lock.vault_slot(),
            Some(app.session_lock.unlock_hub()),
        );
        let prompts = app.sessions.prompt_task().map(Message::Session);
        app.rdp.open_system(
            paths.data_dir(),
            app.session_lock.vault_slot(),
            app.settings.effective().forbid_changed_identity_update,
        );
        app.rdp.use_chains(app.sessions.chain_source());
        let rdp_prompts = app.rdp.prompt_task().map(Message::Rdp);
        app.automation
            .set_scrollback_cap(app.settings.effective().terminal_scrollback_cap);
        app.automation
            .set_script_secrets_forbidden(app.settings.effective().forbid_script_secrets);
        app.automation
            .set_triggers_forbidden(app.settings.effective().forbid_script_triggers);
        app.apply_pause_script_triggers();
        app.automation.set_unlock_hub(app.session_lock.unlock_hub());
        // Before `open`, which lists the scripts with the state set here.
        let _ = app.apply_builtin_scripts();
        let automation = app
            .automation
            .open(
                paths.data_dir(),
                paths.config_dir(),
                &library_root,
                *app.settings.locked(),
                PolicyBaseline::from_settings(app.settings.effective(), app.settings.locked()),
                app.session_lock.vault_slot(),
                &mut app.panels,
            )
            .map(Message::Automation);
        app.sync_local_api();
        for event in app.trigger_events.start(app.session_lock.state()) {
            app.automation.trigger_event(event);
        }
        app.automation
            .set_result_window(app.settings.effective().script_result_window);
        app.automation
            .set_builtin_runs_allowed(app.settings.effective().allow_builtin_script_runs);
        let updates = app.start_updates(paths);
        // Read the OS light/dark mode once now; `subscription` reports later changes.
        let system_mode = system::theme().map(Message::SystemThemeMode);
        let system_motion = Self::read_system_motion();
        #[cfg(debug_assertions)]
        let demo = Task::batch([
            app.windows.dev_demo().map(Message::Windows),
            app.dev_quick_connect(),
        ]);
        #[cfg(not(debug_assertions))]
        let demo = Task::none();
        #[cfg(feature = "screenshots")]
        let capture = if app.screenshots.is_some() {
            app.screenshot_start()
        } else {
            Task::none()
        };
        #[cfg(not(feature = "screenshots"))]
        let capture = Task::none();
        RelaunchGuard::in_dir(paths.data_dir()).record_start(SystemTime::now());
        let after_reset = match GpuRelaunch::attempt_in(std::env::args_os()) {
            0 => Task::none(),
            _ => app.after_gpu_reset_start(),
        };
        (
            app,
            Task::batch([
                open,
                after_reset,
                system_mode,
                system_motion,
                panels_ready,
                session_tree_ready,
                demo,
                capture,
                prompts,
                rdp_prompts,
                automation,
                updates,
                vault_requests,
            ]),
        )
    }

    /// The start after a graphics device loss: the saved tabs are reopened without the offer
    /// banner, and the user is told why. Unsaved editor changes could not be saved without
    /// drawing and are gone.
    fn after_gpu_reset_start(&mut self) -> Task<Message> {
        let main = self.windows.main_window();
        let others = self.windows.windows_offering_restore();
        let restore = std::iter::once(main).chain(others).map(|window| {
            self.update(Message::Windows(window_modes::Message::Workspace(
                window,
                workspace::Message::RestoreAccepted,
            )))
        });
        let restore = Task::batch(restore.collect::<Vec<_>>());
        self.sessions
            .notify(strings::RESTARTED_AFTER_GPU_RESET.to_owned());
        restore
    }

    /// Starts the update service. A screenshot run gets the fixture service instead, so nothing is
    /// checked and the update window shows a fixed offer (`dev_screenshots`).
    fn start_updates(&mut self, paths: &AppPaths) -> Task<Message> {
        #[cfg(feature = "screenshots")]
        if self.screenshots.is_some() {
            self.updates
                .attach_fixture(dev_screenshots::update_fixture(), paths);
            return Task::none();
        }
        self.updates
            .start(
                paths,
                self.settings.effective(),
                self.settings.locked(),
                self.session_lock.vault_slot(),
            )
            .map(Message::Updates)
    }

    /// Builds the app from already loaded parts, returning the task that opens the main window.
    fn with_parts(
        mut settings: SettingsModel,
        themes: ThemeCatalog,
        vault: Option<Vault>,
        mut window_states: ChildWindows,
    ) -> (Self, Task<Message>) {
        window_states.set_remembered(&settings.effective().windows_not_remembered);
        settings.set_custom_themes(themes.custom_names());
        settings.set_broken_themes(themes.error_paths());
        let theme_store = ThemeStore::new(settings.config_dir());
        let escape_policy = SharedEscapePolicy::new(settings.escape_policy());
        let (mut windows, open) = WindowModes::with_title_bar(
            settings.effective().window_mode,
            settings.effective().title_bar,
            escape_policy.clone(),
            window_states,
        );
        // Closing the main window waits for the scripts that run at exit.
        windows.hold_exit(true);
        let mut panels = Panels::default();
        let mut tree = SessionTree::new();
        tree.set_confirm_connect_above(settings.effective().connect_confirm_above);
        tree.set_history_max(settings.effective().history_max);
        if let Err(err) = panels.register(tree, Slot::Left) {
            tracing::error!(error = %err, "the session tree panel could not be registered");
        }
        if let Err(err) = panels.register(CommandPanel::new(), Slot::Bottom) {
            tracing::error!(error = %err, "the send panel could not be registered");
        }
        if let Err(err) = panels.register(ButtonBarPanel::default(), Slot::Bottom) {
            tracing::error!(error = %err, "the button bar panel could not be registered");
        }
        if let Err(err) = panels.register(ScriptsPanel::default(), Slot::Bottom) {
            tracing::error!(error = %err, "the scripts panel could not be registered");
        }
        if let Err(err) = panels.register(SftpLauncher::default(), Slot::Bottom) {
            tracing::error!(error = %err, "the SFTP launcher panel could not be registered");
        }
        let mut sessions = Sessions::new(escape_policy.clone());
        sessions.set_tracker(windows.live_tracker().clone());
        sessions.set_mouse_settings(&settings.effective().mouse, &mut windows);
        TipDelay::set_global(settings.effective().tooltip_delay_ms);
        MarkOfTheWeb::set_user_downloads(settings.effective().mark_downloads);
        chrome_keys::ConnectBarChordSetting::set_global(settings.effective().connect_bar_chord);
        let mut session_lock = SessionLock::new(vault);
        session_lock.apply_settings(settings.effective());
        let mut rdp = RdpSessions::default();
        rdp.set_tracker(windows.live_tracker().clone());
        // Debug builds with TRANSITUS_DEV_REMOTE_DISPLAY_DEMO=1 only.
        crate::widgets::remote_display::demo::register(&mut panels);
        let app = Self {
            sessions,
            windows,
            escape_policy,
            settings,
            themes,
            theme_store,
            system_mode: Mode::None,
            system_contrast: SystemContrast::default(),
            session_lock,
            panels,
            session_editors: SessionEditors::default(),
            bulk_editors: BulkEditors::default(),
            import_export: ImportExportWindow::default(),
            profile_editors: ProfileEditors::default(),
            theme_editors: ThemeEditors::default(),
            viewers: Viewers::default(),
            failure_details: FailureDetails::default(),
            script_windows: ScriptWindows::default(),
            session_warning_windows: SessionWarningWindows::default(),
            session_detail_windows: SessionDetailsWindows::default(),
            live_forward_windows: LiveForwardWindows::default(),
            folder_picker: None,
            file_picker: NativePicker::shared(),
            sftp: SftpHost::default(),
            session_sftp: SessionSftp::default(),
            vnc: crate::vnc::VncSessions::default(),
            files: FileSessions::default(),
            rdp,
            automation: Automation::default(),
            trigger_events: TriggerEvents::default(),
            trigger_failures: TriggerFailures::default(),
            updates: Updates::default(),
            connect_bar: ConnectBar::new(TOOLBAR_CONNECT_ID),
            toolbar_focused: false,
            system_motion: SystemMotion::default(),
            glow: updates::GlowPulse::default(),
            paste_reviews: PasteReviews::default(),
            pending_close: None,
            auto_close: auto_close::AutoClose::default(),
            view_menu: ContextMenuState::new(layout::VIEW_BUTTON),
            view_menu_by_chord: false,
            graphics: GraphicsSignals::default(),
            log: None,
            render_health: RenderHealth::new(),
            update_timing: crate::update_timing::UpdateTiming::default(),
            #[cfg(feature = "screenshots")]
            screenshots: None,
            #[cfg(feature = "screenshots")]
            screenshot_tabs: HashMap::new(),
            #[cfg(test)]
            window_passes: 0,
        };
        (app, open.map(Message::Windows))
    }

    /// Routes `message` ([`App::route`]), then re-derives who owns the keyboard: any message
    /// may open or close a modal dialog (see the module docs).
    pub fn update(&mut self, message: Message) -> Task<Message> {
        crate::watchdog::Heartbeat::process().beat();
        #[cfg(feature = "gpu-fault-injection")]
        crate::widgets::gpu_probe::FaultInjection::on_update();
        let pointer_move = matches!(&message, Message::Windows(inner) if inner.is_pointer_move());
        let pass = self.update_timing.begin(&message, pointer_move);
        let vault = self.session_lock.state();
        let profiles_focused = self.is_profiles_focus(&message);
        let ticked = matches!(message, Message::SessionLock(session_lock::Message::Tick));
        let task = self.route(message);
        // A vault lock (idle, screen lock, manual) closed the source dialog: the connects that
        // waited for it go on and fail with the locked source instead of staying pending.
        let released: Vec<_> = self
            .session_lock
            .take_released()
            .into_iter()
            .map(|deferred| self.resume(deferred))
            .collect();
        let task = Task::batch(std::iter::once(task).chain(released));
        let closing = self.begin_exit_scripts();
        if profiles_focused {
            self.refresh_profile_editor_offers();
        }
        if self.session_lock.state() != vault {
            self.refresh_editor_credentials();
            if self.session_lock.state() == session_lock::VaultState::Locked {
                self.rdp.forget_resume();
            }
            if let Some(event) = self.trigger_events.observe_vault(self.session_lock.state()) {
                self.automation.trigger_event(event);
            }
        }
        if self.session_lock.take_resumed() {
            self.automation.trigger_event(TriggerEvent::Resumed);
        }
        if ticked {
            self.automation.trigger_event(TriggerEvent::Tick);
        }
        if !pointer_move {
            let tree = self.panels.host::<SessionTree>(&SessionTree::panel_id());
            self.automation.watch_sessions(
                &mut self.sessions,
                &mut self.rdp,
                &mut self.windows,
                |id| {
                    let folder = tree
                        .and_then(SessionTree::session_index)
                        .and_then(|index| index.into_iter().find(|info| info.id == id))
                        .and_then(|info| info.folder);
                    (folder, tree.and_then(|tree| tree.protocol_profile_of(id)))
                },
            );
        }
        // After every message, so a tick, an unlock and the end of a run each start what may.
        let triggered = self
            .automation
            .pump_triggers(&mut self.panels)
            .map(Message::Automation);
        let leaving = self.finish_exit_scripts();
        self.report_trigger_failures(None);
        let held_changed = self.refresh_tab_status();
        let disconnected = self.close_disconnected_tabs();
        self.refresh_update_activity();
        self.sync_script_runs();
        // A pointer move over a display changes none of what Settings shows.
        if !pointer_move && self.settings_window().is_some() {
            self.settings.sync_updates(&self.updates);
            self.settings.set_graphics_in_use(self.graphics_in_use());
            self.sync_settings_panels();
        }
        let held = if held_changed {
            self.after_windows_changed()
        } else {
            Task::none()
        };
        let batch = Task::batch([
            task,
            closing,
            leaving,
            disconnected,
            held,
            triggered,
            self.sync_import_export_window(),
            self.sync_credentials_window(),
            self.sync_profiles_window(),
            self.sync_send_options_window(),
            self.sync_theme_editor_window(),
            self.sync_update_window(),
            self.sync_session_warning_windows(),
            self.sync_session_detail_windows(),
            self.sync_live_forward_windows(),
            self.sync_paste_reviews(),
            self.sync_modal_keyboard(),
        ]);
        crate::update_timing::UpdateTiming::end(pass);
        batch
    }

    /// Shows the open run windows the latest state of their runs.
    fn sync_script_runs(&mut self) {
        if let Some(panel) = self.panels.host::<ScriptsPanel>(&ScriptsPanel::panel_id()) {
            self.script_windows.sync_runs(panel);
        }
    }

    /// Keeps the profile editors and their window together: the window closes once the editors
    /// are, and a window that went away takes the editors with it. Either way bars or
    /// assignments may have changed, so the button bar panel reads them again.
    fn sync_profiles_window(&mut self) -> Task<Message> {
        let close = match (self.profile_editors.is_open(), self.profiles_window()) {
            (false, Some(window)) => self.windows.close_window(window).map(Message::Windows),
            (true, None) => {
                self.profile_editors.close();
                Task::none()
            }
            _ => return Task::none(),
        };
        let reload = self.route(Message::ButtonBar(button_bar_panel::Message::Reload));
        Task::batch([close, reload])
    }

    /// Opens a review popup for each terminal that holds a multi-line paste and drops the ones
    /// whose tab closed or whose paste ended; a paste held for a session that has ended is
    /// dropped. Returns the task that focuses a popup just opened.
    fn sync_paste_reviews(&mut self) -> Task<Message> {
        let holds = |tab: &workspace::Tab| {
            tab.content()
                .terminal()
                .is_some_and(|terminal| terminal.pending_paste().is_some())
        };
        let ended: Vec<TabId> = self
            .windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .filter(|tab| holds(tab))
            .map(workspace::Tab::id)
            .filter(|tab| {
                self.sessions
                    .state(*tab)
                    .is_some_and(ConnectionState::is_disconnected)
            })
            .collect();
        for tab in ended {
            if let Some(terminal) = self.windows.terminal_mut(tab) {
                terminal.resolve_paste(None);
            }
        }
        let pending = self
            .windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .filter_map(|tab| Some((tab.id(), tab.content().terminal()?.pending_paste()?)));
        if self.paste_reviews.sync(pending) {
            popup::focus(paste_review::SCOPE)
        } else {
            Task::none()
        }
    }

    /// Carries out a review popup's message: the checkbox is the pasting tab's multi-line paste
    /// unit, the answer goes to the terminal that holds the paste.
    fn route_paste_review(&mut self, message: paste_review::Message) -> Task<Message> {
        if let paste_review::Message::AskToggled(tab, ask) = message {
            // Saved where the pasting tab reads it: its session or the profile it inherits from.
            self.sessions.set_paste_question(
                tab,
                ask,
                self.settings.effective(),
                self.settings.locked(),
                &mut self.windows,
            );
            return Task::none();
        }
        match self.paste_reviews.update(message) {
            Some(Answer::Paste(tab, text)) => self.resolve_paste(tab, Some(text)),
            Some(Answer::Cancel(tab)) => self.resolve_paste(tab, None),
            None => {}
        }
        Task::none()
    }

    fn resolve_paste(&mut self, tab: TabId, text: Option<String>) {
        // A review answered after a script run took the tab pastes nothing.
        if self.tab_held(tab) {
            return;
        }
        if let Some(terminal) = self.windows.terminal_mut(tab) {
            terminal.resolve_paste(text);
        }
    }

    /// Carries out the answer to the question before tabs a script run holds are closed:
    /// confirming closes what was asked (the closed tabs cancel their runs), declining leaves
    /// everything as it was.
    fn answer_close_held(&mut self, answer: close_held::Answer) -> Task<Message> {
        let Some(pending) = self.pending_close.take() else {
            return Task::none();
        };
        let window = pending.window();
        if answer == close_held::Answer::Confirmed
            && let Some(workspace) = self.windows.workspace_mut(window)
        {
            workspace.perform_close(pending.into_request());
            return self.windows.close_if_emptied(window).map(Message::Windows);
        }
        Task::none()
    }

    /// Keeps the credential manager and its window together: the window closes once the manager
    /// is (a lock closes it from anywhere), and a window the OS closed takes the manager with
    /// it.
    fn sync_credentials_window(&mut self) -> Task<Message> {
        match (
            self.session_lock.is_manager_open(),
            self.credentials_window(),
        ) {
            (false, Some(window)) => self.windows.close_window(window).map(Message::Windows),
            (true, None) => {
                self.session_lock.close_manager();
                self.refresh_editor_credentials();
                Task::none()
            }
            _ => Task::none(),
        }
    }

    /// Tells the update service what is open now: any message may have opened or closed
    /// a session, and the service must never see a stale count when the user installs.
    fn refresh_update_activity(&mut self) {
        let Self {
            updates,
            sessions,
            rdp,
            windows,
            panels,
            sftp,
            ..
        } = self;
        updates.refresh_activity(|| {
            updates::OpenWork {
                sessions,
                rdp,
                windows,
                panels,
                sftp,
            }
            .activities()
        });
    }

    /// How many sessions are connected or connecting right now. Counted from what is open, not
    /// from the update service's cached snapshot, which only refreshes while that service runs.
    fn active_session_count(&mut self) -> usize {
        let Self {
            sessions,
            rdp,
            windows,
            panels,
            sftp,
            ..
        } = self;
        updates::OpenWork {
            sessions,
            rdp,
            windows,
            panels,
            sftp,
        }
        .activities()
        .iter()
        .filter(|activity| {
            matches!(activity, transitus_update::Activity::Session { .. }) && activity.is_active()
        })
        .count()
    }

    /// How many open properties windows (session, bulk, profile, theme, credential manager) hold
    /// changes that are not saved.
    fn unsaved_editor_count(&self) -> usize {
        self.session_editors.dirty_count()
            + self.bulk_editors.dirty_count()
            + self.profile_editors.dirty_count()
            + self.theme_editors.dirty_count()
            + self.session_lock.manager_dirty_count()
    }

    /// The main window was asked to close: closes it, or asks first while sessions are active or
    /// editor windows hold unsaved changes (the question is drawn in the main window, which comes
    /// forward).
    fn request_exit(&mut self) -> Task<Message> {
        let active = self.active_session_count();
        let unsaved = self.unsaved_editor_count();
        let close = self
            .windows
            .request_exit(active, unsaved)
            .map(Message::Windows);
        if self.windows.pending_exit().is_none() {
            return close;
        }
        let main = self.windows.main_window();
        self.windows
            .focus_window(main)
            .map(Message::Windows)
            .chain(window_modes::focus_exit_question())
    }

    /// Takes the keyboard from every workspace while a modal is open and gives it back when the
    /// last one closes; hands on what that released (a remote display's held keys). Opening one
    /// also pauses pastes and monitor window input (`WindowModes::set_modal`) and button bar
    /// sends whose delay ends meanwhile, and ends an SFTP row drag in flight.
    fn sync_modal_keyboard(&mut self) -> Task<Message> {
        let modal = self.modal_open();
        if self.windows.set_modal(modal) {
            let drags = if modal {
                self.sftp.cancel_drags(&mut self.panels)
            } else {
                Task::none()
            };
            let held_sends = self.route(Message::ButtonBar(
                button_bar_panel::Message::ModalChanged(modal),
            ));
            Task::batch([self.after_windows_changed(), drags, held_sends])
        } else {
            Task::none()
        }
    }

    /// Hands `message` to the module that owns it. See the module docs for adding an arm.
    fn route(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::OpenSettings => return self.open_settings(),
            Message::OpenViewMenu => {
                self.view_menu_by_chord = false;
                self.view_menu.open_on_content();
            }
            Message::CloseViewMenu => {
                let focus = self.view_menu.close();
                return if std::mem::take(&mut self.view_menu_by_chord) {
                    self.focus_main_workspace()
                } else {
                    focus
                };
            }
            Message::Settings(message) => {
                let local_api = matches!(
                    message,
                    settings_screen::Message::LocalApiToggled(_)
                        | settings_screen::Message::LocalApiScriptIdentitiesToggled(_)
                );
                let stepped = matches!(message, settings_screen::Message::SectionStepped(_));
                let find = matches!(message, settings_screen::Message::FocusSearch);
                let was_asking = self.settings.is_asking_theme_delete();
                self.settings.update(message);
                let question = if self.settings.is_asking_theme_delete() && !was_asking {
                    popup::focus(settings_screen::THEME_DELETE_POPUP)
                } else {
                    Task::none()
                };
                // Up and Down in the section list select an entry; focus goes with it.
                let focus = if stepped {
                    self.settings.focus_selected_section()
                } else if find {
                    self.settings.focus_search()
                } else {
                    Task::none()
                };
                let builtin_scripts = self.apply_builtin_scripts();
                let requests = Task::batch([
                    self.apply_settings_requests(),
                    question,
                    focus,
                    builtin_scripts,
                ]);
                if local_api {
                    self.sync_local_api();
                }
                self.automation
                    .set_result_window(self.settings.effective().script_result_window);
                self.automation
                    .set_builtin_runs_allowed(self.settings.effective().allow_builtin_script_runs);
                self.automation
                    .set_script_secrets_forbidden(self.settings.effective().forbid_script_secrets);
                self.automation
                    .set_triggers_forbidden(self.settings.effective().forbid_script_triggers);
                self.apply_pause_script_triggers();
                self.escape_policy.set(self.settings.escape_policy());
                self.session_lock.apply_settings(self.settings.effective());
                self.session_lock
                    .set_source_policy(session_lock::SourcePolicy::of(self.settings.effective()));
                // New tabs and reconnects use the policy and host key choices saved now.
                self.sessions.refresh_policy(self.settings.effective());
                self.sessions.set_scrollback_cap(
                    self.settings.effective().terminal_scrollback_cap,
                    &mut self.windows,
                );
                self.sessions
                    .set_mouse_settings(&self.settings.effective().mouse, &mut self.windows);
                let tightened = self.settings.take_tightened();
                if !tightened.is_empty() {
                    // Open tabs keep what they connected with; the ones holding something the
                    // policy now forbids say so.
                    self.sessions
                        .policy_tightened(&tightened, self.settings.effective());
                    self.rdp.policy_tightened(&tightened);
                }
                self.rdp.set_forbid_changed_update(
                    self.settings.effective().forbid_changed_identity_update,
                );
                TipDelay::set_global(self.settings.effective().tooltip_delay_ms);
                MarkOfTheWeb::set_user_downloads(self.settings.effective().mark_downloads);
                self.windows
                    .set_window_memory(&self.settings.effective().windows_not_remembered);
                let confirm_above = self.settings.effective().connect_confirm_above;
                let history_max = self.settings.effective().history_max;
                if let Some(tree) = self
                    .panels
                    .host_mut::<SessionTree>(&SessionTree::panel_id())
                {
                    tree.set_confirm_connect_above(confirm_above);
                    tree.set_history_max(history_max);
                }
                chrome_keys::ConnectBarChordSetting::set_global(
                    self.settings.effective().connect_bar_chord,
                );
                self.refresh_system_contrast();
                self.updates
                    .settings_changed(self.settings.effective(), self.settings.locked());
                // Check now: one request per press; the result reaches the Last check row
                // through the service's events (see `App::update`).
                if self.settings.take_check_request()
                    && let Some(control) = self.updates.control()
                {
                    let outcome = control.check_now();
                    tracing::debug!(?outcome, "check now requested");
                }
                if let Some(mode) = self.settings.take_window_mode_request() {
                    let (decision, leave_fullscreen) =
                        self.windows.request_mode(mode, &mut self.settings);
                    let leave_fullscreen = leave_fullscreen.map(Message::Windows);
                    let changed = self.after_windows_changed();
                    // The question that closes tabs takes keyboard focus; nothing else does. It
                    // is drawn in the main window, so that window comes forward first.
                    return match decision {
                        ModeDecision::NeedsConfirmation { .. } => {
                            let main = self.windows.main_window();
                            let ask = self
                                .windows
                                .focus_window(main)
                                .map(Message::Windows)
                                .chain(window_modes::focus_question());
                            Task::batch([requests, changed, ask])
                        }
                        _ => Task::batch([requests, changed, leave_fullscreen]),
                    };
                }
                // The open windows take a changed title bar setting at once.
                let title_bar = self
                    .windows
                    .set_title_bar(self.settings.effective().title_bar)
                    .map(Message::Windows);
                return Task::batch([requests, title_bar]);
            }
            Message::SessionLock(session_lock::Message::Create) => {
                return self.session_lock.open_setup().map(Message::VaultSetup);
            }
            Message::SessionLock(session_lock::Message::Manage) => {
                return self.open_vault_manager();
            }
            Message::SessionLock(session_lock::Message::SourceRequested(source)) => {
                return self
                    .session_lock
                    .source_requested(source)
                    .map(Message::SourceUnlock);
            }
            Message::SessionLock(message) => {
                return self.session_lock.update(message).map(Message::VaultUnlock);
            }
            Message::SourceUnlock(message) => {
                let (task, resumed) = self.session_lock.source_dialog_update(message);
                // Connects that waited for the dialog go on, with the source or without it.
                let mut tasks = vec![task.map(Message::SourceUnlock)];
                for deferred in resumed {
                    tasks.push(self.resume(deferred));
                }
                return Task::batch(tasks);
            }
            Message::VaultUnlock(message) => {
                let (task, resumed) = self.session_lock.dialog_update(message);
                // Connects that waited for the dialog go on, with the vault or without it; one
                // whose credential's source is locked waits for that source's dialog next.
                let mut tasks = vec![task.map(Message::VaultUnlock)];
                for deferred in resumed {
                    let ids = self.deferred_sessions(deferred);
                    match self.defer_for_sources(ids, deferred) {
                        Some(waiting) => tasks.push(waiting),
                        None => tasks.push(self.resume(deferred)),
                    }
                }
                if self.session_lock.manager_after_unlock() {
                    tasks.push(self.open_vault_manager());
                }
                return Task::batch(tasks);
            }
            Message::VaultSetup(message) => {
                let had_vault = self.session_lock.vault().is_some();
                let task = self.session_lock.setup_update(message);
                if !had_vault && self.session_lock.vault().is_some() {
                    self.sessions.notify(strings::VAULT_CREATED.to_owned());
                    self.refresh_editor_credentials();
                }
                return task.map(Message::VaultSetup);
            }
            Message::VaultManager(message) => {
                self.session_lock
                    .set_manager_window(self.credentials_window());
                let task = self.session_lock.manager_update(message);
                if !self.session_lock.is_manager_open() {
                    self.refresh_editor_credentials();
                }
                let task = task.map(Message::VaultManager);
                // The source unlock dialog is drawn in the main window.
                return match self.session_lock.manager_source_unlock() {
                    Some(unlock) => {
                        let unlock = self.on_main_window(unlock.map(Message::SourceUnlock));
                        Task::batch([task, unlock])
                    }
                    None => task,
                };
            }
            // The credential manager has a window of its own; the editor stays open and gets the
            // changed credentials when it closes (`refresh_editor_credentials`).
            Message::SessionProperties(_, session_editor::Message::ManageCredentials)
            | Message::BulkProperties(_, session_editor::Message::ManageCredentials) => {
                return self.open_vault_manager();
            }
            // Closing the main window ends the app, so it asks first while sessions are active:
            // from the OS close button and from its own title bar.
            Message::SessionProperties(window, session_editor::Message::CloseRequested)
            | Message::Windows(window_modes::Message::TitleBar(
                window,
                title_bar::Message::Close,
            )) if self.windows.role(window) == Some(WindowRole::Main) => {
                return self.request_exit();
            }
            // A detached workspace window closes its tabs like Close all does, so tabs a script
            // run holds are asked about first; the window goes once its last tab is gone.
            Message::SessionProperties(window, session_editor::Message::CloseRequested)
            | Message::Windows(window_modes::Message::TitleBar(
                window,
                title_bar::Message::Close,
            )) if self.windows.role(window) == Some(WindowRole::Workspace) => {
                return self.route(Message::Windows(window_modes::Message::Workspace(
                    window,
                    workspace::Message::CloseAll,
                )));
            }
            // The import and export window's close buttons ask while an export runs.
            Message::SessionProperties(window, session_editor::Message::CloseRequested)
            | Message::Windows(window_modes::Message::TitleBar(
                window,
                title_bar::Message::Close,
            )) if self.windows.role(window) == Some(WindowRole::ImportExport) => {
                return self.route(Message::ImportExport(
                    import_export::Message::CloseRequested,
                ));
            }
            Message::ImportExport(message) => return self.route_import_export(message),
            // The credential manager's close button asks the manager first, like the editor's.
            Message::SessionProperties(window, session_editor::Message::CloseRequested)
                if self.windows.role(window) == Some(WindowRole::Credentials) =>
            {
                return self.route(Message::VaultManager(vault_manager::Message::Close));
            }
            // So does the profile editors': it asks when the open profile has unsaved changes.
            Message::SessionProperties(window, session_editor::Message::CloseRequested)
                if self.windows.role(window) == Some(WindowRole::Profiles) =>
            {
                return self.route(Message::ProfileEditors(profile_editors::Message::Close));
            }
            // And the bulk properties window's: it asks when a field was changed.
            Message::SessionProperties(window, session_editor::Message::CloseRequested)
                if self.windows.role(window) == Some(WindowRole::BulkProperties) =>
            {
                return self.route(Message::BulkProperties(
                    window,
                    session_editor::Message::CloseRequested,
                ));
            }
            // The theme editor's asks when it has unsaved edits.
            Message::SessionProperties(window, session_editor::Message::CloseRequested)
                if self.windows.role(window) == Some(WindowRole::ThemeEditor) =>
            {
                return self.route(Message::ThemeEditor(theme_editor::Message::CloseRequested));
            }
            // With keyboard focus in the connect bar, the divider chord sizes the bar.
            Message::Panels(panels::Message::ResizeDivider(heading))
                if self.connect_bar.is_focused()
                    && matches!(heading, panels::Heading::Left | panels::Heading::Right) =>
            {
                let step = if heading == panels::Heading::Right {
                    panels::RESIZE_STEP
                } else {
                    -panels::RESIZE_STEP
                };
                return self.route_connect_bar(connect_bar::Message::ResizeBy(step));
            }
            Message::Panels(message) => {
                let task = self.panels.update(message);
                let history = self.sync_tree_history_shown();
                let sessions = self.after_windows_changed();
                return Task::batch([task, history, sessions]);
            }
            // Focus that moved to one of the app's own windows, or came back, is no blur.
            Message::Blur(panels::BlurCause::WindowUnfocus)
                if self.windows.registry().focused().is_some() => {}
            Message::Blur(cause) => {
                let task = self.panels.blur(cause, None);
                let sessions = self.after_windows_changed();
                return Task::batch([task, sessions]);
            }
            Message::SessionTree(message) => return self.route_session_tree(message),
            Message::FolderPicker(message) => return self.route_folder_picker(message),
            Message::SystemThemeMode(mode) => {
                self.system_mode = mode;
                self.refresh_system_contrast();
                return Self::read_system_motion();
            }
            Message::SystemMotion(motion) => {
                self.system_motion = motion;
                self.sessions
                    .set_reduced_motion(motion.is_reduced(), &mut self.windows);
            }
            Message::ContrastTick => {
                if ContrastWatch::active(self.settings.effective().theme) {
                    return Task::perform(ContrastWatch::read(), Message::SystemContrastRead);
                }
            }
            Message::SystemContrastRead(read) => {
                // A reading that finished after the choice changed is stale.
                if ContrastWatch::active(self.settings.effective().theme) {
                    // The views resolve the theme on every draw, so the new value is all it takes.
                    self.system_contrast.adopt(read);
                }
            }
            Message::GlowTick(now) => self.glow.tick(now),
            Message::RenderHealthTick(now) => return self.observe_render_health(now),
            Message::RelaunchAfterGpuLoss(reason) => return self.relaunch_after_gpu_loss(reason),
            // A properties, credentials or profiles window's own close button asks about unsaved
            // changes first, as the OS close button does.
            Message::Windows(window_modes::Message::TitleBar(
                window,
                title_bar::Message::Close,
            )) if matches!(
                self.windows.role(window),
                Some(
                    WindowRole::SessionProperties
                        | WindowRole::Credentials
                        | WindowRole::Profiles
                        | WindowRole::BulkProperties
                        | WindowRole::ThemeEditor
                )
            ) =>
            {
                return self.route(Message::SessionProperties(
                    window,
                    session_editor::Message::CloseRequested,
                ));
            }
            Message::Windows(message) => {
                // A click into the main window's workspace takes the keyboard from its panels.
                let claimed = if message.claims_keyboard_of(self.windows.main_window()) {
                    self.panels.focus_workspace()
                } else {
                    Task::none()
                };
                // The pointer moving onto a tab strip leaves a hover-opened panel overlay.
                let left = if message.enters_tab_strip_of(self.windows.main_window()) {
                    self.panels.update(panels::Message::OverlayLeft)
                } else {
                    Task::none()
                };
                let blur = self.blur_after(&message);
                let task = self.windows.update(message, &mut self.settings);
                if self.windows.is_shutting_down() {
                    self.automation.stop_local_api();
                }
                let sessions = self.after_windows_changed();
                return Task::batch([claimed, left, blur, task.map(Message::Windows), sessions]);
            }
            Message::SessionProperties(window, message) => {
                let updated = self.session_editors.update(window, message);
                if let Some(saved) = &updated.saved
                    && let Some(tab) = saved.origin
                {
                    self.bind_tab_to_saved(tab, saved.session, &saved.name);
                }
                let task = updated
                    .task
                    .map(move |message| Message::SessionProperties(window, message));
                if updated.closed
                    && self.windows.role(window) == Some(WindowRole::SessionProperties)
                {
                    let close = self.windows.close_window(window).map(Message::Windows);
                    return Task::batch([task, close]);
                }
                return task;
            }
            Message::BulkProperties(window, message) => {
                let updated = self.bulk_editors.update(window, message);
                let task = updated
                    .task
                    .map(move |message| Message::BulkProperties(window, message));
                if updated.vanished > 0 {
                    self.sessions
                        .notify(strings::bulk_sessions_gone(updated.vanished));
                }
                if updated.closed && self.windows.role(window) == Some(WindowRole::BulkProperties) {
                    let close = self.windows.close_window(window).map(Message::Windows);
                    return Task::batch([task, close]);
                }
                return task;
            }
            Message::ProfileEditors(message) => return self.route_profile_editors(message),
            Message::ThemeEditor(message) => return self.route_theme_editor(message),
            Message::ViewerRequest(request) => return self.open_viewer(request),
            // `update` moves the connect clocks on after every message.
            Message::ConnectTick => return Task::none(),
            Message::ScriptsTick | Message::ExitTick => return Task::none(),
            Message::ExitScriptsSkip => self.automation.skip_exit(),
            Message::Viewer(window, message) => {
                let updated = self.viewers.update(window, message);
                let task = updated
                    .task
                    .map(move |message| Message::Viewer(window, message));
                if updated.closed && self.windows.role(window) == Some(WindowRole::FileViewer) {
                    let close = self.windows.close_window(window).map(Message::Windows);
                    return Task::batch([task, close]);
                }
                return task;
            }
            Message::FailureDetail(window, message) => {
                let updated = self.failure_details.update(window, message);
                let task = updated
                    .task
                    .map(move |message| Message::FailureDetail(window, message));
                if updated.closed && self.windows.role(window) == Some(WindowRole::FailureDetail) {
                    let close = self.windows.close_window(window).map(Message::Windows);
                    return Task::batch([task, close]);
                }
                return task;
            }
            Message::ScriptWindow(window, message) => {
                let updated = self.script_windows.update(window, message);
                let mut task = updated
                    .task
                    .map(move |message| Message::ScriptWindow(window, message));
                if updated.settings_saved {
                    self.automation.triggers_changed();
                    // The Scripts panel reads the saved choices again for its rows and details.
                    let refresh = Message::Automation(automation::Message::Panel(
                        automation::panel::Message::Refresh,
                    ));
                    task = Task::batch([task, Task::done(refresh)]);
                }
                if updated.closed
                    && matches!(
                        self.windows.role(window),
                        Some(
                            WindowRole::ScriptProperties
                                | WindowRole::ScriptRun
                                | WindowRole::ScriptBulk
                        )
                    )
                {
                    let close = self.windows.close_window(window).map(Message::Windows);
                    return Task::batch([task, close]);
                }
                return task;
            }
            Message::OpenSessionWarnings(tab) => return self.open_session_warnings(tab),
            Message::TriggerFailuresPillClicked => {
                self.trigger_failures.mark_read();
                return self.open_trigger_failures();
            }
            Message::SessionWarnings(window, session_warnings::Message::Close) => {
                if self.windows.role(window) == Some(WindowRole::SessionWarnings) {
                    return self.windows.close_window(window).map(Message::Windows);
                }
                return Task::none();
            }
            Message::LiveForwards(window, message) => {
                return self.update_live_forwards(window, message);
            }
            Message::LogFormatHelp(_, log_format_help::Message::Copy(format)) => {
                return iced::clipboard::write(format);
            }
            Message::ToggleKeymaps => return self.toggle_keymaps(),
            Message::Keymaps(window, keymaps::Message::Close) => {
                if self.windows.role(window) == Some(WindowRole::Keymaps) {
                    return self.windows.close_window(window).map(Message::Windows);
                }
                return Task::none();
            }
            Message::SendOptions(_, send_options::Message::Insert(text)) => {
                self.profile_editors.insert_into_button_text(&text);
                return Task::none();
            }
            Message::SendOptions(window, send_options::Message::Close) => {
                if self.windows.role(window) == Some(WindowRole::SendOptions) {
                    return self.windows.close_window(window).map(Message::Windows);
                }
                return Task::none();
            }
            Message::TriggerFailures(_, script_windows::failures::Message::OpenRun(run)) => {
                return self.open_script_run(run);
            }
            Message::TriggerFailures(
                _,
                script_windows::failures::Message::OpenProperties(script),
            ) => return self.open_script_properties(script),
            Message::TriggerFailures(window, script_windows::failures::Message::Close) => {
                if self.windows.role(window) == Some(WindowRole::TriggerFailures) {
                    return self.windows.close_window(window).map(Message::Windows);
                }
                return Task::none();
            }
            Message::LogFormatHelp(window, log_format_help::Message::Close) => {
                if self.windows.role(window) == Some(WindowRole::LogFormatHelp) {
                    return self.windows.close_window(window).map(Message::Windows);
                }
                return Task::none();
            }
            // The OS drop is lost: files dropped on the window never reach what a dialog covers.
            Message::Sftp(sftp_panel::Event::FileDropped(_)) if self.modal_open() => {
                return Task::none();
            }
            // The Scripts panel takes the drop when it is the target (`scripts_take_drop`).
            Message::Sftp(sftp_panel::Event::FileDropped(_)) if self.scripts_take_drop() => {
                return Task::none();
            }
            Message::Sftp(event) => {
                let progress = event.is_progress();
                let task = self.sftp.update(&mut self.panels, event);
                if progress {
                    return task;
                }
                return Task::batch([task, self.after_windows_changed()]);
            }
            Message::Session(session::Message::Bar(tab, BarAction::Details))
            | Message::Rdp(rdp_session::Message::Bar(tab, BarAction::Details))
            | Message::OpenSessionDetails(tab) => return self.open_session_details(tab),
            Message::SessionDetails(window, message) => {
                return self.update_session_details(window, message);
            }
            Message::Session(session::Message::Bar(tab, BarAction::Sftp)) => {
                let task = self.session_sftp.toggle(
                    tab,
                    &mut self.sessions,
                    &mut self.sftp,
                    &mut self.panels,
                );
                self.sync_sftp_launcher();
                return task;
            }
            Message::SessionSftp(message) => {
                let task = self.session_sftp.on_message(
                    message,
                    &mut self.sessions,
                    &mut self.sftp,
                    &mut self.panels,
                );
                self.sync_sftp_launcher();
                return task;
            }
            Message::Session(message) => {
                let effects = self.sessions.update(
                    message,
                    self.settings.effective(),
                    self.settings.locked(),
                    &mut self.windows,
                );
                return self.session_effects(effects);
            }
            Message::CommandPanel(message) => return self.route_command_panel(message),
            Message::ButtonBar(button_bar_panel::Message::EditBars) => {
                return self.route(Message::ProfileEditors(profile_editors::Message::Open(
                    profile_editors::ProfileType::ButtonBar,
                )));
            }
            Message::ButtonBar(button_bar_panel::Message::EditBar(bar)) => {
                return self.edit_button_bar(bar);
            }
            Message::ButtonBar(message) => {
                let Some(bars) = self
                    .panels
                    .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
                else {
                    return Task::none();
                };
                let tabs =
                    UserSendTabs::new(&self.windows, &self.sessions, self.automation.holds());
                let task = bars.update(message, &tabs).map(Message::ButtonBar);
                if bars.take_acted() {
                    return Task::batch([
                        task,
                        self.panels.action_done(&ButtonBarPanel::panel_id()),
                    ]);
                }
                return task;
            }
            Message::RemoteDisplay(message) => {
                crate::widgets::remote_display::demo::route(&mut self.panels, message);
            }
            Message::Vnc(crate::vnc::Message::Reconnect { tab }) => {
                return self.vnc_connection_action(tab, TabAction::Reconnect);
            }
            Message::Vnc(message) => {
                return self
                    .vnc
                    .update(message, &mut self.windows)
                    .map(Message::Vnc);
            }
            Message::Files(message) => {
                return self
                    .files
                    .update(message, &mut self.windows)
                    .map(Message::Windows);
            }
            // The OS drop is lost: files dropped on the window never reach what a dialog covers.
            Message::FilesHost(_, HostEvent::FileDropped(_)) if self.modal_open() => {}
            // An SFTP drawer open over the main window takes the drop (`SftpHost`), and so does a
            // visible Scripts panel.
            Message::FilesHost(window, HostEvent::FileDropped(_))
                if window == Some(self.windows.main_window())
                    && (self.sftp.takes_drop(&self.panels)
                        || ScriptDrops::takes_drop(&self.panels)) => {}
            Message::FilesHost(window, event) => {
                return self
                    .files
                    .host_event(window, event, &mut self.windows)
                    .map(Message::Windows);
            }
            Message::Rdp(message) => {
                let waiting = match &message {
                    rdp_session::Message::Bar(tab, BarAction::Reconnect) => {
                        self.defer_tab(*tab, Deferred::RdpReconnect(*tab))
                    }
                    rdp_session::Message::Tab(tab, RdpTabAction::Retry) => {
                        self.defer_tab(*tab, Deferred::RdpRetry(*tab))
                    }
                    _ => None,
                };
                return waiting.unwrap_or_else(|| self.rdp_update(message));
            }
            Message::Focus(focus) => return focus.task(),
            Message::Chrome(window, chord) => {
                let window = window.unwrap_or_else(|| self.windows.main_window());
                return self.route_chord(window, chord);
            }
            Message::ConnectBar(message) => return self.route_connect_bar(message),
            Message::ToolbarFocused(focused) => {
                self.toolbar_focused = focused;
                return self.after_windows_changed();
            }
            Message::PasteReview(message) => return self.route_paste_review(message),
            Message::CloseHeld(answer) => return self.answer_close_held(answer),
            Message::Automation(automation::Message::ProfilesChanged) => {
                self.reapply_profiles();
            }
            // A script's import changed the settings file (the settings path reads it and
            // applies it) or wrote profiles (open tabs resolve them again).
            Message::Automation(automation::Message::Event(automation::Event::ImportApplied {
                settings,
                profiles,
            })) => {
                if profiles {
                    self.reapply_profiles();
                }
                if settings {
                    return self.route(Message::Settings(settings_screen::Message::Reload));
                }
            }
            Message::Automation(automation::Message::Panel(
                automation::panel::Message::Properties(name),
            )) => return self.open_script_properties(name),
            Message::Automation(automation::Message::Panel(
                automation::panel::Message::EditSeveral,
            )) => return self.open_script_bulk(),
            Message::Automation(automation::Message::Panel(
                automation::panel::Message::OpenRun(run),
            )) => return self.open_script_run(run),
            Message::Automation(automation::Message::Panel(
                automation::panel::Message::BuiltinScriptsToggled(enabled),
            )) => {
                // The setting is the one the Settings row edits; the panel follows it.
                self.settings.save_builtin_scripts(enabled);
                return self.apply_builtin_scripts();
            }
            Message::Automation(automation::Message::Panel(
                automation::panel::Message::TriggersPausedToggled(paused),
            )) => {
                // The setting is the one the Settings row edits; the panel follows it.
                self.settings.save_pause_script_triggers(paused);
                self.apply_pause_script_triggers();
            }
            Message::Automation(message) => {
                let outcome = self.automation.update(
                    message,
                    &mut self.sessions,
                    &mut self.rdp,
                    &mut self.windows,
                    &mut self.panels,
                );
                let task = outcome.task.map(Message::Automation);
                if self.automation.take_library_changed() {
                    self.session_lock.set_script_offers(
                        self.automation.script_names(),
                        self.automation.script_identities(),
                    );
                }
                // A run pressed in the Scripts drawer was attempted: Close on action applies.
                let task = if outcome.attempted_from_panel {
                    Task::batch([task, self.panels.action_done(&ScriptsPanel::panel_id())])
                } else {
                    task
                };
                let task = match outcome.open_run {
                    Some(run) => Task::batch([task, self.open_script_run_keeping_focus(run)]),
                    None => task,
                };
                self.report_trigger_failures(outcome.triggered_failure);
                let Some(connect) = outcome.connect else {
                    return task;
                };
                // A script's `sessions.connect` opens the tab the way the session tree does.
                let opened = self.session_tree_action_from(
                    session_tree::Action::Connect(connect.session()),
                    Initiator::Automation,
                );
                self.automation.connected(
                    connect,
                    &mut self.sessions,
                    &mut self.rdp,
                    &mut self.windows,
                );
                return Task::batch([task, opened]);
            }
            Message::Updates(updates::Message::Open) => return self.open_update_window(),
            Message::Updates(message) => {
                return self
                    .updates
                    .update(message, &self.windows)
                    .map(Message::Updates);
            }
            #[cfg(feature = "screenshots")]
            Message::Screenshot(message) => return self.route_screenshot(message),
        }
        Task::none()
    }

    /// Brings the main window forward and gives the keyboard back to the workspace's terminal, as
    /// when it is clicked.
    fn focus_main_workspace(&mut self) -> Task<Message> {
        let main = self.windows.main_window();
        let shown = self
            .windows
            .focus_window(main)
            .map(Message::Windows)
            .chain(self.panels.focus_workspace());
        let sessions = self.after_windows_changed();
        Task::batch([shown, sessions])
    }

    /// Runs a chrome shortcut the way the matching toolbar or status bar button would.
    /// Dropped while a dialog covers `window` or the main window: a chord already in
    /// flight when the dialog opened must not act on what is behind it.
    fn route_chord(&mut self, window: window::Id, chord: Chord) -> Task<Message> {
        if self.modal_in(window)
            || self.modal_in(self.windows.main_window())
            || (chord.is_main_window_only() && window != self.windows.main_window())
        {
            return Task::none();
        }
        match chord {
            Chord::Settings => self.open_settings(),
            Chord::Workspace => self.focus_main_workspace(),
            Chord::ProfileEditors => {
                self.route(Message::ProfileEditors(profile_editors::Message::Show))
            }
            Chord::View => {
                let main = self.windows.main_window();
                self.view_menu_by_chord = true;
                self.view_menu.open_on_content();
                self.windows.focus_window(main).map(Message::Windows)
            }
            Chord::Reconnect => self.active_tab_action(window, TabAction::Reconnect),
            Chord::Disconnect => self.active_tab_action(window, TabAction::Disconnect),
            Chord::Sftp => chord
                .bar_action()
                .and_then(|action| self.bar_message(window, action))
                .map_or_else(Task::none, |message| self.route(message)),
            // The main window has the toolbar's bar; a workspace window opens its prompt.
            Chord::ConnectBar if window == self.windows.main_window() => {
                let focus = self.connect_bar.focus();
                Task::batch([focus, self.after_windows_changed()])
            }
            Chord::ConnectBar => {
                let focus = self
                    .windows
                    .workspace_mut(window)
                    .map_or_else(Task::none, workspace::Workspace::open_connect_prompt);
                Task::batch([focus, self.after_windows_changed()])
            }
        }
    }

    /// Hands a message to the toolbar's connect bar and carries out what it asks: the saved
    /// session or the ad hoc host connects the way the session tree's requests do.
    fn route_connect_bar(&mut self, message: connect_bar::Message) -> Task<Message> {
        self.sync_local_shells();
        let outcome = self.connect_bar.update(message);
        self.refresh_connect_matches();
        let task = match outcome {
            connect_bar::Outcome::None => Task::none(),
            connect_bar::Outcome::Resized => {
                self.panels.set_connect_width(self.connect_bar.width());
                Task::none()
            }
            // Escape gives the keyboard back to the workspace.
            connect_bar::Outcome::Closed => unfocus_all(),
            connect_bar::Outcome::OpenSession(id) => Task::batch([
                unfocus_all(),
                self.unlock_or_session_tree_action(session_tree::Action::Connect(id)),
            ]),
            connect_bar::Outcome::Connect(request) => Task::batch([
                unfocus_all(),
                self.session_tree_action(session_tree::Action::QuickConnect(request)),
            ]),
        };
        Task::batch([task, self.after_windows_changed()])
    }

    /// Tells the toolbar's connect bar and every window's prompt whether bare `localhost` opens
    /// a local shell, which is while the administrator allows local shells.
    fn sync_local_shells(&mut self) {
        let allowed = self.settings.effective().local_shells_allowed;
        self.connect_bar.set_local_shells(allowed);
        let windows: Vec<_> = self.windows.workspaces().map(|(id, _)| id).collect();
        for id in windows {
            if let Some(workspace) = self.windows.workspace_mut(id) {
                workspace.set_local_shells(allowed);
            }
        }
    }

    /// Answers what the connect bars typed since the last call (the toolbar's and every
    /// window's prompt) from the session tree's copy of the store.
    fn refresh_connect_matches(&mut self) {
        self.sync_local_shells();
        let Some(tree) = self.panels.host::<SessionTree>(&SessionTree::panel_id()) else {
            return;
        };
        let matches = |query: String| tree.connect_matches(&query, connect_bar::MAX_ROWS);
        if let Some(query) = self.connect_bar.take_query() {
            self.connect_bar.set_matches(matches(query));
        }
        let windows: Vec<_> = self.windows.workspaces().map(|(id, _)| id).collect();
        for id in windows {
            if let Some(workspace) = self.windows.workspace_mut(id)
                && let Some(query) = workspace.take_prompt_query()
            {
                workspace.set_prompt_matches(matches(query));
            }
        }
    }

    /// Gives every open tab of a saved session the color the session has now, so editing the
    /// color shows on open tabs without a reconnect. Waits for the tree to have loaded: until
    /// then no session is known.
    fn refresh_tab_accents(&mut self) {
        let Some(tree) = self.panels.host::<SessionTree>(&SessionTree::panel_id()) else {
            return;
        };
        if !tree.is_loaded() {
            return;
        }
        let changes: Vec<_> = self
            .windows
            .workspaces()
            .flat_map(|(window, workspace)| {
                workspace.tabs().filter_map(move |tab| {
                    let id = saved_session_id(tab.session()?)?;
                    let accent = tree.accent_of(id);
                    (accent != tab.accent()).then_some((window, tab.id(), accent))
                })
            })
            .collect();
        for (window, tab, accent) in changes {
            if let Some(workspace) = self.windows.workspace_mut(window) {
                workspace.set_tab_accent(tab, accent);
            }
        }
    }

    /// The message of the status bar button `action` in `window`, when the bar of the session
    /// in its active tab offers that button right now.
    fn bar_message(&self, window: window::Id, action: BarAction) -> Option<Message> {
        self.status_bar_message(self.windows.workspace(window)?.active_tab()?.id(), action)
    }

    /// The message of the status bar button `action` of session tab `tab`, when the bar of its
    /// terminal or RDP session offers that button right now. Open SFTP is also refused while
    /// the drawer is hidden.
    fn status_bar_message(&self, tab: TabId, action: BarAction) -> Option<Message> {
        let sftp_open = self.session_sftp.is_open(tab);
        // A panel opened while the drawer is hidden would run unseen; closing one still works.
        if action == BarAction::Sftp
            && !sftp_open
            && !self.panels.view_prefs().shows(ViewItem::Drawer)
        {
            return None;
        }
        if self
            .sessions
            .offered_actions(tab, sftp_open)
            .contains(&action)
        {
            Some(Message::Session(session::Message::Bar(tab, action)))
        } else if self.rdp.offered_actions(tab).contains(&action) {
            Some(Message::Rdp(rdp_session::Message::Bar(tab, action)))
        } else {
            None
        }
    }

    /// The open tab `tab`, in whichever window it is.
    fn find_tab(&self, tab: TabId) -> Option<&workspace::Tab> {
        self.windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .find(|candidate| candidate.id() == tab)
    }

    /// Whether a script run holds tab `tab`.
    fn tab_held(&self, tab: TabId) -> bool {
        self.automation
            .holds()
            .is_held(transitus_script::api::TabId(tab.get()))
    }

    /// What the menu of tab `tab` offers now. Disconnect and Reconnect follow what the tab's
    /// connection can do, as its bar does, so a tab with no session offers neither; Properties
    /// needs a saved session, which a quick connection is not; Close is always there. A tab a
    /// script run holds offers neither of them nor Send keys until the run ends.
    fn tab_menu_state(&self, tab: TabId) -> TabMenuState {
        let Some(found) = self.find_tab(tab) else {
            return TabMenuState::default();
        };
        let held = self.tab_held(tab);
        let bars = |action| {
            self.sessions.offered_actions(tab, false).contains(&action)
                || self.rdp.offered_actions(tab).contains(&action)
        };
        let vnc = found.chrome_as::<VncTab>();
        TabMenuState::default()
            .allowing(
                TabAction::Disconnect,
                !held
                    && (bars(BarAction::Disconnect)
                        || vnc.is_some_and(VncTab::can_disconnect)
                        || self.files.can_disconnect(&self.windows, tab)),
            )
            .allowing(
                TabAction::Reconnect,
                !held
                    && (bars(BarAction::Reconnect)
                        || vnc.is_some_and(VncTab::can_reconnect)
                        || self.files.can_reconnect(&self.windows, tab)),
            )
            .allowing(
                TabAction::Properties,
                found.session().and_then(saved_session_id).is_some()
                    && !matches!(found.content(), workspace::Content::Placeholder { .. }),
            )
            .allowing(TabAction::ConvertToSaved, self.adhoc_session(tab).is_some())
            .allowing(
                TabAction::MoveToNewWindow,
                self.windows.can_move_to_new_window(tab),
            )
            // One switch for every window of the submenu, so any window id stands for them.
            .allowing(
                TabAction::MoveToWindow(self.windows.main_window()),
                !self.windows.move_targets(tab).is_empty(),
            )
            .allowing(
                TabAction::Send(KeyCombo::CtrlAltDel),
                !held && (self.rdp.can_send_keys(tab) || vnc.is_some_and(VncTab::can_send_keys)),
            )
    }

    /// The session that would save the ad-hoc session of tab `tab`, to prefill the editor;
    /// `None` for a saved tab, a local shell and a tab without a session.
    fn adhoc_session(&self, tab: TabId) -> Option<Session> {
        if let Some(spec) = self.sessions.spec(tab).or_else(|| self.files.spec(tab)) {
            return match &spec.key {
                SessionKey::Quick(request) => request.to_saved_session(),
                SessionKey::Saved(_) => None,
            };
        }
        if let Some(key) = self.rdp.key(tab) {
            return key.to_saved_session();
        }
        self.find_tab(tab)?
            .chrome_as::<VncTab>()?
            .key()
            .to_saved_session()
    }

    /// Makes the ad-hoc tab `tab` the tab of the session `id`, saved as `name`, without
    /// reconnecting. Nothing happens when the tab is gone or is no longer ad-hoc.
    fn bind_tab_to_saved(&mut self, tab: TabId, id: SessionId, name: &str) {
        if self.adhoc_session(tab).is_none() {
            return;
        }
        let sessions = &self.sessions;
        let chains = |username: &str, tab| sessions.chain_connector(username, tab);
        let env = Self::vnc_env(sessions, &self.session_lock, &self.settings, &chains);
        let rebound = self.vnc.rebind(tab, id, &env, &mut self.windows);
        let rebound = rebound
            || self.sessions.rebind(tab, id, name)
            || self.files.rebind(tab, id, name)
            || self.rdp.rebind(tab, id);
        if rebound {
            self.windows
                .rebind_tab_session(tab, SessionKey::Saved(id).to_string(), name);
        }
    }

    /// Runs `action` on the active tab of `window`, as its chord does.
    fn active_tab_action(&mut self, window: window::Id, action: TabAction) -> Task<Message> {
        let active = self
            .windows
            .workspace(window)
            .and_then(workspace::Workspace::active_tab)
            .map(workspace::Tab::id);
        active.map_or_else(Task::none, |tab| self.tab_action(tab, action))
    }

    /// Carries out a tab menu action (or the chord of one) on tab `tab`, when the tab's menu
    /// offers it now: a click that was already in flight when the tab changed does nothing.
    fn tab_action(&mut self, tab: TabId, action: TabAction) -> Task<Message> {
        if !self.tab_menu_state(tab).enabled(action) {
            return Task::none();
        }
        match action {
            // The way the tab's own close button closes it, so every session behind it ends.
            TabAction::Close => self
                .windows
                .find_tab(tab)
                .map_or_else(Task::none, |window| {
                    self.route(Message::Windows(window_modes::Message::Workspace(
                        window,
                        workspace::Message::CloseTab(tab),
                    )))
                }),
            // The workspace closes these itself and the host never allows them.
            TabAction::CloseRight | TabAction::CloseLeft | TabAction::CloseOthers => Task::none(),
            TabAction::Send(combo) => {
                if !self.rdp.send_combo(tab, combo)
                    && let Some((_, vnc)) = self.windows.display_tab_mut::<VncTab>(tab)
                {
                    vnc.send_combo(combo);
                }
                Task::none()
            }
            TabAction::MoveToNewWindow => self
                .windows
                .move_tab_to_new_window(tab)
                .map(Message::Windows),
            TabAction::MoveToWindow(window) => self
                .windows
                .move_tab(tab, MoveTarget::Window(window))
                .map(Message::Windows),
            TabAction::MoveAllToWindow(window) => {
                let tabs = self
                    .windows
                    .find_tab(tab)
                    .and_then(|source| self.windows.workspace(source))
                    .map(|workspace| workspace.tile_order(tab))
                    .unwrap_or_default();
                Task::batch(tabs.into_iter().map(|id| {
                    self.windows
                        .move_tab(id, MoveTarget::Window(window))
                        .map(Message::Windows)
                }))
            }
            TabAction::Properties => {
                let saved = self
                    .find_tab(tab)
                    .and_then(workspace::Tab::session)
                    .and_then(saved_session_id);
                saved.map_or_else(Task::none, |id| {
                    self.session_tree_action_from(session_tree::Action::Edit(id), Initiator::User)
                })
            }
            TabAction::ConvertToSaved => match self.adhoc_session(tab) {
                Some(session) => self.open_properties_window(
                    session_editor::Target::NewFrom(Box::new(session)),
                    Some(tab),
                ),
                None => Task::none(),
            },
            TabAction::Disconnect | TabAction::Reconnect => {
                if action == TabAction::Disconnect && self.tab_held(tab) {
                    return Task::none();
                }
                let button = if action == TabAction::Reconnect {
                    BarAction::Reconnect
                } else {
                    BarAction::Disconnect
                };
                match self.status_bar_message(tab, button) {
                    Some(message) => self.route(message),
                    None if self.files.contains(tab) => self.files_connection_action(tab, action),
                    None => self.vnc_connection_action(tab, action),
                }
            }
        }
    }

    /// Ends or restarts the connection of VNC tab `tab`, which has no status bar button.
    fn vnc_connection_action(&mut self, tab: TabId, action: TabAction) -> Task<Message> {
        if self.tab_held(tab) {
            return Task::none();
        }
        if action == TabAction::Disconnect {
            if let Some((_, vnc)) = self.windows.display_tab_mut::<VncTab>(tab) {
                vnc.disconnect();
            }
            return Task::none();
        }
        self.defer_tab(tab, Deferred::VncReconnect(tab))
            .unwrap_or_else(|| self.vnc_reconnect(tab))
    }

    /// Restarts the connection of VNC tab `tab`.
    fn vnc_reconnect(&mut self, tab: TabId) -> Task<Message> {
        let sessions = &self.sessions;
        let chains = |username: &str, tab| sessions.chain_connector(username, tab);
        let env = Self::vnc_env(sessions, &self.session_lock, &self.settings, &chains);
        if let Some(notice) = self.vnc.reconnect(tab, &env, &mut self.windows) {
            self.sessions.notify(notice);
        }
        Task::none()
    }

    /// Hands a message to the RDP sessions and runs what they ask for.
    fn rdp_update(&mut self, message: rdp_session::Message) -> Task<Message> {
        // Only the dialogs open tabs; session events (up to a frame rate of them) leave the
        // windows alone.
        let opens_tabs = matches!(message, rdp_session::Message::Prompt(_));
        let effects = self.rdp.update(message, &mut self.windows);
        self.rdp_effects(effects, opens_tabs)
    }

    /// Asks to unlock the vault before `deferred`, a connect of tab `tab`, when the tab's saved
    /// session needs a stored credential from it; `None` connects now.
    fn defer_tab(&mut self, tab: TabId, deferred: Deferred) -> Option<Task<Message>> {
        let id = self.find_tab(tab)?.session().and_then(saved_session_id)?;
        self.defer_ids(vec![id], deferred)
    }

    /// Asks to unlock the vault before the RDP and VNC tabs just restored into `window`
    /// connect, when one of them needs a stored credential from it; `None` restores now.
    fn defer_restore(&mut self, window: window::Id) -> Option<Task<Message>> {
        let ids = self.restored_sessions(window);
        self.defer_ids(ids, Deferred::Restore(window))
    }

    /// The saved sessions of the tabs in `window`.
    fn restored_sessions(&self, window: window::Id) -> Vec<SessionId> {
        self.windows
            .workspace(window)
            .map(|workspace| {
                workspace
                    .tabs()
                    .filter_map(|tab| saved_session_id(tab.session()?))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Holds `deferred`, a connect of saved sessions `ids`, for the vault unlock dialog, else
    /// for the unlock dialog of the credential source it needs; `None` connects now.
    fn defer_ids(&mut self, ids: Vec<SessionId>, deferred: Deferred) -> Option<Task<Message>> {
        if let Some(task) =
            self.session_lock
                .defer(self.sessions.data_dir(), ids.iter().copied(), deferred)
        {
            return Some(task.map(Message::VaultUnlock));
        }
        self.defer_for_sources(ids, deferred)
    }

    /// Holds `deferred` for the unlock dialog of a locked credential source one of `ids` needs.
    fn defer_for_sources(
        &mut self,
        ids: Vec<SessionId>,
        deferred: Deferred,
    ) -> Option<Task<Message>> {
        self.session_lock
            .defer_sources(self.sessions.data_dir(), ids, deferred)
            .map(|task| task.map(Message::SourceUnlock))
    }

    /// The saved sessions `deferred` connects.
    fn deferred_sessions(&self, deferred: Deferred) -> Vec<SessionId> {
        match deferred {
            Deferred::Connect(id) => vec![id],
            Deferred::RdpReconnect(tab) | Deferred::RdpRetry(tab) | Deferred::VncReconnect(tab) => {
                self.find_tab(tab)
                    .and_then(|tab| tab.session().and_then(saved_session_id))
                    .into_iter()
                    .collect()
            }
            Deferred::Restore(window) => self.restored_sessions(window),
        }
    }

    /// Goes on with what waited for the unlock dialog, with the vault or without it.
    fn resume(&mut self, deferred: Deferred) -> Task<Message> {
        match deferred {
            Deferred::Connect(id) => self.session_tree_action(session_tree::Action::Connect(id)),
            Deferred::RdpReconnect(tab) => {
                self.rdp_update(rdp_session::Message::Bar(tab, BarAction::Reconnect))
            }
            Deferred::RdpRetry(tab) => {
                self.rdp_update(rdp_session::Message::Tab(tab, RdpTabAction::Retry))
            }
            Deferred::VncReconnect(tab) => self.vnc_reconnect(tab),
            Deferred::Restore(window) => {
                let vnc = self.vnc_restore(window);
                let rdp = self.restore_rdp(window);
                Task::batch([vnc, rdp, self.after_windows_changed()])
            }
        }
    }

    /// Reconnects the RDP tabs of a layout just restored into `window`.
    fn restore_rdp(&mut self, window: window::Id) -> Task<Message> {
        let effects = self.rdp.on_workspace_event(
            window,
            workspace::Event::LayoutRestored,
            self.settings.effective(),
            self.settings.locked(),
            &mut self.windows,
        );
        self.rdp_effects(effects, false)
    }

    /// Starts or stops the local API server for the settings and the policy; a server
    /// that cannot start shows a notice.
    fn sync_local_api(&mut self) {
        let notice = self
            .automation
            .sync_local_api(self.settings.effective(), self.settings.locked());
        if let Some(notice) = notice {
            self.sessions.notify(notice);
        }
    }

    /// A remote display tab opened from the session list: like a new terminal tab, the keyboard
    /// and the list's overlay leave for it.
    fn rdp_opened(&mut self, effects: rdp_session::Effects) -> Task<Message> {
        let focus = if self.windows.mode() == WindowMode::Central {
            self.panels.focus_workspace()
        } else {
            Task::none()
        };
        Task::batch([focus, self.rdp_effects(effects, true)])
    }

    /// Runs what an RDP call asks for, then, when it may have opened a tab, hands on what it
    /// did to the windows.
    fn rdp_effects(&mut self, effects: rdp_session::Effects, opened: bool) -> Task<Message> {
        let task = Task::batch([
            effects.task.map(Message::Rdp),
            effects.windows.map(Message::Windows),
        ]);
        if opened {
            Task::batch([task, self.after_windows_changed()])
        } else {
            task
        }
    }

    /// Carries out what the settings window recorded: panel changes, opening the theme editor
    /// and deleting a theme. The task opens or focuses the editor window.
    fn apply_settings_requests(&mut self) -> Task<Message> {
        let mut tasks = Vec::new();
        for request in self.settings.take_requests() {
            match request {
                SettingsRequest::PanelOpenOn(slot, open_on) => {
                    self.panels.set_open_on(slot, open_on);
                }
                SettingsRequest::FolderMode(mode) => {
                    self.panels.set_folder_mode(mode);
                    if let Some(tree) = self
                        .panels
                        .host_mut::<SessionTree>(&SessionTree::panel_id())
                    {
                        tree.set_folder_mode(mode);
                    }
                }
                SettingsRequest::SendDefaults(defaults) => {
                    if let Some(panel) = self
                        .panels
                        .host_mut::<CommandPanel>(&CommandPanel::panel_id())
                    {
                        panel.set_defaults(defaults);
                    }
                }
                SettingsRequest::OpenThemeEditor(id) => {
                    tasks.push(self.open_theme_editor(id.as_deref()));
                }
                SettingsRequest::DeleteTheme(id) => self.delete_theme(&id),
                SettingsRequest::DeleteThemeFile(path) => self.delete_theme_file(&path),
                SettingsRequest::OpenImportExport(direction) => {
                    tasks.push(self.open_import_export(direction));
                }
                SettingsRequest::OpenUpdateWindow => tasks.push(self.open_update_window()),
                SettingsRequest::PickScriptLibrary(from) => {
                    tasks.push(self.pick_script_library(from));
                }
                SettingsRequest::OpenProtocolProfiles => {
                    tasks.push(self.route(Message::ProfileEditors(
                        profile_editors::Message::Open(profile_editors::ProfileType::Protocols),
                    )));
                }
                SettingsRequest::OpenLogFormatHelp => tasks.push(self.open_log_format_help()),
                SettingsRequest::Typography => self.reapply_profiles(),
                SettingsRequest::LogLevel(level) => {
                    if let Some(Err(err)) = self
                        .log
                        .as_ref()
                        .map(|log| log.set_level(level.to_tracing_level()))
                    {
                        tracing::warn!(error = %err, "the log level could not be changed");
                    }
                }
            }
        }
        Task::batch(tasks)
    }

    /// Shows the folder dialog in front of the settings window; the chosen folder comes back as
    /// the settings screen's `ScriptLibraryPicked`. The dialog belongs to that window, so the
    /// other windows' modals (`modal_open`) are not involved.
    fn pick_script_library(&self, from: Option<PathBuf>) -> Task<Message> {
        let mut request = FileRequest::new(PickKind::Folder, strings::SCRIPT_LIBRARY_PICK_TITLE);
        if let Some(folder) = from.filter(|folder| folder.is_dir()) {
            request = request.directory(folder);
        }
        self.file_picker
            .pick(self.settings_window(), request)
            .map(|picked| Message::Settings(settings_screen::Message::ScriptLibraryPicked(picked)))
    }

    /// Shows the settings window what the panels use now (the send panel's own line ending
    /// choice also changes its default).
    fn sync_settings_panels(&mut self) {
        let send = self
            .panels
            .host::<CommandPanel>(&CommandPanel::panel_id())
            .map(CommandPanel::defaults)
            .unwrap_or_default();
        self.settings.sync_panels(send);
        self.settings.sync_panel_opening(
            self.panels.open_on(Slot::Left),
            self.panels.open_on(Slot::Bottom),
            self.panels.folder_mode(),
        );
    }

    /// Hands a message to the send panel, then delivers the send it asks for (if any) to its
    /// target sessions. The snapshot of open tabs is refreshed first so the send resolves
    /// against what is open now. The task focuses the confirmation popup when the message
    /// opened it, and the text box after a key chip.
    fn route_command_panel(&mut self, message: command_panel::Message) -> Task<Message> {
        self.refresh_command_panel();
        let groups_change = matches!(
            message,
            command_panel::Message::SaveGroup | command_panel::Message::DeleteGroup
        );
        // A key chip takes focus when pressed; typing carries on in the text box.
        let refocus = matches!(message, command_panel::Message::InsertKey(_));
        let Some(panel) = self
            .panels
            .host_mut::<CommandPanel>(&CommandPanel::panel_id())
        else {
            return Task::none();
        };
        let was_asking = panel.is_asking();
        let mut attempted = false;
        if let Some(dispatch) = panel.update(message) {
            panel.delivered(dispatch.deliver(&UserSendTabs::new(
                &self.windows,
                &self.sessions,
                self.automation.holds(),
            )));
            attempted = true;
        }
        let focus = if panel.is_asking() && !was_asking {
            CommandPanel::question_focus().map(Message::CommandPanel)
        } else if refocus {
            CommandPanel::input_focus().map(Message::CommandPanel)
        } else {
            Task::none()
        };
        self.mark_broadcast_members();
        if groups_change
            && let Some(bars) = self
                .panels
                .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
        {
            bars.refresh_groups();
        }
        // Every delivery counts as an attempt, whether or not a session was reached.
        if attempted {
            return Task::batch([focus, self.panels.action_done(&CommandPanel::panel_id())]);
        }
        focus
    }

    /// Gives the send panel the session tabs that are open.
    fn refresh_command_panel(&mut self) {
        let open = command_panel::OpenTabs::collect(&self.windows, &self.sessions)
            .marking_held(self.automation.holds());
        if let Some(panel) = self
            .panels
            .host_mut::<CommandPanel>(&CommandPanel::panel_id())
        {
            panel.set_open(open);
        }
        self.mark_broadcast_members();
    }

    /// Has every window's tab bar mark the tabs the send panel would reach now.
    fn mark_broadcast_members(&mut self) {
        let members = self
            .panels
            .host::<CommandPanel>(&CommandPanel::panel_id())
            .map(CommandPanel::member_tabs)
            .unwrap_or_default();
        let windows: Vec<_> = self.windows.workspaces().map(|(id, _)| id).collect();
        for id in windows {
            if let Some(workspace) = self.windows.workspace_mut(id) {
                workspace.set_broadcast_members(&members);
            }
        }
    }

    /// Closes the session tabs that were connected and are disconnected now, while the setting
    /// `close_tab_on_disconnect` is on. The tab states are those [`Self::refresh_tab_status`] set.
    fn close_disconnected_tabs(&mut self) -> Task<Message> {
        let tabs: Vec<_> = self
            .windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .map(|tab| (tab.id(), tab.connection(), self.tab_held(tab.id())))
            .collect();
        let enabled = self.settings.effective().close_tab_on_disconnect;
        let closing = self.auto_close.observe(tabs, enabled);
        Task::batch(
            closing
                .into_iter()
                .map(|tab| self.tab_action(tab, TabAction::Close)),
        )
    }

    /// Gives every window's tabs the state of their terminal or RDP session and whether a
    /// prompt waits on them, for their status marks (VNC tabs track their own), and the open
    /// tab menu what its items allow. Any message may change a connection or open or answer a
    /// prompt, or start or end a script's hold of a tab: returns whether a tab was taken or let
    /// go, so the windows' events (a display's release) are handed on.
    fn refresh_tab_status(&mut self) -> bool {
        // VNC questions of closed or replaced connections go; their tabs pause their clocks.
        self.vnc.sync_prompts(&mut self.windows);
        let mut waiting = self.sessions.tabs_waiting();
        waiting.extend(self.rdp.tabs_waiting());
        // A prompt for the tab, or a vault dialog any connect may wait on, pauses its clock.
        let now = std::time::Instant::now();
        let vault_dialog = self.session_lock.is_dialog_open();
        let paused = |tab| vault_dialog || waiting.contains(&tab);
        self.sessions.sync_connect_clocks(now, paused);
        self.rdp.sync_connect_clocks(now, paused);
        waiting.extend(
            self.files
                .connecting(&self.windows)
                .filter(|(_, spec)| self.sessions.waits_on(spec))
                .map(|(tab, _)| tab),
        );
        #[cfg_attr(not(feature = "screenshots"), allow(unused_mut))]
        let mut files: HashMap<TabId, workspace::ConnState> = self
            .windows
            .files_tabs()
            .map(|(tab, files)| (tab, files.conn_state()))
            .collect();
        #[cfg(feature = "screenshots")]
        files.extend(self.screenshot_tab_states());
        let signal = |tab| workspace::TabSignal {
            connection: self
                .sessions
                .state(tab)
                .or_else(|| self.rdp.state(tab))
                .map(workspace::ConnState::from)
                .or_else(|| files.get(&tab).copied())
                .unwrap_or_default(),
            prompting: waiting.contains(&tab),
        };
        let overlay = |tab| self.sessions.tab_overlay(tab);
        let windows: Vec<_> = self.windows.workspaces().map(|(id, _)| id).collect();
        for id in windows {
            if let Some(workspace) = self.windows.workspace_mut(id) {
                workspace.set_tab_signals(signal);
                workspace.set_tab_overlays(overlay);
            }
        }
        // A tab a script's run holds takes no user input, wherever it is shown.
        let holds = self.automation.hold_views(
            self.system_motion.is_reduced(),
            self.panels.host::<ScriptsPanel>(&ScriptsPanel::panel_id()),
        );
        let held_changed = self
            .windows
            .set_tab_holds(|tab| holds.get(&transitus_script::api::TabId(tab.get())).cloned());
        // The run the question was about ended: there is nothing left to ask.
        if self.pending_close.as_ref().is_some_and(|pending| {
            !pending.any_held(|tab| holds.contains_key(&transitus_script::api::TabId(tab.get())))
        }) {
            self.pending_close = None;
        }
        let held_sessions = self
            .sessions
            .tabs()
            .filter(|tab| holds.contains_key(&transitus_script::api::TabId(tab.get())))
            .collect();
        self.sessions.set_held(held_sessions);
        let menus: Vec<_> = self
            .windows
            .workspaces()
            .filter_map(|(id, workspace)| {
                let tab = workspace.open_tab_menu()?;
                Some((id, self.tab_menu_state(tab), self.windows.move_targets(tab)))
            })
            .collect();
        for (id, state, targets) in menus {
            if let Some(workspace) = self.windows.workspace_mut(id) {
                workspace.set_open_tab_menu(state);
                workspace.set_open_tab_menu_move_targets(targets);
            }
        }
        held_changed
    }

    /// Opens the SFTP panel of a connected session. `session::sftp` does the same through
    /// [`SftpHost`] when the user asks for it on a connected SSH tab; see the `sftp_panel`
    /// module docs for the steps. Fails if that session already has a panel.
    #[allow(
        dead_code,
        reason = "session::sftp drives SftpHost directly; kept for the panel tests"
    )]
    pub fn open_sftp_for_session(
        &mut self,
        spec: sftp_panel::OpenSpec,
    ) -> Result<Task<Message>, panels::RegisterError> {
        self.sftp.open_for_session(&mut self.panels, spec)
    }

    /// Closes a session's SFTP panel: cancels its unfinished transfers and unregisters it.
    /// `None` when it has no panel.
    #[allow(
        dead_code,
        reason = "session::sftp drives SftpHost directly; kept for the panel tests"
    )]
    pub fn close_sftp_for_session(&mut self, key: &sftp_panel::SftpKey) -> Option<Task<Message>> {
        self.sftp.close_for_session(&mut self.panels, key)
    }

    /// With `TRANSITUS_DEV_QUICK_CONNECT=<ssh|telnet>:<host>:<port>` (debug builds), quick
    /// connects at startup, so the session path can be smoke-tested without clicking.
    #[cfg(debug_assertions)]
    fn dev_quick_connect(&mut self) -> Task<Message> {
        use crate::session::spec::SessionKey;

        let Ok(target) = std::env::var("TRANSITUS_DEV_QUICK_CONNECT") else {
            return Task::none();
        };
        match format!("quick:{target}").parse::<SessionKey>() {
            Ok(SessionKey::Quick(request)) => {
                tracing::info!(?request, "development quick connect");
                self.session_tree_action(session_tree::Action::QuickConnect(request))
            }
            _ => {
                tracing::warn!("TRANSITUS_DEV_QUICK_CONNECT is not <protocol>:<host>:<port>");
                Task::none()
            }
        }
    }

    /// Keeps the main window's terminals off the keyboard while a panel has focus, and hands
    /// what the windows' workspaces report to the sessions (resize the remote side, tear down
    /// on `TabClosed` from any window, reconnect a restored layout).
    fn after_windows_changed(&mut self) -> Task<Message> {
        #[cfg(test)]
        {
            self.window_passes += 1;
        }
        // A viewer whose window closed gives up its file's data.
        let windows = &self.windows;
        self.viewers
            .retain_open(|window| windows.role(window) == Some(WindowRole::FileViewer));
        self.failure_details
            .retain_open(|window| windows.role(window) == Some(WindowRole::FailureDetail));
        self.script_windows.retain_open(|window| {
            matches!(
                windows.role(window),
                Some(WindowRole::ScriptProperties | WindowRole::ScriptRun | WindowRole::ScriptBulk)
            )
        });
        self.session_warning_windows
            .retain_open(|window| windows.role(window) == Some(WindowRole::SessionWarnings));
        self.session_detail_windows
            .retain_open(|window| windows.role(window) == Some(WindowRole::SessionDetails));
        self.live_forward_windows
            .retain_open(|window| windows.role(window) == Some(WindowRole::LiveForwards));
        // The toolbar holds the keyboard like a focused panel does.
        self.windows
            .set_panel_focus(self.panels.holds_keyboard() || self.toolbar_has_focus());
        self.refresh_command_panel();
        self.refresh_connect_matches();
        self.refresh_tab_accents();
        let mut tasks = Vec::new();
        for (window, event) in self.windows.take_events() {
            // A tile's connect prompt: the new tab opens in that window's focused tile, which
            // is the prompt's. Every connect hands its file tabs on in a pass of its own, so
            // the target holds for them too. A connect that waits for a vault unlock opens
            // later, wherever the mode puts it.
            let action = match &event {
                workspace::Event::OpenSession(id) => Some(session_tree::Action::Connect(*id)),
                workspace::Event::ConnectRequested(request) => {
                    Some(session_tree::Action::QuickConnect(request.clone()))
                }
                _ => None,
            };
            if let Some(action) = action {
                self.windows.set_open_target(Some(window));
                tasks.push(self.unlock_or_session_tree_action(action));
                self.windows.set_open_target(None);
                continue;
            }
            // A tab's menu: the protocol modules do not see it.
            if let workspace::Event::TabAction { tab, action } = &event {
                tasks.push(self.tab_action(*tab, *action));
                continue;
            }
            // A file-manager tab shows a file on this computer in a viewer window.
            if let workspace::Event::ViewFile(request) = event {
                tasks.push(self.open_viewer(request));
                continue;
            }
            // A file-manager tab's resize ended: the saved layout keeps the sizes.
            if let workspace::Event::FilesResized(prefs) = event {
                self.panels.set_files_split(prefs);
                continue;
            }
            // `Details` on a failed tab opens the whole report in a window of its own.
            if let workspace::Event::FailureDetail { tab, report } = event {
                tasks.push(self.open_failure_detail(tab, report));
                continue;
            }
            // `Open settings` on a failed tab shows the setting that refused the connection.
            if let workspace::Event::OpenSettings(row) = event {
                tasks.push(self.open_settings_at(row));
                continue;
            }
            // Cancel script on a held tab's card asks its run to stop.
            if let workspace::Event::CancelHold { tab } = event {
                self.automation.cancel_hold(
                    tab,
                    self.panels
                        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id()),
                );
                continue;
            }
            // Closing tabs a script run holds waits for the answer; a newer question replaces an
            // older one.
            if let workspace::Event::CloseHeldRequested { request, held } = event {
                self.pending_close = Some(PendingClose::new(window, request, held));
                tasks.push(popup::focus(close_held::SCOPE));
                continue;
            }
            // Enter in a disconnected terminal reconnects it like the menu's Reconnect.
            if let workspace::Event::ReconnectRequested { tab } = &event {
                tasks.push(self.tab_action(*tab, TabAction::Reconnect));
                continue;
            }
            if let workspace::Event::TabClosed { tab, .. } = &event {
                tasks.push(
                    self.session_sftp
                        .close(*tab, &mut self.sftp, &mut self.panels),
                );
                self.files.tab_closed(*tab);
                self.automation.tab_closed(
                    *tab,
                    self.panels
                        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id()),
                );
            }
            // VNC tabs raise the same remote display events as RDP ones.
            tasks.push(
                self.vnc
                    .on_workspace_event(&event, &mut self.windows)
                    .map(Message::Vnc),
            );
            // A restored RDP or VNC tab that needs the locked vault waits for the unlock dialog
            // (`resume`); the terminals below restore now.
            let mut restore_waits = false;
            if matches!(event, workspace::Event::LayoutRestored) {
                if let Some(unlock) = self.defer_restore(window) {
                    restore_waits = true;
                    tasks.push(unlock);
                } else {
                    tasks.push(self.vnc_restore(window));
                }
            }
            // Remote display requests, closed and restored RDP tabs.
            if !restore_waits {
                let rdp = self.rdp.on_workspace_event(
                    window,
                    event.clone(),
                    self.settings.effective(),
                    self.settings.locked(),
                    &mut self.windows,
                );
                tasks.push(Task::batch([
                    rdp.task.map(Message::Rdp),
                    rdp.windows.map(Message::Windows),
                ]));
            }
            let effects = self.sessions.on_workspace_event(
                window,
                event,
                self.settings.effective(),
                self.settings.locked(),
                &mut self.windows,
            );
            tasks.push(Self::effects_task(effects));
        }
        // Closed monitor windows end their RDP session and their VNC split.
        let closed = self.windows.take_closed_monitor_groups();
        self.rdp.monitor_groups_closed(&closed);
        self.vnc.monitor_groups_closed(&closed, &mut self.windows);
        // Panels of connections that ended (disconnect, lost connection) or were replaced.
        tasks.push(
            self.session_sftp
                .reconcile(&self.sessions, &mut self.sftp, &mut self.panels),
        );
        tasks.push(self.open_file_sessions());
        self.sync_button_bar();
        self.sync_sftp_launcher();
        Task::batch(tasks)
    }

    /// Opens the file-manager tabs of the SFTP and SCP sessions the session registry resolved
    /// (a connect, a username prompt answered, a restored layout).
    fn open_file_sessions(&mut self) -> Task<Message> {
        let opens = self.sessions.take_file_opens();
        if opens.is_empty() {
            return Task::none();
        }
        let mut tasks = Vec::new();
        for open in opens {
            let opened = self
                .files
                .open_file_session(open, &mut self.sessions, &mut self.windows);
            tasks.push(opened.task.map(Message::Files));
            tasks.push(opened.windows.map(Message::Windows));
        }
        // Like a new terminal tab: the keyboard leaves the session tree for the new tab.
        if self.windows.mode() == WindowMode::Central && !self.sessions.has_prompt() {
            tasks.push(self.panels.focus_workspace());
        }
        Task::batch(tasks)
    }

    /// Ends or restarts the connection of file-manager tab `tab`.
    fn files_connection_action(&mut self, tab: TabId, action: TabAction) -> Task<Message> {
        if action == TabAction::Disconnect {
            self.files.disconnect(tab, &mut self.windows);
            return Task::none();
        }
        self.files
            .reconnect(
                tab,
                &mut self.sessions,
                self.settings.effective(),
                self.settings.locked(),
                &mut self.windows,
            )
            .map(Message::Files)
    }

    /// Tells the button bar panel which tab its buttons act on (the active tab of the focused
    /// window, see [`ActiveSession::follow`]), which session tabs are open and what its script
    /// buttons need of their tab.
    fn sync_button_bar(&mut self) {
        let active = ActiveSession::follow(&self.windows, &self.sessions);
        let hooks = self
            .panels
            .host::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
            .map(ButtonBarPanel::hook_names)
            .unwrap_or_default();
        let needs = self.automation.script_tab_needs(&hooks);
        let no_text = NoTextTab::collect(&self.windows, &self.sessions);
        let title = active.as_ref().and_then(|active| {
            let window = self.windows.find_tab(active.tab)?;
            let workspace = self.windows.workspace(window)?;
            let tab = workspace.tabs().find(|tab| tab.id() == active.tab)?;
            Some(tab.label_parts().main.to_owned())
        });
        let open = command_panel::OpenTabs::collect(&self.windows, &self.sessions)
            .marking_held(self.automation.holds());
        if let Some(bars) = self
            .panels
            .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
        {
            bars.set_active(active);
            bars.set_target_title(title);
            bars.set_open(open);
            bars.set_no_text(no_text);
            bars.set_tab_needs(needs);
        }
    }

    /// Tells the SFTP launcher tab which tab it acts on: the active tab of the most recently
    /// focused window, whatever it holds.
    fn sync_sftp_launcher(&mut self) {
        let target = self
            .windows
            .registry()
            .recent_first()
            .first()
            .and_then(|window| {
                let tab = self.windows.workspace(*window)?.active_tab()?;
                let id = tab.id();
                let panel = self.session_sftp.panel_id(id).and_then(|panel| {
                    let host = self.panels.host::<SftpPanel>(&panel)?;
                    Some(PanelHost::title(host).to_owned())
                });
                Some(sftp_launcher::Target {
                    tab: id,
                    title: tab.label_parts().main.to_owned(),
                    button: self.sessions.sftp_button(id, self.session_sftp.is_open(id)),
                    panel,
                })
            });
        if let Some(launcher) = self
            .panels
            .host_mut::<SftpLauncher>(&SftpLauncher::panel_id())
        {
            launcher.set_target(target);
        }
    }

    /// Runs what a session call asks for, then hands on what it did to the windows.
    fn session_effects(&mut self, effects: session::Effects) -> Task<Message> {
        let task = Self::effects_task(effects);
        let windows = self.after_windows_changed();
        Task::batch([task, windows])
    }

    /// A session tab just opened in the main window (Central mode, no prompt waiting): give
    /// the keyboard to its terminal instead of the session tree it was opened from.
    fn focus_new_session(&mut self, tabs_before: usize) -> Task<Message> {
        let opened = self.sessions.tabs().count() > tabs_before;
        if opened && self.windows.mode() == WindowMode::Central && !self.sessions.has_prompt() {
            self.panels.focus_workspace()
        } else {
            Task::none()
        }
    }

    fn effects_task(effects: session::Effects) -> Task<Message> {
        Task::batch([
            effects.task.map(Message::Session),
            effects.windows.map(Message::Windows),
        ])
    }

    /// Draws window `window`: the main window with its toolbar, panels and status bar, a
    /// workspace window with only its tabs. With the custom title bar (`title_bar`) the toolbar
    /// is the main window's bar and the other windows get a slim one; every dialog of the window
    /// is inside the frame, so its buttons and resize zones stay usable.
    pub fn view(&self, window: window::Id) -> Element<'_, Message> {
        let view = self.framed_view(window);
        let view = match self.windows.role(window) {
            // While a dialog is open elsewhere, or a file-manager tab or connect prompt moves
            // focus in another workspace window, Tab must not leave it for this window, so its
            // focusable widgets (title bar included) are hidden from focus traversal.
            Some(WindowRole::Main | WindowRole::Workspace) => focus::inert_when(
                view,
                (self.modal_open() && !self.modal_in(window))
                    || self
                        .tabbing_window()
                        .is_some_and(|tabbing| tabbing != window),
            ),
            _ => view,
        };
        // An invisible 1x1 shader in the top-left corner of every window: whichever window draws
        // first registers the graphics device with the probe.
        stack![view, GpuProbe::element()].into()
    }

    fn framed_view(&self, window: window::Id) -> Element<'_, Message> {
        let role = self.windows.role(window);
        let content = self.window_content(window);
        // Alt chords stay out of every input; a remote monitor sends all its keys to the host.
        fn guard(role: Option<WindowRole>, view: Element<'_, Message>) -> Element<'_, Message> {
            if role == Some(WindowRole::RemoteMonitor) {
                view
            } else {
                chord_guard(view)
            }
        }
        let Some(bar) = self.windows.title_bar(window) else {
            return guard(role, content);
        };
        let height = role.map_or(title_bar::SLIM_HEIGHT, title_bar::bar_height);
        // The toolbar's own controls take presses unless a dialog covers them.
        let drag_on_top = role != Some(WindowRole::Main) || self.modal_in(window);
        guard(
            role,
            bar.drag_on_top(drag_on_top)
                .frame(content, height, move |message| {
                    Message::Windows(window_modes::Message::TitleBar(window, message))
                }),
        )
    }

    /// What [`App::view`] draws inside the title bar's frame.
    fn window_content(&self, window: window::Id) -> Element<'_, Message> {
        let theme = self.active_theme().terminal_theme();
        // A window without the main window's toolbar shows its title on a slim bar of its own;
        // the slot stays when it is empty, so the content below keeps its widget state.
        let slim: Element<'_, Message> = match self.windows.title_bar(window) {
            Some(_) => TitleBar::slim(self.title(window)),
            None => space().height(0).into(),
        };
        match self.windows.role(window) {
            Some(WindowRole::Main) => {
                let main = self.main_view(theme);
                let main = self.paste_review_overlay(window, main);
                let main = self.close_held_overlay(window, main);
                let main = self.prompt_overlays(window, main);
                let main = self.session_lock.overlay_main(main, Message::VaultSetup);
                self.unlock_overlay(window, main)
            }
            Some(WindowRole::Workspace) => {
                // Without the status bar the pills keep a strip of their own.
                let status = if self.panels.view_prefs().shows(ViewItem::StatusBar) {
                    Some(Element::from(layout::status_region(
                        self.status_bar(window, false),
                    )))
                } else {
                    let (failures, warnings) = (self.failures_pill(), self.status_pills(window));
                    (failures.is_some() || warnings.is_some())
                        .then(|| Element::from(layout::pills_strip(failures, warnings)))
                };
                let content = column![
                    slim,
                    self.windows
                        .workspace_window_view(window, theme)
                        .map(Message::Windows),
                ]
                .extend(status)
                .height(Length::Fill);
                let content = self.paste_review_overlay(window, content.into());
                let content = self.close_held_overlay(window, content);
                let content = self.prompt_overlays(window, content);
                self.unlock_overlay(window, content)
            }
            // One monitor of a remote desktop, nothing else.
            Some(WindowRole::RemoteMonitor) => self
                .windows
                .monitor_window_view(window)
                .map(Message::Windows),
            Some(WindowRole::SessionProperties) => {
                let live_tabs = self
                    .session_editors
                    .session_of(window)
                    .is_some_and(|session| self.has_open_tabs(session));
                let editor = self
                    .session_editors
                    .view(window, live_tabs)
                    .map(move |message| Message::SessionProperties(window, message));
                ChildWindows::frame(slim, editor)
            }
            // The bulk editor's own keys keep Tab inside the window; it is empty while closing.
            Some(WindowRole::BulkProperties) => {
                let editor = self
                    .bulk_editors
                    .view(window)
                    .map(move |message| Message::BulkProperties(window, message));
                ChildWindows::frame(slim, editor)
            }
            // Tab stays inside the window's own content, not the main window's widgets.
            Some(WindowRole::Settings) => {
                let settings = ModalKeys::new("settings")
                    .with_tab_traversal()
                    .find(Message::Settings(settings_screen::Message::FocusSearch))
                    .wrap(self.settings.view(&self.themes).map(Message::Settings));
                ChildWindows::frame(slim, settings)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::ImportExport) => {
                let content = self
                    .import_export
                    .view()
                    .map_or_else(|| space().into(), |view| view.map(Message::ImportExport));
                ChildWindows::frame(slim, content)
            }
            // The manager's own keys keep Tab inside the window; it is empty while closing.
            Some(WindowRole::Credentials) => {
                let manager = self
                    .session_lock
                    .manager_view()
                    .map_or_else(|| space().into(), |view| view.map(Message::VaultManager));
                ChildWindows::frame(slim, manager)
            }
            // Empty while closing; the editors' own keys keep Tab inside the window.
            Some(WindowRole::Profiles) => {
                let editors = self
                    .profile_editors
                    .view()
                    .map_or_else(|| space().into(), |view| view.map(Message::ProfileEditors));
                ChildWindows::frame(slim, editors)
            }
            // Empty while closing; the editor's own keys keep Tab inside the window.
            Some(WindowRole::ThemeEditor) => {
                let editor = self
                    .theme_editors
                    .view()
                    .map_or_else(|| space().into(), |view| view.map(Message::ThemeEditor));
                ChildWindows::frame(slim, editor)
            }
            // Empty while closing; the viewer's own keys keep Tab inside the window.
            Some(WindowRole::FileViewer) => {
                let viewer = self
                    .viewers
                    .view(window)
                    .map(move |message| Message::Viewer(window, message));
                ChildWindows::frame(slim, viewer)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::Update) => {
                let update = self
                    .updates
                    .window_view()
                    .map_or_else(|| space().into(), |view| view.map(Message::Updates));
                ChildWindows::frame(slim, update)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::FailureDetail) => {
                let detail = self
                    .failure_details
                    .view(window)
                    .map(move |message| Message::FailureDetail(window, message));
                ChildWindows::frame(slim, detail)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::ScriptProperties | WindowRole::ScriptRun | WindowRole::ScriptBulk) => {
                let shown = self
                    .script_windows
                    .view(window)
                    .map(move |message| Message::ScriptWindow(window, message));
                ChildWindows::frame(slim, shown)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::SessionDetails) => {
                let tab = self.session_detail_windows.tab(window);
                let details = tab.and_then(|tab| self.session_details_of(tab));
                let forwards = tab.is_some_and(|tab| self.offers_live_forwards(tab));
                let shown = self
                    .session_detail_windows
                    .view(window, details.as_ref(), forwards)
                    .map(move |message| Message::SessionDetails(window, message));
                ChildWindows::frame(slim, shown)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::SessionWarnings) => {
                let lines = self
                    .session_warning_windows
                    .tab(window)
                    .map(|tab| self.session_warnings_of(tab))
                    .unwrap_or_default();
                let shown = self
                    .session_warning_windows
                    .view(window, &lines)
                    .map(move |message| Message::SessionWarnings(window, message));
                ChildWindows::frame(slim, shown)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::LiveForwards) => {
                let credentials = self.session_lock.credential_names();
                let active = self
                    .live_forward_windows
                    .tab(window)
                    .map(|tab| self.sessions.forwards(tab))
                    .unwrap_or_default();
                let context = live_forwards::Context {
                    active: &active,
                    gate: self.settings.effective().ssh_forwarding_gate,
                    credentials: &credentials,
                };
                let shown = self
                    .live_forward_windows
                    .view(window, &context)
                    .map(move |message| Message::LiveForwards(window, message));
                ChildWindows::frame(slim, shown)
            }
            // The window's own keys keep Tab inside it.
            Some(WindowRole::TriggerFailures) => {
                let rows =
                    script_windows::failures::FailuresWindow::rows(&self.trigger_failures, |run| {
                        self.scripts_panel()
                            .is_some_and(|panel| panel.run(run).is_some())
                    });
                let shown = script_windows::failures::FailuresWindow::view(&rows)
                    .map(move |message| Message::TriggerFailures(window, message));
                ChildWindows::frame(slim, shown)
            }
            // The window's own keys keep Tab inside it.
            Some(WindowRole::LogFormatHelp) => {
                let help = LogFormatHelp::view()
                    .map(move |message| Message::LogFormatHelp(window, message));
                ChildWindows::frame(slim, help)
            }
            // The window's own keys keep Tab inside it.
            Some(WindowRole::Keymaps) => {
                let shortcuts =
                    KeymapsWindow::current().map(move |message| Message::Keymaps(window, message));
                ChildWindows::frame(slim, shortcuts)
            }
            // The window's own keys keep Tab inside it; empty once its button is gone.
            Some(WindowRole::SendOptions) => {
                let options = self.profile_editors.options_target_name().map_or_else(
                    || space().into(),
                    |target| {
                        SendOptions::view(&target)
                            .map(move |message| Message::SendOptions(window, message))
                    },
                );
                ChildWindows::frame(slim, options)
            }
            // A window that is still opening or already closed.
            None => space().into(),
        }
    }

    /// The script, session, RDP and VNC prompt dialogs over `base`, when their owner is in
    /// `window`.
    fn prompt_overlays<'a>(
        &'a self,
        window: window::Id,
        base: Element<'a, Message>,
    ) -> Element<'a, Message> {
        let base = match self.automation.dialog_owner() {
            Some(owner) if self.windows.window_for(owner) == window => {
                self.automation.overlay(base, Message::Automation)
            }
            _ => base,
        };
        let base = match self.rdp.dialog_owner() {
            Some(owner) if self.windows.window_for(owner) == window => {
                self.rdp.overlay(base, Message::Rdp)
            }
            _ => base,
        };
        let base = match self.vnc.dialog_owner() {
            Some(owner) if self.windows.window_for(owner) == window => {
                self.vnc.overlay(base, Message::Vnc)
            }
            _ => base,
        };
        match self.sessions.dialog_owner() {
            Some(owner) if self.windows.window_for(owner) == window => {
                self.sessions.overlay(base, Message::Session)
            }
            _ => base,
        }
    }

    /// The vault unlock dialog over `base`, when `window` is the one used last.
    fn unlock_overlay<'a>(
        &'a self,
        window: window::Id,
        base: Element<'a, Message>,
    ) -> Element<'a, Message> {
        match self.session_lock.unlock_owner() {
            Some(owner) if self.windows.window_for(owner) == window => {
                let base = self
                    .session_lock
                    .source_overlay(base, Message::SourceUnlock);
                self.session_lock.overlay(base, Message::VaultUnlock)
            }
            _ => base,
        }
    }
    /// The status bar segment of the session in `window`'s active tab, if it has one.
    fn session_segment(&self, window: window::Id) -> Option<Element<'_, Message>> {
        self.sessions
            .segment(&self.windows, window)
            .map(|segment| segment.map(Message::Session))
            .or_else(|| {
                self.rdp
                    .segment(&self.windows, window)
                    .map(|segment| segment.map(Message::Rdp))
            })
    }

    /// The standing warnings of the session behind `tab`, in full: SSH, Telnet, Serial, local
    /// shell and RDP sessions.
    fn session_warnings_of(&self, tab: TabId) -> Vec<String> {
        if let Some(details) = self.session_details_of(tab) {
            return details.warning_lines().to_vec();
        }
        let Some(found) = self.find_tab(tab) else {
            return Vec::new();
        };
        if let Some(vnc) = found.chrome_as::<VncTab>() {
            return vnc.warnings().into_iter().map(str::to_owned).collect();
        }
        found
            .content()
            .files()
            .map_or_else(Vec::new, |files| files.warnings().to_vec())
    }

    /// The warnings pill of the active tab of `window`: how many warnings it has, opening their
    /// window; `None` when the tab has none.
    fn warnings_pill(&self, window: window::Id) -> Option<Element<'_, Message>> {
        let tab = self.windows.workspace(window)?.active_tab()?.id();
        let count = self.session_warnings_of(tab).len();
        (count > 0).then(|| {
            Pill::new(PillKind::Warning, strings::session_warnings_pill(count))
                .on_press(Message::OpenSessionWarnings(tab))
                .id(status_bar::WARNINGS_PILL)
                .view()
        })
    }

    /// The pill that counts the failed automatic script runs the user has not looked at, opening
    /// the window that lists them; `None` when there are none.
    fn failures_pill(&self) -> Option<Element<'_, Message>> {
        let count = self.trigger_failures.unread();
        (count > 0).then(|| {
            let pill = Pill::new(PillKind::Danger, strings::trigger_failures_pill(count))
                .on_press(Message::TriggerFailuresPillClicked)
                .id(FAILURES_PILL)
                .view();
            crate::widgets::named_button::tip(
                pill,
                iced::widget::text(strings::TRIGGER_FAILURES_TIP),
                iced::widget::tooltip::Position::Top,
            )
        })
    }

    /// Keeps the failed automatic runs `failure` and the refused launches reported since the
    /// last call.
    /// Returns the notice text of each one.
    fn record_trigger_failures(&mut self, failure: Option<TriggeredFailure>) -> Vec<String> {
        let at = std::time::SystemTime::now();
        let mut notices = Vec::new();
        for failure in failure
            .into_iter()
            .chain(self.automation.take_refused_triggers())
        {
            notices.push(strings::trigger_failure_notice(
                failure.identity.as_str(),
                &strings::trigger_kind_label(&failure.trigger),
            ));
            self.trigger_failures.record(failure, at);
        }
        notices
    }

    /// Records the failures like [`Self::record_trigger_failures`] and tells the user in a
    /// notice, because nobody started the run and watches it. The notice is a modal dialog, so
    /// only the first failure since the list was last read raises one (the first of several
    /// arriving together); a trigger that keeps failing would otherwise stack a dialog per run.
    /// Later failures only count in the failures pill.
    fn report_trigger_failures(&mut self, failure: Option<TriggeredFailure>) {
        let nothing_unread = self.trigger_failures.unread() == 0;
        let notices = self.record_trigger_failures(failure);
        if nothing_unread && let Some(notice) = notices.into_iter().next() {
            self.sessions.notify(notice);
        }
    }

    /// Opens the window that lists the failed automatic runs, or brings it forward.
    fn open_trigger_failures(&mut self) -> Task<Message> {
        if let Some(window) = self.open_window_of(WindowRole::TriggerFailures) {
            return self.windows.focus_window(window).map(Message::Windows);
        }
        self.open_child(ChildKind::TriggerFailures).1
    }

    /// The status bar content of `window`: the panels notice when `notice` (the main window
    /// only), the segment of the active session, the warnings pill, and the update pill drawn
    /// over the right end.
    fn status_bar(&self, window: window::Id, notice: bool) -> Element<'_, Message> {
        let status = self
            .panels
            .notice()
            .filter(|_| notice)
            .unwrap_or_default()
            .to_owned();
        let segment = self.session_segment(window);
        let details = if segment.is_none() {
            self.details_button(window)
        } else {
            None
        };
        layout::StatusBar::new(status)
            .session(segment)
            .details(details)
            .failures(self.failures_pill())
            .warnings(self.status_pills(window))
            .update(self.updates.status_pill(Message::Updates))
            .into()
    }

    /// The Details button for the active tab of `window` when it has details but no status bar
    /// segment of its own (a remote desktop or file tab); `None` otherwise.
    fn details_button(&self, window: window::Id) -> Option<Element<'_, Message>> {
        let tab = self.windows.workspace(window)?.active_tab()?.id();
        self.session_details_of(tab)?;
        Some(status_bar::details_button(Some(
            Message::OpenSessionDetails(tab),
        )))
    }

    /// The paste review popup over `base`, in the window that holds the pasting tab only.
    fn paste_review_overlay<'a>(
        &'a self,
        window: window::Id,
        base: Element<'a, Message>,
    ) -> Element<'a, Message> {
        match self.paste_review_in(window) {
            Some(review) => {
                let ask = self.confirms_multiline_paste(window, review.tab());
                popup::over(base, review.popup(ask).map(Message::PasteReview))
            }
            None => base,
        }
    }

    /// The question before closing tabs a script run holds over `base`, in the window that
    /// raised it only.
    fn close_held_overlay<'a>(
        &'a self,
        window: window::Id,
        base: Element<'a, Message>,
    ) -> Element<'a, Message> {
        match self
            .pending_close
            .as_ref()
            .filter(|_| self.close_held_in(window))
        {
            Some(pending) => popup::over(base, pending.popup().map(Message::CloseHeld)),
            None => base,
        }
    }

    /// Whether the terminal of `tab` in `window` asks before a multi-line paste: its input
    /// options, the resolved units of its session.
    fn confirms_multiline_paste(&self, window: window::Id, tab: TabId) -> bool {
        self.windows
            .workspace(window)
            .and_then(|workspace| workspace.tabs().find(|candidate| candidate.id() == tab))
            .and_then(|tab| tab.content().terminal())
            .map_or(InputConfig::default(), |terminal| terminal.input_config())
            .confirm_multiline_paste
    }

    /// The toolbar's View button with its menu.
    fn view_button(&self) -> Element<'_, Message> {
        context_menu(
            layout::view_button(Message::OpenViewMenu),
            self.view_entries(),
            &self.view_menu,
        )
        .on_close(Message::CloseViewMenu)
        .into()
    }

    /// The View menu: one checkbox per part of the window, then the keyboard shortcuts window,
    /// checked while it is open. The session list and the drawer exist only in Central mode, so
    /// in Session list mode the menu holds the status bar and the shortcuts.
    fn view_entries(&self) -> Vec<MenuEntry<Message>> {
        let prefs = self.panels.view_prefs();
        let entry = |label: &str, item: ViewItem| {
            MenuItem::new(label, Message::Panels(panels::Message::ToggleView(item)))
                .checked(prefs.shows(item))
                .into()
        };
        let mut entries = Vec::new();
        if self.windows.mode() != WindowMode::SessionList {
            entries.push(entry(
                strings::VIEW_MENU_SESSION_LIST,
                ViewItem::SessionList,
            ));
            entries.push(entry(strings::VIEW_MENU_DRAWER, ViewItem::Drawer));
        }
        entries.push(entry(strings::VIEW_MENU_STATUS_BAR, ViewItem::StatusBar));
        entries.push(entry(
            strings::VIEW_MENU_SESSION_HISTORY,
            ViewItem::SessionHistory,
        ));
        entries.push(MenuEntry::Separator);
        entries.push(
            MenuItem::new(strings::VIEW_MENU_KEYMAPS, Message::ToggleKeymaps)
                .checked(self.keymaps_window().is_some())
                .into(),
        );
        entries
    }

    fn main_view(&self, theme: TerminalTheme) -> Element<'_, Message> {
        let session_list = self.windows.mode() == WindowMode::SessionList;
        let content = if session_list {
            self.session_list_view()
        } else {
            self.windows
                .main_workspace_view(theme)
                .map(|view| view.map(Message::Windows))
        };
        let workspace = Some(content.unwrap_or_else(|| space().into()));
        let status_visible = self.panels.view_prefs().shows(ViewItem::StatusBar);
        // The connect bar takes the room up to the icon buttons on the right (at most its
        // width), in both modes. Settings is the last of them, next to the window controls.
        let toolbar_pill = self
            .status_pills(self.windows.main_window())
            .filter(|_| !status_visible);
        let right = layout::button_group(
            [profile_editors::toolbar().map(Message::ProfileEditors)]
                .into_iter()
                .chain(
                    self.session_lock
                        .toolbar()
                        .map(|vault| vault.map(Message::SessionLock)),
                )
                .chain(self.failures_pill().filter(|_| !status_visible))
                .chain(toolbar_pill)
                .chain([
                    self.view_button(),
                    layout::settings_button(Message::OpenSettings),
                ]),
        );
        // The system title bar cannot show the name, so while an update waits the toolbar does.
        let main = self.windows.main_window();
        let name = title_bar::AppName::new(self.updates.offer()).glowing_at(self.glow_level());
        let bar = self.windows.title_bar(main);
        let open = Message::Updates(updates::Message::Open);
        let leading = (bar.is_none() && name.is_offered()).then(|| name.view(open.clone()));
        let toolbar = layout::toolbar_row(
            leading,
            self.connect_bar
                .view(Placement::Toolbar)
                .map(Message::ConnectBar),
            right,
        );
        // With the custom title bar the toolbar is the window's bar, so no row is added. The name
        // is a control of the toolbar for keyboard focus either way.
        let toolbar = match bar {
            Some(bar) => bar.bar(name.view(open), toolbar, move |message| {
                Message::Windows(window_modes::Message::TitleBar(main, message))
            }),
            None => toolbar,
        };
        let toolbar = focus_report(toolbar, Message::ToolbarFocused);
        // The pointer moving onto the toolbar leaves a hover-opened panel overlay.
        let toolbar = mouse_area(toolbar).on_enter(Message::Panels(panels::Message::OverlayLeft));
        let mut slots = layout::Slots {
            toolbar: Some(toolbar.into()),
            workspace,
            status: status_visible.then(|| self.status_bar(main, true)),
            status_visible,
            ..layout::Slots::default()
        };
        let base = if session_list {
            // The session tree is the content itself, so it is not docked a second time.
            layout::view_without_panels(slots)
        } else {
            self.panels.fill_slots(&mut slots, Message::Panels);
            layout::view(slots)
        };
        // Questions of the window itself: a panel's (the session tree's delete) or the mode switch.
        let base = self.panels.overlay_popup(base);
        let base = match self.windows.confirmation_view() {
            Some(popup) => popup::over(base, popup.map(Message::Windows)),
            None => base,
        };
        let base = if self.automation.is_exiting() {
            popup::over(base, Self::exit_scripts_popup())
        } else {
            base
        };
        match &self.folder_picker {
            Some(open) => {
                crate::dialogs::modal(base, open.picker.view().map(Message::FolderPicker))
            }
            None => base,
        }
    }

    /// The main window was asked to close for good: starts the exit scripts and keeps the window
    /// open while they run, or closes it at once when there are none. A second request while
    /// they run stops the wait.
    fn begin_exit_scripts(&mut self) -> Task<Message> {
        if !self.windows.take_exit_requested() {
            return Task::none();
        }
        if self.automation.is_exiting() {
            self.automation.skip_exit();
            return Task::none();
        }
        let started = self.automation.begin_exit(
            std::time::Instant::now(),
            crate::automation::triggers::planner::Now::system(),
        );
        if started {
            tracing::info!("running the exit scripts before closing");
            return Task::none();
        }
        self.close_for_exit()
    }

    /// Closes the main window, which ends the app, after the session history was cleared when
    /// the setting asks for it. Every way out of the app comes here or to
    /// [`Self::relaunch_after_gpu_loss`].
    fn close_for_exit(&mut self) -> Task<Message> {
        self.exit_tree_history();
        self.windows.release_exit().map(Message::Windows)
    }

    /// Closes the main window once the exit scripts finished, ran out of time or were skipped.
    fn finish_exit_scripts(&mut self) -> Task<Message> {
        let Some(progress) = self
            .automation
            .exit_progress(std::time::Instant::now(), &mut self.panels)
        else {
            return Task::none();
        };
        tracing::info!(?progress, "the exit scripts are over; closing");
        self.close_for_exit()
    }

    /// What the main window shows while the app waits for the exit scripts.
    fn exit_scripts_popup<'a>() -> popup::Popup<'a, Message> {
        popup::Popup::new(
            EXIT_SCRIPTS_POPUP,
            strings::EXIT_SCRIPTS_TITLE,
            Message::ExitScriptsSkip,
        )
        .text(strings::EXIT_SCRIPTS_BODY)
        .button(
            popup::PopupButton::new(strings::EXIT_SCRIPTS_SKIP, Message::ExitScriptsSkip).safe(),
        )
    }

    /// The main window's content in Session-list mode: the session tree.
    fn session_list_view(&self) -> Option<Element<'_, Message>> {
        self.panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .map(PanelHost::view)
    }

    pub fn theme(&self, _window: window::Id) -> iced::Theme {
        self.active_theme().iced()
    }

    pub fn title(&self, window: window::Id) -> String {
        match self.windows.role(window) {
            Some(WindowRole::SessionProperties) => self.session_editors.title(window),
            Some(WindowRole::ImportExport) => self.import_export.title(),
            Some(WindowRole::BulkProperties) => self.bulk_editors.title(window),
            Some(WindowRole::ThemeEditor) => self.theme_editors.title(),
            Some(WindowRole::FileViewer) => self.viewers.title(window),
            Some(WindowRole::FailureDetail) => self.failure_details.title(window),
            Some(WindowRole::ScriptProperties | WindowRole::ScriptRun | WindowRole::ScriptBulk) => {
                self.script_windows.title(window)
            }
            Some(WindowRole::SessionDetails) => self
                .session_detail_windows
                .tab(window)
                .and_then(|tab| self.find_tab(tab))
                .map_or_else(
                    || self.windows.title(window),
                    |tab| strings::session_details_window_title(tab.title()),
                ),
            Some(WindowRole::SessionWarnings) => self
                .session_warning_windows
                .tab(window)
                .and_then(|tab| self.find_tab(tab))
                .map_or_else(
                    || self.windows.title(window),
                    |tab| strings::session_warnings_window_title(tab.title()),
                ),
            Some(WindowRole::LiveForwards) => self
                .live_forward_windows
                .tab(window)
                .and_then(|tab| self.find_tab(tab))
                .map_or_else(
                    || self.windows.title(window),
                    |tab| strings::live_forwards_window_title(tab.title()),
                ),
            _ => self.windows.title(window),
        }
    }

    pub fn subscription(&self) -> Subscription<Message> {
        // The workspaces drop their own shortcuts under a modal (`WindowModes::set_modal`).
        Subscription::batch([
            system::theme_changes().map(Message::SystemThemeMode),
            ContrastWatch::subscription(self.settings.effective().theme)
                .map(|_| Message::ContrastTick),
            self.panels_subscription(),
            windows::scoped(self.connect_bar.subscription(), self.windows.main_window())
                .map(|(_, message)| Message::ConnectBar(message)),
            self.chrome_subscription(),
            self.sftp_subscription(),
            self.scripts_drop_subscription(),
            self.files
                .subscription(&self.windows)
                .map(|(window, event)| Message::FilesHost(window, event)),
            self.session_tree_subscription(),
            self.button_bar_subscription(),
            FocusKeys::subscription(self.keyboard_owner(), self.windows.main_window())
                .map(Message::Focus),
            self.windows.subscription().map(Message::Windows),
            self.session_lock.subscription().map(Message::SessionLock),
            SessionEditors::close_requests()
                .map(|(window, message)| Message::SessionProperties(window, message)),
            self.viewers
                .subscription()
                .map(|(window, message)| Message::Viewer(window, message)),
            self.connect_tick_subscription(),
            self.scripts_tick_subscription(),
            self.exit_tick_subscription(),
            self.glow_subscription(),
            iced::time::every(RENDER_HEALTH_POLL).map(Message::RenderHealthTick),
        ])
    }

    /// The line under the Graphics Backend setting: the adapter the renderer selected, and a note when it
    /// is a software one.
    fn graphics_in_use(&self) -> Option<String> {
        let snapshot = self.graphics.snapshot();
        let adapter = snapshot.adapter?;
        let line = strings::graphics_in_use(&adapter.backend, &adapter.name);
        Some(if adapter.is_software() {
            format!("{line} - {}", strings::GRAPHICS_SOFTWARE_ADAPTER)
        } else {
            line
        })
    }

    /// Reads what the renderer rebuilds report and acts on what changed.
    fn observe_render_health(&mut self, now: iced::time::Instant) -> Task<Message> {
        let events = self.render_health.observe(
            now,
            &RecoverySnapshot::current(),
            &self.graphics.snapshot(),
        );
        self.apply_health_events(events)
    }

    fn apply_health_events(&mut self, events: Vec<HealthEvent>) -> Task<Message> {
        let mut tasks = Vec::new();
        for event in events {
            match event {
                HealthEvent::Rebuilt { adapter } => {
                    tracing::info!(
                        adapter,
                        "the display was rebuilt after a graphics device loss"
                    );
                    crate::console::forget_gpu_loss();
                    self.sessions.notify(strings::RENDERER_REBUILT.to_owned());
                }
                HealthEvent::EnteredDegraded => {
                    tracing::warn!("no graphics device; drawing in software until one returns");
                    crate::console::forget_gpu_loss();
                }
                HealthEvent::LeftDegraded => {
                    tracing::info!("a graphics device is back; the software renderer is done");
                }
                HealthEvent::NeedsRelaunch(reason) => {
                    tasks.push(Task::done(Message::RelaunchAfterGpuLoss(reason)));
                }
            }
        }
        self.render_health.publish();
        Task::batch(tasks)
    }

    /// Ends the loop without the exit question, which a dead renderer could not draw, after
    /// saving the layout; `updates::finish_exit` starts Transitus again.
    fn relaunch_after_gpu_loss(&mut self, reason: RelaunchReason) -> Task<Message> {
        tracing::error!(%reason, "the display cannot be recovered; restarting Transitus");
        self.windows.save_layout_now();
        self.exit_tree_history();
        updates::ExitSlot::process().request_gpu_relaunch();
        let main = self.windows.main_window();
        Task::batch([
            self.windows.close_window(main).map(Message::Windows),
            iced::exit(),
        ])
    }

    /// The pill that says the display runs without a graphics device; `None` otherwise.
    fn no_graphics_pill(&self) -> Option<Element<'_, Message>> {
        self.render_health.is_degraded().then(|| {
            tip(
                Pill::new(PillKind::Warning, strings::NO_GRAPHICS_PILL).view(),
                tip_element(strings::NO_GRAPHICS_PILL_TIP),
                Position::Left,
            )
        })
    }

    /// The pills at the right end of a status bar: no graphics device, then the warnings of the
    /// active tab of `window`.
    fn status_pills(&self, window: window::Id) -> Option<Element<'_, Message>> {
        match (self.no_graphics_pill(), self.warnings_pill(window)) {
            (Some(graphics), Some(warnings)) => Some(
                row![graphics, warnings]
                    .spacing(style::SPACE_XS)
                    .align_y(iced::Alignment::Center)
                    .into(),
            ),
            (graphics, warnings) => graphics.or(warnings),
        }
    }

    /// Whether the glow pulses: an update is on offer and the OS allows motion.
    fn glow_pulses(&self) -> bool {
        updates::GlowPulse::wanted(self.updates.offer().is_some(), self.system_motion)
    }

    /// The strength the application name glows with now: the pulse's while it runs, else full.
    fn glow_level(&self) -> f32 {
        if self.glow_pulses() {
            self.glow.level()
        } else {
            1.0
        }
    }

    /// Redraws the glowing application name while an update is on offer and the OS allows
    /// motion, so the glow pulses.
    fn glow_subscription(&self) -> Subscription<Message> {
        if self.glow_pulses() {
            iced::time::every(updates::GlowPulse::TICK).map(Message::GlowTick)
        } else {
            Subscription::none()
        }
    }

    /// Ticks while any tab is connecting, so its spinner turns and its clock counts, and while
    /// an RDP certificate question waits, so it goes when its session vanishes, and while a
    /// security key touch dialog counts down.
    fn connect_tick_subscription(&self) -> Subscription<Message> {
        let connecting = self
            .windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .any(|tab| tab.connection() == workspace::ConnState::Connecting);
        if connecting || self.rdp.has_trust_question() || self.rdp.has_touch_countdown() {
            iced::time::every(crate::widgets::connecting::TICK).map(|_| Message::ConnectTick)
        } else {
            Subscription::none()
        }
    }

    /// Whether a running script's elapsed time is on screen.
    fn scripts_ticking(&self) -> bool {
        self.scripts_panel()
            .is_some_and(|panel| panel.wants_tick(self.script_windows.has_run_windows()))
    }

    /// How often a running script's progress on screen is redrawn: every ring frame while the
    /// card of a held tab shown in a tile turns (no fraction reported, motion allowed), once a
    /// second while a card or a running script's elapsed time is shown, never otherwise.
    fn scripts_tick_period(&self) -> Option<std::time::Duration> {
        let shown: Vec<_> = self
            .windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.visible_tabs())
            .filter_map(workspace::Tab::hold)
            .collect();
        let turning = shown.iter().any(|hold| hold.fraction.is_none());
        if turning && !self.system_motion.is_reduced() {
            Some(crate::widgets::progress_ring::FRAME)
        } else if !shown.is_empty() || self.scripts_ticking() {
            Some(ScriptsPanel::TICK)
        } else {
            None
        }
    }

    /// Wakes the app while it waits for the exit scripts, so the time limit is checked without
    /// any other message arriving.
    fn exit_tick_subscription(&self) -> Subscription<Message> {
        if self.automation.is_exiting() {
            iced::time::every(EXIT_POLL).map(|_| Message::ExitTick)
        } else {
            Subscription::none()
        }
    }

    /// Redraws a running script's progress while it is on screen ([`Self::scripts_tick_period`]).
    fn scripts_tick_subscription(&self) -> Subscription<Message> {
        match self.scripts_tick_period() {
            Some(period) => iced::time::every(period).map(|_| Message::ScriptsTick),
            None => Subscription::none(),
        }
    }

    /// The panel framework's shortcuts (F6, Ctrl+Alt+arrows, Escape) and resize drag. The panels
    /// live in the main window, so keys pressed in other windows are not theirs. Under a modal
    /// only a resize drag's pointer tracking is kept, so its release still ends it: F6 must not
    /// move focus to a panel behind a dialog.
    fn panels_subscription(&self) -> Subscription<Message> {
        let panels = windows::scoped(self.panels.subscription(), self.windows.main_window());
        if self.modal_in(self.windows.main_window()) {
            panels.filter_map(|(_, message)| {
                matches!(
                    message,
                    panels::Message::PointerMoved(_) | panels::Message::ResizeEnded
                )
                .then_some(Message::Panels(message))
            })
        } else {
            panels.map(|(_, message)| Message::Panels(message))
        }
    }

    /// The chrome chords of every window (Settings, Workspace, Profile editors, Reconnect,
    /// Disconnect, SFTP), not listened for while a dialog covers the main window; a window with
    /// a dialog of its own drops them in [`App::route_chord`].
    fn chrome_subscription(&self) -> Subscription<Message> {
        if self.modal_in(self.windows.main_window()) {
            return Subscription::none();
        }
        chrome_keys::subscription().map(|(window, chord)| Message::Chrome(window, chord))
    }

    /// Whether a modal dialog is open in any window: the folder picker, a session, RDP or VNC
    /// prompt, or a vault dialog (unlock, create). Session properties, credential manager and
    /// profile editors windows are not modal.
    fn modal_open(&self) -> bool {
        self.main_modal_open()
            || self.session_lock.is_dialog_open()
            || self.paste_reviews.is_open()
            || self.pending_close.is_some()
            || self.sessions.has_prompt()
            || self.rdp.has_prompt()
            || self.vnc.has_prompt()
            || self.automation.has_prompt()
    }

    /// Whether a dialog that always stays in the main window is open.
    fn main_modal_open(&self) -> bool {
        self.session_lock.is_setup_open()
            || self.folder_picker.is_some()
            || self.panels.has_popup()
            || self.windows.pending_switch().is_some()
            || self.windows.pending_exit().is_some()
    }

    /// Whether `window` draws a dialog.
    fn modal_in(&self, window: window::Id) -> bool {
        let prompts = [
            self.sessions.dialog_owner(),
            self.rdp.dialog_owner(),
            self.vnc.dialog_owner(),
            self.automation.dialog_owner(),
            self.session_lock.unlock_owner(),
        ];
        (window == self.windows.main_window() && self.main_modal_open())
            || prompts
                .into_iter()
                .flatten()
                .any(|owner| self.windows.window_for(owner) == window)
            || self.paste_review_in(window).is_some()
            || self.close_held_in(window)
    }

    /// Whether `window` draws the question before tabs a script run holds are closed.
    fn close_held_in(&self, window: window::Id) -> bool {
        self.pending_close
            .as_ref()
            .is_some_and(|pending| pending.window() == window)
    }

    /// The paste review of a tab in `window`.
    fn paste_review_in(&self, window: window::Id) -> Option<&paste_review::PasteReview> {
        let workspace = self.windows.workspace(window)?;
        self.paste_reviews.find(|tab| workspace.contains_tab(tab))
    }

    /// What the session behind `tab` says about itself: SSH, Telnet, Serial, local shell, RDP,
    /// VNC or a file tab.
    fn session_details_of(&self, tab: TabId) -> Option<status_bar::SessionDetails> {
        self.sessions
            .details(tab)
            .or_else(|| self.rdp.details(tab))
            .or_else(|| {
                let found = self.find_tab(tab)?;
                match found.chrome_as::<VncTab>() {
                    Some(vnc) => Some(vnc.details()),
                    None => found.content().files().map(crate::files::FilesTab::details),
                }
            })
    }

    /// Whether keyboard focus is on any toolbar control: the connect bar's own or an icon button.
    fn toolbar_has_focus(&self) -> bool {
        self.toolbar_focused || self.connect_bar.is_focused()
    }

    /// Who receives the keyboard: decides whether Tab moves focus here or goes to the
    /// terminal (see `dialogs::focus`).
    fn keyboard_owner(&self) -> KeyboardOwner {
        if self.modal_open() {
            KeyboardOwner::Modal
        } else if let Some(window) = self.tabbing_window() {
            KeyboardOwner::Window(window)
        } else if self.panels.holds_keyboard()
            || self.toolbar_has_focus()
            || self
                .windows
                .workspace(self.windows.main_window())
                .is_some_and(|workspace| {
                    workspace.prompt_has_focus()
                        || workspace
                            .active_tab()
                            .is_some_and(|tab| tab.content().files().is_some())
                })
        {
            // A connect bar and a file-manager tab, like a panel, move focus with Tab.
            KeyboardOwner::Panel
        } else {
            KeyboardOwner::Workspace
        }
    }

    /// The workspace window other than the main one that has the keyboard while its active tab is
    /// a file-manager tab or its connect prompt has focus: Tab moves focus there, and no other
    /// window takes part in it.
    fn tabbing_window(&self) -> Option<window::Id> {
        let window = self.windows.registry().focused()?;
        let workspace = self.windows.workspace(window)?;
        (window != self.windows.main_window()
            && (workspace.prompt_has_focus()
                || workspace
                    .active_tab()
                    .is_some_and(|tab| tab.content().files().is_some())))
        .then_some(window)
    }

    /// Hands the session tree the saved folder mode, which reads the folders the last run left
    /// closed when it asks for them to be remembered; call before it loads.
    fn restore_tree_folders(&mut self, config_dir: &Path) {
        let mode = self.panels.folder_mode();
        if let Some(tree) = self
            .panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
        {
            tree.folder_mode(config_dir, mode);
        }
    }

    /// Hands the session tree its history from `config_dir` (deleted there when it is cleared at
    /// exit), with the saved divider position and whether the View menu shows it.
    fn restore_tree_history(&mut self, config_dir: &Path) {
        let discard = self.settings.effective().history_clear_on_exit;
        let split = self.panels.history_split();
        let shown = self.panels.view_prefs().shows(ViewItem::SessionHistory);
        if let Some(tree) = self
            .panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
        {
            tree.open_history(config_dir, discard);
            tree.set_history_split(split);
            let _ = tree.set_history_shown(shown);
        }
    }

    /// Tells the session tree whether the View menu shows its history.
    fn sync_tree_history_shown(&mut self) -> Task<Message> {
        let shown = self.panels.view_prefs().shows(ViewItem::SessionHistory);
        self.panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
            .map_or_else(Task::none, |tree| {
                tree.set_history_shown(shown).map(Message::SessionTree)
            })
    }

    /// The app is exiting: the session tree empties its history when the setting says so.
    fn exit_tree_history(&mut self) {
        let clear = self.settings.effective().history_clear_on_exit;
        if let Some(tree) = self
            .panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
        {
            tree.exit_history(clear);
        }
    }

    /// Gives the session tree its store; returns the task that loads it.
    fn open_session_tree(&mut self, data_dir: &Path) -> Task<Message> {
        let Some(tree) = self
            .panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
        else {
            return Task::none();
        };
        tree.open(data_dir).map(Message::SessionTree)
    }

    /// The SFTP panels' timer, drag release and file-drop listeners. Files are dropped on the
    /// main window, where the panels live.
    fn sftp_subscription(&self) -> Subscription<Message> {
        windows::scoped(
            self.sftp.subscription(&self.panels),
            self.windows.main_window(),
        )
        .map(|(_, event)| Message::Sftp(event))
    }

    /// Whether the Scripts panel takes the files dropped on the main window: it is visible, no
    /// dialog covers it and no SFTP panel is the target instead (the focused panel wins).
    fn scripts_take_drop(&self) -> bool {
        !self.modal_open()
            && ScriptDrops::takes_drop(&self.panels)
            && (ScriptDrops::focused(&self.panels) || !self.sftp.takes_drop(&self.panels))
    }

    /// The file-drop listener of the Scripts panel, on the main window.
    fn scripts_drop_subscription(&self) -> Subscription<Message> {
        windows::scoped(
            ScriptDrops::subscription(self.scripts_take_drop()),
            self.windows.main_window(),
        )
        .map(|(_, path)| {
            Message::Automation(automation::Message::Panel(
                automation::panel::Message::Dropped(path),
            ))
        })
    }

    /// The session tree's listeners and timer. The tree lives in the main window, so modifier
    /// changes, Escape and releases in other windows are not its.
    fn session_tree_subscription(&self) -> Subscription<Message> {
        self.panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .map_or_else(Subscription::none, |tree| {
                windows::scoped(tree.subscription(), self.windows.main_window())
                    .map(|(_, message)| Message::SessionTree(message))
            })
    }

    /// The button bar panel's timer for bars edited by another process, only while it is shown.
    fn button_bar_subscription(&self) -> Subscription<Message> {
        self.panels
            .host::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
            .map_or_else(Subscription::none, |bars| {
                bars.subscription().map(Message::ButtonBar)
            })
    }

    /// Hands a message to the session tree and routes what the panel asks the app to do.
    fn route_session_tree(&mut self, message: session_tree::Message) -> Task<Message> {
        let Some(tree) = self
            .panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
        else {
            return Task::none();
        };
        let resized =
            matches!(&message, session_tree::Message::HistoryResized(change) if change.finished);
        let outcome = tree.update(message);
        // A finished drag or key move of the history's divider: the saved layout keeps it.
        if resized {
            let split = tree.history_split();
            self.panels.set_history_split(split);
        }
        let mut tasks = vec![outcome.task.map(Message::SessionTree)];
        tasks.extend(
            outcome
                .actions
                .into_iter()
                .map(|action| self.unlock_or_session_tree_action(action)),
        );
        Task::batch(tasks)
    }

    /// Opens the folder picker for a move the session tree asked about.
    fn open_folder_picker(&mut self, request: session_tree::MoveRequest) -> Task<Message> {
        let picker = FolderPicker::new(request.subject(), request.folders(), request.here());
        let opening = picker.opening().map(Message::FolderPicker);
        self.folder_picker = Some(MovePicker { picker, request });
        opening
    }

    /// Hands a message to the folder picker; its answer goes back to the session tree as the move.
    fn route_folder_picker(&mut self, message: folder_picker::Message) -> Task<Message> {
        let Some(open) = self.folder_picker.as_mut() else {
            return Task::none();
        };
        let (outcome, task) = open.picker.update(message);
        let task = task.map(Message::FolderPicker);
        let answered = match outcome {
            folder_picker::Outcome::Open => return task,
            folder_picker::Outcome::Cancelled => None,
            folder_picker::Outcome::Chosen(folder) => Some(folder),
        };
        let Some(MovePicker { request, .. }) = self.folder_picker.take() else {
            return task;
        };
        match answered {
            Some(folder) => Task::batch([
                task,
                self.route_session_tree(session_tree::Message::MoveTo(
                    request.into_nodes(),
                    folder,
                )),
            ]),
            None => task,
        }
    }

    /// [`App::session_tree_action`], except that an RDP or VNC connect needing the locked
    /// vault first asks to unlock it and runs once the dialog closes (see `session_lock`).
    /// Every connect of a saved session the user asks for (the session list and its history,
    /// the connect bar, a tile's connect prompt) passes here and goes first in the session
    /// history; scripts, the local API, reconnects and quick connects do not.
    fn unlock_or_session_tree_action(&mut self, action: session_tree::Action) -> Task<Message> {
        if let session_tree::Action::Connect(id) = &action {
            if let Some(tree) = self
                .panels
                .host_mut::<SessionTree>(&SessionTree::panel_id())
            {
                tree.record_connect(*id);
            }
            if let Some(task) = self.defer_ids(vec![*id], Deferred::Connect(*id)) {
                return task;
            }
        }
        self.session_tree_action(action)
    }

    /// The single place where the session tree's requests leave the panel. Each arm belongs to
    /// the item named in it and is filled in there; until then the request has no effect.
    fn session_tree_action(&mut self, action: session_tree::Action) -> Task<Message> {
        self.session_tree_action_from(action, Initiator::User)
    }

    fn session_tree_action_from(
        &mut self,
        action: session_tree::Action,
        initiator: Initiator,
    ) -> Task<Message> {
        // VNC sessions open their own tab kind; everything else is the session layer's.
        if let Some(task) = self.vnc_action(&action) {
            return task;
        }
        match action {
            // (terminal session integration) opens a terminal tab for the session; the
            // quick connect has no saved session and connects to the host directly.
            // An RDP session opens a remote display tab instead.
            session_tree::Action::Connect(id) => {
                if let Some(effects) =
                    self.rdp
                        .connect_saved(id, self.settings.effective(), self.settings.locked())
                {
                    return self.rdp_opened(effects);
                }
                let before = self.sessions.tabs().count();
                let connect = match initiator {
                    Initiator::User => Sessions::connect_saved,
                    Initiator::Automation => Sessions::connect_unattended,
                };
                let effects = connect(
                    &mut self.sessions,
                    id,
                    self.settings.effective(),
                    self.settings.locked(),
                    &mut self.windows,
                );
                let focus = self.focus_new_session(before);
                Task::batch([focus, self.session_effects(effects)])
            }
            session_tree::Action::QuickConnect(request) => {
                if let Some(effects) = self.rdp.connect_quick(&request, self.settings.effective()) {
                    return self.rdp_opened(effects);
                }
                let before = self.sessions.tabs().count();
                let effects = self.sessions.connect_quick(
                    &request,
                    self.settings.effective(),
                    self.settings.locked(),
                    &mut self.windows,
                );
                let focus = self.focus_new_session(before);
                Task::batch([focus, self.session_effects(effects)])
            }
            session_tree::Action::Edit(id) => self.open_session_properties(id),
            session_tree::Action::ChooseFolder(request) => self.open_folder_picker(request),
            session_tree::Action::BulkEdit(sessions) => self.open_bulk_properties(&sessions, 0),
            session_tree::Action::BulkEditFolders { sessions, folders } => {
                self.open_bulk_properties(&sessions, folders)
            }
            session_tree::Action::NewSession { folder } => {
                self.open_properties_window(session_editor::Target::New(folder), None)
            }
            session_tree::Action::StoreChanged(events) => {
                let deleted: Vec<_> = events
                    .iter()
                    .filter_map(|event| match event {
                        StoreEvent::SessionDeleted { session } => Some(*session),
                        _ => None,
                    })
                    .collect();
                self.automation.publish_store_change(events);
                self.refresh_tab_accents();
                let mut tasks = Vec::new();
                for closed in deleted
                    .iter()
                    .flat_map(|&session| self.session_editors.session_deleted(session))
                {
                    self.sessions
                        .notify(strings::session_properties_deleted(closed.name.as_deref()));
                    tasks.push(self.windows.close_window(closed.window));
                }
                for left in deleted
                    .iter()
                    .flat_map(|&session| self.bulk_editors.session_deleted(session))
                {
                    if let Some(name) = &left.name {
                        self.sessions.notify(strings::bulk_session_gone(name));
                    }
                    if left.closed {
                        tasks.push(self.windows.close_window(left.window));
                    }
                }
                Task::batch(tasks).map(Message::Windows)
            }
        }
    }

    /// Opens the properties window of the saved session `session`, or focuses the one already
    /// open for it. The session tree's Edit and a tab's Properties both come here.
    pub fn open_session_properties(&mut self, session: SessionId) -> Task<Message> {
        // A window the OS closed behind the app's back must not keep its editor.
        let windows = &self.windows;
        self.session_editors
            .retain_open(|window| windows.role(window) == Some(WindowRole::SessionProperties));
        match self.session_editors.window_for(session) {
            Some(window) => self.windows.focus_window(window).map(Message::Windows),
            None => self.open_properties_window(session_editor::Target::Edit(session), None),
        }
    }

    /// Opens the bulk properties window of the saved sessions `sessions`, or focuses the one
    /// already open for exactly that selection. `folders` is how many selected folders they came
    /// from, 0 when the sessions were selected themselves.
    fn open_bulk_properties(&mut self, sessions: &[SessionId], folders: usize) -> Task<Message> {
        // A window the OS closed behind the app's back must not keep its editor.
        let windows = &self.windows;
        self.bulk_editors
            .retain_open(|window| windows.role(window) == Some(WindowRole::BulkProperties));
        if let Some(window) = self.bulk_editors.window_for(sessions) {
            return self.windows.focus_window(window).map(Message::Windows);
        }
        // The vault is listed with the editor's data, off the UI thread.
        let credentials = session_editor::Credentials::Read(self.session_lock.credential_reader());
        let (policy, index) = self.session_editor_inputs();
        self.bulk_editors
            .set_pkcs11_module(self.settings.effective().pkcs11_module_path.clone());
        let (window, open) = self.open_child(ChildKind::BulkProperties);
        let load = self
            .bulk_editors
            .open(window, sessions, credentials, policy, index)
            .map(move |message| Message::BulkProperties(window, message));
        self.bulk_editors.set_folders(window, folders);
        // The editor's first focus request has to find the window's widgets.
        open.chain(load)
    }

    /// Opens a new session properties window with an editor for `target`, on behalf of tab
    /// `origin` when there is one.
    fn open_properties_window(
        &mut self,
        target: session_editor::Target,
        origin: Option<TabId>,
    ) -> Task<Message> {
        tracing::debug!("session properties requested");
        // The vault is listed with the editor's data, off the UI thread.
        let credentials = session_editor::Credentials::Read(self.session_lock.credential_reader());
        let (policy, index) = (self.session_field_policy(), self.session_index());
        self.session_editors
            .set_pkcs11_module(self.settings.effective().pkcs11_module_path.clone());
        let offer = self.scoped_script_offer();
        self.session_editors.set_scripts(offer);
        let (window, open) = self.open_child(ChildKind::SessionProperties);
        let load = self
            .session_editors
            .open(window, target, origin, credentials, policy, index)
            .map(move |message| Message::SessionProperties(window, message));
        // The data loads while the window opens, but the editor's first focus request has to
        // find the window's widgets: it waits for Shown.
        let shown = open.chain(Task::done(Message::SessionProperties(
            window,
            session_editor::Message::Shown,
        )));
        Task::batch([shown, load])
    }

    /// Opens a file viewer window for the file of `request`. Every request opens a window of its
    /// own, so one file can be viewed twice.
    fn open_viewer(&mut self, request: ViewerRequest) -> Task<Message> {
        let (window, open) = self.open_child(ChildKind::FileViewer);
        let load = self
            .viewers
            .open(window, request)
            .map(move |message| Message::Viewer(window, message));
        open.chain(load)
    }

    /// The window showing a failure of `tab`, unless it is closing.
    fn failure_detail_window(&self, tab: TabId) -> Option<window::Id> {
        let registry = self.windows.registry();
        self.failure_details.windows_for(tab).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        })
    }

    /// Opens the window with the whole failure of `tab`, or brings it forward when one is open.
    fn open_failure_detail(&mut self, tab: TabId, report: FailureReport) -> Task<Message> {
        let found = self.find_tab(tab);
        let origin = Origin::new(
            found.map_or("", workspace::Tab::title),
            found.and_then(workspace::Tab::session_context),
        );
        let detail = FailureDetail::new(tab, origin, report, SystemTime::now());
        if let Some(window) = self.failure_detail_window(tab) {
            self.failure_details.show(window, detail);
            return self.windows.focus_window(window).map(Message::Windows);
        }
        let (window, open) = self.open_child(ChildKind::FailureDetail);
        self.failure_details.open(window, detail);
        open
    }

    /// Opens the details window of `tab`, or brings it forward when one is open; only a tab with
    /// details has one.
    fn open_session_details(&mut self, tab: TabId) -> Task<Message> {
        if let Some(window) = self.session_details_window(tab) {
            return self.windows.focus_window(window).map(Message::Windows);
        }
        if self.session_details_of(tab).is_none() {
            return Task::none();
        }
        let (window, open) = self.open_child(ChildKind::SessionDetails);
        self.session_detail_windows.open(window, tab);
        open
    }

    /// The live details window of `tab`, unless it is closing.
    fn session_details_window(&self, tab: TabId) -> Option<window::Id> {
        let registry = self.windows.registry();
        self.session_detail_windows.windows_for(tab).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        })
    }

    /// Carries out what a details window asks for.
    fn update_session_details(
        &mut self,
        window: window::Id,
        message: session_details_window::Message,
    ) -> Task<Message> {
        match message {
            session_details_window::Message::Close => {
                if self.windows.role(window) == Some(WindowRole::SessionDetails) {
                    return self.windows.close_window(window).map(Message::Windows);
                }
                Task::none()
            }
            session_details_window::Message::Forwards => self
                .session_detail_windows
                .tab(window)
                .map_or_else(Task::none, |tab| self.open_live_forwards(tab)),
        }
    }

    /// Closes the details window of a tab that is gone or has no details any more.
    fn sync_session_detail_windows(&mut self) -> Task<Message> {
        let gone: Vec<window::Id> = self
            .session_detail_windows
            .windows()
            .filter(|&(_, tab)| {
                self.windows.find_tab(tab).is_none() || self.session_details_of(tab).is_none()
            })
            .map(|(window, _)| window)
            .collect();
        Task::batch(
            gone.into_iter()
                .map(|window| self.windows.close_window(window).map(Message::Windows)),
        )
    }

    /// Whether the forwards window of `tab` can be opened: its SSH connection is up.
    fn offers_live_forwards(&self, tab: TabId) -> bool {
        self.sessions.is_connected(tab) && self.sessions.forward_control(tab).is_some()
    }

    /// The live warnings window of `tab`, unless it is closing.
    fn session_warnings_window(&self, tab: TabId) -> Option<window::Id> {
        let registry = self.windows.registry();
        self.session_warning_windows.windows_for(tab).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        })
    }

    /// Opens the warnings window of `tab`, or brings it forward when one is open.
    fn open_session_warnings(&mut self, tab: TabId) -> Task<Message> {
        if let Some(window) = self.session_warnings_window(tab) {
            return self.windows.focus_window(window).map(Message::Windows);
        }
        if self.session_warnings_of(tab).is_empty() {
            return Task::none();
        }
        let (window, open) = self.open_child(ChildKind::SessionWarnings);
        self.session_warning_windows.open(window, tab);
        open
    }

    /// Closes the warnings window of a tab that is gone or has no warnings left.
    fn sync_session_warning_windows(&mut self) -> Task<Message> {
        let gone: Vec<window::Id> = self
            .session_warning_windows
            .windows()
            .filter(|&(_, tab)| {
                self.windows.find_tab(tab).is_none() || self.session_warnings_of(tab).is_empty()
            })
            .map(|(window, _)| window)
            .collect();
        Task::batch(
            gone.into_iter()
                .map(|window| self.windows.close_window(window).map(Message::Windows)),
        )
    }

    /// The live forwards window of `tab`, unless it is closing.
    fn live_forwards_window(&self, tab: TabId) -> Option<window::Id> {
        let registry = self.windows.registry();
        self.live_forward_windows.windows_for(tab).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        })
    }

    /// Opens the forwards window of `tab`, or brings it forward when one is open; only a tab
    /// whose SSH connection is up has one.
    fn open_live_forwards(&mut self, tab: TabId) -> Task<Message> {
        if let Some(window) = self.live_forwards_window(tab) {
            return self.windows.focus_window(window).map(Message::Windows);
        }
        if !self.offers_live_forwards(tab) {
            return Task::none();
        }
        let (window, open) = self.open_child(ChildKind::LiveForwards);
        self.live_forward_windows.open(window, tab);
        open
    }

    /// Carries out what a forwards window asks for; the session answers later and the answer
    /// goes back to the window.
    fn update_live_forwards(
        &mut self,
        window: window::Id,
        message: live_forwards::Message,
    ) -> Task<Message> {
        let gate = self.settings.effective().ssh_forwarding_gate;
        let Some(shown) = self.live_forward_windows.get_mut(window) else {
            return Task::none();
        };
        let tab = shown.tab();
        let reply = move |message| Message::LiveForwards(window, message);
        match shown.update(message, gate) {
            live_forwards::Action::None => Task::none(),
            live_forwards::Action::Close => self.windows.close_window(window).map(Message::Windows),
            live_forwards::Action::Add(spec) => match self.sessions.add_forward(tab, spec) {
                Ok(answer) => Task::perform(
                    async move {
                        answer
                            .await
                            .unwrap_or_else(|_| {
                                Err(strings::SESSION_FORWARD_NOT_CONNECTED.to_owned())
                            })
                            .map(drop)
                    },
                    move |result| reply(live_forwards::Message::Added(result)),
                ),
                Err(error) => {
                    self.live_forward_result(window, live_forwards::Message::Added(Err(error)))
                }
            },
            live_forwards::Action::Stop(key) => match self.sessions.remove_forward(tab, key) {
                Ok(answer) => Task::perform(
                    async move {
                        answer.await.unwrap_or_else(|_| {
                            Err(strings::SESSION_FORWARD_NOT_CONNECTED.to_owned())
                        })
                    },
                    move |result| reply(live_forwards::Message::Stopped(result)),
                ),
                Err(error) => {
                    self.live_forward_result(window, live_forwards::Message::Stopped(Err(error)))
                }
            },
        }
    }

    /// Hands the window an outcome that is already known.
    fn live_forward_result(
        &mut self,
        window: window::Id,
        message: live_forwards::Message,
    ) -> Task<Message> {
        let gate = self.settings.effective().ssh_forwarding_gate;
        if let Some(shown) = self.live_forward_windows.get_mut(window) {
            shown.update(message, gate);
        }
        Task::none()
    }

    /// Closes the forwards window of a tab that is gone or no longer connected.
    fn sync_live_forward_windows(&mut self) -> Task<Message> {
        let gone: Vec<window::Id> = self
            .live_forward_windows
            .windows()
            .filter(|&(_, tab)| {
                self.windows.find_tab(tab).is_none() || !self.sessions.is_connected(tab)
            })
            .map(|(window, _)| window)
            .collect();
        Task::batch(
            gone.into_iter()
                .map(|window| self.windows.close_window(window).map(Message::Windows)),
        )
    }

    /// The Scripts panel, once it is registered.
    fn scripts_panel(&self) -> Option<&ScriptsPanel> {
        self.panels.host::<ScriptsPanel>(&ScriptsPanel::panel_id())
    }

    /// Lists or hides the built-in scripts as the settings say, in the Scripts panel, its search
    /// and the button bar editor's offers; the panel's switch shows the same state.
    fn apply_builtin_scripts(&mut self) -> Task<Message> {
        let enabled = self.settings.effective().enable_builtin_scripts;
        let Some(panel) = self
            .panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        else {
            return Task::none();
        };
        let changed = self.automation.builtin_enabled() != enabled;
        let relisted = self
            .automation
            .set_builtin_enabled(enabled, panel)
            .map(Message::Automation);
        if changed {
            self.refresh_profile_editor_offers();
        }
        relisted
    }

    /// Pauses or resumes the script triggers as the settings say, the admin policy winning over
    /// the user's choice; the Scripts panel's check box shows the same state. Idempotent.
    fn apply_pause_script_triggers(&mut self) {
        let effective = self.settings.effective();
        let locked = effective.forbid_script_triggers;
        let chosen = effective.pause_script_triggers;
        self.automation.set_triggers_paused(chosen || locked);
        if let Some(panel) = self
            .panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        {
            panel.set_triggers_paused(chosen, locked);
        }
    }

    /// Opens the properties window of library script `name`, or brings it forward when one is
    /// open. A script the panel does not list opens nothing.
    fn open_script_properties(&mut self, name: String) -> Task<Message> {
        let Some(details) = self.scripts_panel().and_then(|panel| panel.details(&name)) else {
            return Task::none();
        };
        let mut schedule = self
            .automation
            .schedule_context(details.caps.identity.as_ref());
        if let Some(tree) = self.panels.host::<SessionTree>(&SessionTree::panel_id()) {
            schedule.scopes = script_windows::schedule::ScopeChoice::list(
                &tree.folder_paths(),
                tree.session_index()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|info| (info.id, info.name)),
            );
        }
        let window = PropertiesWindow::new(name.clone(), details)
            .with_schedule(schedule)
            .with_scope_names(self.script_scope_names())
            .with_store(self.automation.settings_store())
            .with_secrets(self.automation.secret_vault());
        let shown = ScriptWindow::Properties(Box::new(window));
        self.open_script_window(
            Subject::Script(name),
            ChildKind::ScriptProperties,
            shown,
            Focus::Take,
        )
    }

    /// Opens the window that edits several scripts at once, or brings it forward when open. The
    /// scripts are those the Scripts panel lists now.
    fn open_script_bulk(&mut self) -> Task<Message> {
        let Some(scripts) = self.scripts_panel().map(ScriptsPanel::all_details) else {
            return Task::none();
        };
        let window = BulkWindow::new(scripts)
            .with_store(self.automation.bulk_store())
            .with_secrets(self.automation.secret_vault());
        self.open_script_window(
            Subject::Bulk,
            ChildKind::ScriptBulk,
            ScriptWindow::Bulk(Box::new(window)),
            Focus::Take,
        )
    }

    /// The saved sessions and protocol profiles a script's defaults can be scoped to; unknown
    /// while the session tree or the data directory is not available.
    fn script_scope_names(&self) -> script_windows::properties::ScopeNames {
        let sessions = self
            .panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .and_then(SessionTree::session_index);
        let profiles = self
            .sessions
            .data_dir()
            .map(session_editor::ProtocolProfileInfo::read);
        let (Some(sessions), Some(profiles)) = (sessions, profiles) else {
            return script_windows::properties::ScopeNames::default();
        };
        script_windows::properties::ScopeNames::new(
            sessions
                .into_iter()
                .map(|info| (info.id, info.name))
                .collect(),
            profiles
                .into_iter()
                .map(|info| {
                    let name = format!(
                        "{} - {}",
                        strings::profile_protocol_label(info.protocol),
                        info.profile.name
                    );
                    (info.profile.id, name)
                })
                .collect(),
        )
    }

    /// Opens the result window of run `id`, or brings it forward when one is open. A run the
    /// panel does not list opens nothing.
    fn open_script_run(&mut self, id: RunId) -> Task<Message> {
        self.show_script_run(id, Focus::Take)
    }

    /// Opens the result window of the run `id` that just ended without keeping the keyboard: a
    /// window already open is only updated, a new one hands focus back to the window that had it.
    fn open_script_run_keeping_focus(&mut self, id: RunId) -> Task<Message> {
        self.show_script_run(id, Focus::Keep)
    }

    fn show_script_run(&mut self, id: RunId, focus: Focus) -> Task<Message> {
        if self
            .scripts_panel()
            .and_then(|panel| panel.run(id))
            .is_none()
        {
            return Task::none();
        }
        self.open_script_window(
            Subject::Run(id),
            ChildKind::ScriptRun,
            ScriptWindow::Run(Box::new(RunWindow::new(id))),
            focus,
        )
    }

    fn open_script_window(
        &mut self,
        subject: Subject,
        kind: ChildKind,
        shown: ScriptWindow,
        focus: Focus,
    ) -> Task<Message> {
        let registry = self.windows.registry();
        let existing = self.script_windows.windows_for(&subject).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        });
        if let Some(window) = existing {
            self.script_windows.show(window, shown);
            return match focus {
                Focus::Take => self.windows.focus_window(window).map(Message::Windows),
                Focus::Keep => Task::none(),
            };
        }
        let (window, open) = match focus {
            Focus::Take => self.open_child(kind),
            Focus::Keep => {
                let (window, open) = self.windows.open_child_returning_focus(kind);
                (window, open.map(Message::Windows))
            }
        };
        self.script_windows.open(window, shown);
        open
    }

    /// Opens a dialog window of `kind`: centered over the main window at the size last used
    /// for its kind (`child_window`). The only way dialog windows open.
    fn open_child(&mut self, kind: ChildKind) -> (window::Id, Task<Message>) {
        let (window, open) = self.windows.open_child(kind);
        (window, open.map(Message::Windows))
    }

    /// The settings window, unless it is closing.
    fn settings_window(&self) -> Option<window::Id> {
        let registry = self.windows.registry();
        registry.ids_with_role(WindowRole::Settings).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        })
    }

    /// Opens the settings window, or focuses it when it is already open. The OS or the title
    /// bar closes it directly, so it does not ask first.
    fn open_settings(&mut self) -> Task<Message> {
        if let Some(window) = self.settings_window() {
            return self.windows.focus_window(window).map(Message::Windows);
        }
        self.settings.sync_updates(&self.updates);
        self.settings
            .set_credentials(self.session_lock.credential_names());
        if let (Some(interface), Some(terminal)) = (
            Fonts::shared().installed_families(false),
            Fonts::shared().installed_families(true),
        ) {
            self.settings.set_font_families(interface, terminal);
        }
        self.sync_settings_panels();
        self.open_child(ChildKind::Settings).1
    }

    /// [`open_settings`](Self::open_settings) showing the section that holds `row`, scrolled to
    /// the row with its control focused.
    fn open_settings_at(&mut self, row: settings_screen::RowId) -> Task<Message> {
        self.settings.reveal(row);
        // The page that shows the row is drawn after this update; the operations wait one hop.
        let show = Task::future(async {}).then(move |()| SettingsModel::show_row(row));
        Task::batch([self.open_settings(), show])
    }

    /// The first window of `role` that is not closing.
    fn open_window_of(&self, role: WindowRole) -> Option<window::Id> {
        let registry = self.windows.registry();
        registry.ids_with_role(role).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        })
    }

    /// The keyboard shortcuts window, when one is open.
    fn keymaps_window(&self) -> Option<window::Id> {
        self.open_window_of(WindowRole::Keymaps)
    }

    /// Closes the keyboard shortcuts window when it is open, otherwise opens it.
    fn toggle_keymaps(&mut self) -> Task<Message> {
        match self.keymaps_window() {
            Some(window) => self.windows.close_window(window).map(Message::Windows),
            None => self.open_child(ChildKind::Keymaps).1,
        }
    }

    /// Opens the send text options window for the button the profile editors named, or focuses
    /// the open one (which then inserts into that button).
    fn open_send_options(&mut self) -> Task<Message> {
        if let Some(window) = self.open_window_of(WindowRole::SendOptions) {
            return self.windows.focus_window(window).map(Message::Windows);
        }
        self.open_child(ChildKind::SendOptions).1
    }

    /// Keeps the send text options window and its button together: the window closes once the
    /// button, its bar or the button bar tab is gone, and a window that went away forgets the
    /// button.
    fn sync_send_options_window(&mut self) -> Task<Message> {
        let window = self.open_window_of(WindowRole::SendOptions);
        match (self.profile_editors.options_target_name(), window) {
            (None, Some(window)) => self.windows.close_window(window).map(Message::Windows),
            (Some(_), None) => {
                self.profile_editors.clear_options_target();
                Task::none()
            }
            _ => Task::none(),
        }
    }

    /// Opens the session log file name help window, or focuses it when it is already open.
    fn open_log_format_help(&mut self) -> Task<Message> {
        if let Some(window) = self.open_window_of(WindowRole::LogFormatHelp) {
            return self.windows.focus_window(window).map(Message::Windows);
        }
        self.open_child(ChildKind::LogFormatHelp).1
    }

    /// Whether any window has a tab of the saved session `session` (terminal, RDP or VNC).
    fn has_open_tabs(&self, session: SessionId) -> bool {
        self.windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .filter_map(|tab| tab.session())
            .any(|key| saved_session_id(key) == Some(session))
    }

    /// The profile editors window, unless it is closing.
    fn profiles_window(&self) -> Option<window::Id> {
        let registry = self.windows.registry();
        registry.ids_with_role(WindowRole::Profiles).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        })
    }

    /// Opens the button bar editor on `bar`. An editor open on another tab with unsaved changes
    /// asks first and, once they are discarded, shows the tab with the bar chosen.
    fn edit_button_bar(&mut self, bar: transitus_core::model::ButtonBarId) -> Task<Message> {
        self.route(Message::ProfileEditors(profile_editors::Message::EditBar(
            bar,
        )))
    }

    /// Hands a message to the profile editors. Opening them opens their window, or focuses it
    /// when it is already open; a type asked for then is a tab switch, which asks first when
    /// the open profile has unsaved changes.
    fn route_profile_editors(&mut self, message: profile_editors::Message) -> Task<Message> {
        let opening = matches!(
            message,
            profile_editors::Message::Open(_)
                | profile_editors::Message::Show
                | profile_editors::Message::EditBar(_)
        );
        if opening || matches!(message, profile_editors::Message::Switch(_)) {
            self.refresh_profile_editor_offers();
        }
        let window = self.profiles_window();
        self.profile_editors.set_window(window);
        let message = match message {
            profile_editors::Message::Open(ty) if window.is_some() => {
                profile_editors::Message::Switch(ty)
            }
            message => message,
        };
        let mut task = self
            .profile_editors
            .update(message)
            .map(Message::ProfileEditors);
        if let Some(share) = self.profile_editors.take_list_split() {
            self.panels.set_profile_list_split(share);
        }
        if self.profile_editors.take_credential_request() {
            task = Task::batch([task, self.open_vault_manager()]);
        }
        if self.profile_editors.take_options_request() {
            task = Task::batch([task, self.open_send_options()]);
        }
        if !self.profile_editors.take_changes().is_empty() {
            self.reapply_profiles();
        }
        match (opening, window) {
            (false, _) => task,
            (true, Some(window)) => Task::batch([
                self.windows.focus_window(window).map(Message::Windows),
                task,
            ]),
            // The first focus request has to find the window's widgets.
            (true, None) => self.open_child(ChildKind::Profiles).1.chain(task),
        }
    }

    /// Makes every open terminal, RDP and VNC tab resolve its profiles again, after a change the
    /// profile editors, a script or an import made.
    fn reapply_profiles(&mut self) {
        self.sessions.reapply_profiles(
            self.settings.effective(),
            self.settings.locked(),
            &mut self.windows,
        );
        self.rdp.reapply_profiles(&mut self.windows);
        let sessions = &self.sessions;
        let chains = |username: &str, tab| sessions.chain_connector(username, tab);
        let env = Self::vnc_env(sessions, &self.session_lock, &self.settings, &chains);
        self.vnc.reapply_profiles(&env, &mut self.windows);
    }

    /// The theme editor window, unless it is closing.
    fn theme_editor_window(&self) -> Option<window::Id> {
        let registry = self.windows.registry();
        registry.ids_with_role(WindowRole::ThemeEditor).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        })
    }

    /// Opens the theme editor on the custom theme `id`, or on a new theme that starts as a copy
    /// of the theme in use. When the editor is already open its window comes forward instead; a
    /// request for another theme then asks first if there are unsaved edits.
    fn open_theme_editor(&mut self, id: Option<&str>) -> Task<Message> {
        let subject = match id {
            None => theme_editor::Subject::New {
                base: self.active_theme().spec(),
            },
            Some(id) => match self
                .themes
                .get(id)
                .and_then(|theme| Some((theme.spec(), theme.path.clone()?)))
            {
                Some((spec, path)) => theme_editor::Subject::Edit { spec, path },
                None => return Task::none(),
            },
        };
        let can_use = !self.settings.locked().theme;
        let window = self.theme_editor_window();
        let task = self
            .theme_editors
            .show(subject, can_use)
            .map(Message::ThemeEditor);
        match window {
            Some(window) => Task::batch([
                self.windows.focus_window(window).map(Message::Windows),
                task,
            ]),
            // The first focus request has to find the window's widgets.
            None => self.open_child(ChildKind::ThemeEditor).1.chain(task),
        }
    }

    /// Hands a message to the theme editor. A theme it saved is loaded at once (the whole app
    /// takes it if it is the one in use) and, when the user asked, selected.
    fn route_theme_editor(&mut self, message: theme_editor::Message) -> Task<Message> {
        let env = theme_editor::Env {
            store: &self.theme_store,
            catalog: &self.themes,
        };
        let update = self.theme_editors.update(message, &env);
        let task = update.task.map(Message::ThemeEditor);
        if let Some(saved) = update.saved {
            self.reload_themes();
            if saved.select {
                self.settings
                    .update(settings_screen::Message::CustomThemeSelected(saved.id));
            }
        }
        task
    }

    /// Keeps the theme editor and its window together: the window closes once the editor is,
    /// and a window that went away takes the editor with it.
    fn sync_theme_editor_window(&mut self) -> Task<Message> {
        match (self.theme_editors.is_open(), self.theme_editor_window()) {
            (false, Some(window)) => self.windows.close_window(window).map(Message::Windows),
            (true, None) => {
                self.theme_editors.close();
                Task::none()
            }
            _ => Task::none(),
        }
    }

    /// The update window, unless it is closing.
    fn update_window(&self) -> Option<window::Id> {
        let registry = self.windows.registry();
        registry.ids_with_role(WindowRole::Update).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        })
    }

    /// Opens the update window on what the update needs now (the status bar notice and Settings'
    /// Update now), or brings it forward when it is open. Nothing opens while there is nothing
    /// to show.
    fn open_update_window(&mut self) -> Task<Message> {
        let task = self
            .updates
            .update(updates::Message::Open, &self.windows)
            .map(Message::Updates);
        if !self.updates.window_open() {
            return task;
        }
        match self.update_window() {
            Some(window) => Task::batch([
                self.windows.focus_window(window).map(Message::Windows),
                task,
            ]),
            // The first focus request has to find the window's widgets.
            None => self.open_child(ChildKind::Update).1.chain(task),
        }
    }

    /// Keeps the update window and the update UI together: the window closes once the update
    /// has nothing left to show or the user closed it, and a window the OS closed closes the UI.
    fn sync_update_window(&mut self) -> Task<Message> {
        match (self.updates.window_open(), self.update_window()) {
            (false, Some(window)) => self.windows.close_window(window).map(Message::Windows),
            (true, None) => self.updates.window_closed().map(Message::Updates),
            _ => Task::none(),
        }
    }

    /// Deletes the custom theme `id`: its file, the user's selection of it and an editor open
    /// on it. A theme in use falls back to the chosen built-in.
    fn delete_theme(&mut self, id: &str) {
        let Some(path) = self.themes.get(id).and_then(|theme| theme.path.clone()) else {
            return;
        };
        if let Err(error) = self.theme_store.delete(&path) {
            self.sessions
                .notify(strings::theme_delete_failed(&strings::theme_store_error(
                    &error,
                )));
            return;
        }
        self.theme_editors.theme_deleted(id);
        self.settings.forget_custom_theme(id);
        self.reload_themes();
    }

    /// Deletes a theme file that failed to load; any other path is ignored.
    fn delete_theme_file(&mut self, path: &Path) {
        if !self
            .themes
            .errors
            .iter()
            .any(|failure| failure.path == path)
        {
            return;
        }
        if let Err(error) = self.theme_store.delete(path) {
            self.sessions
                .notify(strings::theme_delete_failed(&strings::theme_store_error(
                    &error,
                )));
            return;
        }
        self.reload_themes();
    }

    /// The credential manager window, unless it is closing.
    fn credentials_window(&self) -> Option<window::Id> {
        let registry = self.windows.registry();
        registry.ids_with_role(WindowRole::Credentials).find(|&id| {
            registry
                .info(id)
                .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
        })
    }

    /// Opens the credential manager window, or focuses it when it is already open. A locked
    /// vault or none asks first (unlock or "Create vault", drawn on the main window, which comes
    /// forward); the window opens once the vault is unlocked.
    fn open_vault_manager(&mut self) -> Task<Message> {
        self.session_lock.set_script_offers(
            self.automation.script_names(),
            self.automation.script_identities(),
        );
        match self.session_lock.open_manager() {
            ManagerOpening::Manager(task) => {
                let task = task.map(Message::VaultManager);
                match self.credentials_window() {
                    Some(window) => self.windows.focus_window(window).map(Message::Windows),
                    // The list's first focus request has to find the window's widgets.
                    None => self.open_child(ChildKind::Credentials).1.chain(task),
                }
            }
            ManagerOpening::Unlock(task) => self.on_main_window(task.map(Message::VaultUnlock)),
            ManagerOpening::Setup(task) => self.on_main_window(task.map(Message::VaultSetup)),
        }
    }

    /// `task` after the main window has come forward.
    fn on_main_window(&mut self, task: Task<Message>) -> Task<Message> {
        let main = self.windows.main_window();
        self.windows
            .focus_window(main)
            .map(Message::Windows)
            .chain(task)
    }

    /// The import and export window, unless it is closing.
    fn import_export_window(&self) -> Option<window::Id> {
        let registry = self.windows.registry();
        registry
            .ids_with_role(WindowRole::ImportExport)
            .find(|&id| {
                registry
                    .info(id)
                    .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
            })
    }

    /// Opens the import and export window in `direction`; an open one comes forward and switches
    /// to it (unless its current mode is busy).
    fn open_import_export(&mut self, direction: import_export::Direction) -> Task<Message> {
        let window = self.import_export_window();
        let vault = self.session_lock.state();
        let sync = self
            .import_export
            .set_vault(vault, self.session_lock.vault())
            .map(Message::ImportExport);
        let Some(task) = self.import_export.show(direction) else {
            return sync;
        };
        let task = Task::batch([sync, task.map(Message::ImportExport)]);
        match window {
            Some(window) => Task::batch([
                self.windows.focus_window(window).map(Message::Windows),
                task,
            ]),
            // The first focus request has to find the window's widgets.
            None => self.open_child(ChildKind::ImportExport).1.chain(task),
        }
    }

    /// Hands a message to the import and export window and carries out what it asks for.
    fn route_import_export(&mut self, message: import_export::Message) -> Task<Message> {
        let window = self.import_export_window();
        let update = self.import_export.update(message, window);
        let task = update.task.map(Message::ImportExport);
        match update.request {
            Some(import_export::Request::UnlockVault) => {
                let unlock = self
                    .session_lock
                    .update(session_lock::Message::OpenUnlock)
                    .map(Message::VaultUnlock);
                Task::batch([task, self.on_main_window(unlock)])
            }
            // An import changed the settings file (the settings path reads it and applies it)
            // and wrote profiles (open tabs resolve them again).
            Some(import_export::Request::ImportApplied { settings, profiles }) => {
                let reload = if settings {
                    self.route(Message::Settings(settings_screen::Message::Reload))
                } else {
                    Task::none()
                };
                if profiles {
                    self.reapply_profiles();
                }
                Task::batch([task, reload])
            }
            None => task,
        }
    }

    /// Keeps the import and export window and its state together (the window closes once the
    /// state is gone, and a window that went away takes the state with it) and hands the open
    /// window the vault's state.
    fn sync_import_export_window(&mut self) -> Task<Message> {
        match (self.import_export.is_open(), self.import_export_window()) {
            (false, Some(window)) => self.windows.close_window(window).map(Message::Windows),
            (true, None) => {
                self.import_export.close();
                Task::none()
            }
            (true, Some(_)) => self
                .import_export
                .set_vault(self.session_lock.state(), self.session_lock.vault())
                .map(Message::ImportExport),
            (false, None) => Task::none(),
        }
    }

    /// The blur that follows `message` when it says the main window lost focus. It waits for
    /// the focus to settle, so the arrival can tell a move to another application from one to
    /// a dialog or viewer of the app.
    fn blur_after(&self, message: &window_modes::Message) -> Task<Message> {
        if message.unfocuses(self.windows.main_window()) {
            // The timer is made on the executor, not here, where no runtime may be current.
            let settle = async { tokio::time::sleep(BLUR_SETTLE).await };
            Task::perform(settle, |()| Message::Blur(panels::BlurCause::WindowUnfocus))
        } else {
            Task::none()
        }
    }

    /// Whether `message` says the profile editors' window gained keyboard focus.
    fn is_profiles_focus(&self, message: &Message) -> bool {
        matches!(
            message,
            Message::Windows(window_modes::Message::Window(windows::Message::Event(
                window,
                window::Event::Focused
            ))) if Some(*window) == self.profiles_window()
        )
    }

    /// Gives the open profile editors the script library and the vault's credentials as they are
    /// now, so a button bar editor does not offer what it saw when it opened, and the session
    /// fields the administrator locks for the protocol profile forms.
    fn refresh_profile_editor_offers(&mut self) {
        let names = self.automation.script_names();
        let params = names
            .as_deref()
            .map(|names| self.automation.script_params(names))
            .unwrap_or_default();
        self.session_lock
            .set_script_offers(names.clone(), self.automation.script_identities());
        self.profile_editors.refresh_scripts(names);
        self.profile_editors
            .refresh_hidden_scripts(self.automation.hidden_script_names());
        self.profile_editors.refresh_script_params(params);
        self.profile_editors
            .set_scoped_scripts(self.scoped_script_offer());
        self.profile_editors
            .refresh_credentials(self.session_lock.credential_names());
        self.profile_editors
            .set_field_policy(self.session_field_policy());
        self.profile_editors
            .set_list_split(Some(self.panels.profile_list_split()));
    }

    /// The scripts whose parameters the Script parameters section of a session or protocol
    /// profile editor offers; `None` before the automation opened.
    fn scoped_script_offer(&self) -> Option<session_editor::ScriptOffer> {
        let store = self.automation.scope_store()?;
        let scripts = self
            .scripts_panel()?
            .all_details()
            .iter()
            .filter_map(session_editor::OfferedScript::of)
            .collect();
        Some(session_editor::ScriptOffer { scripts, store })
    }

    /// The session fields the administrator policy locks and the defaults it manages, as the
    /// editors and a connect read them.
    fn session_field_policy(&self) -> FieldPolicy {
        let (effective, locked) = (self.settings.effective(), self.settings.locked());
        FieldPolicy::from_settings(locked, SessionLogPolicy::from_settings(effective, locked))
            .with_baseline(PolicyBaseline::from_settings(effective, locked))
            .with_scrollback_cap(effective.terminal_scrollback_cap)
    }

    /// Gives every open session editor and the open profile editors the vault's credentials
    /// again (they changed).
    fn refresh_editor_credentials(&mut self) {
        if self.profile_editors.is_open() {
            self.profile_editors
                .refresh_credentials(self.session_lock.credential_names());
        }
        if !self.session_editors.is_empty() {
            self.session_editors
                .set_credentials(&self.session_lock.credential_names());
        }
        if !self.bulk_editors.is_empty() {
            self.bulk_editors
                .set_credentials(&self.session_lock.credential_names());
        }
        if self.settings_window().is_some() {
            self.settings
                .set_credentials(self.session_lock.credential_names());
        }
    }

    /// What the bulk editor needs from the rest of the app: the fields the administrator policy
    /// locks, and the session tree's index of the saved sessions for the jump host picker
    /// (`None` while the tree has no current copy).
    fn session_editor_inputs(&self) -> (FieldPolicy, Option<Vec<session_editor::SessionInfo>>) {
        (self.session_field_policy(), self.session_index())
    }

    /// The session tree's index of the saved sessions for the jump host picker; `None` while
    /// the tree has no current copy.
    fn session_index(&self) -> Option<Vec<session_editor::SessionInfo>> {
        self.panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .and_then(SessionTree::session_index)
    }

    fn active_theme(&self) -> &theme::AppTheme {
        let effective = self.settings.effective();
        self.themes.resolve(
            effective.theme,
            self.system_mode,
            self.system_contrast,
            effective.custom_theme.as_deref(),
        )
    }

    /// Loads the theme files again and hands the custom theme names to the settings screen. The
    /// views read the active theme on every draw, so nothing else needs refreshing.
    fn reload_themes(&mut self) {
        self.themes.reload(self.settings.config_dir());
        self.settings.set_custom_themes(self.themes.custom_names());
        self.settings.set_broken_themes(self.themes.error_paths());
    }

    /// Reads the OS reduced-motion setting off the UI thread (the Linux tools may take their time
    /// limit to answer).
    fn read_system_motion() -> Task<Message> {
        Task::perform(
            async {
                tokio::task::spawn_blocking(SystemMotion::detect)
                    .await
                    .unwrap_or_default()
            },
            Message::SystemMotion,
        )
    }

    /// Re-reads the OS high-contrast setting if the chosen theme follows it.
    fn refresh_system_contrast(&mut self) {
        self.system_contrast
            .refresh(self.settings.effective().theme);
    }

    /// Opens a VNC tab when `action` connects a VNC session; `None` for anything else.
    fn vnc_action(&mut self, action: &session_tree::Action) -> Option<Task<Message>> {
        let sessions = &self.sessions;
        let chains = |username: &str, tab| sessions.chain_connector(username, tab);
        let env = Self::vnc_env(sessions, &self.session_lock, &self.settings, &chains);
        let opened = match action {
            session_tree::Action::Connect(id) => {
                self.vnc.connect_saved(*id, &env, &mut self.windows)?
            }
            session_tree::Action::QuickConnect(request) => {
                self.vnc.connect_quick(request, &env, &mut self.windows)?
            }
            _ => return None,
        };
        // Like a new terminal tab: the keyboard leaves the session tree for the new tab.
        let focus = match opened.error {
            Some(error) => {
                self.sessions.notify(error);
                Task::none()
            }
            None if self.windows.mode() == WindowMode::Central => self.panels.focus_workspace(),
            None => Task::none(),
        };
        let tabs = Task::batch([
            opened.task.map(Message::Vnc),
            opened.windows.map(Message::Windows),
        ]);
        Some(Task::batch([tabs, focus, self.after_windows_changed()]))
    }

    /// What connecting a VNC tab reads from the rest of the app.
    fn vnc_env<'a>(
        sessions: &'a Sessions,
        session_lock: &SessionLock,
        settings: &'a SettingsModel,
        chains: &'a dyn Fn(&str, Option<TabId>) -> Option<ChainConnector>,
    ) -> crate::vnc::ConnectEnv<'a> {
        crate::vnc::ConnectEnv {
            data_dir: sessions.data_dir(),
            vault: session_lock.vault(),
            sources: session_lock.sources().clone(),
            proxy: &settings.effective().proxy,
            locked_proxy: settings.locked().proxy,
            forbid_changed_identity_update: settings.effective().forbid_changed_identity_update,
            profiles: ProfileInputs::with_vault(session_lock.vault_slot()),
            chains,
            chain_source: sessions.chain_source(),
        }
    }

    /// Reconnects the VNC tabs of a layout just restored into `window`.
    fn vnc_restore(&mut self, window: window::Id) -> Task<Message> {
        let sessions = &self.sessions;
        let chains = |username: &str, tab| sessions.chain_connector(username, tab);
        let env = Self::vnc_env(sessions, &self.session_lock, &self.settings, &chains);
        let restored = self.vnc.restore(window, &env, &mut self.windows);
        for notice in restored.notices {
            self.sessions.notify(notice);
        }
        restored.task.map(Message::Vnc)
    }
}

/// Starts the GUI and blocks until it exits.
pub fn run(
    paths: AppPaths,
    vault: VaultAtStart,
    graphics: GraphicsSignals,
    log: Option<LogHandle>,
    typography: &TypographySettings,
) -> iced::Result {
    // The system font scan takes about a second; overlap it with window and GPU start-up.
    Fonts::prewarm();
    let ui = theme::UiTypography::resolve(
        &typography.ui_font_family,
        typography.ui_font_size,
        |family| Fonts::shared().with(|fonts| fonts.has_family(family)),
    );
    // iced may call the boot function more than once in principle, but `Vault` cannot be
    // cloned, so the first call takes it.
    let vault = Mutex::new(Some(vault));
    let daemon = iced::daemon(
        move || {
            let vault = vault
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .unwrap_or_default();
            App::boot(&paths, vault, graphics.clone(), log.clone())
        },
        App::update,
        App::view,
    );
    let daemon = theme::FONT_FILES
        .into_iter()
        .fold(daemon, |daemon, font| daemon.font(font))
        .font(crate::widgets::icon::ICON_FONT_FILE)
        .default_font(ui.font)
        .title(App::title)
        .theme(App::theme)
        .subscription(App::subscription);
    #[cfg(not(feature = "screenshots"))]
    let daemon = daemon.scale_factor(move |_: &App, _| ui.scale);
    // Screenshot runs scale the layout so the PNGs come out at the asked scale (dev_screenshots).
    #[cfg(feature = "screenshots")]
    let daemon = daemon.scale_factor(App::screenshot_scale);
    let result = daemon.run();
    // The loop is over; stop the update service and start the new version when asked.
    updates::finish_exit();
    result
}

#[cfg(test)]
mod tests {
    use iced::Color;
    use iced::widget::text_editor;
    use transitus_core::settings::{LockedFields, Osc52Policy, ThemeChoice};

    use super::*;
    use crate::session::spec::SessionKey;
    use crate::session_lock::VaultSlot;

    pub(super) fn app_in(dir: &tempfile::TempDir, locked: LockedFields) -> App {
        let loaded = SettingsModel::load(dir.path());
        let settings = SettingsModel::from_resolved(
            dir.path().to_owned(),
            loaded.effective().clone(),
            locked,
            Vec::new(),
        );
        let mut app = App::with_parts(
            settings,
            ThemeCatalog::builtin(),
            None,
            ChildWindows::default(),
        )
        .0;
        // The main workspace starts empty; most tests need a terminal that holds the keyboard.
        let main = app.windows.main_window();
        let terminal = crate::widgets::terminal::Terminal::interim(app.escape_policy.clone());
        app.windows
            .workspace_mut(main)
            .expect("main workspace")
            .open_terminal("Terminal 1", None, terminal);
        app
    }

    // ---- Renderer health and relaunch ----

    fn health_app(dir: &tempfile::TempDir) -> App {
        let mut app = app_in(dir, LockedFields::default());
        // Not the process-wide recovery state, which other tests and the real renderer share.
        app.render_health = RenderHealth::starting_at(&RecoverySnapshot::default());
        app
    }

    fn observe_at(
        app: &mut App,
        start: std::time::Instant,
        secs: u64,
        recovery: &RecoverySnapshot,
    ) -> Task<Message> {
        let events = app.render_health.observe(
            start + std::time::Duration::from_secs(secs),
            recovery,
            &transitus_core::logging::GraphicsSnapshot::default(),
        );
        app.apply_health_events(events)
    }

    #[test]
    fn a_rebuilt_display_adds_exactly_one_notice_and_no_pill() {
        use transitus_gpu_recovery::Outcome;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = health_app(&dir);
        let start = std::time::Instant::now();
        let mut recovery = RecoverySnapshot {
            loss_generation: 1,
            ..RecoverySnapshot::default()
        };
        let _ = observe_at(&mut app, start, 0, &recovery);
        assert_eq!(app.sessions.prompt_count(), 0, "a loss alone says nothing");

        recovery.outcome_version = 1;
        recovery.outcome = Some(Outcome::Rebuilt {
            backend: "Dx12".into(),
            adapter: "GPU".into(),
        });
        let _ = observe_at(&mut app, start, 1, &recovery);
        let _ = observe_at(&mut app, start, 2, &recovery);
        let _ = observe_at(&mut app, start, 3, &recovery);

        assert_eq!(app.sessions.prompt_count(), 1);
        assert!(app.no_graphics_pill().is_none());
    }

    #[test]
    fn the_no_graphics_pill_shows_only_while_degraded() {
        use transitus_gpu_recovery::Outcome;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = health_app(&dir);
        let start = std::time::Instant::now();
        assert!(app.no_graphics_pill().is_none());

        let mut recovery = RecoverySnapshot {
            loss_generation: 1,
            outcome_version: 1,
            outcome: Some(Outcome::Degraded {
                backend: "tiny-skia".into(),
            }),
        };
        let _ = observe_at(&mut app, start, 0, &recovery);
        assert!(app.no_graphics_pill().is_some());
        assert_eq!(
            app.sessions.prompt_count(),
            0,
            "degraded is a pill, not a notice"
        );

        recovery.outcome_version = 2;
        recovery.outcome = Some(Outcome::Rebuilt {
            backend: "Dx12".into(),
            adapter: "GPU".into(),
        });
        let _ = observe_at(&mut app, start, 5, &recovery);
        assert!(app.no_graphics_pill().is_none());
        // Leave the shared flag as the other tests expect it.
        assert!(RenderHealth::shaders_available());
    }

    #[test]
    fn relaunching_after_a_gpu_loss_closes_without_the_exit_question_and_sets_the_exit_slot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = health_app(&dir);
        let main = app.windows.main_window();
        let live = crate::widgets::terminal::Terminal::interim(app.escape_policy.clone());
        app.windows
            .workspace_mut(main)
            .expect("main workspace")
            .open_terminal("Live", Some("live-session".into()), live);

        let _ = app.update(Message::RelaunchAfterGpuLoss(RelaunchReason::RebuildGaveUp));

        assert!(
            app.windows.pending_exit().is_none(),
            "no question: a dead renderer cannot draw it"
        );
        assert!(updates::ExitSlot::process().gpu_relaunch_requested());
    }

    #[test]
    fn a_start_after_a_gpu_reset_restores_the_saved_tabs_without_an_offer_and_says_so() {
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let mut earlier = app_in(&dir, LockedFields::default());
            earlier.windows.load_persisted(dir.path());
            for key in ["saved-1", "saved-2"] {
                let _ = earlier.windows.open_session(
                    "remote",
                    Some(key.into()),
                    workspace::Content::Placeholder { kind: "x".into() },
                );
            }
        }
        let mut app = app_in(&dir, LockedFields::default());
        app.windows.load_persisted(dir.path());

        let _ = app.after_gpu_reset_start();

        let main = app.windows.main_window();
        let keys: Vec<Option<&str>> = app
            .windows
            .workspace(main)
            .expect("main workspace")
            .tabs()
            .map(workspace::Tab::session)
            .collect();
        assert!(
            keys.contains(&Some("saved-1")) && keys.contains(&Some("saved-2")),
            "{keys:?}"
        );
        assert_eq!(app.sessions.prompt_count(), 1, "the notice");
    }

    fn background(app: &App) -> Color {
        app.theme(app.windows.main_window()).palette().background
    }

    #[test]
    fn choosing_the_light_theme_changes_the_rendered_colors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let dark = background(&app);

        let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
            ThemeChoice::Light,
        )));

        assert_ne!(background(&app), dark);
        assert_eq!(app.active_theme().id, theme::LIGHT_ID);
    }

    #[test]
    fn choosing_a_high_contrast_theme_changes_the_page_and_the_terminal_colors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        assert_eq!(app.active_theme().terminal_theme().ansi, None);

        for (choice, id, page) in [
            (
                ThemeChoice::HighContrastDark,
                theme::HIGH_CONTRAST_DARK_ID,
                Color::BLACK,
            ),
            (
                ThemeChoice::HighContrastLight,
                theme::HIGH_CONTRAST_LIGHT_ID,
                Color::WHITE,
            ),
        ] {
            let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
                choice,
            )));

            assert_eq!(app.active_theme().id, id);
            assert_eq!(background(&app), page);
            assert!(app.active_theme().terminal_theme().ansi.is_some());
            assert_eq!(app.settings.effective().theme, choice, "the choice is kept");
        }
    }

    #[test]
    fn the_os_contrast_is_read_only_after_opting_in_to_follow_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.system_contrast = SystemContrast::HighLight;

        // Any other choice drops a stale reading instead of keeping it.
        let _ = app.update(Message::SystemThemeMode(Mode::Dark));
        assert_eq!(app.system_contrast, SystemContrast::Normal);
        assert_eq!(app.active_theme().id, theme::DARK_ID);

        // Opting in reads the OS; this machine's answer is whatever it is, and the theme follows
        // that answer rather than a fixed one.
        let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
            ThemeChoice::SystemHighContrast,
        )));
        let expected = app.themes.resolve(
            ThemeChoice::SystemHighContrast,
            app.system_mode,
            SystemContrast::detect(),
            None,
        );
        assert_eq!(app.active_theme().id, expected.id);
    }

    #[test]
    fn a_changed_os_contrast_reading_updates_the_theme_only_while_it_is_followed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let watching =
            |app: &App| ContrastWatch::subscription(app.settings.effective().theme).units();
        assert_eq!(watching(&app), 0, "no polling for the default choice");

        let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
            ThemeChoice::SystemHighContrast,
        )));
        assert_eq!(watching(&app), 1);
        let _ = app.update(Message::SystemContrastRead(SystemContrast::Normal));
        let normal = app.active_theme().id.clone();

        let _ = app.update(Message::SystemContrastRead(SystemContrast::HighDark));
        assert_eq!(app.system_contrast, SystemContrast::HighDark);
        let high = app.active_theme().id.clone();
        assert_ne!(high, normal, "the theme follows the new reading");

        let _ = app.update(Message::SystemContrastRead(SystemContrast::HighDark));
        assert_eq!(
            app.active_theme().id,
            high,
            "an unchanged reading changes nothing"
        );

        let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
            ThemeChoice::Dark,
        )));
        assert_eq!(watching(&app), 0);
        let _ = app.update(Message::SystemContrastRead(SystemContrast::HighLight));
        assert_eq!(
            app.system_contrast,
            SystemContrast::Normal,
            "a reading that arrives after opting out is dropped"
        );
        assert_eq!(app.active_theme().id, theme::DARK_ID);
    }

    #[test]
    fn a_locked_theme_cannot_be_changed_through_the_message_route() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(
            &dir,
            LockedFields {
                theme: true,
                ..LockedFields::default()
            },
        );
        let dark = background(&app);

        let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
            ThemeChoice::Light,
        )));

        assert_eq!(background(&app), dark);
    }

    #[test]
    fn a_selected_custom_theme_is_applied_and_deleting_it_falls_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let spec = app.themes.get(theme::LIGHT_ID).expect("light").spec();
        let custom = theme::ThemeSpec {
            id: "sunset".to_owned(),
            name: "Sunset".to_owned(),
            ..spec
        };
        let path = app
            .theme_store
            .save(&custom, None, None, &app.themes)
            .expect("save");
        app.reload_themes();

        let _ = app.update(Message::Settings(
            settings_screen::Message::CustomThemeSelected("sunset".to_owned()),
        ));
        assert_eq!(app.active_theme().id, "sunset");
        assert_eq!(app.active_theme().name, "Sunset");

        app.theme_store.delete(&path).expect("delete");
        app.reload_themes();
        assert_eq!(app.active_theme().id, theme::DARK_ID, "back to the choice");
        assert_eq!(
            app.settings.effective().custom_theme.as_deref(),
            Some("sunset"),
            "the stale id stays in the settings and is ignored"
        );
    }

    #[test]
    fn the_os_light_mode_only_matters_for_the_system_choice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let dark = background(&app);

        let _ = app.update(Message::SystemThemeMode(Mode::Light));
        assert_eq!(
            background(&app),
            dark,
            "the default choice is Dark, not System"
        );

        let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
            ThemeChoice::System,
        )));
        assert_ne!(background(&app), dark);
    }

    #[test]
    fn a_strict_policy_loaded_at_start_reaches_the_shared_escape_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut effective = SettingsModel::load(dir.path()).effective().clone();
        effective.escape_strict_mode = true;
        let locked = LockedFields {
            escape_strict_mode: true,
            ..LockedFields::default()
        };
        let settings =
            SettingsModel::from_resolved(dir.path().to_owned(), effective, locked, Vec::new());

        let (app, _) = App::with_parts(
            settings,
            ThemeCatalog::builtin(),
            None,
            ChildWindows::default(),
        );

        assert!(app.escape_policy.get().is_strict());
        let plain = tempfile::tempdir().expect("tempdir");
        assert!(
            !app_in(&plain, LockedFields::default())
                .escape_policy
                .get()
                .is_strict()
        );
    }

    #[test]
    fn a_settings_change_reaches_the_shared_escape_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let terminal_copy = app.escape_policy.clone();
        assert_eq!(terminal_copy.get().osc52_write_policy(), Osc52Policy::Allow);

        let _ = app.update(Message::Settings(settings_screen::Message::Osc52Selected(
            Osc52Policy::Deny,
        )));

        assert_eq!(terminal_copy.get().osc52_write_policy(), Osc52Policy::Deny);
    }

    #[test]
    fn the_protocol_defaults_button_opens_the_protocols_tab_of_the_profile_editors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());

        let opened = app.update(Message::Settings(
            settings_screen::Message::OpenProtocolProfiles,
        ));

        assert!(opened.units() > 0, "a window is requested");
        assert_eq!(profiles_windows(&app).len(), 1);
        assert_eq!(
            app.profile_editors.shown_type(),
            Some(profile_editors::ProfileType::Protocols)
        );
        assert!(
            app.settings.take_requests().is_empty(),
            "the request was carried out"
        );
    }

    /// What an input sink received, shared with the test.
    #[derive(Clone, Default)]
    struct Received(std::sync::Arc<Mutex<Vec<u8>>>);

    impl Received {
        fn take(&self) -> Vec<u8> {
            std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    impl crate::widgets::terminal::InputSink for Received {
        fn send(&mut self, bytes: &[u8]) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
        }
    }

    /// The main window's terminal tab, wired to a sink.
    fn main_terminal(app: &mut App) -> (TabId, Received) {
        let main = app.windows.main_window();
        let tab = app
            .windows
            .workspace(main)
            .and_then(|workspace| workspace.tabs().next())
            .map(workspace::Tab::id)
            .expect("the main terminal tab");
        let received = Received::default();
        let terminal = app.windows.terminal_mut(tab).expect("terminal");
        terminal.set_input_sink(Box::new(received.clone()));
        (tab, received)
    }

    /// Lets the app notice what the terminals hold, as after any message.
    fn settle(app: &mut App) {
        let _ = app.update(Message::Focus(FocusMove::Next));
    }

    /// Whether `window` draws the paste review popup (its Cancel button can take focus).
    fn shows_paste_review(app: &App, window: window::Id) -> bool {
        let mut ui = crate::dialogs::keys::harness::Ui::new(app.view(window));
        ui.focus(popup::focus_id(paste_review::SCOPE));
        ui.focused().is_some()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_popup_opens_only_in_the_window_that_owns_the_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        let window = app.windows.find_tab(tab).expect("its window");
        assert_ne!(
            window, main,
            "Session list mode: the tab has its own window"
        );
        app.windows
            .terminal_mut(tab)
            .expect("terminal")
            .paste("one\ntwo");

        settle(&mut app);

        assert!(app.paste_reviews.is_open());
        assert!(app.modal_open());
        assert!(shows_paste_review(&app, window));
        assert!(!shows_paste_review(&app, main), "not over the main window");
    }

    // ---- Dialogs in one window ----

    /// Whether `window` draws a dialog with one of the controls `ids` (the first control of the
    /// dialog takes focus when it is asked to).
    fn shows_dialog(app: &App, window: window::Id, ids: &[&'static str]) -> bool {
        let mut ui = crate::dialogs::keys::harness::Ui::new(app.view(window));
        ids.iter().any(|id| {
            ui.focus(*id);
            ui.focused().is_some()
        })
    }

    const PROMPT_IDS: [&str; 1] = [crate::session::prompt::PROMPT_INPUT_ID];
    const UNLOCK_IDS: [&str; 3] = [
        vault_unlock::PASSWORD_ID,
        vault_unlock::UNLOCK_ID,
        vault_unlock::SKIP_ID,
    ];

    /// Switches to Session list mode and connects an SSH session to each of `hosts`, each in a
    /// window of its own; the connections stay in `Connecting`.
    fn session_windows(app: &mut App, hosts: [&str; 2]) -> [(TabId, window::Id); 2] {
        pick_mode(app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        hosts.map(|host| {
            let before: Vec<_> = app.sessions.tabs().collect();
            let _ = app.session_tree_action(session_tree::Action::QuickConnect(
                session_tree::QuickConnect {
                    protocol: session_tree::QuickProtocol::Ssh,
                    username: Some("alice".into()),
                    host: host.into(),
                    port: 22,
                    port_typed: true,
                },
            ));
            let tab = app
                .sessions
                .tabs()
                .find(|tab| !before.contains(tab))
                .expect("a session tab opened");
            (tab, app.windows.find_tab(tab).expect("its window"))
        })
    }

    /// Puts a trusted-X11 question for `host` in the sessions' prompt queue, asked through a bare
    /// hub: no tab is named, so the host stands in.
    async fn ask_trusted_x11(app: &mut App, host: &str) -> tokio::task::JoinHandle<bool> {
        let (hub, rx) = crate::session::prompt::PromptHub::new();
        ask_trusted_x11_through(app, host, std::sync::Arc::new(hub), rx).await
    }

    /// [`ask_trusted_x11`] asked through `prompter`, whose hub sends its event to `rx`.
    async fn ask_trusted_x11_through(
        app: &mut App,
        host: &str,
        prompter: std::sync::Arc<dyn transitus_ssh::prompt::AuthPrompter>,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<crate::session::prompt::HubEvent>,
    ) -> tokio::task::JoinHandle<bool> {
        use transitus_ssh::prompt::TrustedX11Request;

        let request = TrustedX11Request {
            host: host.into(),
            port: 22,
            warning: "trusted",
        };
        let asking = tokio::spawn(async move { prompter.confirm_trusted_x11(&request).await });
        let event = crate::session::test_support::bounded(rx.recv())
            .await
            .expect("the question");
        let _ = app.update(Message::Session(session::Message::Hub(event)));
        asking
    }

    /// Asks for the username of a quick SSH connect into `tab`, as a restored tab does when the
    /// model has no name for it.
    fn ask_username_for(app: &mut App, tab: TabId, host: &str) {
        let spec = crate::session::spec::ConnectSpec::quick(
            &session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Ssh,
                username: None,
                host: host.into(),
                port: 22,
                port_typed: true,
            },
            &crate::session::spec::no_profiles(),
            &app.settings.effective().proxy,
        )
        .expect("spec");
        let _ = app.sessions.connect_spec(
            spec,
            Some(tab),
            app.settings.effective(),
            app.settings.locked(),
            &mut app.windows,
        );
    }

    fn focus_window(app: &mut App, window: window::Id) {
        let _ = app.update(Message::Windows(window_modes::Message::Window(
            windows::Message::Event(window, window::Event::Focused),
        )));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_prompt_is_drawn_in_the_window_of_the_tab_that_asked_and_nowhere_else() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let [(_, alpha), (_, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
        assert!(alpha != bravo && alpha != main && bravo != main);
        let tab_in = |app: &App, window| {
            let mut ui = crate::dialogs::keys::harness::Ui::new(app.view(window));
            ui.tab();
            ui.focused_position().is_some()
        };
        assert!(tab_in(&app, main), "Tab reaches the main window's widgets");

        let asking = ask_trusted_x11(&mut app, "bravo").await;

        assert!(app.modal_open());
        assert!(shows_dialog(&app, bravo, &PROMPT_IDS), "the asking window");
        assert!(!shows_dialog(&app, alpha, &PROMPT_IDS), "another session");
        assert!(!shows_dialog(&app, main, &PROMPT_IDS), "the main window");
        assert!(app.modal_in(bravo) && !app.modal_in(alpha) && !app.modal_in(main));
        assert!(
            !tab_in(&app, main) && !tab_in(&app, alpha),
            "Tab does not leave the dialog for another window"
        );
        assert_eq!(
            app.chrome_subscription().units(),
            1,
            "shortcuts stay on in the main window"
        );
        assert!(
            app.route_chord(bravo, Chord::Settings).units() == 0,
            "a chord in the window with the dialog is dropped"
        );

        let _ = app.update(Message::Session(session::Message::Prompt(
            session::prompt::Message::TrustedX11(false),
        )));
        assert!(
            !crate::session::test_support::bounded(asking)
                .await
                .expect("answered")
        );
        assert!(!app.modal_open());
        for window in [main, alpha, bravo] {
            assert!(!shows_dialog(&app, window, &PROMPT_IDS));
            assert!(!app.modal_in(window));
        }
    }

    /// A script's question is a dialog in the window of the tab it names, modal like the connect
    /// questions: the terminal behind it gets no keys, and answering it closes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_script_question_is_a_dialog_in_the_window_of_its_tab_and_takes_the_keyboard() {
        use transitus_script::api::{CallOrigin, ConfirmRequest, UiAnswer, UiPrompt};

        const SCRIPT_IDS: [&str; 1] = [crate::automation::prompt::FOCUS_ID];
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let [(_, alpha), (bravo_tab, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
        let _ = app.update(Message::SystemThemeMode(Mode::None));
        assert!(!app.modal_open());
        assert!(!app.modal_in(bravo));

        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let call = automation::HostCall::Ui(Box::new(automation::UiCall {
            id: 1,
            origin: CallOrigin::new("deploy.lua", true),
            prompt: UiPrompt::Confirm(ConfirmRequest {
                tab: Some(transitus_script::api::TabId(bravo_tab.get())),
                ..ConfirmRequest::default()
            }),
            reply: crate::vnc::Reply::new(tx),
        }));
        let _ = app.update(Message::Automation(automation::Message::Event(
            automation::Event::Host(call),
        )));

        assert!(app.modal_open());
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Modal);
        assert!(app.modal_in(bravo), "the window of the tab it names");
        assert!(shows_dialog(&app, bravo, &SCRIPT_IDS));
        for other in [main, alpha] {
            assert!(!app.modal_in(other));
            assert!(!shows_dialog(&app, other, &SCRIPT_IDS));
        }
        assert!(
            app.windows
                .workspace(bravo)
                .is_some_and(|workspace| !workspace.has_keyboard_focus()),
            "the terminal behind the dialog gets no keys"
        );

        let _ = app.update(Message::Automation(automation::Message::Prompt(
            crate::automation::prompt::Message::Cancel,
        )));
        assert_eq!(
            rx.try_recv().expect("answered").expect("an answer"),
            UiAnswer::Dismissed
        );
        assert!(!app.modal_open());
        for window in [main, alpha, bravo] {
            assert!(!app.modal_in(window));
            assert!(!shows_dialog(&app, window, &SCRIPT_IDS));
        }
    }

    /// The VNC questions are dialogs like the SSH and RDP ones: drawn in the asking tab's window
    /// only, modal (the display gets no keys), and the tab's clock waits meanwhile.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_vnc_question_is_a_dialog_in_the_window_of_its_tab_and_takes_the_keyboard() {
        use transitus_rfb::security::{
            Fingerprint, IdentityKind, PresentedIdentity, TrustDecision,
        };

        const VNC_IDS: [&str; 1] = [crate::vnc::prompt::INPUT_ID];
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let [(_, alpha), (_, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
        let closed = crate::session::test_support::ClosedPort::reserve();
        let _ = app.vnc_action(&session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Vnc,
                username: None,
                host: "127.0.0.1".into(),
                port: closed.port(),
                port_typed: true,
            },
        ));
        let tab = app
            .windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .find(|tab| tab.kind() == crate::vnc::tab::KIND)
            .map(workspace::Tab::id)
            .expect("the VNC tab");
        let window = app.windows.find_tab(tab).expect("its window");
        let others: Vec<_> = [main, alpha, bravo]
            .into_iter()
            .filter(|other| *other != window)
            .collect();
        let _ = app.update(Message::SystemThemeMode(Mode::None));
        assert!(!app.modal_open());
        assert!(!app.modal_in(window));

        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let identity = PresentedIdentity {
            host: "127.0.0.1".into(),
            port: closed.port(),
            kind: IdentityKind::TlsCertificate,
            fingerprint: Fingerprint::of(b"cert"),
            display_fingerprint: Fingerprint::of(b"cert").to_string(),
            chain_error: None,
        };
        let _ = app.update(Message::Vnc(crate::vnc::Message::Identity {
            tab,
            generation: 1,
            identity: Box::new(identity),
            previous: None,
            reply: crate::vnc::Reply::new(tx),
        }));

        assert!(app.modal_open());
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Modal);
        assert!(app.modal_in(window), "the asking tab's window");
        assert!(shows_dialog(&app, window, &VNC_IDS));
        for other in &others {
            assert!(!app.modal_in(*other));
            assert!(!shows_dialog(&app, *other, &VNC_IDS));
        }
        assert!(
            app.windows
                .workspace(window)
                .is_some_and(|workspace| !workspace.has_keyboard_focus()),
            "the display behind the dialog gets no keys"
        );
        let (_, vnc) = app
            .windows
            .display_tab_mut::<VncTab>(tab)
            .expect("the VNC tab");
        assert!(vnc.is_asking(), "its connect clock waits");

        let _ = app.update(Message::Vnc(crate::vnc::Message::Prompt(
            crate::vnc::prompt::Message::Trust(TrustDecision::Reject),
        )));
        assert_eq!(rx.try_recv(), Ok(TrustDecision::Reject));
        assert!(!app.modal_open());
        for window in [main, alpha, bravo, window] {
            assert!(!app.modal_in(window));
            assert!(!shows_dialog(&app, window, &VNC_IDS));
        }
        let (_, vnc) = app
            .windows
            .display_tab_mut::<VncTab>(tab)
            .expect("the VNC tab");
        assert!(!vnc.is_asking());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restored_tabs_username_prompt_is_drawn_in_that_tabs_window_and_connects_into_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let [(_, alpha), (tab, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
        let tabs: Vec<_> = app.sessions.tabs().collect();
        for window in [bravo, main, alpha] {
            focus_window(&mut app, window);
        }

        ask_username_for(&mut app, tab, "restored");

        assert!(app.modal_open());
        assert!(shows_dialog(&app, bravo, &PROMPT_IDS), "the tab's window");
        assert!(
            !shows_dialog(&app, alpha, &PROMPT_IDS),
            "the window used last"
        );
        assert!(!shows_dialog(&app, main, &PROMPT_IDS), "the main window");
        assert!(app.modal_in(bravo) && !app.modal_in(alpha) && !app.modal_in(main));

        for message in [
            session::prompt::Message::Input(0, "carol".into()),
            session::prompt::Message::Submit,
        ] {
            let _ = app.update(Message::Session(session::Message::Prompt(message)));
        }

        assert!(!app.modal_open());
        for window in [main, alpha, bravo] {
            assert!(!shows_dialog(&app, window, &PROMPT_IDS));
            assert!(!app.modal_in(window));
        }
        assert_eq!(app.windows.find_tab(tab), Some(bravo), "the same window");
        assert_eq!(app.sessions.tabs().collect::<Vec<_>>(), tabs, "no new tab");
        assert_eq!(
            app.sessions
                .spec(tab)
                .and_then(crate::session::spec::ConnectSpec::username),
            Some("carol"),
            "the answer connects the asking tab"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_host_prompt_no_tab_connects_for_is_drawn_in_the_window_used_last() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let [(_, alpha), (_, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);

        for last in [alpha, bravo, main] {
            focus_window(&mut app, last);
            let asking = ask_trusted_x11(&mut app, "nowhere").await;

            for window in [main, alpha, bravo] {
                assert_eq!(
                    shows_dialog(&app, window, &PROMPT_IDS),
                    window == last,
                    "drawn in the window used last only"
                );
                assert_eq!(app.modal_in(window), window == last);
            }
            let _ = app.update(Message::Session(session::Message::Prompt(
                session::prompt::Message::TrustedX11(false),
            )));
            assert!(
                !crate::session::test_support::bounded(asking)
                    .await
                    .expect("answered")
            );
            assert!(!app.modal_open());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_prompt_stamped_with_a_tab_beats_another_window_with_the_same_host() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let [(_, alpha), (tab, bravo)] = session_windows(&mut app, ["shared", "shared"]);
        focus_window(&mut app, alpha);
        let (hub, rx) = crate::session::prompt::PromptHub::new();
        let prompter = std::sync::Arc::new(crate::session::prompt::TabPrompter::new(
            tab,
            std::sync::Arc::new(hub),
        ));

        let asking = ask_trusted_x11_through(&mut app, "shared", prompter, rx).await;

        assert!(shows_dialog(&app, bravo, &PROMPT_IDS), "the stamped tab");
        assert!(
            !shows_dialog(&app, alpha, &PROMPT_IDS),
            "same host, used last"
        );
        assert!(!shows_dialog(&app, main, &PROMPT_IDS));
        assert!(app.modal_in(bravo) && !app.modal_in(alpha) && !app.modal_in(main));
        let _ = app.update(Message::Session(session::Message::Prompt(
            session::prompt::Message::TrustedX11(false),
        )));
        assert!(
            !crate::session::test_support::bounded(asking)
                .await
                .expect("answered")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_notice_goes_to_the_window_used_last_and_the_unlock_follows_the_same_rule() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let [(_, alpha), (_, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
        for window in [alpha, bravo, main, alpha] {
            focus_window(&mut app, window);
        }

        app.sessions.notify("careful".into());

        assert!(shows_dialog(&app, alpha, &PROMPT_IDS));
        assert!(!shows_dialog(&app, bravo, &PROMPT_IDS));
        assert!(!shows_dialog(&app, main, &PROMPT_IDS));
        let _ = app.update(Message::Session(session::Message::Prompt(
            session::prompt::Message::Dismiss,
        )));
        assert!(!app.modal_open());

        // The vault unlock, with the main window behind a focused session window.
        let kek = transitus_vault::MasterPasswordKek::for_tests(
            transitus_core::logging::Secret::new("master password".to_owned()),
        )
        .expect("kek");
        let vault_dir = dir.path().join("vault");
        app.session_lock = SessionLock::new(Some(Vault::create(&vault_dir, &kek).expect("vault")));
        app.session_lock.set_dirs(
            dir.path(),
            dir.path(),
            dir.path().join("scripts"),
            vault_dir,
        );
        app.session_lock.lock();
        focus_window(&mut app, bravo);
        let _ = manage(&mut app);

        assert!(app.session_lock.is_dialog_open());
        assert!(shows_dialog(&app, bravo, &UNLOCK_IDS));
        assert!(!shows_dialog(&app, alpha, &UNLOCK_IDS));
        assert!(!shows_dialog(&app, main, &UNLOCK_IDS));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_central_window_shows_every_dialog_without_session_windows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();

        app.sessions.notify("careful".into());

        assert!(shows_dialog(&app, main, &PROMPT_IDS));
        assert!(app.modal_in(main));
    }

    #[test]
    fn unchecking_the_box_stops_the_question_of_the_pasting_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let (tab, received) = main_terminal(&mut app);
        let main = app.windows.main_window();
        app.windows
            .terminal_mut(tab)
            .expect("terminal")
            .paste("one\ntwo");
        settle(&mut app);
        assert!(app.paste_reviews.is_open());
        assert!(app.confirms_multiline_paste(main, tab));

        let _ = app.update(Message::PasteReview(paste_review::Message::AskToggled(
            tab, false,
        )));

        assert!(!app.confirms_multiline_paste(main, tab));
        assert!(app.paste_reviews.is_open(), "this paste is still waiting");
        assert!(received.take().is_empty());

        let _ = app.update(Message::PasteReview(paste_review::Message::Paste(tab)));
        assert_eq!(received.take(), b"one\rtwo".to_vec());
        assert!(!app.paste_reviews.is_open() && !app.modal_open());

        // Later pastes go straight out.
        app.windows
            .terminal_mut(tab)
            .expect("terminal")
            .paste("three\nfour");
        assert_eq!(received.take(), b"three\rfour".to_vec());
    }

    #[test]
    fn the_input_options_of_a_tab_decide_its_paste_review() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let (tab, received) = main_terminal(&mut app);
        let main = app.windows.main_window();

        let own = |confirm_multiline_paste| InputConfig {
            confirm_multiline_paste,
            ..InputConfig::default()
        };
        let terminal = app.windows.terminal_mut(tab).expect("terminal");
        terminal.set_input_config(own(true));
        terminal.paste("one\ntwo");
        settle(&mut app);
        assert!(app.confirms_multiline_paste(main, tab), "its own options");
        assert!(app.paste_reviews.is_open(), "the tab asks");
        assert!(received.take().is_empty());

        let _ = app.update(Message::PasteReview(paste_review::Message::Cancel(tab)));
        let terminal = app.windows.terminal_mut(tab).expect("terminal");
        terminal.set_input_config(own(false));
        terminal.paste("three\nfour");
        assert!(!app.paste_reviews.is_open(), "the tab does not ask");
        assert_eq!(received.take(), b"three\rfour".to_vec());
    }

    #[test]
    fn cancelling_and_editing_decide_what_the_terminal_sends() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let (tab, received) = main_terminal(&mut app);
        let paste = |app: &mut App, text: &str| {
            app.windows.terminal_mut(tab).expect("terminal").paste(text);
            settle(app);
        };

        paste(&mut app, "one\ntwo");
        let _ = app.update(Message::PasteReview(paste_review::Message::Cancel(tab)));
        assert!(received.take().is_empty());
        assert!(!app.paste_reviews.is_open() && !app.modal_open());

        paste(&mut app, "one\ntwo");
        let select_all = text_editor::Action::SelectAll;
        let typed = text_editor::Action::Edit(text_editor::Edit::Paste(std::sync::Arc::new(
            "ls\x1b\n".to_owned(),
        )));
        for action in [select_all, typed] {
            let _ = app.update(Message::PasteReview(paste_review::Message::Edit(
                tab, action,
            )));
        }
        let _ = app.update(Message::PasteReview(paste_review::Message::Paste(tab)));
        assert_eq!(received.take(), b"ls\r".to_vec(), "the edit, sanitised");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_review_for_a_session_that_ended_is_dropped_and_sends_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        app.windows
            .terminal_mut(tab)
            .expect("terminal")
            .paste("one\ntwo");
        settle(&mut app);
        assert!(app.paste_reviews.is_open());

        app.sessions.disconnect(tab);
        settle(&mut app);

        assert!(!app.paste_reviews.is_open() && !app.modal_open());
        let terminal = app.windows.terminal_mut(tab).expect("terminal");
        assert!(terminal.pending_paste().is_none());
    }

    #[test]
    fn closing_the_tab_drops_the_popup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let (tab, _received) = main_terminal(&mut app);
        app.windows
            .terminal_mut(tab)
            .expect("terminal")
            .paste("one\ntwo");
        settle(&mut app);
        assert!(app.modal_open());
        assert!(shows_paste_review(&app, main));

        assert!(
            app.windows
                .workspace_mut(main)
                .expect("workspace")
                .close_tab(tab)
        );
        settle(&mut app);

        assert!(!app.paste_reviews.is_open());
        assert!(!app.modal_open());
        assert!(!shows_paste_review(&app, main));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_button_bar_panel_shows_the_strip_title_of_the_tab_it_follows() {
        use transitus_core::tab_title::{TabTitle, TabTitleMode, TitleContext};

        use crate::session::test_support::RecordingTransport;
        use crate::workspace::TitleRule;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_linked_by(&dir, Box::new(SharedLink(RecordingTransport::new())));
        let target = |app: &App| {
            app.panels
                .host::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
                .expect("the button bar panel")
                .target_title()
                .map(str::to_owned)
        };
        assert_eq!(target(&app), None, "no session tab");

        let first = quick_telnet(&mut app, 23);
        connected(&mut app, first).await;
        let main = app.windows.main_window();
        let rule = TitleRule::new(
            &TabTitle {
                mode: TabTitleMode::Template,
                template: "{user}@{host}".into(),
            },
            &TabTitle::default(),
            TitleContext {
                session: "switch".into(),
                host: Some("core".into()),
                port: Some(23),
                user: Some("ops".into()),
                protocol: "telnet",
                folder: None,
                title: None,
            },
        );
        app.windows
            .workspace_mut(main)
            .expect("workspace")
            .set_tab_title_rule(first, rule);
        let _ = app.after_windows_changed();
        assert_eq!(
            target(&app).as_deref(),
            Some("ops@core"),
            "the strip title, not the session name"
        );

        let second = quick_telnet(&mut app, 2323);
        connected(&mut app, second).await;
        let shown = app
            .windows
            .workspace(main)
            .and_then(|workspace| workspace.tabs().find(|tab| tab.id() == second))
            .map(|tab| tab.label_parts().main.to_owned());
        assert_eq!(target(&app), shown, "the newly active tab");
        assert_ne!(target(&app).as_deref(), Some("ops@core"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_button_bar_press_closes_its_drawer_only_with_close_on_action() {
        use transitus_core::button_bar::{BarExport, ButtonAction, EscapedString};
        use transitus_core::model::{Button, ButtonBar, ButtonBarId};

        use crate::session::test_support::{RecordingTransport, wait_until};

        let dir = tempfile::tempdir().expect("tempdir");
        let transport = RecordingTransport::new();
        let mut app = app_linked_by(&dir, Box::new(SharedLink(transport.clone())));
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        let id = ButtonBarPanel::panel_id();
        app.panels
            .host_mut::<ButtonBarPanel>(&id)
            .expect("registered")
            .open(
                dir.path(),
                dir.path(),
                crate::session_lock::VaultSlot::default(),
            );
        let bar = ButtonBar {
            id: ButtonBarId::random(),
            name: "Ops".into(),
            buttons: vec![Button {
                label: "Go".into(),
                action: ButtonAction::SendString(EscapedString::parse("go").expect("parses")),
                hook_args: Default::default(),
                hook_ask: false,
            }],
            schema_version: ButtonBar::SCHEMA_VERSION,
        };
        let export = BarExport::from_bars([&bar]).to_toml().expect("export");
        let _ = app.update(Message::ButtonBar(
            button_bar_panel::Message::ClipboardRead(Some(export)),
        ));
        let _ = app.after_windows_changed();
        let press = |app: &mut App| {
            let _ = app.update(Message::ButtonBar(button_bar_panel::Message::Pressed(0)));
        };

        let _ = app.panels.open_drawer(&id);
        press(&mut app);
        assert_eq!(app.panels.dock().drawer(), Some(&id), "off: stays open");

        let _ = app.update(Message::Panels(panels::Message::ToggleCloseOnAction(
            id.clone(),
        )));
        press(&mut app);
        assert_eq!(app.panels.dock().drawer(), None, "on: the press closes it");
        wait_until(|| transport.written() == b"gogo").await;

        let _ = app.panels.open_drawer(&CommandPanel::panel_id());
        press(&mut app);
        assert_eq!(
            app.panels.dock().drawer(),
            Some(&CommandPanel::panel_id()),
            "a press in the strip leaves another drawer open"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_scripts_run_closes_its_drawer_only_with_close_on_action_and_even_when_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let _ = app.automation.open(
            dir.path(),
            dir.path(),
            &dir.path()
                .join(transitus_script::host::ScriptLibrary::DIR_NAME),
            LockedFields::default(),
            PolicyBaseline::default(),
            VaultSlot::default(),
            &mut app.panels,
        );
        let library = dir
            .path()
            .join(transitus_script::host::ScriptLibrary::DIR_NAME);
        std::fs::write(library.join("plain.lua"), "print('x')\n").expect("script");
        std::fs::write(
            library.join("never.lua"),
            "-- transitus:parameters\n-- ask = \"never\"\n-- [[parameter]]\n\
             -- name = \"folder\"\n-- type = \"string\"\n-- required = true\nprint('x')\n",
        )
        .expect("script");
        std::fs::write(
            library.join("asks.lua"),
            "-- transitus:parameters\n-- [[parameter]]\n-- name = \"folder\"\n\
             -- type = \"string\"\n-- required = true\nprint('x')\n",
        )
        .expect("script");
        let id = ScriptsPanel::panel_id();
        let run = |app: &mut App, name: &str| {
            let _ = app.update(Message::Automation(automation::Message::Panel(
                automation::panel::Message::Run(name.to_owned()),
            )));
        };

        let _ = app.panels.open_drawer(&id);
        run(&mut app, "plain.lua");
        assert_eq!(app.panels.dock().drawer(), Some(&id), "off: stays open");

        let _ = app.update(Message::Panels(panels::Message::ToggleCloseOnAction(
            id.clone(),
        )));
        run(&mut app, "asks.lua");
        assert_eq!(
            app.panels.dock().drawer(),
            Some(&id),
            "a form still asking is not an attempt"
        );
        run(&mut app, "plain.lua");
        assert_eq!(app.panels.dock().drawer(), None, "on: the run closes it");

        let _ = app.panels.open_drawer(&id);
        run(&mut app, "never.lua");
        assert_eq!(app.panels.dock().drawer(), None, "a refused run closes it");
        let notice = app
            .panels
            .host::<ScriptsPanel>(&id)
            .and_then(|panel| panel.notice().map(str::to_owned));
        assert!(notice.is_some_and(|notice| notice.contains("`folder`")));

        let _ = app.panels.open_drawer(&CommandPanel::panel_id());
        run(&mut app, "plain.lua");
        assert_eq!(
            app.panels.dock().drawer(),
            Some(&CommandPanel::panel_id()),
            "a run leaves another drawer open"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_the_tab_a_script_holds_cancels_the_script() {
        use crate::session::test_support::RecordingTransport;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_linked_by(&dir, Box::new(SharedLink(RecordingTransport::new())));
        let _ = app.automation.open(
            dir.path(),
            dir.path(),
            &dir.path()
                .join(transitus_script::host::ScriptLibrary::DIR_NAME),
            LockedFields::default(),
            PolicyBaseline::default(),
            VaultSlot::default(),
            &mut app.panels,
        );
        let library = dir
            .path()
            .join(transitus_script::host::ScriptLibrary::DIR_NAME);
        // The run waits on a host call nobody answers here, so it is still running when the
        // tab closes.
        std::fs::write(
            library.join("wait.lua"),
            "-- transitus:capabilities\n-- api = [\"tabs:read\"]\ntransitus.tabs.list()\n",
        )
        .expect("script");
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        let id = ScriptsPanel::panel_id();
        let _ = app.update(Message::Automation(automation::Message::Panel(
            automation::panel::Message::Run("wait.lua".to_owned()),
        )));
        let cancelled = |app: &App| {
            app.panels
                .host::<ScriptsPanel>(&id)
                .and_then(|panel| panel.run(RunId(1)))
                .map(|run| run.cancel.is_cancelled())
        };
        assert_eq!(cancelled(&app), Some(false), "running in the tab");

        let main = app.windows.main_window();
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            crate::workspace::Message::CloseTab(tab),
        )));

        assert_eq!(cancelled(&app), Some(false), "the question comes first");
        assert!(app.find_tab(tab).is_some() && app.pending_close.is_some());

        let _ = app.update(Message::CloseHeld(close_held::Answer::Confirmed));

        assert!(app.find_tab(tab).is_none());
        assert_eq!(cancelled(&app), Some(true), "the closed tab cancelled it");
    }

    /// An app with a connected Telnet tab (writing to the returned transport) and the library
    /// script `wait.lua`, whose run waits on a host call nobody answers here until the test ends
    /// it ([`run_ended`]).
    async fn telnet_with_waiting_script(
        dir: &tempfile::TempDir,
    ) -> (App, TabId, crate::session::test_support::RecordingTransport) {
        let transport = crate::session::test_support::RecordingTransport::new();
        let mut app = app_linked_by(dir, Box::new(SharedLink(transport.clone())));
        let library = dir
            .path()
            .join(transitus_script::host::ScriptLibrary::DIR_NAME);
        let _ = app.automation.open(
            dir.path(),
            dir.path(),
            &library,
            LockedFields::default(),
            PolicyBaseline::default(),
            VaultSlot::default(),
            &mut app.panels,
        );
        std::fs::write(
            library.join("wait.lua"),
            "-- transitus:capabilities\n-- api = [\"tabs:read\"]\ntransitus.tabs.list()\n",
        )
        .expect("script");
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        (app, tab, transport)
    }

    fn run_waiting_script(app: &mut App) {
        let _ = app.update(Message::Automation(automation::Message::Panel(
            automation::panel::Message::Run("wait.lua".to_owned()),
        )));
    }

    fn run_ended(app: &mut App, run: RunId) {
        let _ = app.update(Message::Automation(automation::Message::Event(
            automation::Event::Run(run, automation::RunEvent::Finished { succeeded: true }),
        )));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_script_run_locks_its_terminal_tab_until_it_ends_while_its_writes_go_out() {
        use crate::session::test_support::wait_until;

        let dir = tempfile::tempdir().expect("tempdir");
        let (mut app, tab, transport) = telnet_with_waiting_script(&dir).await;
        let main = app.windows.main_window();
        let type_x = |app: &mut App| {
            let messages = crate::dialogs::keys::harness::Ui::new(app.view(main))
                .send(&[crate::workspace::test_support::typed_x()], None);
            for message in messages {
                let _ = app.update(message);
            }
        };
        let locked = |app: &mut App| {
            app.windows
                .terminal_mut(tab)
                .expect("terminal")
                .input_locked()
        };
        type_x(&mut app);
        wait_until(|| transport.written().ends_with(b"x")).await;

        run_waiting_script(&mut app);
        assert!(locked(&mut app), "the run holds the tab");
        let before = transport.written().len();
        type_x(&mut app);
        assert!(app.sessions.send(tab, b"api"), "the script's own path");
        wait_until(|| transport.written().ends_with(b"api")).await;
        assert_eq!(
            &transport.written()[before..],
            b"api",
            "the typed key never went out"
        );

        run_ended(&mut app, RunId(1));
        assert!(!locked(&mut app), "the end lets go");
        type_x(&mut app);
        wait_until(|| transport.written().ends_with(b"apix")).await;
    }

    /// The card over the tab of the waiting run in the main window.
    fn shown_hold(app: &App, tab: TabId) -> Option<crate::widgets::script_hold::ScriptHold> {
        app.windows
            .main_workspace()
            .and_then(|workspace| workspace.tabs().find(|open| open.id() == tab))
            .and_then(|open| open.hold().cloned())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_on_the_card_asks_the_run_to_stop_and_the_card_says_so() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut app, tab, _transport) = telnet_with_waiting_script(&dir).await;
        run_waiting_script(&mut app);
        assert!(shown_hold(&app, tab).is_some_and(|hold| !hold.cancelling));

        let main = app.windows.main_window();
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            crate::workspace::Message::CancelHold(tab),
        )));

        let run = app
            .panels
            .host::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .and_then(|panel| panel.run(RunId(1)))
            .expect("the run");
        assert!(run.cancel_requested && run.cancel.is_cancelled());
        assert!(
            shown_hold(&app, tab).is_some_and(|hold| hold.cancelling),
            "the card shows Cancelling... and the tab stays held until the run ends"
        );
        run_ended(&mut app, RunId(1));
        assert_eq!(shown_hold(&app, tab), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_card_ticks_fast_only_while_its_ring_turns_on_screen() {
        use std::time::Duration;

        let fast = Some(crate::widgets::progress_ring::FRAME);
        let slow = Some(Duration::from_secs(1));
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut app, tab, _transport) = telnet_with_waiting_script(&dir).await;
        assert_eq!(app.scripts_tick_period(), None, "no run");

        run_waiting_script(&mut app);
        assert_eq!(app.scripts_tick_period(), fast, "a turning ring is shown");
        assert_eq!(app.scripts_tick_subscription().units(), 1);

        let _ = app.update(Message::SystemMotion(SystemMotion::Reduced));
        assert_eq!(
            app.scripts_tick_period(),
            slow,
            "reduced motion: a still ring"
        );
        let _ = app.update(Message::SystemMotion(SystemMotion::Allowed));

        app.panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .expect("scripts panel")
            .set_progress(
                RunId(1),
                transitus_script::api::RunProgress {
                    fraction: Some(0.4),
                    message: None,
                },
            );
        let _ = app.update(Message::ScriptsTick);
        assert_eq!(
            app.scripts_tick_period(),
            slow,
            "a filled ring only shows time"
        );

        // Another tab in front of the held one: nothing of the run is on screen.
        let main = app.windows.main_window();
        let _ = app.windows.workspace_mut(main).expect("main").open_content(
            "other",
            None,
            workspace::Content::Placeholder { kind: "x".into() },
        );
        let _ = app.update(Message::ScriptsTick);
        assert!(shown_hold(&app, tab).is_some(), "still held");
        assert_eq!(app.scripts_tick_period(), None, "hidden: no ticks");
        assert_eq!(app.scripts_tick_subscription().units(), 0);

        run_ended(&mut app, RunId(1));
        assert_eq!(app.scripts_tick_period(), None, "the run ended");
    }

    fn held_bar_sends(app: &App) -> usize {
        app.panels
            .host::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
            .expect("the button bar panel")
            .held_sends()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_button_bar_delay_that_ends_under_the_paste_review_writes_once_it_closes() {
        use crate::panels::send_sink::SendSink;
        use crate::session::test_support::{RecordingTransport, wait_until};

        let dir = tempfile::tempdir().expect("tempdir");
        let transport = RecordingTransport::new();
        let mut app = app_linked_by(&dir, Box::new(SharedLink(transport.clone())));
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        let session = crate::panels::send_sink::SendTabs::new(&app.windows, &app.sessions)
            .session(tab)
            .expect("a tab that takes sent text");
        let resume = || {
            Message::ButtonBar(button_bar_panel::Message::Resume(
                button_bar_panel::SendPlan::resuming(&session, "a{delay:1s}b", 2),
            ))
        };

        app.windows
            .terminal_mut(tab)
            .expect("terminal")
            .paste("one\ntwo");
        settle(&mut app);
        assert!(app.modal_open());
        let _ = app.update(resume());
        assert_eq!(held_bar_sends(&app), 1);
        // Written after the held send: had that gone out, it would come first.
        assert!(app.sessions.send(tab, b"z"));
        wait_until(|| transport.written() == b"z").await;

        let _ = app.update(Message::PasteReview(paste_review::Message::Cancel(tab)));
        assert!(!app.modal_open());
        assert_eq!(held_bar_sends(&app), 0);
        wait_until(|| transport.written() == b"zb").await;

        let _ = app.update(resume());
        wait_until(|| transport.written() == b"zbb").await;
        assert_eq!(held_bar_sends(&app), 0, "no modal: written at once");
    }

    #[test]
    fn every_modal_reaches_the_button_bar_through_the_update() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_nested_folders(&dir);
        let session = ActiveSession {
            tab: TabId::test(9),
            focus: crate::panels::button_gate::FocusKind::Terminal,
            session: None,
            connected: true,
            context: transitus_core::variables::SessionContext {
                session: "gone".into(),
                host: None,
                port: None,
                user: None,
                now: transitus_core::variables::DateTime::from_unix(0),
            },
        };
        let resume = || {
            Message::ButtonBar(button_bar_panel::Message::Resume(
                button_bar_panel::SendPlan::resuming(&session, "a{delay:1s}b", 2),
            ))
        };

        ask_where_row_1_goes(&mut app);
        settle(&mut app);
        let _ = app.update(resume());
        assert_eq!(held_bar_sends(&app), 1, "the folder picker holds it");
        let _ = app.update(Message::FolderPicker(folder_picker::Message::Cancel));
        assert!(!app.modal_open());
        assert_eq!(held_bar_sends(&app), 0, "released as the picker closes");
    }

    #[test]
    fn the_session_tree_is_docked_left_and_its_messages_reach_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let id = SessionTree::panel_id();
        assert_eq!(app.panels.dock().slot_of(&id), Some(Slot::Left));

        let _ = app.update(Message::SessionTree(session_tree::Message::SearchChanged(
            "core".to_owned(),
        )));

        let tree = app.panels.host::<SessionTree>(&id).expect("registered");
        assert_eq!(tree.search_text(), "core");
    }

    /// An app whose session tree is open and shown, as after boot.
    fn app_with_tree(dir: &tempfile::TempDir) -> App {
        let mut app = app_in(dir, LockedFields::default());
        let _ = app.open_session_tree(dir.path());
        let _ = app.panels.sync();
        app
    }

    /// An app whose session tree holds two folders, the second inside the first.
    fn app_with_nested_folders(dir: &tempfile::TempDir) -> App {
        let mut app = app_in(dir, LockedFields::default());
        app.panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
            .expect("registered")
            .open_loaded(dir.path());
        for name in ["Outer", "Inner"] {
            let _ = app.update(Message::SessionTree(session_tree::Message::NewFolder));
            for message in [
                session_tree::Message::RenameChanged(name.into()),
                session_tree::Message::RenameSubmit,
            ] {
                let _ = app.update(Message::SessionTree(message));
            }
        }
        assert_eq!(tree_depths(&app), [0, 1]);
        app
    }

    fn tree_depths(app: &App) -> Vec<usize> {
        app.panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .expect("registered")
            .row_depths()
    }

    fn ask_where_row_1_goes(app: &mut App) {
        let request = app
            .panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .and_then(|tree| tree.move_request_for_row(1))
            .expect("a second row");
        let _ = app.session_tree_action(session_tree::Action::ChooseFolder(request));
    }

    #[test]
    fn the_folder_picker_is_a_modal_whose_answer_moves_the_row() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_nested_folders(&dir);
        assert!(!app.modal_open());

        ask_where_row_1_goes(&mut app);

        assert!(
            app.modal_open(),
            "the picker takes the keyboard like a dialog"
        );
        drop(app.main_view(app.active_theme().terminal_theme()));
        assert_eq!(tree_depths(&app), [0, 1], "asking moves nothing");

        let _ = app.update(Message::FolderPicker(folder_picker::Message::Pick(None)));
        let _ = app.update(Message::FolderPicker(folder_picker::Message::Confirm));

        assert!(!app.modal_open());
        assert_eq!(tree_depths(&app), [0, 0], "moved to the top level");
    }

    #[test]
    fn cancelling_the_folder_picker_moves_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_nested_folders(&dir);
        ask_where_row_1_goes(&mut app);

        let _ = app.update(Message::FolderPicker(folder_picker::Message::Pick(None)));
        let _ = app.update(Message::FolderPicker(folder_picker::Message::Cancel));

        assert!(!app.modal_open());
        assert_eq!(tree_depths(&app), [0, 1]);
    }

    #[tokio::test]
    async fn the_session_tree_hears_modifiers_and_releases_of_the_main_window_only() {
        use crate::workspace::test_support::deliver;

        let dir = tempfile::tempdir().expect("tempdir");
        let app = app_with_tree(&dir);
        let events = [
            iced::Event::Keyboard(iced::keyboard::Event::ModifiersChanged(
                iced::keyboard::Modifiers::SHIFT,
            )),
            iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
                iced::mouse::Button::Left,
            )),
        ];

        let own = deliver(
            app.session_tree_subscription(),
            app.windows.main_window(),
            &events,
        );
        let foreign = deliver(
            app.session_tree_subscription(),
            iced::window::Id::unique(),
            &events,
        );

        assert_eq!(own.len(), 2, "modifiers and release of the main window");
        assert!(foreign.is_empty(), "another window is not the tree's");
    }

    #[test]
    fn the_session_tree_keeps_its_ticker_across_window_mode_switches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_tree(&dir);
        // Two listeners and the poll timer.
        let ticking = app.session_tree_subscription().units();
        assert_eq!(ticking, 3);

        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        assert_eq!(app.windows.mode(), WindowMode::SessionList);
        let _ = app.panels.sync();
        assert_eq!(app.session_tree_subscription().units(), ticking);

        pick_mode(&mut app, WindowMode::Central);
        let _ = app.panels.sync();
        assert_eq!(app.session_tree_subscription().units(), ticking);
    }

    // ---- Settings window ----

    fn settings_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::Settings)
            .collect()
    }

    #[test]
    fn the_settings_button_opens_one_window_and_a_second_press_focuses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        assert!(settings_windows(&app).is_empty());

        let opened = app.update(Message::OpenSettings);
        let windows = settings_windows(&app);
        assert_eq!(windows.len(), 1);
        assert!(opened.units() > 0, "a window is requested");
        let window = windows[0];
        assert_eq!(app.title(window), strings::settings_window_title());
        drop(app.view(window));

        let again = app.update(Message::OpenSettings);
        assert_eq!(settings_windows(&app), [window], "no second window");
        assert_eq!(again.units(), 1, "only a focus request");
    }

    #[test]
    fn the_log_name_help_opens_once_from_the_settings_and_its_close_button_closes_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let helps = |app: &App| -> Vec<window::Id> {
            app.windows
                .registry()
                .ids_with_role(WindowRole::LogFormatHelp)
                .collect()
        };
        let opened = app.update(Message::Settings(
            settings_screen::Message::OpenLogFormatHelp,
        ));
        assert!(opened.units() > 0, "a window is requested");
        let windows = helps(&app);
        assert_eq!(windows.len(), 1);
        let window = windows[0];
        assert_eq!(app.title(window), strings::log_format_help_window_title());
        drop(app.view(window));

        let again = app.update(Message::Settings(
            settings_screen::Message::OpenLogFormatHelp,
        ));
        assert_eq!(helps(&app), [window], "no second window");
        assert!(again.units() > 0, "a focus request");

        let copied = app.update(Message::LogFormatHelp(
            window,
            log_format_help::Message::Copy("{session}.log".to_owned()),
        ));
        assert_eq!(copied.units(), 1, "the clipboard write");

        let _ = app.update(Message::LogFormatHelp(
            window,
            log_format_help::Message::Close,
        ));
        assert!(
            app.windows
                .registry()
                .info(window)
                .is_none_or(|info| info.lifecycle == Lifecycle::Closing),
            "the window closes"
        );
    }

    #[test]
    fn the_keymaps_window_toggles_from_the_view_menu_and_closes_on_its_button() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.panels.load_persisted(dir.path());
        let open = |app: &App| -> Vec<window::Id> {
            app.windows
                .registry()
                .ids_with_role(WindowRole::Keymaps)
                .filter(|&id| {
                    app.windows
                        .registry()
                        .info(id)
                        .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
                })
                .collect()
        };
        let checked = |app: &App| {
            view_menu_items(app)
                .into_iter()
                .find(|(label, _)| label == strings::VIEW_MENU_KEYMAPS)
                .and_then(|(_, checked)| checked)
        };
        let _ = app.update(Message::OpenViewMenu);
        assert_eq!(checked(&app), Some(false));

        pick_view_item(&mut app, 4);
        let windows = open(&app);
        assert_eq!(windows.len(), 1, "the menu entry opens it");
        let window = windows[0];
        assert_eq!(app.title(window), strings::keymaps_window_title());
        drop(app.view(window));
        let _ = app.update(Message::OpenViewMenu);
        assert_eq!(checked(&app), Some(true));
        let _ = app.update(Message::CloseViewMenu);

        let focus = app.update(Message::ToggleKeymaps);
        assert!(focus.units() > 0, "closing is requested");
        assert!(open(&app).is_empty(), "the second choice closes it");
        let _ = app.update(Message::OpenViewMenu);
        assert_eq!(checked(&app), Some(false));

        let _ = app.update(Message::ToggleKeymaps);
        let reopened = open(&app);
        assert_eq!(reopened.len(), 1);
        let _ = app.update(Message::Keymaps(reopened[0], keymaps::Message::Close));
        assert!(open(&app).is_empty(), "the Close button closes it");
    }

    #[test]
    fn browsing_for_the_script_folder_shows_the_folder_dialog_starting_at_the_typed_one() {
        use crate::import_export::picker::{PickKind, test_support::RecordingPicker};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let picker = RecordingPicker::default();
        app.file_picker = Arc::new(picker.clone());
        let _ = app.update(Message::OpenSettings);
        let message = Message::Settings;

        let _ = app.update(message(settings_screen::Message::ScriptLibraryBrowse));
        let _ = app.update(message(settings_screen::Message::ScriptLibraryEdited(
            dir.path().display().to_string(),
        )));
        let _ = app.update(message(settings_screen::Message::ScriptLibraryBrowse));

        let requests = picker.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|r| r.kind == PickKind::Folder));
        assert_eq!(requests[0].directory, None);
        assert_eq!(requests[1].directory.as_deref(), Some(dir.path()));
    }

    #[test]
    fn stepping_the_settings_section_list_moves_keyboard_focus_with_the_selection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(Message::OpenSettings);

        let picked = app.update(Message::Settings(
            settings_screen::Message::SectionSelected(settings_screen::SettingsSection::Security),
        ));
        let stepped = app.update(Message::Settings(settings_screen::Message::SectionStepped(
            crate::widgets::key_hook::ArrowKey::Down,
        )));

        assert_eq!(
            stepped.units(),
            picked.units() + 1,
            "stepping adds one focus request"
        );
    }

    #[test]
    fn closing_the_settings_window_lets_the_next_press_open_a_new_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(Message::OpenSettings);
        let first = settings_windows(&app)[0];

        let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
            first,
            title_bar::Message::Close,
        )));
        assert_eq!(app.settings_window(), None, "closing is not open");
        let _ = app.update(Message::Windows(window_modes::Message::Window(
            windows::Message::Event(first, window::Event::Closed),
        )));
        assert!(settings_windows(&app).is_empty(), "dropped on close");
        assert!(!app.windows.is_shutting_down());

        let _ = app.update(Message::OpenSettings);
        let reopened = settings_windows(&app);
        assert_eq!(reopened.len(), 1);
        assert_ne!(reopened[0], first);
    }

    /// Reports window `id` opened at `size` (and `position`), then resized to `resized` and
    /// asked whether that is maximized, as iced would.
    fn open_and_resize(
        app: &mut App,
        id: window::Id,
        position: Option<iced::Point>,
        size: iced::Size,
        resized: iced::Size,
    ) {
        let events = [
            windows::Message::Event(id, window::Event::Opened { position, size }),
            windows::Message::Event(id, window::Event::Resized(resized)),
            windows::Message::Maximized(id, false),
        ];
        for event in events {
            let _ = app.update(Message::Windows(window_modes::Message::Window(event)));
        }
    }

    fn close_window(app: &mut App, id: window::Id) {
        let _ = app.update(Message::Windows(window_modes::Message::Window(
            windows::Message::Event(id, window::Event::Closed),
        )));
    }

    #[test]
    fn dialog_windows_open_over_the_main_window_at_the_size_last_used_for_their_kind() {
        use iced::window::Position;
        use iced::{Point, Size};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        assert_eq!(app.windows.load_window_states(dir.path()), None);
        let main = app.windows.main_window();
        open_and_resize(
            &mut app,
            main,
            Some(Point::new(100.0, 100.0)),
            Size::new(1200.0, 800.0),
            Size::new(1400.0, 900.0),
        );
        let request = |app: &App, kind| app.windows.child_request(kind).settings().clone();

        let _ = app.update(Message::OpenSettings);
        let settings = settings_windows(&app)[0];
        let opened_at = request(&app, ChildKind::Settings);
        assert_eq!(opened_at.size, ChildKind::Settings.default_size());
        assert!(
            matches!(opened_at.position, Position::Specific(at) if at == Point::new(200.0, 120.0)),
            "centered over the main window: {:?}",
            opened_at.position
        );
        open_and_resize(
            &mut app,
            settings,
            None,
            opened_at.size,
            Size::new(1000.0, 850.0),
        );
        close_window(&mut app, settings);

        let reopened = request(&app, ChildKind::Settings);
        assert_eq!(reopened.size, Size::new(1000.0, 850.0));
        assert!(
            matches!(reopened.position, Position::Specific(at) if at == Point::new(300.0, 125.0))
        );
        assert_eq!(
            request(&app, ChildKind::SessionProperties).size,
            ChildKind::SessionProperties.default_size(),
            "another kind keeps its own size"
        );

        // Every properties window shares one size: the last one closed wins.
        for _ in 0..2 {
            let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
        }
        let properties = properties_windows(&app);
        for (window, width) in properties.iter().zip([800.0, 900.0]) {
            let size = ChildKind::SessionProperties.default_size();
            open_and_resize(&mut app, *window, None, size, Size::new(width, 600.0));
        }
        for window in properties.iter().rev() {
            close_window(&mut app, *window);
        }
        assert_eq!(
            request(&app, ChildKind::SessionProperties).size,
            Size::new(800.0, 600.0)
        );
        assert_eq!(
            request(&app, ChildKind::Settings).size,
            Size::new(1000.0, 850.0)
        );

        let mut next_run = app_in(&dir, LockedFields::default());
        assert_eq!(next_run.windows.load_window_states(dir.path()), None);
        assert_eq!(
            request(&next_run, ChildKind::Settings).size,
            Size::new(1000.0, 850.0),
            "remembered across runs"
        );
    }

    #[test]
    fn the_settings_window_follows_a_line_ending_chosen_in_the_send_panel_while_it_is_open() {
        use transitus_core::broadcast::LineEnding;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let ending = |app: &App| {
            SettingsModel::rows(&app.settings)
                .into_iter()
                .find(|row| row.id == settings_screen::RowId::SendLineEnding)
                .expect("row")
                .value
        };
        let _ = app.update(Message::CommandPanel(command_panel::Message::EndingChosen(
            LineEnding::Lf,
        )));
        assert_eq!(ending(&app), "CR", "nothing syncs while no window is open");

        let _ = app.update(Message::OpenSettings);
        assert_eq!(ending(&app), "LF", "synced when the window opens");

        let _ = app.update(Message::CommandPanel(command_panel::Message::EndingChosen(
            LineEnding::CrLf,
        )));
        assert_eq!(ending(&app), "CR+LF");
    }

    #[test]
    fn a_pointer_move_over_a_display_does_not_resync_the_open_settings_window() {
        use transitus_core::broadcast::LineEnding;
        use transitus_display::LocalInput;

        use crate::widgets::remote_display::RemoteDisplay;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let ending = |app: &App| {
            SettingsModel::rows(&app.settings)
                .into_iter()
                .find(|row| row.id == settings_screen::RowId::SendLineEnding)
                .expect("row")
                .value
        };
        let _ = app.update(Message::OpenSettings);
        // Changed behind the window's back, so only a sync can show it.
        app.panels
            .host_mut::<CommandPanel>(&CommandPanel::panel_id())
            .expect("send panel")
            .set_defaults(command_panel::SendDefaults {
                ending: LineEnding::CrLf,
                threshold: 5,
            });
        let before = ending(&app);

        let moved = RemoteDisplay::blank().input_message(LocalInput::PointerMoved { x: 1, y: 1 });
        let main = app.windows.main_window();
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            workspace::Message::RemoteDisplay(moved),
        )));
        assert_eq!(ending(&app), before, "a pointer move syncs nothing");

        let _ = app.update(Message::OpenSettings);
        assert_eq!(ending(&app), "CR+LF", "any other message does");
    }

    // ---- Session properties windows ----

    fn properties_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::SessionProperties)
            .collect()
    }

    fn closing(app: &App, window: window::Id) -> bool {
        app.windows
            .registry()
            .info(window)
            .is_some_and(|info| info.lifecycle == windows::Lifecycle::Closing)
    }

    fn app_with_editors(dir: &tempfile::TempDir) -> App {
        let mut app = app_in(dir, LockedFields::default());
        app.session_editors.set_data_dir(dir.path());
        app
    }

    #[test]
    fn edit_opens_one_properties_window_per_session_and_new_session_one_each_time() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        let id = SessionId::random();
        assert!(properties_windows(&app).is_empty());

        let _ = app.session_tree_action(session_tree::Action::Edit(id));
        let opened = properties_windows(&app);
        assert_eq!(opened.len(), 1);
        let window = opened[0];
        assert_eq!(app.session_editors.window_for(id), Some(window));
        drop(app.view(window));
        assert!(app.title(window).contains(strings::EDITOR_TITLE_EDIT));

        let again = app.session_tree_action(session_tree::Action::Edit(id));
        assert_eq!(properties_windows(&app), opened, "no second window");
        assert_eq!(again.units(), 1, "the open one is focused");

        let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
        let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
        assert_eq!(properties_windows(&app).len(), 3);

        let _ = app.update(Message::SessionProperties(
            window,
            session_editor::Message::Cancel,
        ));
        assert!(!app.session_editors.is_open(window));
        assert!(closing(&app, window), "cancel closes the window too");
        let _ = app.update(Message::Windows(window_modes::Message::Window(
            windows::Message::Event(window, window::Event::Closed),
        )));
        assert!(!app.windows.is_shutting_down());
        assert_eq!(properties_windows(&app).len(), 2);
    }

    #[test]
    fn a_properties_window_is_not_modal_and_leaves_the_workspaces_and_shortcuts_alone() {
        use crate::workspace::test_support::{close_tab_chord, deliver, key_press};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        let main = app.windows.main_window();
        let f6 = key_press(
            iced::keyboard::Key::Named(iced::keyboard::key::Named::F6),
            iced::keyboard::Modifiers::empty(),
            None,
        );
        let heard = |app: &App| {
            let panels = deliver(app.panels_subscription(), main, std::slice::from_ref(&f6));
            let workspace = app.windows.main_workspace().expect("central");
            let shortcuts = deliver(workspace.subscription(), main, &[close_tab_chord()]);
            (panels.len(), shortcuts.len())
        };

        let _ = app.update(Message::SessionTree(session_tree::Message::NewSession));

        assert_eq!(properties_windows(&app).len(), 1);
        assert!(!app.modal_open());
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
        assert!(
            main_terminal_focused(&app),
            "the terminal keeps the keyboard"
        );
        assert_eq!(heard(&app), (1, 1), "F6 and Ctrl+Shift+W still act");
        assert!(!heard_chords(&app, main, "p").is_empty());
    }

    #[test]
    fn the_close_button_closes_a_properties_window_and_the_main_window_without_sessions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        let main = app.windows.main_window();
        let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
        let window = properties_windows(&app)[0];

        let _ = app.update(Message::SessionProperties(
            window,
            session_editor::Message::CloseRequested,
        ));
        assert!(closing(&app, window), "nothing to lose: it closes");

        let _ = app.update(Message::SessionProperties(
            main,
            session_editor::Message::CloseRequested,
        ));
        assert!(closing(&app, main), "no session is active: it closes");
        assert!(!app.windows.is_shutting_down(), "until iced reports it");
    }

    #[test]
    fn the_custom_title_bar_is_in_every_titled_window_and_switches_off_live() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;
        use transitus_core::settings::TitleBarStyle;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        let main = app.windows.main_window();
        let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
        let properties = properties_windows(&app)[0];
        let buttons = |app: &App, window| {
            let names = [
                strings::TITLE_BAR_MINIMIZE_HINT,
                strings::TITLE_BAR_MAXIMIZE_HINT,
                strings::TITLE_BAR_CLOSE_HINT,
            ];
            collect::<ControlName, Message>(app.view(window))
                .iter()
                .filter(|control| names.contains(&control.name.as_str()))
                .count()
        };
        assert_eq!(buttons(&app, main), 3, "the default is the custom bar");
        assert_eq!(buttons(&app, properties), 3);
        assert!(
            collect::<ControlName, Message>(app.view(main))
                .iter()
                .any(|control| control.name == strings::connect_bar_name()),
            "the toolbar is in the bar"
        );

        let _ = app.update(Message::Settings(
            settings_screen::Message::TitleBarSelected(TitleBarStyle::Native),
        ));
        assert_eq!(buttons(&app, main), 0, "the OS bar is back");
        assert_eq!(buttons(&app, properties), 0);
        assert_eq!(app.windows.registry().title_bar(), TitleBarStyle::Native);
    }

    /// Per caption button (minimize, maximize, close), the pixels in its face that differ from
    /// the bar's background in `window` rendered at rest on the software renderer.
    fn caption_ink(app: &App, window: window::Id, size: iced::Size<u32>) -> [usize; 3] {
        use crate::panels::row_cues::paint::render_settled;

        let theme = app.theme(window);
        let background = theme.palette().background;
        let image = render_settled(app.view(window), &theme, size, background, None);
        let right = size.width - crate::style::BORDER.ceil() as u32;
        let background = image.rgb(right - 120, 12);
        let mut ink = [0; 3];
        for (index, count) in ink.iter_mut().enumerate() {
            let from = right - 120 + 40 * index as u32;
            for y in 6..26 {
                for x in from + 4..from + 36 {
                    if image.rgb(x, y) != background {
                        *count += 1;
                    }
                }
            }
        }
        ink
    }

    #[test]
    fn the_caption_buttons_are_painted_in_the_main_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let ink = caption_ink(&app, main, iced::Size::new(1440, 900));
        assert!(ink.iter().all(|count| *count > 0), "main: {ink:?}");
    }

    #[test]
    fn the_caption_buttons_are_painted_in_a_workspace_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let files = crate::workspace::Content::Files(Box::new(crate::files::FilesTab::new(
            "alice@files:22",
            "SFTP",
            std::sync::Arc::new(crate::file_browser::OsFs),
            None,
        )));
        let (placement, _) = app.windows.open_session("files", None, files);
        assert_ne!(placement.window, app.windows.main_window());
        let ink = caption_ink(&app, placement.window, iced::Size::new(900, 600));
        assert!(ink.iter().all(|count| *count > 0), "workspace: {ink:?}");
    }

    #[test]
    fn the_title_bar_close_of_a_properties_window_goes_through_its_editor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
        let window = properties_windows(&app)[0];

        let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
            window,
            title_bar::Message::Close,
        )));

        assert!(!app.session_editors.is_open(window), "the editor decided");
        assert!(closing(&app, window), "nothing to lose: it closes");
    }

    #[test]
    fn manage_credentials_without_a_vault_asks_to_create_one_in_the_main_window_and_keeps_the_editor()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        // Without a vault, the manager starts with the "Create vault" dialog.
        let without_vault = || {
            let mut app = app_with_editors(&dir);
            app.session_lock.set_dirs(
                dir.path(),
                dir.path(),
                dir.path().join("scripts"),
                dir.path().join("vault"),
            );
            app
        };
        let mut app = without_vault();
        let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
        let window = properties_windows(&app)[0];

        let toolbar = without_vault()
            .update(Message::SessionLock(session_lock::Message::Manage))
            .units();

        let task = app.update(Message::SessionProperties(
            window,
            session_editor::Message::ManageCredentials,
        ));

        assert_eq!(
            task.units(),
            toolbar,
            "what the toolbar button does: the main window comes forward for the dialog"
        );
        assert!(app.session_lock.is_dialog_open());
        assert!(
            credentials_windows(&app).is_empty(),
            "no window until a vault exists"
        );
        assert!(app.session_editors.is_open(window));
        assert!(!closing(&app, window));
    }

    // ---- Credential manager window ----

    fn credentials_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::Credentials)
            .collect()
    }

    fn app_with_unlocked_vault(dir: &tempfile::TempDir) -> App {
        let mut app = app_with_editors(dir);
        let kek = transitus_vault::MasterPasswordKek::for_tests(
            transitus_core::logging::Secret::new("master password".to_owned()),
        )
        .expect("kek");
        let vault_dir = dir.path().join("vault");
        let vault = Vault::create(&vault_dir, &kek).expect("create vault");
        app.session_lock = SessionLock::new(Some(vault));
        app.session_lock.set_dirs(
            dir.path(),
            dir.path(),
            dir.path().join("scripts"),
            vault_dir,
        );
        app
    }

    #[test]
    fn a_vault_created_while_running_is_announced_as_in_use_without_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        let vault_dir = dir.path().join("vault");
        app.session_lock.set_dirs(
            dir.path(),
            dir.path(),
            dir.path().join("scripts"),
            vault_dir.clone(),
        );
        let handed_out = app.session_lock.vault_slot();
        assert!(!app.sessions.has_prompt());

        let created = vault_setup::CreateAttempt {
            dir: vault_dir,
            chosen: vault_setup::Chosen::Password(transitus_core::logging::Secret::new(
                "master password".to_owned(),
            )),
            keks: vault_setup::Keks::for_tests(transitus_vault::KeyringKek::new),
        }
        .run();
        let _ = app.update(Message::VaultSetup(vault_setup::Message::Finished(created)));

        assert_eq!(app.session_lock.state(), session_lock::VaultState::Unlocked);
        assert!(handed_out.is_filled(), "holders made at start see it");
        assert!(app.sessions.has_prompt(), "the notice that it is in use");
    }

    /// An app whose scripts have `triggers`, with the automation open on `dir`.
    fn app_with_triggers(
        dir: &tempfile::TempDir,
        triggers: &[(&str, transitus_core::model::TriggerKind)],
    ) -> App {
        use transitus_core::model::{ScriptIdentity, ScriptSettings, ScriptTriggers, TriggerSpec};

        let mut app = app_with_editors(dir);
        let settings = ScriptSettings::in_config_dir(dir.path());
        for (script, kind) in triggers {
            settings
                .set_triggers(
                    &ScriptIdentity::parse(script).expect("identity"),
                    ScriptTriggers::new(vec![TriggerSpec::new(*kind)]),
                )
                .expect("triggers");
        }
        let _ = app.automation.open(
            dir.path(),
            dir.path(),
            &dir.path()
                .join(transitus_script::host::ScriptLibrary::DIR_NAME),
            LockedFields::default(),
            PolicyBaseline::default(),
            VaultSlot::default(),
            &mut app.panels,
        );
        app
    }

    fn due_scripts(app: &mut App) -> Vec<String> {
        app.automation.take_seen_triggers()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn trigger_events_follow_the_vault_unlocking_and_locking() {
        use transitus_core::model::TriggerKind;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_triggers(
            &dir,
            &[
                ("on_unlock.lua", TriggerKind::EveryUnlock),
                ("on_lock.lua", TriggerKind::OnVaultLock),
            ],
        );
        let vault_dir = dir.path().join("vault");
        app.session_lock.set_dirs(
            dir.path(),
            dir.path(),
            dir.path().join("scripts"),
            vault_dir.clone(),
        );

        let created = vault_setup::CreateAttempt {
            dir: vault_dir,
            chosen: vault_setup::Chosen::Password(transitus_core::logging::Secret::new(
                "master password".to_owned(),
            )),
            keks: vault_setup::Keks::for_tests(transitus_vault::KeyringKek::new),
        }
        .run();
        let _ = app.update(Message::VaultSetup(vault_setup::Message::Finished(created)));
        assert_eq!(app.session_lock.state(), session_lock::VaultState::Unlocked);
        assert_eq!(due_scripts(&mut app), ["on_unlock.lua every_unlock"]);

        let _ = app.update(Message::SessionLock(session_lock::Message::Activity));
        assert!(
            due_scripts(&mut app).is_empty(),
            "a message that leaves the vault alone"
        );

        let _ = app.update(Message::SessionLock(session_lock::Message::Lock));
        assert_eq!(due_scripts(&mut app), ["on_lock.lua on_vault_lock"]);
        let _ = app.update(Message::SessionLock(session_lock::Message::Lock));
        assert!(due_scripts(&mut app).is_empty(), "locked once");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_periodic_tick_reaches_the_triggers() {
        use transitus_core::model::TriggerKind;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_triggers(
            &dir,
            &[("daily.lua", TriggerKind::DailyAt { hour: 0, minute: 0 })],
        );
        let _ = app.update(Message::SessionLock(session_lock::Message::Activity));
        assert!(due_scripts(&mut app).is_empty(), "only a tick counts");

        let _ = app.update(Message::SessionLock(session_lock::Message::Tick));
        assert_eq!(due_scripts(&mut app), ["daily.lua daily_at:00:00"]);
    }

    fn started_runs(app: &App) -> Vec<String> {
        app.scripts_panel().expect("panel").run_names()
    }

    fn toggle_pause(app: &mut App, paused: bool) {
        let _ = app.update(Message::Automation(automation::Message::Panel(
            automation::panel::Message::TriggersPausedToggled(paused),
        )));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pausing_triggers_stops_the_next_run_and_the_settings_row_and_drawer_agree() {
        use transitus_core::model::TriggerKind;

        let dir = tempfile::tempdir().expect("tempdir");
        let scripts = dir.path().join("scripts");
        std::fs::create_dir_all(&scripts).expect("library");
        std::fs::write(scripts.join("a.lua"), "print('a')").expect("script");
        let mut app = app_with_triggers(&dir, &[("a.lua", TriggerKind::FirstUnlockOfDay)]);

        toggle_pause(&mut app, true);
        assert!(app.settings.effective().pause_script_triggers);
        assert!(app.automation.triggers_paused());
        assert_eq!(
            app.scripts_panel().expect("panel").triggers_paused(),
            (true, false)
        );
        app.automation.trigger_event(TriggerEvent::VaultUnlocked);
        let _ = app.update(Message::SessionLock(session_lock::Message::Activity));
        assert!(started_runs(&app).is_empty(), "paused: nothing starts");

        // The Settings row flips it back; the drawer follows.
        let _ = app.update(Message::Settings(
            settings_screen::Message::PauseScriptTriggersToggled(false),
        ));
        assert!(!app.automation.triggers_paused());
        assert_eq!(
            app.scripts_panel().expect("panel").triggers_paused(),
            (false, false)
        );
        app.automation.trigger_event(TriggerEvent::VaultUnlocked);
        let _ = app.update(Message::SessionLock(session_lock::Message::Activity));
        assert_eq!(
            started_runs(&app),
            ["a.lua"],
            "resumed: the next unlock runs"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_policy_keeps_triggers_paused_whatever_the_user_chose() {
        use transitus_core::model::TriggerKind;

        let dir = tempfile::tempdir().expect("tempdir");
        let scripts = dir.path().join("scripts");
        std::fs::create_dir_all(&scripts).expect("library");
        std::fs::write(scripts.join("a.lua"), "print('a')").expect("script");
        let mut app = app_with_triggers(&dir, &[("a.lua", TriggerKind::FirstUnlockOfDay)]);
        app.settings.set_forbid_script_triggers_for_test(true);
        app.apply_pause_script_triggers();

        assert!(!app.settings.effective().pause_script_triggers);
        assert!(app.automation.triggers_paused(), "paused by the policy");
        assert_eq!(
            app.scripts_panel().expect("panel").triggers_paused(),
            (false, true),
            "the drawer shows the lock"
        );
        toggle_pause(&mut app, false);
        assert!(app.automation.triggers_paused(), "still paused");
    }

    fn manage(app: &mut App) -> Task<Message> {
        app.update(Message::SessionLock(session_lock::Message::Manage))
    }

    fn title_bar_close(app: &mut App, window: window::Id) {
        let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
            window,
            title_bar::Message::Close,
        )));
    }

    #[test]
    fn manage_credentials_opens_one_window_and_a_second_press_focuses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_unlocked_vault(&dir);

        let opened = manage(&mut app);
        let windows = credentials_windows(&app);
        assert_eq!(windows.len(), 1);
        assert!(opened.units() > 0, "a window is requested");
        let window = windows[0];
        assert!(app.session_lock.is_manager_open());
        assert_eq!(app.title(window), strings::credentials_window_title());
        drop(app.view(window));
        assert!(
            !app.modal_open(),
            "a window, not a modal over the main window"
        );

        let again = manage(&mut app);
        assert_eq!(credentials_windows(&app), [window], "no second window");
        assert_eq!(again.units(), 1, "only a focus request");
    }

    #[test]
    fn manage_credentials_from_a_session_editor_opens_the_window_and_leaves_the_editor_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_unlocked_vault(&dir);
        let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
        let editor = properties_windows(&app)[0];

        let _ = app.update(Message::SessionProperties(
            editor,
            session_editor::Message::ManageCredentials,
        ));

        assert_eq!(credentials_windows(&app).len(), 1);
        assert!(app.session_lock.is_manager_open());
        assert!(app.session_editors.is_open(editor));
        assert!(!closing(&app, editor));
        assert!(
            !app.session_lock.is_dialog_open(),
            "nothing opened over the main window"
        );
    }

    #[test]
    fn manage_credentials_from_a_protocol_profile_opens_the_window_and_keeps_its_edits() {
        use crate::dialogs::profile_editors::protocol::{FormEdit, ProtocolMessage};
        use crate::dialogs::profile_editors::shell::ShellMessage;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_unlocked_vault(&dir);
        app.profile_editors.set_data_dir(dir.path());
        let _ = app.update(show_profiles());
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
            profile_editors::ProfileType::Protocols,
        )));
        let ssh = |message| {
            Message::ProfileEditors(profile_editors::Message::Protocols(ProtocolMessage::Ssh(
                message,
            )))
        };
        let _ = app.update(ssh(ShellMessage::New));
        let _ = app.update(ssh(ShellMessage::Edit(FormEdit::Form(
            session_editor::Message::Edit(session_editor::Edit::Name("Lab".to_owned())),
        ))));
        assert_eq!(app.profile_editors.dirty_count(), 1);

        let _ = app.update(ssh(ShellMessage::Edit(FormEdit::Form(
            session_editor::Message::ManageCredentials,
        ))));

        assert_eq!(credentials_windows(&app).len(), 1);
        assert!(app.session_lock.is_manager_open());
        assert!(app.profile_editors.is_open());
        assert_eq!(app.profile_editors.dirty_count(), 1, "the edits stay");
        assert!(!app.profile_editors.take_credential_request());
    }

    #[test]
    fn locking_the_vault_closes_the_credentials_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_unlocked_vault(&dir);
        let _ = manage(&mut app);
        let window = credentials_windows(&app)[0];
        assert!(!closing(&app, window));

        let _ = app.update(Message::SessionLock(session_lock::Message::Lock));

        assert!(!app.session_lock.is_manager_open());
        assert!(closing(&app, window));
        assert_eq!(app.credentials_window(), None);
    }

    #[test]
    fn the_credentials_windows_close_button_asks_before_losing_typed_text() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_unlocked_vault(&dir);
        let _ = manage(&mut app);
        let window = credentials_windows(&app)[0];
        for message in [
            vault_manager::Message::New,
            vault_manager::Message::Name("typed".to_owned()),
        ] {
            let _ = app.update(Message::VaultManager(message));
        }

        title_bar_close(&mut app, window);
        assert!(!closing(&app, window), "the question comes first");
        assert!(app.session_lock.is_manager_open());

        let _ = app.update(Message::SessionProperties(
            window,
            session_editor::Message::CloseRequested,
        ));
        assert!(!closing(&app, window), "the OS close button asks too");

        let _ = app.update(Message::VaultManager(vault_manager::Message::Discard));
        assert!(!app.session_lock.is_manager_open());
        assert!(closing(&app, window), "discarding closes the window");
    }

    #[test]
    fn the_credentials_windows_close_button_closes_it_when_nothing_is_typed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_unlocked_vault(&dir);
        let _ = manage(&mut app);
        let window = credentials_windows(&app)[0];

        title_bar_close(&mut app, window);

        assert!(!app.session_lock.is_manager_open());
        assert!(closing(&app, window));
    }

    #[test]
    fn a_credentials_window_the_os_closed_takes_the_manager_state_with_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_unlocked_vault(&dir);
        let _ = manage(&mut app);
        let _ = app.update(Message::VaultManager(vault_manager::Message::New));
        let window = credentials_windows(&app)[0];

        close_window(&mut app, window);

        assert!(credentials_windows(&app).is_empty());
        assert!(!app.session_lock.is_manager_open(), "typed text is gone");
        let _ = manage(&mut app);
        assert_eq!(credentials_windows(&app).len(), 1, "a fresh window opens");
        assert!(app.session_lock.is_manager_open());
    }

    #[test]
    fn the_credentials_window_reopens_at_the_size_it_closed_with() {
        use iced::Size;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_unlocked_vault(&dir);
        let request = |app: &App| {
            app.windows
                .child_request(ChildKind::Credentials)
                .settings()
                .clone()
        };
        let _ = manage(&mut app);
        let window = credentials_windows(&app)[0];
        let opened = request(&app);
        assert_eq!(opened.size, ChildKind::Credentials.default_size());
        assert_eq!(opened.min_size, Some(ChildKind::Credentials.min_size()));
        open_and_resize(&mut app, window, None, opened.size, Size::new(900.0, 700.0));

        let _ = app.update(Message::SessionLock(session_lock::Message::Lock));
        close_window(&mut app, window);

        assert_eq!(request(&app).size, Size::new(900.0, 700.0));
        assert_eq!(
            app.windows
                .child_request(ChildKind::Settings)
                .settings()
                .size,
            ChildKind::Settings.default_size(),
            "another kind keeps its own size"
        );
    }

    #[test]
    fn manage_credentials_on_a_locked_vault_asks_to_unlock_before_any_window_opens() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_unlocked_vault(&dir);
        app.session_lock.lock();
        let _ = manage(&mut app);
        assert!(
            credentials_windows(&app).is_empty(),
            "locked: the unlock dialog first"
        );
        assert!(app.session_lock.is_dialog_open());
    }

    mod editor_loads;
    mod main_window_render;
    mod move_all_tabs;
    mod restore_windows;
    mod settings_row;

    // ---- Unlock before an RDP or VNC connect ----

    mod unlock_before_connect {
        use transitus_core::logging::Secret;
        use transitus_core::model::{
            CredentialRef, ProtocolConfig, RdpDisplayOverrides, RdpSecurity, RdpSessionConfig,
            Session, TerminalSettings, VncDisplaySettings, VncSessionConfig,
        };
        use transitus_core::storage::TypedStore;
        use transitus_vault::{EntryKind, MasterPasswordKek, VaultEntry};

        use super::*;
        use crate::rdp_session::{RdpKey, prompt};
        use crate::session::test_support::ClosedPort;
        use crate::vnc::VncKey;
        use crate::widgets::remote_display::RemoteDisplay;
        use crate::workspace::Content;

        mod reconnect_matrix;

        const MASTER: &str = "master password";

        fn kek() -> MasterPasswordKek {
            MasterPasswordKek::for_tests(Secret::new(MASTER.to_owned())).expect("kek")
        }

        /// An app over a locked vault holding the password of "alice", with the sessions saved
        /// in `dir`.
        fn app_with_locked_vault(dir: &tempfile::TempDir) -> (App, CredentialRef) {
            let mut app = app_in(dir, LockedFields::default());
            let vault_dir = dir.path().join("vault");
            let mut vault = Vault::create(&vault_dir, &kek()).expect("create vault");
            let entry = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".to_owned())));
            vault.put_entry(&entry).expect("put");
            vault
                .set_username(entry.id, Some("alice"))
                .expect("username");
            vault.lock();
            app.session_lock = SessionLock::new(Some(vault));
            app.session_lock.set_dirs(
                dir.path(),
                dir.path(),
                dir.path().join("scripts"),
                vault_dir,
            );
            app.sessions.set_data_dir(dir.path());
            app.rdp
                .open_system(dir.path(), app.session_lock.vault_slot(), false);
            (app, entry.id)
        }

        fn save_session(dir: &Path, protocol: ProtocolConfig) -> SessionId {
            let session = Session {
                accent: None,
                id: SessionId::random(),
                name: "remote".into(),
                folder: None,
                tags: Vec::new(),
                protocol,
                schema_version: Session::SCHEMA_VERSION,
                description: String::new(),
                notes: String::new(),
                protocol_profile: None,
                terminal: TerminalSettings::default(),
                order: None,
            };
            TypedStore::<Session>::open(dir, 5)
                .expect("store")
                .save(&session)
                .expect("save");
            session.id
        }

        fn rdp_session(dir: &Path, credential: CredentialRef) -> SessionId {
            save_session(
                dir,
                ProtocolConfig::Rdp(RdpSessionConfig {
                    host: "win.example".into(),
                    port: Some(3389),
                    display: RdpDisplayOverrides::default(),
                    credential: Some(credential.into()),
                    proxy: None,
                    security: Some(RdpSecurity::Nla),
                    connect_timeout_secs: None,
                    connect_attempts: Some(3),
                    channels: Default::default(),
                    action_bar: None,
                    action_bar_position: None,
                    gateway: None,
                }),
            )
        }

        fn vnc_session(dir: &Path, credential: CredentialRef, port: u16) -> SessionId {
            save_session(
                dir,
                ProtocolConfig::Vnc(VncSessionConfig {
                    connect_timeout_secs: None,
                    connect_attempts: None,
                    host: "127.0.0.1".into(),
                    port: Some(port),
                    display: VncDisplaySettings::default().into(),
                    credential: Some(credential.into()),
                    proxy: None,
                    action_bar: None,
                    allow_cleartext_credential: None,
                }),
            )
        }

        fn blank_display() -> Content {
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank()))
        }

        fn vnc_placeholder() -> Content {
            Content::Placeholder {
                kind: crate::vnc::tab::KIND.into(),
            }
        }

        /// The layout an earlier run left, holding tabs with these keys.
        fn save_layout(dir: &tempfile::TempDir, tabs: Vec<(String, Content)>) {
            let mut earlier = app_in(dir, LockedFields::default());
            earlier.windows.load_persisted(dir.path());
            for (key, content) in tabs {
                let _ = earlier.windows.open_session("remote", Some(key), content);
            }
        }

        /// Accepts the saved layout in `dir`, as the restore button does.
        fn restore_layout(app: &mut App, dir: &Path) {
            app.windows.load_persisted(dir);
            let main = app.windows.main_window();
            let _ = app.update(Message::Windows(window_modes::Message::Workspace(
                main,
                workspace::Message::RestoreAccepted,
            )));
        }

        fn tab_of(app: &App, key: &str) -> TabId {
            app.windows
                .workspace(app.windows.main_window())
                .expect("main workspace")
                .tabs()
                .find(|tab| tab.session() == Some(key))
                .map(workspace::Tab::id)
                .expect("the restored tab")
        }

        fn is_placeholder(app: &App, tab: TabId) -> bool {
            matches!(
                app.find_tab(tab).expect("tab").content(),
                Content::Placeholder { .. }
            )
        }

        fn skip(app: &mut App) {
            let _ = app.update(Message::VaultUnlock(vault_unlock::Message::Skip));
        }

        fn cancel_account(app: &mut App) {
            let _ = app.update(Message::Rdp(rdp_session::Message::Prompt(
                prompt::Message::Cancel,
            )));
        }

        /// Unlocks the vault and reports the finished attempt to the open dialog.
        fn unlock(app: &mut App) {
            app.session_lock
                .vault()
                .expect("vault")
                .lock()
                .expect("lock")
                .unlock(&kek())
                .expect("unlock");
            let _ = app.update(Message::VaultUnlock(vault_unlock::Message::Finished(
                Ok(()),
            )));
        }

        #[test]
        fn a_restored_rdp_tab_asks_to_unlock_before_its_account_dialog() {
            let dir = tempfile::tempdir().expect("tempdir");
            let (mut app, credential) = app_with_locked_vault(&dir);
            let key = RdpKey::Saved(rdp_session(dir.path(), credential)).to_string();
            save_layout(&dir, vec![(key.clone(), blank_display())]);

            restore_layout(&mut app, dir.path());
            assert!(app.session_lock.is_dialog_open(), "the unlock dialog first");
            assert!(!app.rdp.has_prompt(), "no account dialog behind it");

            skip(&mut app);
            assert!(!app.session_lock.is_dialog_open());
            assert!(app.rdp.has_prompt(), "Skip asks for the password as before");
        }

        #[test]
        fn unlocking_for_a_restored_rdp_tab_connects_it_with_the_stored_credential() {
            let dir = tempfile::tempdir().expect("tempdir");
            let (mut app, credential) = app_with_locked_vault(&dir);
            let key = RdpKey::Saved(rdp_session(dir.path(), credential)).to_string();
            save_layout(&dir, vec![(key, blank_display())]);

            restore_layout(&mut app, dir.path());
            assert!(app.session_lock.is_dialog_open());
            unlock(&mut app);

            assert!(!app.session_lock.is_dialog_open());
            assert!(
                !app.rdp.has_prompt(),
                "the credential answers what the dialog would ask"
            );
        }

        #[test]
        fn a_reconnect_or_retry_of_an_rdp_tab_asks_to_unlock_before_the_account_dialog() {
            let dir = tempfile::tempdir().expect("tempdir");
            let (mut app, credential) = app_with_locked_vault(&dir);
            let key = RdpKey::Saved(rdp_session(dir.path(), credential)).to_string();
            save_layout(&dir, vec![(key.clone(), blank_display())]);
            restore_layout(&mut app, dir.path());
            skip(&mut app);
            cancel_account(&mut app);
            let tab = tab_of(&app, &key);
            assert!(!app.rdp.has_prompt() && !app.session_lock.is_dialog_open());

            let _ = app.tab_action(tab, TabAction::Reconnect);
            assert!(app.session_lock.is_dialog_open(), "Reconnect unlocks first");
            assert!(!app.rdp.has_prompt());
            skip(&mut app);
            assert!(app.rdp.has_prompt(), "Skip goes on to the password prompt");
            cancel_account(&mut app);

            let _ = app.update(Message::Rdp(rdp_session::Message::Tab(
                tab,
                RdpTabAction::Retry,
            )));
            assert!(app.session_lock.is_dialog_open(), "Retry unlocks first");
            assert!(!app.rdp.has_prompt());
            skip(&mut app);
            assert!(app.rdp.has_prompt());
            cancel_account(&mut app);

            let _ = app.tab_action(tab, TabAction::Reconnect);
            unlock(&mut app);
            assert!(!app.rdp.has_prompt(), "unlocked: the credential connects");
            let _ = app.tab_action(tab, TabAction::Reconnect);
            assert!(
                !app.session_lock.is_dialog_open(),
                "an unlocked vault does not ask"
            );
        }

        #[test]
        fn a_quick_rdp_tab_reconnects_without_the_unlock_dialog() {
            let dir = tempfile::tempdir().expect("tempdir");
            let (mut app, _) = app_with_locked_vault(&dir);
            let key = RdpKey::Quick {
                host: "win.example".into(),
                port: 3389,
                username: None,
            }
            .to_string();
            save_layout(&dir, vec![(key.clone(), blank_display())]);

            restore_layout(&mut app, dir.path());
            assert!(!app.session_lock.is_dialog_open(), "nothing stored to read");
            assert!(app.rdp.has_prompt());
            cancel_account(&mut app);

            let tab = tab_of(&app, &key);
            let _ = app.tab_action(tab, TabAction::Reconnect);
            assert!(!app.session_lock.is_dialog_open());
            assert!(app.rdp.has_prompt());
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_restored_vnc_tab_and_its_reconnect_ask_to_unlock_first() {
            let dir = tempfile::tempdir().expect("tempdir");
            let closed = ClosedPort::reserve();
            let (mut app, credential) = app_with_locked_vault(&dir);
            let key = VncKey::Saved(vnc_session(dir.path(), credential, closed.port())).to_string();
            save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);

            restore_layout(&mut app, dir.path());
            let tab = tab_of(&app, &key);
            assert!(app.session_lock.is_dialog_open(), "the unlock dialog first");
            assert!(is_placeholder(&app, tab), "not connected yet");

            skip(&mut app);
            assert!(!is_placeholder(&app, tab), "Skip connects the tab");

            let _ = app.vnc_connection_action(tab, TabAction::Reconnect);
            assert!(app.session_lock.is_dialog_open(), "Reconnect unlocks first");
            skip(&mut app);
            assert!(!app.session_lock.is_dialog_open());
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_connecting_vnc_tab_offers_disconnect_to_the_menu_and_chord_but_not_on_its_bar() {
            let dir = tempfile::tempdir().expect("tempdir");
            let closed = ClosedPort::reserve();
            let (mut app, credential) = app_with_locked_vault(&dir);
            let key = VncKey::Saved(vnc_session(dir.path(), credential, closed.port())).to_string();
            save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);
            restore_layout(&mut app, dir.path());
            let tab = tab_of(&app, &key);
            skip(&mut app);
            let main = app.windows.main_window();

            assert!(
                app.tab_menu_state(tab).enabled(TabAction::Disconnect),
                "the tab menu and Ctrl+Shift+D can end the connection"
            );
            assert!(
                app.status_bar_message(tab, BarAction::Disconnect).is_none(),
                "the VNC tab has no status bar action to route"
            );
            let shown = crate::credential_origin::probe::texts(app.view(main));
            assert!(
                !shown.contains(&strings::TAB_MENU_DISCONNECT.to_owned()),
                "no Disconnect button on the bar or in the status bar: {shown:?}"
            );
            let _ = app.update(Message::Chrome(Some(main), Chord::Disconnect));
            assert!(app.find_tab(tab).is_some(), "the tab stays");
        }

        /// The running connection number of VNC tab `tab`.
        fn vnc_generation(app: &mut App, tab: TabId) -> u64 {
            let (_, vnc) = app
                .windows
                .display_tab_mut::<VncTab>(tab)
                .expect("a VNC tab");
            (0..16).find(|n| vnc.is_current(*n)).expect("a generation")
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn the_bar_reconnect_of_a_vnc_tab_unlocks_first_and_connects_after_the_dialog() {
            let dir = tempfile::tempdir().expect("tempdir");
            let closed = ClosedPort::reserve();
            let (mut app, credential) = app_with_locked_vault(&dir);
            let key = VncKey::Saved(vnc_session(dir.path(), credential, closed.port())).to_string();
            save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);
            restore_layout(&mut app, dir.path());
            let tab = tab_of(&app, &key);
            skip(&mut app);
            let first = vnc_generation(&mut app, tab);

            let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
            assert!(app.session_lock.is_dialog_open(), "the bar unlocks first");
            assert_eq!(vnc_generation(&mut app, tab), first, "not connected yet");

            unlock(&mut app);
            assert!(!app.session_lock.is_dialog_open());
            assert_eq!(vnc_generation(&mut app, tab), first + 1, "connected after");

            let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
            assert!(
                !app.session_lock.is_dialog_open(),
                "an unlocked vault does not ask"
            );
            assert_eq!(vnc_generation(&mut app, tab), first + 2);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_password_typed_for_a_vnc_tab_does_not_stop_its_reconnect_asking_to_unlock() {
            let dir = tempfile::tempdir().expect("tempdir");
            let closed = ClosedPort::reserve();
            let (mut app, credential) = app_with_locked_vault(&dir);
            let key = VncKey::Saved(vnc_session(dir.path(), credential, closed.port())).to_string();
            save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);
            restore_layout(&mut app, dir.path());
            let tab = tab_of(&app, &key);
            skip(&mut app);

            let (_, vnc) = app
                .windows
                .display_tab_mut::<VncTab>(tab)
                .expect("a VNC tab");
            vnc.use_password(zeroize::Zeroizing::new(b"typed".to_vec()));
            assert!(!app.session_lock.is_dialog_open());

            let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
            assert!(app.session_lock.is_dialog_open(), "Reconnect unlocks first");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn the_bar_reconnect_of_a_quick_vnc_tab_connects_at_once() {
            let dir = tempfile::tempdir().expect("tempdir");
            let closed = ClosedPort::reserve();
            let (mut app, _) = app_with_locked_vault(&dir);
            let key = VncKey::Quick {
                host: "127.0.0.1".into(),
                port: closed.port(),
                username: None,
            }
            .to_string();
            save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);
            restore_layout(&mut app, dir.path());
            let tab = tab_of(&app, &key);
            assert!(!app.session_lock.is_dialog_open(), "nothing stored to read");
            let first = vnc_generation(&mut app, tab);

            let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
            assert!(!app.session_lock.is_dialog_open());
            assert_eq!(vnc_generation(&mut app, tab), first + 1);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn the_reconnect_of_a_vnc_tab_a_script_holds_does_nothing() {
            let dir = tempfile::tempdir().expect("tempdir");
            let closed = ClosedPort::reserve();
            let (mut app, _) = app_with_locked_vault(&dir);
            let key = VncKey::Quick {
                host: "127.0.0.1".into(),
                port: closed.port(),
                username: None,
            }
            .to_string();
            save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);
            restore_layout(&mut app, dir.path());
            let tab = tab_of(&app, &key);
            let first = vnc_generation(&mut app, tab);

            hold_tab(&app, tab);
            let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
            assert_eq!(vnc_generation(&mut app, tab), first, "held: no reconnect");

            app.automation
                .holds()
                .release_tab(transitus_script::api::TabId(tab.get()));
            let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
            assert_eq!(vnc_generation(&mut app, tab), first + 1);
        }
    }

    // ---- Profile editors window (20-16b) ----

    fn profiles_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::Profiles)
            .collect()
    }

    fn app_with_profiles(dir: &tempfile::TempDir) -> App {
        let mut app = app_in(dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());
        app
    }

    fn show_profiles() -> Message {
        Message::ProfileEditors(profile_editors::Message::Show)
    }

    /// Starts a new color profile, which has unsaved changes.
    fn start_color_profile(app: &mut App) {
        use crate::dialogs::profile_editors::shell::ShellMessage;

        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
            ShellMessage::New,
        )));
    }

    #[test]
    fn the_profiles_button_opens_one_window_and_a_second_press_focuses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_profiles(&dir);

        let opened = app.update(show_profiles());
        let windows = profiles_windows(&app);
        assert_eq!(windows.len(), 1);
        assert!(opened.units() > 0, "a window is requested");
        let window = windows[0];
        assert!(app.profile_editors.is_open());
        assert_eq!(app.title(window), strings::profiles_window_title());
        drop(app.view(window));
        assert!(
            !app.modal_open(),
            "a window, not a modal over the main window"
        );

        let again = app.update(show_profiles());
        assert_eq!(profiles_windows(&app), [window], "no second window");
        assert_eq!(again.units(), 1, "only a focus request");
    }

    #[test]
    fn pressing_the_profiles_button_again_keeps_the_open_tab_and_unsaved_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_profiles(&dir);
        let _ = app.update(show_profiles());
        start_color_profile(&mut app);

        let _ = app.update(show_profiles());
        let _ = app.update(Message::Chrome(
            Some(app.windows.main_window()),
            Chord::ProfileEditors,
        ));

        assert_eq!(profiles_windows(&app).len(), 1);
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Close));
        assert!(
            app.profile_editors.is_open(),
            "the new profile was kept, so closing asks"
        );
    }

    #[test]
    fn asking_for_a_type_while_the_window_is_open_switches_to_it_and_asks_when_dirty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_profiles(&dir);
        let _ = app.update(show_profiles());
        start_color_profile(&mut app);
        let edit_bars = || Message::ButtonBar(button_bar_panel::Message::EditBars);

        let _ = app.update(edit_bars());
        assert_eq!(profiles_windows(&app).len(), 1, "still one window");
        assert!(
            app.profile_editors.is_asking(),
            "unsaved changes ask before the tab switches"
        );
    }

    /// An app whose unlocked vault holds a credential labelled `label`, with the button bar
    /// editor open on a new bar; returns the app and the credential's id.
    fn app_with_bar_editor_over_vault(
        dir: &tempfile::TempDir,
        label: &str,
    ) -> (App, transitus_core::model::CredentialRef) {
        use crate::dialogs::profile_editors::shell::ShellMessage;
        use transitus_vault::{EntryKind, VaultEntry};

        let mut app = app_with_unlocked_vault(dir);
        app.profile_editors.set_data_dir(dir.path());
        let entry = VaultEntry::new(EntryKind::Password(transitus_core::logging::Secret::new(
            "hunter2".to_owned(),
        )))
        .with_label(label)
        .expect("label");
        let vault = app.session_lock.vault().expect("vault");
        vault
            .lock()
            .expect("vault lock")
            .put_entry(&entry)
            .expect("put");
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
            profile_editors::ProfileType::ButtonBar,
        )));
        let _ = app.update(Message::ProfileEditors(
            profile_editors::Message::ButtonBar(ShellMessage::New),
        ));
        (app, entry.id)
    }

    #[test]
    fn locking_the_vault_updates_the_credentials_of_an_open_button_bar_editor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut app, id) = app_with_bar_editor_over_vault(&dir, "prod");
        assert_eq!(
            app.profile_editors.button_bar_credentials().expect("open"),
            ["prod"]
        );

        let _ = app.update(Message::SessionLock(session_lock::Message::Lock));

        assert_eq!(
            app.profile_editors.button_bar_credentials().expect("open"),
            [strings::credential_label(id)],
            "a locked vault shows short ids"
        );
    }

    #[test]
    fn focusing_the_profiles_window_gives_the_open_editor_the_current_credentials() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut app, id) = app_with_bar_editor_over_vault(&dir, "prod");
        // Locked behind the editor's back, as an idle lock would.
        app.session_lock.lock();
        assert_eq!(
            app.profile_editors.button_bar_credentials().expect("open"),
            ["prod"],
            "nothing told the editor yet"
        );

        let window = profiles_windows(&app)[0];
        focus_window(&mut app, window);

        assert_eq!(
            app.profile_editors.button_bar_credentials().expect("open"),
            [strings::credential_label(id)]
        );
    }

    #[test]
    fn the_profiles_windows_close_button_asks_before_losing_unsaved_changes() {
        use crate::dialogs::profile_editors::shell::ShellMessage;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_profiles(&dir);
        let _ = app.update(show_profiles());
        let window = profiles_windows(&app)[0];
        start_color_profile(&mut app);

        title_bar_close(&mut app, window);
        assert!(!closing(&app, window), "the question comes first");
        assert!(app.profile_editors.is_open());
        assert!(app.profile_editors.is_asking());

        let _ = app.update(Message::SessionProperties(
            window,
            session_editor::Message::CloseRequested,
        ));
        assert!(!closing(&app, window), "the OS close button asks too");

        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
            ShellMessage::KeepEditing,
        )));
        assert!(
            !closing(&app, window),
            "keep editing leaves the window open"
        );

        title_bar_close(&mut app, window);
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
            ShellMessage::Discard,
        )));
        assert!(!app.profile_editors.is_open());
        assert!(closing(&app, window), "discarding closes the window");
    }

    #[test]
    fn the_profiles_windows_close_button_closes_it_when_nothing_is_unsaved() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_profiles(&dir);
        let _ = app.update(show_profiles());
        let window = profiles_windows(&app)[0];

        title_bar_close(&mut app, window);

        assert!(!app.profile_editors.is_open());
        assert!(closing(&app, window));
        assert_eq!(app.profiles_window(), None);
    }

    fn options_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::SendOptions)
            .collect()
    }

    /// Applies `edit` to the open button bar editor.
    fn edit_bar(app: &mut App, edit: profile_editors::button_bar::Edit) -> Task<Message> {
        use crate::dialogs::profile_editors::shell::ShellMessage;

        app.update(Message::ProfileEditors(
            profile_editors::Message::ButtonBar(ShellMessage::Edit(edit)),
        ))
    }

    /// An app with the button bar tab open on a new bar of two send buttons; the first holds
    /// `ab` with its caret between the letters.
    fn app_with_send_buttons(dir: &tempfile::TempDir) -> App {
        use iced::widget::text_editor::{Action, Edit as TextEdit, Motion};

        use crate::dialogs::profile_editors::button_bar::Edit;
        use crate::dialogs::profile_editors::shell::ShellMessage;
        use crate::panels::send_text::EditAction;

        let mut app = app_with_profiles(dir);
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
            profile_editors::ProfileType::ButtonBar,
        )));
        let _ = app.update(Message::ProfileEditors(
            profile_editors::Message::ButtonBar(ShellMessage::New),
        ));
        for _ in 0..2 {
            let _ = edit_bar(&mut app, Edit::AddButton);
        }
        let act = |action| Edit::TextAction(0, EditAction(action));
        let paste = Action::Edit(TextEdit::Paste(std::sync::Arc::new("ab".to_owned())));
        let _ = edit_bar(&mut app, act(paste));
        let _ = edit_bar(&mut app, act(Action::Move(Motion::Left)));
        app
    }

    fn texts_of_bar(app: &App) -> Vec<String> {
        app.profile_editors.button_bar_texts().expect("open")
    }

    #[test]
    fn the_options_button_opens_one_window_a_second_press_focuses_it_and_an_insert_lands_at_the_caret()
     {
        use crate::dialogs::profile_editors::button_bar::Edit;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_send_buttons(&dir);
        assert!(options_windows(&app).is_empty());

        let opened = edit_bar(&mut app, Edit::OpenOptions(0));
        let windows = options_windows(&app);
        assert_eq!(windows.len(), 1);
        assert!(opened.units() > 0, "a window is requested");
        let window = windows[0];
        assert_eq!(app.title(window), strings::send_options_window_title());
        drop(app.view(window));

        let again = edit_bar(&mut app, Edit::OpenOptions(0));
        assert_eq!(options_windows(&app), [window], "no second window");
        assert!(again.units() > 0, "a focus request");

        let _ = app.update(Message::SendOptions(
            window,
            send_options::Message::Insert("{host}".to_owned()),
        ));
        assert_eq!(texts_of_bar(&app), ["a{host}b", ""]);
        assert!(
            !closing(&app, window),
            "the window stays open across inserts"
        );
        let _ = app.update(Message::SendOptions(
            window,
            send_options::Message::Insert("\\r".to_owned()),
        ));
        assert_eq!(
            texts_of_bar(&app),
            ["a{host}\\rb", ""],
            "the caret moved on"
        );

        let _ = edit_bar(&mut app, Edit::OpenOptions(1));
        assert_eq!(options_windows(&app), [window]);
        let _ = app.update(Message::SendOptions(
            window,
            send_options::Message::Insert("{key:esc}".to_owned()),
        ));
        assert_eq!(
            texts_of_bar(&app),
            ["a{host}\\rb", "{key:esc}"],
            "a box nobody clicked takes it at the end; another row's press retargets the window"
        );

        let _ = app.update(Message::SendOptions(window, send_options::Message::Close));
        assert!(closing(&app, window));
    }

    #[test]
    fn closing_the_profiles_window_closes_the_options_window() {
        use crate::dialogs::profile_editors::button_bar::Edit;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_send_buttons(&dir);
        let profiles = profiles_windows(&app)[0];
        let _ = edit_bar(&mut app, Edit::OpenOptions(0));
        let window = options_windows(&app)[0];

        close_window(&mut app, profiles);

        assert!(!app.profile_editors.is_open());
        assert!(closing(&app, window));
    }

    #[test]
    fn removing_the_target_row_closes_the_options_window_and_a_late_insert_does_nothing() {
        use crate::dialogs::profile_editors::button_bar::Edit;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_send_buttons(&dir);
        let _ = edit_bar(&mut app, Edit::OpenOptions(1));
        let window = options_windows(&app)[0];
        assert!(!closing(&app, window));

        let _ = edit_bar(&mut app, Edit::RemoveButton(1));
        assert!(closing(&app, window), "its row is gone");

        let _ = app.update(Message::SendOptions(
            window,
            send_options::Message::Insert("{host}".to_owned()),
        ));
        assert_eq!(texts_of_bar(&app), ["ab"], "nothing was inserted anywhere");
    }

    #[test]
    fn a_window_the_os_closed_forgets_its_row() {
        use crate::dialogs::profile_editors::button_bar::Edit;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_send_buttons(&dir);
        let _ = edit_bar(&mut app, Edit::OpenOptions(0));
        let window = options_windows(&app)[0];

        close_window(&mut app, window);

        assert!(options_windows(&app).is_empty());
        assert!(!app.profile_editors.insert_into_button_text("{host}"));
        assert_eq!(texts_of_bar(&app), ["ab", ""]);
    }

    #[test]
    fn the_profiles_windows_close_button_closes_it_after_a_save() {
        use crate::dialogs::profile_editors::shell::ShellMessage;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_profiles(&dir);
        let _ = app.update(show_profiles());
        let window = profiles_windows(&app)[0];
        start_color_profile(&mut app);
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
            ShellMessage::Save,
        )));

        title_bar_close(&mut app, window);

        assert!(closing(&app, window), "saved: nothing to ask");
    }

    #[test]
    fn a_profiles_window_the_os_closed_takes_the_editors_with_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_profiles(&dir);
        let _ = app.update(show_profiles());
        start_color_profile(&mut app);
        let window = profiles_windows(&app)[0];

        close_window(&mut app, window);

        assert!(profiles_windows(&app).is_empty());
        assert!(!app.profile_editors.is_open(), "the open profile is gone");
        let _ = app.update(show_profiles());
        assert_eq!(profiles_windows(&app).len(), 1, "a fresh window opens");
        assert!(app.profile_editors.is_open());
    }

    #[test]
    fn the_profiles_window_reopens_at_the_size_it_closed_with() {
        use iced::Size;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_profiles(&dir);
        let request = |app: &App| {
            app.windows
                .child_request(ChildKind::Profiles)
                .settings()
                .clone()
        };
        let _ = app.update(show_profiles());
        let window = profiles_windows(&app)[0];
        let opened = request(&app);
        assert_eq!(opened.size, ChildKind::Profiles.default_size());
        assert_eq!(opened.min_size, Some(ChildKind::Profiles.min_size()));
        open_and_resize(
            &mut app,
            window,
            None,
            opened.size,
            Size::new(1100.0, 800.0),
        );

        title_bar_close(&mut app, window);
        close_window(&mut app, window);

        assert_eq!(request(&app).size, Size::new(1100.0, 800.0));
    }

    #[test]
    fn the_main_window_stays_usable_behind_the_profiles_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_profiles(&dir);
        let main = app.windows.main_window();

        let _ = app.update(show_profiles());

        assert!(!app.modal_open());
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
        drop(app.view(main));
        assert!(
            !heard_chords(&app, main, "p").is_empty(),
            "chords are still heard"
        );
    }

    // ---- Bulk properties windows (20-11c) ----

    fn bulk_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::BulkProperties)
            .collect()
    }

    fn app_with_bulk(dir: &tempfile::TempDir) -> App {
        let mut app = app_in(dir, LockedFields::default());
        app.bulk_editors.set_data_dir(dir.path());
        app
    }

    #[test]
    fn bulk_edit_opens_one_window_per_selection_and_focuses_the_one_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_bulk(&dir);
        let [first, second, third] = [(); 3].map(|()| SessionId::random());
        assert!(bulk_windows(&app).is_empty());

        let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![first, second]));
        let opened = bulk_windows(&app);
        assert_eq!(opened.len(), 1);
        let window = opened[0];
        assert_eq!(
            app.bulk_editors.window_for(&[second, first]),
            Some(window),
            "the same sessions in another order"
        );
        drop(app.view(window));
        assert_eq!(app.title(window), strings::bulk_title(2));
        assert!(
            app.windows
                .registry()
                .role(window)
                .is_some_and(WindowRole::has_title_bar)
        );

        let again = app.session_tree_action(session_tree::Action::BulkEdit(vec![second, first]));
        assert_eq!(bulk_windows(&app), opened, "no second window");
        assert_eq!(again.units(), 1, "the open one is focused");

        let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![first, third]));
        assert_eq!(
            bulk_windows(&app).len(),
            2,
            "another selection, another window"
        );
        assert!(
            properties_windows(&app).is_empty(),
            "a bulk window is not a properties window"
        );
    }

    #[test]
    fn a_bulk_windows_close_buttons_go_through_its_editor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_bulk(&dir);
        let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![SessionId::random()]));
        let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![SessionId::random()]));
        let [title_bar, os_bar] = bulk_windows(&app)[..] else {
            panic!("two windows");
        };

        let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
            title_bar,
            title_bar::Message::Close,
        )));
        let _ = app.update(Message::SessionProperties(
            os_bar,
            session_editor::Message::CloseRequested,
        ));

        for window in [title_bar, os_bar] {
            assert!(!app.bulk_editors.is_open(window), "the editor decided");
            assert!(closing(&app, window), "nothing to lose: it closes");
        }
    }

    #[test]
    fn deleting_the_last_selected_session_closes_the_bulk_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_bulk(&dir);
        let [deleted, kept, other] = [(); 3].map(|()| SessionId::random());
        let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![deleted, kept]));
        let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![other]));
        let window = app.bulk_editors.window_for(&[deleted, kept]).expect("open");
        let alone = app.bulk_editors.window_for(&[other]).expect("open");

        let _ = app.session_tree_action(session_tree::Action::StoreChanged(vec![
            StoreEvent::SessionDeleted { session: deleted },
        ]));
        assert!(app.bulk_editors.is_open(window), "one session is left");
        assert!(!closing(&app, window));
        assert_eq!(app.bulk_editors.window_for(&[kept]), Some(window));

        let _ = app.session_tree_action(session_tree::Action::StoreChanged(vec![
            StoreEvent::SessionDeleted { session: kept },
        ]));
        assert!(!app.bulk_editors.is_open(window));
        assert!(closing(&app, window), "none are left");
        assert!(
            app.bulk_editors.is_open(alone),
            "another selection is not touched"
        );
    }

    #[test]
    fn the_main_window_stays_usable_behind_a_bulk_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_bulk(&dir);
        let main = app.windows.main_window();

        let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![SessionId::random()]));

        assert!(!app.modal_open());
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
        drop(app.view(main));
    }

    // ---- File viewer windows ----

    fn viewer_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::FileViewer)
            .collect()
    }

    #[test]
    fn every_viewer_request_opens_a_window_and_closing_it_frees_the_viewer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let request = |name: &str| {
            Message::ViewerRequest(ViewerRequest::Open {
                path: dir.path().join(name),
                title: name.to_owned(),
            })
        };

        let opened = app.update(request("a.txt"));
        let _ = app.update(request("a.txt"));
        let windows = viewer_windows(&app);
        assert_eq!(windows.len(), 2, "one window per request");
        assert!(opened.units() > 0, "a window is requested");
        let window = windows[0];
        assert_eq!(
            app.title(window),
            strings::secondary_window_title(Some("a.txt"))
        );
        drop(app.view(window));
        assert!(!app.modal_open(), "a window, not a modal");

        let _ = app.update(Message::Viewer(window, viewer::Message::Close));
        assert!(closing(&app, window));
        close_window(&mut app, window);
        assert_eq!(viewer_windows(&app).len(), 1);
        assert_eq!(
            app.viewers.title(window),
            strings::secondary_window_title(None),
            "its viewer is dropped"
        );
    }

    // ---- Failure detail windows ----

    fn failure_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::FailureDetail)
            .collect()
    }

    #[test]
    fn show_detail_opens_one_window_per_tab_and_asking_again_only_focuses_it() {
        use crate::widgets::failure_panel::{FailureReason, FailureReport};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let (tab, _received) = main_terminal(&mut app);
        let report = FailureReport::new(FailureReason::ConnectFailed, "connection refused")
            .with_short("The server refused the connection");
        let show = |app: &mut App, tab: TabId| {
            let _ = app.update(Message::Windows(window_modes::Message::Workspace(
                main,
                workspace::Message::FailureDetail(tab, report.clone()),
            )));
        };

        show(&mut app, tab);
        let windows = failure_windows(&app);
        assert_eq!(windows.len(), 1);
        let window = windows[0];
        assert_eq!(
            app.title(window),
            strings::failure_detail_title(
                app.find_tab(tab).expect("tab").title(),
                FailureReason::ConnectFailed
            )
        );
        drop(app.view(window));
        assert!(!app.modal_open(), "a window, not a modal");

        show(&mut app, tab);
        assert_eq!(failure_windows(&app), [window], "the open one is reused");

        let _ = app.update(Message::FailureDetail(
            window,
            failure_detail::Message::Close,
        ));
        assert!(closing(&app, window));
        close_window(&mut app, window);
        assert!(failure_windows(&app).is_empty());
        assert_eq!(
            app.failure_details.title(window),
            strings::secondary_window_title(None),
            "its detail is dropped"
        );
        show(&mut app, tab);
        assert_eq!(failure_windows(&app).len(), 1, "a closed one opens again");
    }

    #[test]
    fn open_settings_on_a_failure_opens_the_settings_window_at_the_section_of_its_row() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        assert!(settings_windows(&app).is_empty());

        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            workspace::Message::OpenSettings(settings_screen::RowId::HostKeyLegacy),
        )));
        let windows = settings_windows(&app);
        assert_eq!(windows.len(), 1);
        drop(app.view(windows[0]));
        assert_eq!(
            app.settings.selected_section(),
            settings_screen::SettingsSection::SshHostKeys
        );
    }

    // ---- Session warnings windows ----

    fn warnings_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::SessionWarnings)
            .collect()
    }

    fn pill_texts(app: &App, window: window::Id) -> Vec<String> {
        let pill = strings::session_warnings_pill(1);
        status_texts(app, window, true)
            .into_iter()
            .filter(|text| text.contains("Warning"))
            .inspect(|text| assert_eq!(*text, pill))
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_with_warnings_shows_one_pill_and_no_warning_text_in_the_bar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        assert!(app.warnings_pill(main).is_none(), "no session, no pill");

        let tab = quick_telnet(&mut app, 23);

        let lines = app.session_warnings_of(tab);
        assert_eq!(lines.len(), 1);
        assert_eq!(pill_texts(&app, main).len(), 1);
        assert!(!status_texts(&app, main, true).contains(&lines[0]));
        assert_eq!(
            strings::session_warnings_pill(1),
            "1 Warning for this session"
        );
        assert_eq!(
            strings::session_warnings_pill(3),
            "3 Warnings for this session"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_pill_opens_one_warnings_window_per_tab_that_lists_every_warning() {
        use crate::credential_origin::probe::texts;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = quick_telnet(&mut app, 23);

        let _ = app.update(Message::OpenSessionWarnings(tab));
        let windows = warnings_windows(&app);
        assert_eq!(windows.len(), 1);
        let window = windows[0];
        assert_eq!(
            app.title(window),
            strings::session_warnings_window_title(app.find_tab(tab).expect("tab").title())
        );
        let shown = texts(app.view(window));
        for line in app.session_warnings_of(tab) {
            assert!(shown.contains(&line), "{line}: {shown:?}");
        }
        assert!(!app.modal_open(), "a window, not a modal");

        let _ = app.update(Message::OpenSessionWarnings(tab));
        assert_eq!(
            warnings_windows(&app),
            [window],
            "asking again only focuses it"
        );

        let _ = app.update(Message::SessionWarnings(
            window,
            session_warnings::Message::Close,
        ));
        assert!(closing(&app, window));
        close_window(&mut app, window);
        assert!(warnings_windows(&app).is_empty());
        assert_eq!(
            app.session_warning_windows.tab(window),
            None,
            "its state is dropped"
        );
        let _ = app.update(Message::OpenSessionWarnings(tab));
        assert_eq!(warnings_windows(&app).len(), 1, "a closed one opens again");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn escape_closes_the_warnings_window_and_a_tab_without_warnings_opens_none() {
        use crate::dialogs::keys::harness::Ui;
        use iced::keyboard::key::Named;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let (plain, _received) = main_terminal(&mut app);
        let _ = app.update(Message::OpenSessionWarnings(plain));
        assert!(warnings_windows(&app).is_empty(), "nothing to list");

        let tab = quick_telnet(&mut app, 23);
        let _ = app.update(Message::OpenSessionWarnings(tab));
        let window = warnings_windows(&app)[0];
        let mut ui = Ui::new(app.view(window));
        let sent = ui.tap(Named::Escape);
        assert!(matches!(
            sent.as_slice(),
            [Message::SessionWarnings(shown, session_warnings::Message::Close)] if *shown == window
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_the_tab_closes_its_warnings_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let tab = quick_telnet(&mut app, 23);
        let _ = app.update(Message::OpenSessionWarnings(tab));
        let window = warnings_windows(&app)[0];

        assert!(
            app.windows
                .workspace_mut(main)
                .expect("workspace")
                .close_tab(tab)
        );
        settle(&mut app);

        assert!(closing(&app, window));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_warnings_window_of_a_tab_with_no_warnings_left_is_closed_by_the_next_update() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let (plain, _received) = main_terminal(&mut app);
        let (window, _open) = app.open_child(ChildKind::SessionWarnings);
        app.session_warning_windows.open(window, plain);
        assert!(app.session_warnings_of(plain).is_empty());
        assert!(!closing(&app, window));

        let _ = app.update(Message::ConnectTick);

        assert!(closing(&app, window), "the sync runs in every update");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_file_tab_and_a_vnc_tab_feed_the_pill_and_the_window() {
        use crate::credential_origin::probe::texts;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let mut files = crate::files::FilesTab::new(
            "alice:22",
            "FTP",
            std::sync::Arc::new(crate::file_browser::OsFs),
            None,
        );
        files.set_warnings(vec!["Plain FTP sends everything unencrypted".to_owned()]);
        let (placement, _) = app.windows.open_session(
            "files",
            None,
            crate::workspace::Content::Files(Box::new(files)),
        );
        assert_eq!(
            app.windows
                .workspace(main)
                .and_then(|w| w.active_tab())
                .map(|t| t.id()),
            Some(placement.tab)
        );

        assert_eq!(
            app.session_warnings_of(placement.tab),
            ["Plain FTP sends everything unencrypted"]
        );
        assert!(
            status_texts(&app, main, true).contains(&strings::session_warnings_pill(1)),
            "a file tab shows the pill"
        );
        let _ = app.update(Message::OpenSessionWarnings(placement.tab));
        let window = warnings_windows(&app)[0];
        assert!(
            texts(app.view(window)).contains(&"Plain FTP sends everything unencrypted".to_owned())
        );

        let closed = crate::session::test_support::ClosedPort::reserve();
        let _ = app.vnc_action(&session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Vnc,
                username: None,
                host: "127.0.0.1".into(),
                port: closed.port(),
                port_typed: true,
            },
        ));
        let vnc_tab = app
            .windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .find(|tab| tab.kind() == crate::vnc::tab::KIND)
            .map(workspace::Tab::id)
            .expect("the VNC tab");
        assert!(
            app.session_warnings_of(vnc_tab).is_empty(),
            "nothing before it connects"
        );
        let (display, vnc) = app
            .windows
            .display_tab_mut::<VncTab>(vnc_tab)
            .expect("the VNC tab");
        let generation = (0..16).find(|n| vnc.is_current(*n)).expect("a generation");
        vnc.negotiated(
            display,
            generation,
            transitus_rfb::security::NegotiatedSecurity::Tight(
                transitus_rfb::security::TightAuth::None,
            ),
        );

        assert_eq!(app.session_warnings_of(vnc_tab).len(), 2);
        let window = app.windows.find_tab(vnc_tab).expect("its window");
        let _ = app.update(Message::OpenSessionWarnings(vnc_tab));
        assert!(
            status_texts(&app, window, true).contains(&strings::session_warnings_pill(2)),
            "unencrypted plus the tunnel hint"
        );

        vnc_tab_negotiates_tls(&mut app, vnc_tab, generation);
        assert!(
            app.session_warnings_of(vnc_tab).is_empty(),
            "a TLS session has none"
        );
    }

    fn vnc_tab_negotiates_tls(app: &mut App, tab: TabId, generation: u64) {
        let (display, vnc) = app
            .windows
            .display_tab_mut::<VncTab>(tab)
            .expect("a VNC tab");
        vnc.negotiated(
            display,
            generation,
            transitus_rfb::security::NegotiatedSecurity::VeNCrypt(
                transitus_rfb::security::VencryptSubtype::X509Vnc,
            ),
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_detached_window_shows_the_pill_and_opens_the_same_window_kind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let tab = quick_telnet(&mut app, 23);
        let window = app.windows.find_tab(tab).expect("its window");
        assert_ne!(window, main);

        assert_eq!(pill_texts(&app, window).len(), 1);
        assert!(
            app.warnings_pill(main).is_none(),
            "the main window has no session tab"
        );
        let _ = app.update(Message::OpenSessionWarnings(tab));
        assert_eq!(warnings_windows(&app).len(), 1);
    }

    // ---- Script windows ----

    fn script_windows_of(app: &App, role: WindowRole) -> Vec<window::Id> {
        app.windows.registry().ids_with_role(role).collect()
    }

    fn with_script_and_run(app: &mut App) -> RunId {
        use transitus_script::api::{CancelToken, EngineId};
        use transitus_script::host::LibraryScript;

        let root = std::path::PathBuf::from("scripts");
        let panel = app
            .panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .expect("scripts panel");
        let _ = panel.set_library(
            &root,
            vec![LibraryScript {
                name: "a.lua".to_owned(),
                path: root.join("a.lua"),
                engine: EngineId::Lua,
            }],
        );
        panel.started(RunId(3), "a.lua".to_owned(), CancelToken::new());
        RunId(3)
    }

    fn press(app: &mut App, message: automation::panel::Message) {
        let _ = app.update(Message::Automation(automation::Message::Panel(message)));
    }

    #[test]
    fn a_script_opens_one_properties_window_and_asking_again_only_focuses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = with_script_and_run(&mut app);
        let role = WindowRole::ScriptProperties;
        let properties = |name: &str| automation::panel::Message::Properties(name.to_owned());

        press(&mut app, properties("missing.lua"));
        assert!(
            script_windows_of(&app, role).is_empty(),
            "an unknown script"
        );

        press(&mut app, properties("a.lua"));
        let windows = script_windows_of(&app, role);
        assert_eq!(windows.len(), 1);
        let window = windows[0];
        assert_eq!(app.title(window), strings::script_properties_title("a.lua"));
        drop(app.view(window));
        assert!(!app.modal_open(), "a window, not a modal");

        press(&mut app, properties("a.lua"));
        assert_eq!(
            script_windows_of(&app, role),
            [window],
            "the open one is reused"
        );

        let _ = app.update(Message::ScriptWindow(
            window,
            script_windows::Message::Properties(script_windows::properties::Message::Close),
        ));
        assert!(closing(&app, window));
        close_window(&mut app, window);
        assert!(script_windows_of(&app, role).is_empty());
        assert_eq!(app.title(window), strings::secondary_window_title(None));
        press(&mut app, properties("a.lua"));
        assert_eq!(
            script_windows_of(&app, role).len(),
            1,
            "a closed one opens again"
        );
    }

    #[test]
    fn the_bulk_editor_opens_one_window_and_asking_again_only_focuses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = with_script_and_run(&mut app);
        let role = WindowRole::ScriptBulk;

        press(&mut app, automation::panel::Message::EditSeveral);
        let windows = script_windows_of(&app, role);
        assert_eq!(windows.len(), 1);
        let window = windows[0];
        assert_eq!(app.title(window), strings::script_bulk_title());
        drop(app.view(window));
        assert!(!app.modal_open(), "a window, not a modal");

        press(&mut app, automation::panel::Message::EditSeveral);
        assert_eq!(
            script_windows_of(&app, role),
            [window],
            "the open one is reused"
        );
        assert!(
            script_windows_of(&app, WindowRole::ScriptProperties).is_empty(),
            "it is not a script's properties"
        );

        let _ = app.update(Message::ScriptWindow(
            window,
            script_windows::Message::Bulk(script_windows::bulk::Message::Close),
        ));
        assert!(closing(&app, window));
        close_window(&mut app, window);
        assert!(script_windows_of(&app, role).is_empty());
        press(&mut app, automation::panel::Message::EditSeveral);
        assert_eq!(
            script_windows_of(&app, role).len(),
            1,
            "a closed one opens again"
        );
    }

    #[test]
    fn the_scripts_clock_ticks_only_while_a_run_runs_and_its_time_is_on_screen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        assert!(!app.scripts_ticking(), "no run");
        let run = with_script_and_run(&mut app);
        assert!(!app.scripts_ticking(), "the drawer is not shown");

        press(&mut app, automation::panel::Message::OpenRun(run));
        assert!(app.scripts_ticking(), "a run window shows the clock");

        app.panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .expect("scripts panel")
            .on_run_event(run, automation::RunEvent::Finished { succeeded: true });
        assert!(!app.scripts_ticking(), "the run ended");
    }

    #[test]
    fn a_run_opens_one_result_window_and_asking_again_only_focuses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let run = with_script_and_run(&mut app);
        let role = WindowRole::ScriptRun;

        press(&mut app, automation::panel::Message::OpenRun(RunId(99)));
        assert!(script_windows_of(&app, role).is_empty(), "an unknown run");

        press(&mut app, automation::panel::Message::OpenRun(run));
        let windows = script_windows_of(&app, role);
        assert_eq!(windows.len(), 1);
        let window = windows[0];
        assert_eq!(app.title(window), strings::script_run_title(3, "a.lua"));
        drop(app.view(window));
        assert!(!app.modal_open(), "a window, not a modal");

        press(&mut app, automation::panel::Message::OpenRun(run));
        assert_eq!(
            script_windows_of(&app, role),
            [window],
            "the open one is reused"
        );
        assert!(
            script_windows_of(&app, WindowRole::ScriptProperties).is_empty(),
            "a run is not a script"
        );

        let _ = app.update(Message::ScriptWindow(
            window,
            script_windows::Message::Run(script_windows::run::Message::Close),
        ));
        assert!(closing(&app, window));
        close_window(&mut app, window);
        assert!(script_windows_of(&app, role).is_empty());
        assert_eq!(app.title(window), strings::secondary_window_title(None));
        press(&mut app, automation::panel::Message::OpenRun(run));
        assert_eq!(
            script_windows_of(&app, role).len(),
            1,
            "a closed one opens again"
        );
    }

    #[test]
    fn a_run_opened_without_taking_focus_reuses_its_window_and_a_history_click_still_focuses() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let run = with_script_and_run(&mut app);
        let role = WindowRole::ScriptRun;

        let opened = app.open_script_run_keeping_focus(run);
        let windows = script_windows_of(&app, role);
        assert_eq!(windows.len(), 1, "one result window");
        assert!(opened.units() > 0, "a window is requested");

        let again = app.open_script_run_keeping_focus(run);
        assert_eq!(
            script_windows_of(&app, role),
            windows,
            "the open one is reused"
        );
        assert_eq!(again.units(), 0, "an open window is not focused");

        let click = app.update(Message::Automation(automation::Message::Panel(
            automation::panel::Message::OpenRun(run),
        )));
        assert_eq!(script_windows_of(&app, role), windows);
        assert_eq!(click.units(), 1, "the history click focuses it");

        assert!(
            app.open_script_run_keeping_focus(RunId(99)).units() == 0
                && script_windows_of(&app, role) == windows,
            "a run the panel does not list opens nothing"
        );
    }

    fn trigger_failure_windows(app: &App) -> Vec<window::Id> {
        script_windows_of(app, WindowRole::TriggerFailures)
    }

    #[test]
    fn the_failures_pill_opens_one_failures_window_and_asking_again_only_focuses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.record_trigger_failures(Some(triggered_failure(1)));
        assert!(trigger_failure_windows(&app).is_empty());

        let opened = app.update(Message::TriggerFailuresPillClicked);
        let windows = trigger_failure_windows(&app);
        assert_eq!(windows.len(), 1);
        assert!(opened.units() > 0, "a window is requested");
        assert_eq!(app.trigger_failures.unread(), 0, "the click reads them");
        assert_eq!(
            app.title(windows[0]),
            strings::trigger_failures_window_title()
        );
        drop(app.view(windows[0]));
        assert!(!app.modal_open(), "a window, not a modal");

        app.record_trigger_failures(Some(triggered_failure(2)));
        let again = app.update(Message::TriggerFailuresPillClicked);
        assert_eq!(trigger_failure_windows(&app), windows, "no second window");
        assert_eq!(again.units(), 1, "the open one is focused");

        let _ = app.update(Message::TriggerFailures(
            windows[0],
            script_windows::failures::Message::Close,
        ));
        assert!(closing(&app, windows[0]));
    }

    #[test]
    fn an_entry_opens_the_window_of_its_own_run_and_a_run_that_is_gone_opens_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let run = with_script_and_run(&mut app);
        app.record_trigger_failures(Some(triggered_failure(99)));
        app.record_trigger_failures(Some(triggered_failure(run.0)));
        let _ = app.update(Message::TriggerFailuresPillClicked);
        let window = trigger_failure_windows(&app)[0];

        let rows = script_windows::failures::FailuresWindow::rows(&app.trigger_failures, |id| {
            app.scripts_panel()
                .is_some_and(|panel| panel.run(id).is_some())
        });
        let targets: Vec<_> = rows.iter().map(|row| row.target.clone()).collect();
        assert_eq!(
            targets,
            [
                script_windows::failures::Target::Run(run),
                script_windows::failures::Target::RunGone
            ],
            "newest first"
        );

        let _ = app.update(Message::TriggerFailures(
            window,
            script_windows::failures::Message::OpenRun(run),
        ));
        let opened = script_windows_of(&app, WindowRole::ScriptRun);
        assert_eq!(opened.len(), 1, "the entry's run");
        assert_eq!(app.title(opened[0]), strings::script_run_title(3, "a.lua"));
        assert_eq!(
            trigger_failure_windows(&app),
            [window],
            "the failures window stays"
        );

        let _ = app.update(Message::TriggerFailures(
            window,
            script_windows::failures::Message::OpenRun(RunId(99)),
        ));
        assert_eq!(
            script_windows_of(&app, WindowRole::ScriptRun),
            opened,
            "a run the history lost opens nothing"
        );
    }

    #[test]
    fn the_drawer_switch_and_the_settings_row_are_one_setting() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let toggle = |app: &App| -> Vec<String> {
            use iced::keyboard::key::Named;
            let panel = app
                .panels
                .host::<ScriptsPanel>(&ScriptsPanel::panel_id())
                .expect("scripts panel");
            let header = crate::panels::PanelHost::header_actions(panel).expect("header actions");
            crate::panels::focus_probe::Probe::new(header)
                .activate_each(Named::Space)
                .into_iter()
                .skip(1)
                .map(|messages| format!("{messages:?}"))
                .filter(|messages| messages.contains("BuiltinScriptsToggled"))
                .collect()
        };
        assert!(app.settings.effective().enable_builtin_scripts);
        assert_eq!(
            toggle(&app),
            ["[Automation(Panel(BuiltinScriptsToggled(false)))]"]
        );

        press(
            &mut app,
            automation::panel::Message::BuiltinScriptsToggled(false),
        );

        assert!(!app.settings.effective().enable_builtin_scripts);
        assert_eq!(
            toggle(&app),
            ["[Automation(Panel(BuiltinScriptsToggled(true)))]"],
            "the drawer follows the setting"
        );

        let _ = app.update(Message::Settings(
            settings_screen::Message::BuiltinScriptsToggled(true),
        ));

        assert!(app.settings.effective().enable_builtin_scripts);
        assert_eq!(
            toggle(&app),
            ["[Automation(Panel(BuiltinScriptsToggled(false)))]"],
            "a change in Settings reaches the open drawer"
        );
    }

    #[test]
    fn the_settings_row_for_built_in_script_runs_reaches_the_button_bar_gate_at_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        assert!(app.automation.builtin_runs_allowed(), "on by default");

        let _ = app.update(Message::Settings(
            settings_screen::Message::BuiltinScriptRunsToggled(false),
        ));

        assert!(!app.settings.effective().allow_builtin_script_runs);
        assert!(!app.automation.builtin_runs_allowed());

        let _ = app.update(Message::Settings(
            settings_screen::Message::BuiltinScriptRunsToggled(true),
        ));

        assert!(app.automation.builtin_runs_allowed());
    }

    // ---- Update window ----

    fn update_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::Update)
            .collect()
    }

    fn update_status(status: transitus_update::UpdateStatus) -> Message {
        Message::Updates(updates::Message::Event(
            transitus_update::UpdateEvent::StateChanged(status),
        ))
    }

    /// An update service that offers 1.3.0.
    fn faked_offer(dir: &tempfile::TempDir) -> Updates {
        let offer = transitus_update::UpdateStatus::Available {
            info: Box::new(transitus_update::UpdateInfo {
                version: semver::Version::new(1, 3, 0),
                running: semver::Version::new(1, 0, 0),
                download_size: Some(1024),
                release_notes: Some("Faster".to_owned()),
                release_page: None,
                remembered: false,
            }),
            decision: transitus_update::InstallDecision::NotifyOnly,
        };
        let data = dir.path().join("update-data");
        std::fs::create_dir_all(&data).expect("data dir");
        std::fs::write(data.join("portable"), b"").expect("marker");
        let paths = AppPaths::resolve_from(&data).expect("portable paths");
        Updates::faked(offer, paths)
    }

    /// An app whose update service offers 1.3.0.
    fn app_with_offer(dir: &tempfile::TempDir) -> App {
        let mut app = app_in(dir, LockedFields::default());
        app.updates = faked_offer(dir);
        app
    }

    #[test]
    fn the_update_notice_opens_one_update_window_that_is_not_modal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_offer(&dir);
        assert!(update_windows(&app).is_empty(), "never opens by itself");

        let opened = app.update(Message::Updates(updates::Message::Open));
        let windows = update_windows(&app);
        assert_eq!(windows.len(), 1);
        assert!(opened.units() > 0, "a window is requested");
        let window = windows[0];
        assert_eq!(app.title(window), strings::update_window_title());
        assert!(!app.modal_open(), "a window, not a modal");
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
        drop(app.view(window));

        let _ = app.update(Message::Updates(updates::Message::Open));
        assert_eq!(update_windows(&app), [window], "no second window");
    }

    #[test]
    fn the_glow_ticks_only_during_an_offer_and_stops_when_the_os_asks_for_reduced_motion() {
        use crate::os_motion::SystemMotion;
        use transitus_update::UpdateStatus;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_offer(&dir);
        let ticking = |app: &App| app.glow_subscription().units();
        assert_eq!(ticking(&app), 1, "an offer pulses");

        let _ = app.update(Message::SystemMotion(SystemMotion::Reduced));
        assert_eq!(ticking(&app), 0, "reduced motion holds still");
        let _ = app.update(Message::SystemMotion(SystemMotion::Allowed));
        assert_eq!(ticking(&app), 1);

        let _ = app.update(update_status(UpdateStatus::UpToDate));
        assert_eq!(ticking(&app), 0, "no offer, no redraws");
    }

    #[test]
    fn the_glow_level_follows_the_ticks_only_while_the_pulse_is_wanted() {
        use crate::os_motion::SystemMotion;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_offer(&dir);
        let start = iced::time::Instant::now();
        let _ = app.update(Message::GlowTick(start));
        let _ = app.update(Message::GlowTick(start + updates::GlowPulse::PERIOD / 2));
        assert!((app.glow_level() - updates::GlowPulse::TROUGH).abs() < 1e-4);
        drop(app.view(app.windows.main_window()));

        let _ = app.update(Message::SystemMotion(SystemMotion::Reduced));
        assert_eq!(app.glow_level(), 1.0, "a held glow is the static one");
    }

    #[test]
    fn the_system_title_bar_shows_the_app_name_in_the_toolbar_only_while_an_update_waits() {
        use crate::credential_origin::probe::texts;
        use transitus_core::settings::TitleBarStyle;
        use transitus_update::UpdateStatus;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_offer(&dir);
        let main = app.windows.main_window();
        let names = |app: &App| {
            texts(app.view(main))
                .iter()
                .filter(|text| text.as_str() == strings::APP_NAME)
                .count()
        };
        assert_eq!(names(&app), 1, "the custom bar always draws it");
        let enter_on_name = |app: &App| {
            let mut probe = crate::panels::focus_probe::Probe::new(app.view(main));
            let focus = iced::widget::operation::focus::<()>(title_bar::AppName::ID);
            let _ = probe.apply(focus);
            // The workspace behind the toolbar also reports the focus change in the same pass.
            let sent = probe.tap(iced::keyboard::key::Named::Enter);
            let toolbar_focused = sent
                .iter()
                .any(|message| matches!(message, Message::ToolbarFocused(true)));
            (toolbar_focused, format!("{:?}", sent.last()))
        };
        let opens = (true, "Some(Updates(Open))".to_owned());
        assert_eq!(enter_on_name(&app), opens, "the custom bar's name");

        let _ = app.update(Message::Settings(
            settings_screen::Message::TitleBarSelected(TitleBarStyle::Native),
        ));
        assert_eq!(names(&app), 1, "an update is on offer");
        assert_eq!(enter_on_name(&app), opens, "the toolbar's name");

        let _ = app.update(update_status(UpdateStatus::Downloading {
            done: 1,
            total: 4,
        }));
        assert_eq!(
            names(&app),
            0,
            "nothing waits for the user while it downloads"
        );

        let _ = app.update(update_status(UpdateStatus::RestartRequired {
            version: semver::Version::new(1, 3, 0),
        }));
        assert_eq!(names(&app), 1, "a restart waits for the user");

        let _ = app.update(update_status(UpdateStatus::UpToDate));
        assert_eq!(names(&app), 0);
    }

    #[test]
    fn the_update_window_closes_when_the_update_flow_ends_or_the_user_closes_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_offer(&dir);
        let _ = app.update(Message::Updates(updates::Message::Open));
        let window = update_windows(&app)[0];
        let _ = app.update(update_status(transitus_update::UpdateStatus::UpToDate));
        assert!(closing(&app, window), "nothing left to show");
        close_window(&mut app, window);
        let _ = app.update(Message::Updates(updates::Message::Open));
        assert!(update_windows(&app).is_empty(), "up to date: nothing opens");

        let mut app = app_with_offer(&dir);
        let _ = app.update(Message::Updates(updates::Message::Open));
        let window = update_windows(&app)[0];
        let _ = app.update(Message::Updates(updates::Message::Close));
        assert!(closing(&app, window), "Close closes the window");
        close_window(&mut app, window);
        assert!(!app.updates.window_open());

        let _ = app.update(Message::Updates(updates::Message::Open));
        let window = update_windows(&app)[0];
        title_bar_close(&mut app, window);
        close_window(&mut app, window);
        assert!(!app.updates.window_open(), "the title bar closed it");
        let _ = app.update(Message::Updates(updates::Message::Open));
        assert_eq!(update_windows(&app).len(), 1, "it opens again");
    }

    #[test]
    fn update_now_in_settings_opens_the_update_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_offer(&dir);
        let _ = app.update(Message::OpenSettings);
        assert!(
            app.settings
                .rows()
                .iter()
                .any(|row| row.id == settings_screen::RowId::UpdateNow)
        );

        let _ = app.update(settings_message(settings_screen::Message::UpdateNow));
        assert_eq!(update_windows(&app).len(), 1);
        assert!(app.updates.window_open());
    }

    // ---- Theme editor window ----

    fn theme_editor_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::ThemeEditor)
            .collect()
    }

    fn settings_message(message: settings_screen::Message) -> Message {
        Message::Settings(message)
    }

    fn theme_message(edit: theme_editor::Edit) -> Message {
        Message::ThemeEditor(theme_editor::Message::Edit(edit))
    }

    /// Saves a custom theme `id` that is the light theme in another name.
    fn add_custom_theme(app: &mut App, id: &str, name: &str) {
        let light = app.themes.get(theme::LIGHT_ID).expect("light").spec();
        let custom = theme::ThemeSpec {
            id: id.to_owned(),
            name: name.to_owned(),
            ..light
        };
        app.theme_store
            .save(&custom, None, None, &app.themes)
            .expect("save");
        app.reload_themes();
    }

    #[test]
    fn the_new_custom_theme_button_opens_one_editor_window_and_a_second_press_focuses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let new_theme = || settings_message(settings_screen::Message::NewCustomTheme);

        let opened = app.update(new_theme());
        let windows = theme_editor_windows(&app);
        assert_eq!(windows.len(), 1);
        assert!(opened.units() > 0, "a window is requested");
        let window = windows[0];
        assert!(app.theme_editors.is_open());
        assert_eq!(
            app.title(window),
            strings::theme_editor_title("New theme", true)
        );
        drop(app.view(window));
        assert!(!app.modal_open(), "a window, not a modal");

        let again = app.update(new_theme());
        assert_eq!(theme_editor_windows(&app), [window], "no second window");
        assert_eq!(again.units(), 1, "only a focus request");

        // Asking for an existing theme while the new one is untouched replaces it.
        add_custom_theme(&mut app, "sunset", "Sunset");
        let _ = app.update(settings_message(settings_screen::Message::EditCustomTheme(
            "sunset".to_owned(),
        )));
        assert_eq!(theme_editor_windows(&app), [window]);
        assert_eq!(app.theme_editors.edited_id(), Some("sunset"));
        assert_eq!(
            app.title(window),
            strings::theme_editor_title("Sunset", false)
        );
    }

    #[test]
    fn a_new_theme_starts_as_a_copy_of_the_theme_in_use() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        add_custom_theme(&mut app, "sunset", "Sunset");
        let _ = app.update(settings_message(
            settings_screen::Message::CustomThemeSelected("sunset".to_owned()),
        ));
        let active = app.active_theme().spec();

        let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));

        let _ = app.update(Message::ThemeEditor(theme_editor::Message::Save));
        let saved = app.themes.get("new-theme").expect("saved under its name");
        assert_eq!(saved.spec().palette, active.palette);
        assert_ne!(saved.id, active.id);
    }

    #[test]
    fn closing_a_dirty_editor_asks_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
        let window = theme_editor_windows(&app)[0];
        let _ = app.update(theme_message(theme_editor::Edit::Name(
            "Changed".to_owned(),
        )));

        title_bar_close(&mut app, window);
        assert!(!closing(&app, window), "the question comes first");
        assert!(app.theme_editors.is_open() && app.theme_editors.is_asking());

        let _ = app.update(Message::SessionProperties(
            window,
            session_editor::Message::CloseRequested,
        ));
        assert!(!closing(&app, window), "the OS close button asks too");

        let _ = app.update(Message::ThemeEditor(theme_editor::Message::KeepEditing));
        assert!(
            !closing(&app, window),
            "keep editing leaves the window open"
        );

        title_bar_close(&mut app, window);
        let _ = app.update(Message::ThemeEditor(theme_editor::Message::Discard));
        assert!(!app.theme_editors.is_open());
        assert!(closing(&app, window), "discarding closes the window");
        assert_eq!(app.theme_editor_window(), None);
        assert!(app.themes.get("new-theme").is_none(), "nothing was saved");
    }

    #[test]
    fn a_clean_editor_closes_at_once_and_a_window_the_os_closed_takes_the_editor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
        let window = theme_editor_windows(&app)[0];
        title_bar_close(&mut app, window);
        assert!(closing(&app, window));
        assert!(!app.theme_editors.is_open());
        close_window(&mut app, window);
        assert!(theme_editor_windows(&app).is_empty());

        let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
        let window = theme_editor_windows(&app)[0];
        let _ = app.update(theme_message(theme_editor::Edit::Name(
            "Changed".to_owned(),
        )));
        close_window(&mut app, window);
        assert!(theme_editor_windows(&app).is_empty());
        assert!(!app.theme_editors.is_open(), "the unsaved theme is gone");
    }

    #[test]
    fn the_theme_editor_window_draws_its_caption_buttons_as_the_settings_window_does() {
        use crate::panels::row_cues::paint;
        use iced::{Point, Size};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(Message::OpenSettings);
        let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
        let editor = theme_editor_windows(&app)[0];
        let settings = app
            .windows
            .registry()
            .ids_with_role(WindowRole::Settings)
            .next()
            .expect("the settings window");
        assert!(
            app.windows.title_bar(editor).is_some(),
            "the app draws the bar"
        );

        let size = Size::new(1000, 800);
        let buttons = |window, pointer| {
            let theme = app.theme(window);
            let background = theme.palette().background;
            let image = &paint::render_settled(app.view(window), &theme, size, background, pointer);
            (0..title_bar::SLIM_HEIGHT as u32)
                .flat_map(|y| (size.width - 120..size.width).map(move |x| image.rgb(x, y)))
                .collect::<Vec<_>>()
        };
        let on_close = Point::new(size.width as f32 - 20.0, title_bar::SLIM_HEIGHT / 2.0);
        for pointer in [None, Some(on_close)] {
            assert_eq!(
                buttons(editor, pointer),
                buttons(settings, pointer),
                "{pointer:?}"
            );
        }
    }

    #[test]
    fn the_theme_editor_window_reopens_at_the_size_it_closed_with() {
        use iced::Size;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let request = |app: &App| {
            app.windows
                .child_request(ChildKind::ThemeEditor)
                .settings()
                .clone()
        };
        let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
        let window = theme_editor_windows(&app)[0];
        let opened = request(&app);
        assert_eq!(opened.size, ChildKind::ThemeEditor.default_size());
        assert_eq!(opened.min_size, Some(ChildKind::ThemeEditor.min_size()));
        open_and_resize(
            &mut app,
            window,
            None,
            opened.size,
            Size::new(1000.0, 800.0),
        );

        title_bar_close(&mut app, window);
        close_window(&mut app, window);

        assert_eq!(request(&app).size, Size::new(1000.0, 800.0));
    }

    #[test]
    fn deleting_the_selected_theme_falls_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        add_custom_theme(&mut app, "sunset", "Sunset");
        let _ = app.update(settings_message(
            settings_screen::Message::CustomThemeSelected("sunset".to_owned()),
        ));
        assert_eq!(app.active_theme().id, "sunset");
        let file = dir.path().join("themes").join("sunset.toml");
        assert!(file.exists());

        let _ = app.update(settings_message(
            settings_screen::Message::DeleteCustomTheme("sunset".to_owned()),
        ));
        assert!(file.exists(), "the question comes first");
        assert!(app.settings.is_asking_theme_delete());
        let _ = app.update(settings_message(
            settings_screen::Message::DeleteThemeCancelled,
        ));
        assert!(file.exists(), "cancelling deletes nothing");
        assert_eq!(app.active_theme().id, "sunset");

        let _ = app.update(settings_message(
            settings_screen::Message::DeleteCustomTheme("sunset".to_owned()),
        ));
        let _ = app.update(settings_message(
            settings_screen::Message::DeleteThemeConfirmed,
        ));

        assert!(!file.exists());
        assert_eq!(app.active_theme().id, theme::DARK_ID, "back to the choice");
        assert_eq!(
            app.settings.effective().custom_theme,
            None,
            "the stale id is cleared, so a later theme with the id is not picked"
        );
        assert_eq!(
            SettingsModel::load(dir.path()).effective().custom_theme,
            None,
            "and so is the saved choice"
        );
        assert!(app.themes.get("sunset").is_none());
        // A new theme that gets the same id is not selected by the old choice.
        add_custom_theme(&mut app, "sunset", "Sunset again");
        assert_eq!(app.active_theme().id, theme::DARK_ID);
    }

    #[test]
    fn deleting_a_theme_closes_the_editor_open_on_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        add_custom_theme(&mut app, "sunset", "Sunset");
        let _ = app.update(settings_message(settings_screen::Message::EditCustomTheme(
            "sunset".to_owned(),
        )));
        let window = theme_editor_windows(&app)[0];

        let _ = app.update(settings_message(
            settings_screen::Message::DeleteCustomTheme("sunset".to_owned()),
        ));
        let _ = app.update(settings_message(
            settings_screen::Message::DeleteThemeConfirmed,
        ));

        assert!(!app.theme_editors.is_open());
        assert!(closing(&app, window));
    }

    fn app_with_a_broken_theme(dir: &tempfile::TempDir) -> (App, std::path::PathBuf) {
        let mut app = app_in(dir, LockedFields::default());
        let themes = dir.path().join("themes");
        std::fs::create_dir_all(&themes).expect("themes dir");
        let broken = themes.join("broken.toml");
        std::fs::write(&broken, "not a theme").expect("write");
        app.reload_themes();
        assert_eq!(app.themes.errors.len(), 1, "the file failed to load");
        (app, broken)
    }

    #[test]
    fn confirming_the_delete_of_a_broken_theme_file_removes_it_and_its_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut app, broken) = app_with_a_broken_theme(&dir);

        let _ = app.update(settings_message(
            settings_screen::Message::DeleteBrokenTheme(broken.clone()),
        ));
        assert!(app.settings.is_asking_theme_delete());
        let _ = app.update(settings_message(
            settings_screen::Message::DeleteThemeCancelled,
        ));
        assert!(broken.exists(), "cancelling deletes nothing");
        assert_eq!(app.themes.errors.len(), 1);

        let _ = app.update(settings_message(
            settings_screen::Message::DeleteBrokenTheme(broken.clone()),
        ));
        let _ = app.update(settings_message(
            settings_screen::Message::DeleteThemeConfirmed,
        ));

        assert!(!broken.exists());
        assert!(app.themes.errors.is_empty());
        assert!(!app.sessions.has_prompt(), "no failure notice");
    }

    #[test]
    fn a_broken_theme_file_outside_the_themes_folder_is_refused_with_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut app, _broken) = app_with_a_broken_theme(&dir);
        let outside = dir.path().join("settings.toml");
        std::fs::write(&outside, "keep").expect("write");
        app.themes.errors.push(theme::ThemeLoadError {
            path: outside.clone(),
            error: theme::ThemeError::EmptyName,
        });
        app.settings.set_broken_themes(app.themes.error_paths());

        let _ = app.update(settings_message(
            settings_screen::Message::DeleteBrokenTheme(outside.clone()),
        ));
        let _ = app.update(settings_message(
            settings_screen::Message::DeleteThemeConfirmed,
        ));

        assert!(outside.exists(), "the file survives");
        assert!(app.sessions.has_prompt(), "the refusal is shown");
    }

    #[test]
    fn a_request_to_delete_a_file_that_did_not_fail_to_load_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut app, broken) = app_with_a_broken_theme(&dir);
        add_custom_theme(&mut app, "sunset", "Sunset");
        let loaded = dir.path().join("themes").join("sunset.toml");

        app.delete_theme_file(&loaded);

        assert!(loaded.exists(), "a loaded theme is not a broken file");
        assert!(broken.exists());
        assert!(!app.sessions.has_prompt());
    }

    #[test]
    fn a_saved_theme_applies_at_once_when_it_is_the_active_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        add_custom_theme(&mut app, "sunset", "Sunset");
        let _ = app.update(settings_message(
            settings_screen::Message::CustomThemeSelected("sunset".to_owned()),
        ));
        let before = background(&app);
        let _ = app.update(settings_message(settings_screen::Message::EditCustomTheme(
            "sunset".to_owned(),
        )));
        let window = theme_editor_windows(&app)[0];

        let _ = app.update(theme_message(theme_editor::Edit::Hex(
            theme_editor::Field::Palette(theme_editor::Key::Background),
            "#123456".to_owned(),
        )));
        let _ = app.update(theme_message(theme_editor::Edit::Name("Dusk".to_owned())));
        assert_eq!(background(&app), before, "nothing applies before Save");
        let _ = app.update(Message::ThemeEditor(theme_editor::Message::Save));

        assert_eq!(app.active_theme().id, "sunset");
        assert_eq!(app.active_theme().name, "Dusk");
        assert_ne!(background(&app), before);
        assert_eq!(app.theme(window).palette().background, background(&app));
        assert!(!app.theme_editors.is_open());
        assert!(closing(&app, window));
    }

    #[test]
    fn a_new_theme_is_selected_when_the_user_ticked_use_this_theme() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
        let _ = app.update(theme_message(theme_editor::Edit::Name("Mine".to_owned())));
        let _ = app.update(theme_message(theme_editor::Edit::UseToggled(true)));

        let _ = app.update(Message::ThemeEditor(theme_editor::Message::Save));

        assert_eq!(app.active_theme().id, "mine");
        assert_eq!(
            app.settings.effective().custom_theme.as_deref(),
            Some("mine")
        );
    }

    #[test]
    fn a_locked_theme_cannot_be_selected_from_the_editor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let locked = LockedFields {
            theme: true,
            ..LockedFields::default()
        };
        let mut app = app_in(&dir, locked);
        let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
        let _ = app.update(theme_message(theme_editor::Edit::UseToggled(true)));

        let _ = app.update(Message::ThemeEditor(theme_editor::Message::Save));

        assert!(app.themes.get("new-theme").is_some(), "it is still saved");
        assert_eq!(app.settings.effective().custom_theme, None);
    }

    #[test]
    fn the_editor_window_keeps_the_theme_in_use_whatever_is_typed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
        let window = theme_editor_windows(&app)[0];
        let before = app.theme(window).palette().background;

        let _ = app.update(theme_message(theme_editor::Edit::Hex(
            theme_editor::Field::Palette(theme_editor::Key::Background),
            "#ffffff".to_owned(),
        )));

        assert_eq!(app.theme(window).palette().background, before);
        drop(app.view(window));
    }

    #[test]
    fn deleting_a_session_closes_its_properties_window_with_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        let (deleted, kept) = (SessionId::random(), SessionId::random());
        let _ = app.session_tree_action(session_tree::Action::Edit(deleted));
        let _ = app.session_tree_action(session_tree::Action::Edit(kept));
        let window = app.session_editors.window_for(deleted).expect("open");
        assert!(!app.sessions.has_prompt());

        let _ = app.session_tree_action(session_tree::Action::StoreChanged(vec![
            StoreEvent::SessionUpdated { session: kept },
            StoreEvent::SessionDeleted { session: deleted },
        ]));

        assert!(!app.session_editors.is_open(window));
        assert!(closing(&app, window));
        assert!(app.sessions.has_prompt(), "a notice says why it closed");
        assert!(app.session_editors.window_for(kept).is_some());
    }

    #[test]
    fn editing_the_color_of_a_session_updates_its_open_tabs_without_reconnecting() {
        use transitus_core::model::SessionAccent;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let mut saved = crate::panels::session_tree::test_support::root_session("core", "h", &[]);
        let quick = "quick:telnet:quick.example:23";
        let saved_key = SessionKey::Saved(saved.id).to_string();
        for key in [saved_key.clone(), quick.to_owned()] {
            let _ = app.windows.open_session(
                "tab",
                Some(key),
                crate::workspace::Content::Placeholder { kind: "x".into() },
            );
        }
        let accents = |app: &App| -> Vec<(String, Option<SessionAccent>)> {
            app.windows
                .workspace(main)
                .expect("workspace")
                .tabs()
                .filter_map(|tab| Some((tab.session()?.to_owned(), tab.accent())))
                .collect()
        };
        let show = |app: &mut App, session: &transitus_core::model::Session| {
            app.panels
                .host_mut::<SessionTree>(&SessionTree::panel_id())
                .expect("the tree")
                .show_sessions(Vec::new(), vec![session.clone()]);
            let _ = app.session_tree_action(session_tree::Action::StoreChanged(vec![
                StoreEvent::SessionUpdated {
                    session: session.id,
                },
            ]));
        };
        let tab_ids = |app: &App| -> Vec<_> {
            app.windows
                .workspace(main)
                .expect("workspace")
                .tabs()
                .map(|tab| tab.id())
                .collect()
        };
        let before = tab_ids(&app);

        show(&mut app, &saved);
        assert_eq!(
            accents(&app),
            [(saved_key.clone(), None), (quick.to_owned(), None)]
        );

        saved.accent = Some(SessionAccent::Teal);
        show(&mut app, &saved);
        assert_eq!(
            accents(&app),
            [
                (saved_key.clone(), Some(SessionAccent::Teal)),
                (quick.to_owned(), None)
            ],
            "only the saved session's tab is colored"
        );

        saved.accent = None;
        show(&mut app, &saved);
        assert_eq!(accents(&app)[0], (saved_key, None), "None clears it");
        assert_eq!(tab_ids(&app), before, "the same tabs, none reopened");
    }

    #[test]
    fn the_open_tabs_of_a_saved_session_are_found_whatever_their_protocol() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let [terminal, rdp, vnc, closed] = [(); 4].map(|()| SessionId::random());
        for key in [
            SessionKey::Saved(terminal).to_string(),
            rdp_session::RdpKey::Saved(rdp).to_string(),
            crate::vnc::VncKey::Saved(vnc).to_string(),
            SessionKey::Quick(session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Telnet,
                username: None,
                host: "quick.example".into(),
                port: 23,
                port_typed: true,
            })
            .to_string(),
        ] {
            let _ = app.windows.open_session(
                "tab",
                Some(key),
                crate::workspace::Content::Placeholder { kind: "x".into() },
            );
        }

        for session in [terminal, rdp, vnc] {
            assert!(app.has_open_tabs(session));
        }
        assert!(!app.has_open_tabs(closed));
    }

    #[test]
    fn the_admin_proxy_lock_reaches_the_editors_field_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = app_in(
            &dir,
            LockedFields {
                proxy: true,
                ..LockedFields::default()
            },
        );

        let (policy, _) = app.session_editor_inputs();

        assert!(!policy.allows(session_editor::FieldId::Jump));
    }

    #[test]
    fn only_a_logging_default_locked_off_locks_the_editors_logging_row() {
        let logging_policy = |default_on: bool| {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut effective = SettingsModel::load(dir.path()).effective().clone();
            effective.session_logging_default = default_on;
            let settings = SettingsModel::from_resolved(
                dir.path().to_owned(),
                effective,
                LockedFields {
                    session_logging_default: true,
                    ..LockedFields::default()
                },
                Vec::new(),
            );
            let app = App::with_parts(
                settings,
                ThemeCatalog::builtin(),
                None,
                ChildWindows::default(),
            )
            .0;
            app.session_editor_inputs().0
        };

        assert!(logging_policy(true).allows(session_editor::FieldId::SessionLogging));
        assert!(!logging_policy(false).allows(session_editor::FieldId::SessionLogging));
    }

    #[test]
    fn tab_in_the_settings_window_moves_focus_inside_it() {
        use crate::panels::focus_probe::Probe;
        use crate::workspace::test_support::key_press;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(Message::OpenSettings);
        let window = settings_windows(&app)[0];
        let mut probe = Probe::new(app.view(window));
        assert!(probe.focusable_count() > 1, "the settings have controls");
        let tab = |shift| {
            let modifiers = if shift {
                iced::keyboard::Modifiers::SHIFT
            } else {
                iced::keyboard::Modifiers::empty()
            };
            key_press(
                iced::keyboard::Key::Named(iced::keyboard::key::Named::Tab),
                modifiers,
                None,
            )
        };
        assert_eq!(probe.focused_position(), None);

        probe.send(&[tab(false)]);
        assert_eq!(probe.focused_position(), Some(0));
        probe.send(&[tab(false)]);
        assert_eq!(probe.focused_position(), Some(1));
        probe.send(&[tab(true)]);
        assert_eq!(probe.focused_position(), Some(0));
    }

    #[test]
    fn the_main_and_settings_windows_build_a_view() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        drop(app.view(app.windows.main_window()));

        let _ = app.update(Message::OpenSettings);
        for window in app.windows.registry().ids().collect::<Vec<_>>() {
            drop(app.view(window));
        }
    }

    // ---- Import and export window ----

    fn import_export_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::ImportExport)
            .collect()
    }

    fn ask_for_import_export(app: &mut App, direction: import_export::Direction) -> Task<Message> {
        app.update(Message::Settings(
            settings_screen::Message::OpenImportExport(direction),
        ))
    }

    fn export_message(message: import_export::export_view::Message) -> Message {
        Message::ImportExport(import_export::Message::Export(message))
    }

    #[test]
    fn the_export_button_opens_one_import_export_window_and_a_second_press_focuses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let export = import_export::Direction::Export;

        let opened = ask_for_import_export(&mut app, export);
        let windows = import_export_windows(&app);
        assert_eq!(windows.len(), 1);
        assert!(opened.units() > 0, "a window is requested");
        let window = windows[0];
        assert_eq!(app.import_export.direction(), Some(export));
        assert_eq!(
            app.title(window),
            strings::import_export_title(Some(export))
        );
        drop(app.view(window));
        assert!(!app.modal_open(), "a window, not a modal");

        let _ = ask_for_import_export(&mut app, export);
        assert_eq!(import_export_windows(&app), [window], "no second window");

        let _ = ask_for_import_export(&mut app, import_export::Direction::Import);
        assert_eq!(import_export_windows(&app), [window]);
        assert_eq!(
            app.import_export.direction(),
            Some(import_export::Direction::Import),
            "the same window switches to import"
        );
        drop(app.view(window));

        title_bar_close(&mut app, window);
        assert!(closing(&app, window), "an idle window closes at once");
        assert!(!app.import_export.is_open());
        close_window(&mut app, window);
        assert!(import_export_windows(&app).is_empty());
    }

    #[test]
    fn closing_the_import_export_window_while_an_export_runs_asks_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = ask_for_import_export(&mut app, import_export::Direction::Export);
        let window = import_export_windows(&app)[0];
        let generation = app
            .import_export
            .export_state()
            .expect("export mode")
            .generation();
        use import_export::export_view::Message as Export;
        let preview = import_export::service::Preview::of_sessions(&["web"]);
        let _ = app.update(export_message(Export::Previewed(generation, Ok(preview))));
        let _ = app.update(export_message(Export::Passphrase("phrase".to_owned())));
        let _ = app.update(export_message(Export::Confirm("phrase".to_owned())));
        let _ = app.update(export_message(Export::Export));
        let path = dir.path().join("out.txexport");
        let _ = app.update(export_message(Export::SavePicked(Some(path.clone()))));
        assert!(app.import_export.is_busy());

        title_bar_close(&mut app, window);
        assert!(!closing(&app, window), "the question comes first");
        assert!(app.import_export.is_asking());
        let _ = app.update(Message::ImportExport(import_export::Message::KeepOpen));
        let _ = app.update(Message::SessionProperties(
            window,
            session_editor::Message::CloseRequested,
        ));
        assert!(!closing(&app, window), "the OS close button asks too");

        let _ = app.update(Message::ImportExport(import_export::Message::CloseAnyway));
        assert!(closing(&app, window));
        assert!(!app.import_export.is_open());
        assert!(!path.exists(), "the export never ran here");
    }

    #[test]
    fn the_export_window_follows_the_vault_and_unlock_opens_the_unlock_dialog() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_unlocked_vault(&dir);
        let _ = ask_for_import_export(&mut app, import_export::Direction::Export);
        let plan = |app: &App| {
            app.import_export
                .export_state()
                .expect("export mode")
                .plan()
        };
        assert!(plan(&app).includes_credentials(), "unlocked and ticked");

        let _ = app.update(Message::SessionLock(session_lock::Message::Lock));
        assert!(
            !plan(&app).credentials_available,
            "the lock reaches the window"
        );
        assert!(!app.session_lock.is_dialog_open());
        let _ = app.update(export_message(import_export::export_view::Message::Unlock));
        assert!(app.session_lock.is_dialog_open(), "the unlock dialog opens");
    }

    // ---- Tab focus traversal ----

    #[test]
    fn tab_belongs_to_the_terminal_unless_a_modal_or_a_panel_owns_the_keyboard() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());
        let main = app.windows.main_window();
        let scope = |app: &App| FocusKeys::scope(app.keyboard_owner());

        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
        assert_eq!(scope(&app), None, "the terminal gets Tab");
        drop(app.subscription());

        let _ = app.update(Message::OpenSettings);
        assert_eq!(
            app.keyboard_owner(),
            KeyboardOwner::Workspace,
            "the settings window keeps its Tab to itself (ModalKeys), the main window is unchanged"
        );

        let _ = app.panels.update(panels::Message::FocusNext);
        assert!(app.panels.dock().focus().is_some(), "F6 focused a panel");
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);
        assert!(scope(&app).is_some());
        let _ = app.panels.focus_workspace();
        assert_eq!(
            app.keyboard_owner(),
            KeyboardOwner::Workspace,
            "clicking back into the workspace returns Tab to the terminal"
        );

        open_modal(&mut app);
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Modal);
        drop(app.view(main));
        drop(app.subscription());
        close_modal(&mut app);
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);

        let _ = app.session_tree_action(session_tree::Action::Connect(
            transitus_core::model::SessionId::random(),
        ));
        assert!(app.sessions.has_prompt());
        assert_eq!(
            app.keyboard_owner(),
            KeyboardOwner::Modal,
            "a session prompt is a modal too"
        );
    }

    #[test]
    fn tab_moves_focus_in_a_workspace_window_whose_active_tab_is_a_file_manager() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let files = crate::workspace::Content::Files(Box::new(crate::files::FilesTab::new(
            "alice@files:22",
            "SFTP",
            std::sync::Arc::new(crate::file_browser::OsFs),
            None,
        )));
        let (placement, _) = app.windows.open_session("files", None, files);
        let window = placement.window;
        assert_ne!(window, main);

        // Another window has the keyboard, or nobody does: the window's tab is not asked.
        assert_eq!(app.tabbing_window(), None);
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
        focus_window(&mut app, main);
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);

        focus_window(&mut app, window);
        assert_eq!(app.tabbing_window(), Some(window));
        let owner = app.keyboard_owner();
        assert_eq!(owner, KeyboardOwner::Window(window));
        assert_eq!(
            FocusKeys::scope(owner),
            Some(focus::FocusScope::Window(window)),
            "only that window's Tab moves focus"
        );
        assert_eq!(FocusKeys::subscription(owner, main).units(), 1);
        drop(app.subscription());
        drop(app.view(window));
        drop(app.view(main));

        focus_window(&mut app, main);
        assert_eq!(app.tabbing_window(), None, "the keyboard left the window");
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    }

    #[test]
    fn tab_moves_focus_in_a_workspace_window_whose_connect_prompt_has_focus() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let shell = crate::workspace::Content::Placeholder { kind: "x".into() };
        let (placement, _) = app.windows.open_session("shell", None, shell);
        let window = placement.window;
        assert_ne!(window, main);
        focus_window(&mut app, window);
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace, "no prompt");

        let _ = app.update(Message::Chrome(Some(window), Chord::ConnectBar));
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            window,
            crate::workspace::Message::ConnectBar(connect_bar::Message::Focused(true)),
        )));
        let workspace = app.windows.workspace(window).expect("the window's tabs");
        assert!(workspace.prompt_has_focus());
        let owner = app.keyboard_owner();
        assert_eq!(owner, KeyboardOwner::Window(window));
        assert_eq!(
            FocusKeys::scope(owner),
            Some(focus::FocusScope::Window(window)),
            "only that window's Tab moves focus"
        );
        assert_eq!(FocusKeys::subscription(owner, main).units(), 1);
        drop(app.subscription());
        drop(app.view(window));
        drop(app.view(main));

        focus_window(&mut app, main);
        assert_eq!(
            app.keyboard_owner(),
            KeyboardOwner::Workspace,
            "the prompt's window lost the keyboard"
        );
    }

    /// A Central-mode app with a workspace window next to the main workspace: the window is
    /// made in Session list mode, which the app then leaves again.
    fn central_with_second_window(app: &mut App) -> window::Id {
        pick_mode(app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let shell = crate::workspace::Content::Placeholder { kind: "x".into() };
        let (placement, _) = app.windows.open_session("shell", None, shell);
        pick_mode(app, WindowMode::Central);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        assert_eq!(app.windows.mode(), WindowMode::Central);
        assert_ne!(placement.window, app.windows.main_window());
        placement.window
    }

    /// Opens the connect prompt of `window` and sends it `messages`.
    fn answer_tile_prompt(app: &mut App, window: window::Id, messages: Vec<connect_bar::Message>) {
        let _ = app.update(Message::Chrome(Some(window), Chord::ConnectBar));
        for message in messages {
            let _ = app.update(Message::Windows(window_modes::Message::Workspace(
                window,
                crate::workspace::Message::ConnectBar(message),
            )));
        }
    }

    fn tab_count(app: &App, window: window::Id) -> usize {
        app.windows
            .workspace(window)
            .map_or(0, |workspace| workspace.tabs().count())
    }

    fn file_tab_count(app: &App, window: window::Id) -> usize {
        app.windows.workspace(window).map_or(0, |workspace| {
            workspace
                .tabs()
                .filter(|tab| tab.content().files().is_some())
                .count()
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tile_prompt_in_another_window_opens_terminal_sessions_in_that_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let other = central_with_second_window(&mut app);
        let saved = telnet_session(&dir);
        let windows_before = app.windows.workspaces().count();

        answer_tile_prompt(&mut app, other, vec![connect_bar::Message::Pick(saved)]);
        answer_tile_prompt(
            &mut app,
            other,
            vec![
                connect_bar::Message::Protocol(session_tree::QuickProtocol::Telnet),
                connect_bar::Message::Input("switch:23".into()),
                connect_bar::Message::Submit,
            ],
        );

        assert_eq!(app.sessions.tabs().count(), 2);
        assert_eq!(
            tab_count(&app, other),
            3,
            "the placeholder and both sessions"
        );
        assert_eq!(tab_count(&app, main), 0, "the main window gained none");
        assert_eq!(
            app.windows.workspaces().count(),
            windows_before,
            "no new window"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tile_prompt_in_another_window_opens_file_sessions_in_that_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let other = central_with_second_window(&mut app);

        answer_tile_prompt(
            &mut app,
            other,
            vec![
                connect_bar::Message::Protocol(session_tree::QuickProtocol::Ftp),
                connect_bar::Message::Input("alice@files.example".into()),
                connect_bar::Message::Submit,
            ],
        );

        assert_eq!(file_tab_count(&app, other), 1);
        assert_eq!(file_tab_count(&app, main), 0);
        assert_eq!(tab_count(&app, main), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_open_target_does_not_outlive_the_tile_prompt_connect() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let other = central_with_second_window(&mut app);

        answer_tile_prompt(
            &mut app,
            other,
            vec![
                connect_bar::Message::Protocol(session_tree::QuickProtocol::Telnet),
                connect_bar::Message::Input("switch:23".into()),
                connect_bar::Message::Submit,
            ],
        );
        let _ = quick_telnet(&mut app, 23);

        assert_eq!(tab_count(&app, other), 2);
        assert_eq!(
            tab_count(&app, main),
            1,
            "a toolbar connect opens in the main window"
        );
    }

    #[test]
    fn tab_keeps_moving_focus_while_any_toolbar_control_has_it() {
        use iced_runtime::user_interface::Cache;

        use crate::panels::focus_probe::Probe;
        use crate::widgets::connect_bar::Placement;
        use crate::widgets::focus_ops::unfocus_all;
        use crate::workspace::test_support::key_press;

        // Runs `task` on the main window's view, then lets the view see an event so focus
        // changes are reported, and hands what it published to the app.
        fn step(app: &mut App, cache: Cache, task: Task<Message>) -> (Cache, Option<usize>) {
            let main = app.windows.main_window();
            let mut probe = Probe::with_cache(app.view(main), cache);
            probe.apply(task);
            let ping = key_press(
                iced::keyboard::Key::Named(iced::keyboard::key::Named::Shift),
                iced::keyboard::Modifiers::empty(),
                None,
            );
            let messages = probe.send(&[ping]);
            let position = probe.focused_position();
            let cache = probe.into_cache();
            for message in messages {
                let _ = app.update(message);
            }
            (cache, position)
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let controls = Probe::new(
            app.connect_bar
                .view(Placement::Toolbar)
                .map(Message::ConnectBar),
        )
        .focusable_count();
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
        // The chord focuses the connect bar's input, the second of its controls.
        let focus = app.update(Message::Chrome(Some(main), Chord::ConnectBar));
        let (mut cache, position) = step(&mut app, Cache::default(), focus);
        assert_eq!(position, Some(1));
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);
        // The connect bar's own controls, then the Profiles button after them.
        for index in 2..=controls {
            let (next, position) = step(&mut app, cache, iced::widget::operation::focus_next());
            cache = next;
            assert_eq!(position, Some(index));
            assert_eq!(
                app.keyboard_owner(),
                KeyboardOwner::Panel,
                "Tab keeps moving focus at toolbar control {index}"
            );
        }
        assert!(
            !app.connect_bar.is_focused(),
            "focus is on the Profiles button, outside the connect bar"
        );
        assert!(
            !main_terminal_focused(&app),
            "the terminal takes no keys while a toolbar button has focus"
        );

        let (_, position) = step(&mut app, cache, unfocus_all());
        assert_eq!(position, None);
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
        assert!(
            main_terminal_focused(&app),
            "the keys go back to the terminal"
        );
    }

    /// The main window's app with the session list as a collapsed-to-overlay panel that the
    /// pointer has just opened by hovering its edge tab.
    fn app_with_hover_opened_session_list(dir: &tempfile::TempDir) -> App {
        let mut app = app_in(dir, LockedFields::default());
        let tree = SessionTree::panel_id();
        if app.panels.dock().is_pinned(&tree) {
            let _ = app.update(Message::Panels(panels::Message::TogglePinned(tree.clone())));
        }
        let _ = app.panels.focus_workspace();
        let _ = app.update(Message::Panels(panels::Message::TabHovered(tree.clone())));
        assert_eq!(app.panels.dock().overlay(), Some(&tree), "opened by hover");
        app
    }

    #[test]
    fn opening_a_session_from_a_hover_opened_session_list_slides_the_list_away() {
        use session_tree::QuickProtocol::{Rdp, Telnet, Vnc};

        for protocol in [Telnet, Rdp, Vnc] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut app = app_with_hover_opened_session_list(&dir);
            let closed = crate::session::test_support::ClosedPort::reserve();

            let _ = app.session_tree_action(session_tree::Action::QuickConnect(
                session_tree::QuickConnect {
                    protocol,
                    username: None,
                    host: "127.0.0.1".into(),
                    port: closed.port(),
                    port_typed: true,
                },
            ));

            assert_eq!(app.panels.dock().overlay(), None, "{protocol:?}");
        }
    }

    #[test]
    fn the_pointer_reaching_the_toolbar_closes_a_hover_opened_session_list() {
        use crate::panels::focus_probe::Probe;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_hover_opened_session_list(&dir);
        let main = app.windows.main_window();
        let at = iced::Point::new(12.0, 6.0);
        let moved = iced::Event::Mouse(iced::mouse::Event::CursorMoved { position: at });

        let sent = Probe::new(app.view(main)).send_at(&[moved], at);

        assert!(
            sent.iter()
                .any(|message| matches!(message, Message::Panels(panels::Message::OverlayLeft))),
            "the toolbar did not report the pointer entering it"
        );
        for message in sent {
            let _ = app.update(message);
        }
        assert_eq!(app.panels.dock().overlay(), None);
    }

    #[test]
    fn the_main_window_losing_focus_blurs_the_panels_unless_an_app_window_took_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let unfocused = |window| {
            window_modes::Message::Window(windows::Message::Event(window, window::Event::Unfocused))
        };
        let _ = app.update(Message::OpenSettings);
        let settings = settings_windows(&app)[0];

        assert_eq!(
            app.blur_after(&unfocused(main)).units(),
            1,
            "the main window"
        );
        assert_eq!(
            app.blur_after(&unfocused(settings)).units(),
            0,
            "a dialog losing focus is no blur"
        );

        let tree = SessionTree::panel_id();
        let _ = app.update(Message::Panels(panels::Message::FocusNext));
        assert_eq!(app.panels.dock().focus(), Some(&tree));

        let _ = app.update(Message::Windows(unfocused(main)));
        focus_window(&mut app, settings);
        let _ = app.update(Message::Blur(panels::BlurCause::WindowUnfocus));
        assert_eq!(
            app.panels.dock().focus(),
            Some(&tree),
            "focus went to a window of the app"
        );

        let _ = app.update(Message::Windows(unfocused(settings)));
        let _ = app.update(Message::Blur(panels::BlurCause::WindowUnfocus));
        assert_eq!(
            app.panels.dock().focus(),
            None,
            "focus went to another application"
        );
    }

    #[test]
    fn the_pointer_reaching_a_tab_strip_closes_a_hover_opened_session_list_and_a_focused_one_stays()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_hover_opened_session_list(&dir);
        let main = app.windows.main_window();
        let entered = |window| {
            Message::Windows(window_modes::Message::Workspace(
                window,
                workspace::Message::TabStripEntered,
            ))
        };

        let _ = app.update(entered(window::Id::unique()));
        assert!(
            app.panels.dock().overlay().is_some(),
            "another window's strip is not the main window's"
        );

        let _ = app.update(entered(main));
        assert_eq!(app.panels.dock().overlay(), None);

        let tree = SessionTree::panel_id();
        let _ = app.update(Message::Panels(panels::Message::TabHovered(tree.clone())));
        let _ = app.update(Message::Panels(panels::Message::PanelPressed(tree.clone())));
        let _ = app.update(entered(main));
        assert_eq!(
            app.panels.dock().overlay(),
            Some(&tree),
            "a pressed overlay stays"
        );
    }

    #[test]
    fn a_progress_tick_of_a_browser_skips_the_window_pass() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let passes = |app: &App| app.window_passes;

        let before = passes(&app);
        let _ = app.update(Message::Sftp(sftp_panel::Event::Tick));
        let _ = app.update(Message::FilesHost(None, HostEvent::Tick));
        assert_eq!(
            passes(&app),
            before,
            "the timers leave windows and tabs alone"
        );

        let _ = app.update(Message::Sftp(sftp_panel::Event::Released));
        assert_eq!(passes(&app), before + 1, "other drawer events still run it");
    }

    /// Opens a modal over the main window: the question before the window mode switches.
    fn open_modal(app: &mut App) {
        let _ = app.update(Message::Settings(
            settings_screen::Message::WindowModeSelected(WindowMode::SessionList),
        ));
        assert!(app.modal_open());
    }

    fn close_modal(app: &mut App) {
        let _ = app.update(Message::Windows(window_modes::Message::CancelModeSwitch));
        assert!(!app.modal_open());
    }

    #[test]
    fn the_focus_message_runs_a_focus_operation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        for focus in [FocusMove::Next, FocusMove::Previous] {
            assert_eq!(app.update(Message::Focus(focus)).units(), 1, "{focus:?}");
        }
    }

    // ---- Chrome shortcuts ----

    fn chord_press(letter: &str) -> iced::Event {
        use crate::workspace::test_support::key_press;
        key_press(
            iced::keyboard::Key::Character(letter.into()),
            iced::keyboard::Modifiers::CTRL | iced::keyboard::Modifiers::SHIFT,
            None,
        )
    }

    fn heard_chords(app: &App, window: window::Id, letter: &str) -> Vec<String> {
        crate::workspace::test_support::deliver(
            app.chrome_subscription(),
            window,
            &[chord_press(letter)],
        )
        .into_iter()
        .map(|message| format!("{message:?}"))
        .collect()
    }

    #[test]
    fn the_chrome_chords_are_heard_in_every_window_and_do_what_the_toolbar_buttons_do() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());
        let main = app.windows.main_window();

        // Heard, and tagged with the window they were pressed in.
        let heard = heard_chords(&app, main, "p");
        assert_eq!(heard.len(), 1, "{heard:?}");
        assert!(heard[0].starts_with("Chrome(Some("), "{heard:?}");
        assert!(heard[0].ends_with("Settings)"), "{heard:?}");
        let elsewhere = window::Id::unique();
        assert!(!heard_chords(&app, elsewhere, "r").is_empty());

        assert!(settings_windows(&app).is_empty());
        let _ = app.update(Message::Chrome(Some(main), Chord::Settings));
        let opened = settings_windows(&app);
        assert_eq!(opened.len(), 1, "Ctrl+Shift+P opens the settings window");
        let _ = app.update(Message::Chrome(Some(opened[0]), Chord::Settings));
        assert_eq!(settings_windows(&app), opened, "again from it: still one");

        assert!(profiles_windows(&app).is_empty());
        let _ = app.update(Message::Chrome(Some(main), Chord::ProfileEditors));
        assert!(app.profile_editors.is_open(), "Ctrl+Shift+A opens them");
        assert_eq!(profiles_windows(&app).len(), 1, "in a window of their own");
    }

    #[test]
    fn edit_bars_opens_the_bar_tab_and_closing_the_dialog_reloads_the_panel() {
        use crate::dialogs::profile_editors::shell::ShellMessage;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());
        let shown = |app: &mut App| {
            app.panels
                .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
                .expect("panel")
                .shown()
                .map(|bar| bar.name.clone())
        };
        app.panels
            .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
            .expect("panel")
            .open(dir.path(), dir.path(), VaultSlot::default());

        let _ = app.update(Message::ButtonBar(button_bar_panel::Message::EditBars));
        assert!(app.profile_editors.is_open());
        for message in [ShellMessage::New, ShellMessage::Save] {
            let _ = app.update(Message::ProfileEditors(
                profile_editors::Message::ButtonBar(message),
            ));
        }
        assert_eq!(shown(&mut app), None, "the watcher has not looked yet");

        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Close));

        assert!(!app.profile_editors.is_open());
        assert_eq!(shown(&mut app).as_deref(), Some(strings::BAR_NEW_NAME));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn edit_bar_opens_the_editor_on_that_bar_and_selects_it_when_the_editor_is_open() {
        use transitus_core::button_bar::{BarExport, ButtonAction, EscapedString};
        use transitus_core::model::{Button, ButtonBar, ButtonBarId};

        use crate::dialogs::profile_editors::ProfileType;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());
        let id = ButtonBarPanel::panel_id();
        app.panels
            .host_mut::<ButtonBarPanel>(&id)
            .expect("panel")
            .open(dir.path(), dir.path(), VaultSlot::default());
        let bars: Vec<ButtonBar> = ["Lab", "Prod"]
            .into_iter()
            .map(|name| ButtonBar {
                id: ButtonBarId::random(),
                name: name.into(),
                buttons: vec![Button {
                    label: "Go".into(),
                    action: ButtonAction::SendString(EscapedString::parse("go").expect("parses")),
                    hook_args: Default::default(),
                    hook_ask: false,
                }],
                schema_version: ButtonBar::SCHEMA_VERSION,
            })
            .collect();
        let export = BarExport::from_bars(&bars).to_toml().expect("export");
        let _ = app.update(Message::ButtonBar(
            button_bar_panel::Message::ClipboardRead(Some(export)),
        ));
        let panel = app.panels.host::<ButtonBarPanel>(&id).expect("panel");
        let imported = |name: &str| panel.bar_id_named(name).expect("an imported bar");
        let (lab, prod) = (imported("Lab"), imported("Prod"));

        let _ = app.update(Message::ButtonBar(button_bar_panel::Message::EditBar(prod)));
        assert_eq!(
            app.profile_editors.shown_type(),
            Some(ProfileType::ButtonBar)
        );
        assert_eq!(app.profile_editors.button_bar_shown(), Some(prod));

        // Already open: only the selection changes.
        let _ = app.update(Message::ButtonBar(button_bar_panel::Message::EditBar(lab)));
        assert_eq!(app.profile_editors.button_bar_shown(), Some(lab));

        // Open on another tab with unsaved changes: the question comes first, a discard then
        // shows the button bar tab with the bar chosen, and keeping the changes leaves the editor.
        let new_color = || {
            Message::ProfileEditors(profile_editors::Message::Color(
                crate::dialogs::profile_editors::shell::ShellMessage::New,
            ))
        };
        let answer = |message| Message::ProfileEditors(profile_editors::Message::Color(message));
        use crate::dialogs::profile_editors::shell::ShellMessage;
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Switch(
            ProfileType::Color,
        )));
        let _ = app.update(new_color());
        let _ = app.update(Message::ButtonBar(button_bar_panel::Message::EditBar(prod)));
        assert_eq!(app.profile_editors.shown_type(), Some(ProfileType::Color));
        assert!(app.profile_editors.is_asking());

        let _ = app.update(answer(ShellMessage::KeepEditing));
        assert_eq!(app.profile_editors.shown_type(), Some(ProfileType::Color));
        assert!(!app.profile_editors.is_asking());

        let _ = app.update(Message::ButtonBar(button_bar_panel::Message::EditBar(prod)));
        let _ = app.update(answer(ShellMessage::Discard));
        assert_eq!(
            app.profile_editors.shown_type(),
            Some(ProfileType::ButtonBar)
        );
        assert_eq!(app.profile_editors.button_bar_shown(), Some(prod));
    }

    #[test]
    fn the_workspace_chord_hands_the_keyboard_back_to_the_terminal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let _ = app.update(Message::Panels(panels::Message::FocusNext));
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);
        assert!(!main_terminal_focused(&app));

        let _ = app.update(Message::Chrome(Some(main), Chord::Workspace));

        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
        assert!(main_terminal_focused(&app));
    }

    #[test]
    fn the_workspace_chord_works_from_the_settings_window_and_focuses_the_main_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(Message::Panels(panels::Message::FocusNext));
        assert!(!main_terminal_focused(&app));
        let _ = app.update(Message::OpenSettings);
        let settings = settings_windows(&app)[0];

        let task = app.update(Message::Chrome(Some(settings), Chord::Workspace));

        assert!(main_terminal_focused(&app), "the terminal has the keys");
        assert!(task.units() > 0, "the main window is asked to focus");
        assert_eq!(settings_windows(&app), [settings], "the window stays open");
    }

    #[test]
    fn the_chrome_chords_are_not_heard_or_acted_on_while_a_modal_is_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());
        let main = app.windows.main_window();
        assert!(!heard_chords(&app, main, "p").is_empty());

        open_modal(&mut app);
        assert!(heard_chords(&app, main, "p").is_empty(), "not listened for");

        // One that was already in flight when the dialog opened.
        let _ = app.update(Message::Chrome(Some(main), Chord::Settings));
        assert!(
            settings_windows(&app).is_empty(),
            "a dropped chord does nothing"
        );

        close_modal(&mut app);
        assert!(!heard_chords(&app, main, "p").is_empty(), "heard again");
    }

    #[test]
    fn the_settings_chord_works_from_any_window_and_the_profile_chord_only_from_the_main_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());

        let other = window::Id::unique();
        let _ = app.update(Message::Chrome(Some(other), Chord::ProfileEditors));
        assert!(!app.profile_editors.is_open());

        let _ = app.update(Message::Chrome(Some(other), Chord::Settings));
        assert_eq!(settings_windows(&app).len(), 1);
    }

    #[test]
    fn a_session_chord_does_nothing_without_a_session_whose_bar_offers_the_action() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();

        for action in [BarAction::Reconnect, BarAction::Disconnect, BarAction::Sftp] {
            assert!(app.bar_message(main, action).is_none(), "{action:?}");
        }
        for chord in [Chord::Reconnect, Chord::Disconnect, Chord::Sftp] {
            assert_eq!(
                app.update(Message::Chrome(Some(main), chord)).units(),
                0,
                "{chord:?}: no session, no task"
            );
        }
    }

    // ---- Session segment in the status bar (42-51) ----

    fn status_texts(app: &App, window: window::Id, notice: bool) -> Vec<String> {
        crate::credential_origin::probe::texts(app.status_bar(window, notice))
    }

    /// The panels notice the main status bar shows, from an unreadable saved layout.
    fn with_panels_notice(app: &mut App) -> String {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("panel-layout.toml"), "{{ not toml").expect("write");
        app.panels.load_persisted(dir.path());
        app.panels.notice().expect("a notice").to_owned()
    }

    fn triggered_failure(number: u64) -> TriggeredFailure {
        use transitus_core::model::{ScriptIdentity, TriggerKind};
        TriggeredFailure {
            run: Some(RunId(number)),
            identity: ScriptIdentity::parse("nightly.lua").expect("identity"),
            trigger: TriggerKind::FirstUnlockOfDay.id(),
            reason: "boom".to_owned(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_triggered_failure_raises_a_notice_and_counts_in_the_pill_and_a_user_started_run_does_neither()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let before = app.sessions.prompt_count();

        app.report_trigger_failures(None);
        assert_eq!(app.sessions.prompt_count(), before, "no failure, no notice");
        assert!(app.failures_pill().is_none());

        app.report_trigger_failures(Some(triggered_failure(1)));
        assert_eq!(app.sessions.prompt_count(), before + 1, "one notice");
        assert_eq!(app.trigger_failures.unread(), 1, "counted in the pill");

        app.report_trigger_failures(Some(triggered_failure(3)));
        assert_eq!(
            app.sessions.prompt_count(),
            before + 1,
            "no second notice while failures are unread"
        );
        assert_eq!(app.trigger_failures.unread(), 2, "still counted");

        app.trigger_failures.mark_read();
        app.report_trigger_failures(Some(triggered_failure(4)));
        assert_eq!(
            app.sessions.prompt_count(),
            before + 2,
            "a notice again once read"
        );

        let notices = app.record_trigger_failures(Some(triggered_failure(2)));
        assert_eq!(notices.len(), 1);
        assert!(notices[0].contains("nightly.lua"), "{}", notices[0]);
        assert!(
            notices[0].contains("First unlock of the day"),
            "{}",
            notices[0]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn trigger_failures_pill_shows_the_unread_count_and_a_click_clears_it() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let count = |app: &App, text: &str| {
            status_texts(app, main, true)
                .iter()
                .filter(|shown| shown.as_str() == text)
                .count()
        };
        assert!(app.failures_pill().is_none(), "no failure, no pill");

        app.record_trigger_failures(Some(triggered_failure(1)));
        assert_eq!(count(&app, "1 script failure"), 1);
        app.record_trigger_failures(Some(triggered_failure(2)));
        app.record_trigger_failures(Some(triggered_failure(3)));
        assert_eq!(count(&app, "3 script failures"), 1);

        let pressed = Probe::new(app.status_bar(main, true)).activate_each(Named::Enter);
        assert!(
            matches!(
                pressed.as_slice(),
                [messages] if matches!(messages.as_slice(), [Message::TriggerFailuresPillClicked])
            ),
            "{pressed:?}"
        );
        let _ = app.update(Message::TriggerFailuresPillClicked);
        assert!(app.failures_pill().is_none(), "reading clears the pill");
        assert_eq!(app.trigger_failures.entries().len(), 3, "the entries stay");

        app.record_trigger_failures(Some(triggered_failure(4)));
        assert_eq!(
            count(&app, "1 script failure"),
            1,
            "only the new one counts"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_trigger_failures_pill_is_reached_by_tab_before_the_warnings_pill() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let tab = quick_telnet(&mut app, 23);
        app.record_trigger_failures(Some(triggered_failure(1)));

        let pressed = Probe::new(app.status_bar(main, true)).activate_each(Named::Enter);

        let [details, first, second] = pressed.as_slice() else {
            panic!("three controls: {pressed:?}");
        };
        assert!(matches!(
            details.as_slice(),
            [Message::Session(session::Message::Bar(
                _,
                BarAction::Details
            ))]
        ));
        assert!(matches!(
            first.as_slice(),
            [Message::TriggerFailuresPillClicked]
        ));
        assert!(matches!(
            second.as_slice(),
            [Message::OpenSessionWarnings(opened)] if opened == &tab
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hidden_status_bar_keeps_the_trigger_failures_pill_in_the_toolbar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        app.record_trigger_failures(Some(triggered_failure(1)));
        let shown = |app: &App| {
            crate::credential_origin::probe::texts(app.view(main))
                .iter()
                .filter(|text| text.as_str() == "1 script failure")
                .count()
        };
        assert_eq!(shown(&app), 1, "in the status bar");

        let _ = app.update(Message::Panels(panels::Message::ToggleView(
            ViewItem::StatusBar,
        )));
        assert_eq!(shown(&app), 1, "in the toolbar once the bar is hidden");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_main_status_bar_shows_only_the_notice_and_the_segment_of_the_active_session_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let disconnect = strings::TAB_MENU_DISCONNECT.to_owned();
        assert!(
            status_texts(&app, main, true).is_empty(),
            "no Ready or Theme text without a notice"
        );

        let _ = quick_telnet(&mut app, 23);

        let texts = status_texts(&app, main, true);
        assert!(!texts.contains(&disconnect), "{texts:?}");
        assert!(
            texts.contains(&strings::session_warnings_pill(1)),
            "{texts:?}"
        );

        let notice = with_panels_notice(&mut app);
        let texts = status_texts(&app, main, true);
        assert_eq!(texts[0], notice);
        assert!(
            texts.contains(&strings::session_warnings_pill(1)),
            "{texts:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_detached_window_has_the_full_status_bar_with_segment_and_update_indicator() {
        use crate::panels::focus_probe::Probe;
        use iced::keyboard::key::Named;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let tab = quick_telnet(&mut app, 23);
        let window = app.windows.find_tab(tab).expect("the tab's window");
        assert_ne!(window, main);
        let disconnect = strings::TAB_MENU_DISCONNECT.to_owned();
        let notice = with_panels_notice(&mut app);

        let texts = status_texts(&app, window, false);
        assert!(
            !texts.contains(&notice),
            "no panels notice in a detached window"
        );
        assert!(
            texts.contains(&strings::session_warnings_pill(1)),
            "{texts:?}"
        );
        assert!(!texts.contains(&disconnect), "{texts:?}");
        assert!(
            !status_texts(&app, main, true).contains(&strings::SESSION_DETAILS.to_owned()),
            "the main window has no session tab"
        );

        app.updates = faked_offer(&dir);
        let mut probe = Probe::new(app.status_bar(window, false));
        let pressed = probe.activate_each(Named::Enter);
        assert!(
            pressed.last().is_some_and(|messages| matches!(
                messages.as_slice(),
                [Message::Updates(updates::Message::Open)]
            )),
            "the indicator is the last control and opens the update window from any window"
        );
        assert_eq!(
            pressed.len(),
            3,
            "the Details button, the warnings pill and the indicator"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_update_pill_ends_the_status_bar_after_the_warnings_pill_and_a_hidden_bar_has_none()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_offer(&dir);
        let main = app.windows.main_window();
        let _ = quick_telnet(&mut app, 23);

        let shown = focus_order(&app, main);
        let update = shown
            .bounds(updates::INDICATOR_ID)
            .expect("the update pill");
        let warnings = shown
            .bounds(status_bar::WARNINGS_PILL)
            .expect("the warnings pill");
        assert!(
            shown.position(status_bar::WARNINGS_PILL) < shown.position(updates::INDICATOR_ID),
            "the warnings pill comes before the update pill"
        );
        assert!(
            warnings.x + warnings.width <= update.x,
            "no overlap: {warnings:?} {update:?}"
        );
        assert!(update.y > 0.0, "inside the window: {update:?}");

        let _ = app.update(Message::Panels(panels::Message::ToggleView(
            ViewItem::StatusBar,
        )));
        assert!(
            focus_order(&app, main)
                .position(updates::INDICATOR_ID)
                .is_none(),
            "a hidden status bar shows no update pill"
        );
    }

    // ---- Session details windows ----

    fn details_windows(app: &App) -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::SessionDetails)
            .collect()
    }

    fn press_details(app: &mut App, tab: TabId) {
        let _ = app.update(Message::Session(session::Message::Bar(
            tab,
            BarAction::Details,
        )));
    }

    fn open_file_tab(app: &mut App) -> window_modes::SessionPlacement {
        let files = crate::workspace::Content::Files(Box::new(crate::files::FilesTab::new(
            "alice@files:22",
            "SFTP",
            std::sync::Arc::new(crate::file_browser::OsFs),
            None,
        )));
        app.windows.open_session("files", None, files).0
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn details_opens_one_window_per_tab_that_shows_the_details_and_is_not_a_modal() {
        use crate::credential_origin::probe::texts;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = quick_telnet(&mut app, 23);

        press_details(&mut app, tab);
        let windows = details_windows(&app);
        assert_eq!(windows.len(), 1);
        let window = windows[0];
        assert_eq!(
            app.title(window),
            strings::session_details_window_title(app.find_tab(tab).expect("tab").title())
        );
        let shown = texts(app.view(window));
        let details = app.session_details_of(tab).expect("details");
        assert!(shown.contains(&strings::SESSION_DETAILS_CONNECTION.to_owned()));
        for line in details
            .lines_of(strings::SESSION_DETAILS_CONNECTION)
            .expect("connection rows")
        {
            assert!(shown.contains(line), "{line}: {shown:?}");
        }
        assert!(!app.modal_open(), "a window, not a modal");

        press_details(&mut app, tab);
        let _ = app.update(Message::OpenSessionDetails(tab));
        assert_eq!(
            details_windows(&app),
            [window],
            "asking again only focuses it"
        );

        let _ = app.update(Message::SessionDetails(
            window,
            session_details_window::Message::Close,
        ));
        assert!(closing(&app, window));
        close_window(&mut app, window);
        assert!(details_windows(&app).is_empty());
        assert_eq!(app.session_detail_windows.tab(window), None);
        press_details(&mut app, tab);
        assert_eq!(details_windows(&app).len(), 1, "a closed one opens again");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_details_window_follows_the_live_state_of_the_session() {
        use crate::credential_origin::probe::texts;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = open_file_tab(&mut app).tab;
        let _ = app.update(Message::OpenSessionDetails(tab));
        let window = details_windows(&app)[0];
        assert!(!texts(app.view(window)).contains(&strings::SESSION_DETAILS_WARNINGS.to_owned()));

        app.windows
            .files_tab_mut(tab)
            .expect("file tab")
            .set_warnings(vec!["Plain FTP sends everything unencrypted".to_owned()]);

        let shown = texts(app.view(window));
        assert!(shown.contains(&strings::SESSION_DETAILS_WARNINGS.to_owned()));
        assert!(shown.contains(&"Plain FTP sends everything unencrypted".to_owned()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn escape_closes_the_details_window_and_a_tab_without_details_opens_none() {
        use crate::dialogs::keys::harness::Ui;
        use iced::keyboard::key::Named;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let (plain, _received) = main_terminal(&mut app);
        let _ = app.update(Message::OpenSessionDetails(plain));
        assert!(details_windows(&app).is_empty(), "not a session");

        let tab = quick_telnet(&mut app, 23);
        let _ = app.update(Message::OpenSessionDetails(tab));
        let window = details_windows(&app)[0];
        let mut ui = Ui::new(app.view(window));
        let sent = ui.tap(Named::Escape);
        assert!(matches!(
            sent.as_slice(),
            [Message::SessionDetails(shown, session_details_window::Message::Close)] if *shown == window
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_the_tab_closes_its_details_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let tab = quick_telnet(&mut app, 23);
        press_details(&mut app, tab);
        let window = details_windows(&app)[0];

        assert!(
            app.windows
                .workspace_mut(main)
                .expect("workspace")
                .close_tab(tab)
        );
        settle(&mut app);

        assert!(closing(&app, window));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwards_opens_nothing_for_a_session_without_a_live_forward_control() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = quick_telnet(&mut app, 23);
        press_details(&mut app, tab);
        let window = details_windows(&app)[0];

        let _ = app.update(Message::SessionDetails(
            window,
            session_details_window::Message::Forwards,
        ));

        assert!(!app.offers_live_forwards(tab));
        assert_eq!(
            app.windows
                .registry()
                .ids_with_role(WindowRole::LiveForwards)
                .count(),
            0
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_file_tab_has_the_details_button_once_and_it_opens_the_window_from_the_keyboard() {
        use crate::panels::focus_probe::Probe;
        use iced::keyboard::key::Named;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let tab = open_file_tab(&mut app).tab;

        let shown = status_texts(&app, main, true);
        assert_eq!(
            shown
                .iter()
                .filter(|text| **text == strings::SESSION_DETAILS)
                .count(),
            1,
            "{shown:?}"
        );
        for key in [Named::Enter, Named::Space] {
            let mut probe = Probe::new(app.status_bar(main, true));
            let pressed = probe.activate_each(key);
            assert!(
                matches!(
                    pressed.as_slice(),
                    [messages] if matches!(messages.as_slice(), [Message::OpenSessionDetails(opened)] if *opened == tab)
                ),
                "{key:?}: {pressed:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_tab_draws_the_details_button_once_and_a_plain_terminal_has_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let (_plain, _received) = main_terminal(&mut app);
        assert!(
            !status_texts(&app, main, true).contains(&strings::SESSION_DETAILS.to_owned()),
            "a terminal that is not a session has no details"
        );
        assert!(app.details_button(main).is_none());

        let _ = quick_telnet(&mut app, 23);

        let shown = status_texts(&app, main, true);
        assert_eq!(
            shown
                .iter()
                .filter(|text| **text == strings::SESSION_DETAILS)
                .count(),
            1,
            "{shown:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_details_button_opens_the_window_of_the_active_tab_of_a_detached_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let placement = open_file_tab(&mut app);
        assert_ne!(placement.window, main);

        let shown = status_texts(&app, placement.window, false);
        assert!(
            shown.contains(&strings::SESSION_DETAILS.to_owned()),
            "{shown:?}"
        );
        assert!(app.details_button(main).is_none());
        let _ = app.update(Message::OpenSessionDetails(placement.tab));
        assert_eq!(details_windows(&app).len(), 1);
    }

    // ---- Tab context menu ----

    /// Launches an in-memory transport per connection, which connects at once.
    struct Linked;

    impl crate::session::transports::Connector for Linked {
        fn launch(
            &self,
            _tab: TabId,
            _spec: &crate::session::spec::ConnectSpec,
            _cols: u16,
            _rows: u16,
        ) -> Result<crate::session::transports::Launch, String> {
            Ok(crate::session::transports::Launch::spawn(
                crate::session::test_support::RecordingTransport::new(),
                transitus_proto::transport::ConnectTarget::new("test"),
                transitus_proto::lifecycle::ReconnectPolicy::default(),
                None,
            ))
        }
    }

    /// An app whose terminal sessions connect to an in-memory transport, with properties
    /// windows that read the store in `dir`.
    fn app_with_links(dir: &tempfile::TempDir) -> App {
        app_linked_by(dir, Box::new(Linked))
    }

    /// Launches every connection on a clone of one recording transport, which the test keeps.
    struct SharedLink(crate::session::test_support::RecordingTransport);

    impl crate::session::transports::Connector for SharedLink {
        fn launch(
            &self,
            _tab: TabId,
            _spec: &crate::session::spec::ConnectSpec,
            _cols: u16,
            _rows: u16,
        ) -> Result<crate::session::transports::Launch, String> {
            Ok(crate::session::transports::Launch::spawn(
                self.0.clone(),
                transitus_proto::transport::ConnectTarget::new("test"),
                transitus_proto::lifecycle::ReconnectPolicy::default(),
                None,
            ))
        }
    }

    fn app_linked_by(
        dir: &tempfile::TempDir,
        connector: Box<dyn crate::session::transports::Connector>,
    ) -> App {
        let mut app = app_with_editors(dir);
        app.sessions = Sessions::new(app.escape_policy.clone()).with_connector(connector, None);
        app.sessions.set_tracker(app.windows.live_tracker().clone());
        app.sessions.collect_pumps();
        app.sessions.set_data_dir(dir.path());
        app
    }

    fn telnet_session(dir: &tempfile::TempDir) -> SessionId {
        use transitus_core::model::{
            FolderId, ProtocolConfig, Session, TelnetSessionConfig, TerminalSettings,
        };

        let session = Session {
            accent: None,
            id: SessionId::random(),
            name: "switch".into(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol: ProtocolConfig::Telnet(TelnetSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: "switch.lan".into(),
                port: Some(23),
                terminal_type: Some("vt100".into()),
                credential: None,
                proxy: None,
                allow_cleartext_credential: None,
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        };
        transitus_core::storage::TypedStore::<Session>::open(dir.path(), 5)
            .expect("store")
            .save(&session)
            .expect("save");
        session.id
    }

    fn quick_telnet(app: &mut App, port: u16) -> TabId {
        let before: Vec<_> = app.sessions.tabs().collect();
        let _ = app.session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Telnet,
                username: None,
                host: "switch".into(),
                port,
                port_typed: true,
            },
        ));
        app.sessions
            .tabs()
            .find(|tab| !before.contains(tab))
            .expect("a session tab opened")
    }

    /// Delivers the sessions' pump events until `tab` is connected.
    async fn connected(app: &mut App, tab: TabId) {
        crate::session::test_support::bounded(async {
            while !app.sessions.is_connected(tab) {
                for message in app.sessions.take_ready_pump_events() {
                    let _ = app.update(Message::Session(message));
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn saving_a_color_profile_recolours_the_open_terminals_and_only_that_type_does() {
        use crate::dialogs::profile_editors::shell::ShellMessage;
        use crate::widgets::terminal::TerminalTheme;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        app.profile_editors.set_data_dir(dir.path());
        let tab = quick_telnet(&mut app, 23);
        let app_theme = TerminalTheme::default();
        let drawn = |app: &mut App| {
            app.windows
                .terminal_mut(tab)
                .expect("terminal")
                .effective_theme(app_theme)
        };
        assert_eq!(drawn(&mut app), app_theme);
        let _ = app.update(show_profiles());

        // A highlight profile is not a color profile: nothing is recoloured.
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
            profile_editors::ProfileType::Highlight,
        )));
        for message in [
            ShellMessage::New,
            ShellMessage::Save,
            ShellMessage::ToggleDefault,
        ] {
            let _ = app.update(Message::ProfileEditors(
                profile_editors::Message::Highlight(message),
            ));
        }
        assert_eq!(drawn(&mut app), app_theme);

        // Quick connect follows the color profile the Telnet default profile names.
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
            profile_editors::ProfileType::Color,
        )));
        for message in [ShellMessage::New, ShellMessage::Save] {
            let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
                message,
            )));
        }
        assert_eq!(drawn(&mut app), app_theme, "saved, but not the default yet");
        default_telnet_color(dir.path());
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
            ShellMessage::Save,
        )));
        assert_ne!(drawn(&mut app), app_theme, "the new default is drawn");

        // Deleting it, the default profile inherits again: the terminal follows the app theme.
        for message in [
            ShellMessage::Delete,
            ShellMessage::Replacement(None),
            ShellMessage::ConfirmDelete,
        ] {
            let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
                message,
            )));
        }
        assert_eq!(drawn(&mut app), app_theme);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn profiles_a_script_or_an_import_wrote_recolour_the_open_terminals() {
        use crate::widgets::terminal::TerminalTheme;
        use transitus_core::model::{
            ColorProfile, ColorProfileId, ProfileChoice, Rgb, TelnetProtocolProfile,
        };
        use transitus_core::profiles::{ProfileStore, Profiles};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = quick_telnet(&mut app, 23);
        let app_theme = TerminalTheme::default();
        let drawn = |app: &mut App| {
            app.windows
                .terminal_mut(tab)
                .expect("terminal")
                .effective_theme(app_theme)
        };
        let changed = |app: &mut App| {
            let _ = app.update(Message::Automation(automation::Message::ProfilesChanged));
        };
        let color = ColorProfile {
            id: ColorProfileId::random(),
            name: "Scripted".into(),
            palette: [Rgb { r: 9, g: 9, b: 9 }; 16],
            background: Rgb { r: 1, g: 2, b: 3 },
            foreground: Rgb {
                r: 250,
                g: 250,
                b: 250,
            },
            cursor: Rgb { r: 200, g: 0, b: 0 },
            schema_version: ColorProfile::SCHEMA_VERSION,
        };
        ProfileStore::<ColorProfile>::open(dir.path())
            .expect("open")
            .save(&color)
            .expect("save color");
        let mut telnet = TelnetProtocolProfile::empty("Default".to_owned());
        telnet.terminal.color_profile = Some(ProfileChoice::Use(color.id));
        let mut profiles = Profiles::<TelnetProtocolProfile>::open(dir.path()).expect("open");
        profiles.store.save(&telnet).expect("save telnet");
        profiles.set_default(Some(telnet.id)).expect("default");
        assert_eq!(drawn(&mut app), app_theme, "nothing told the app yet");

        changed(&mut app);
        assert_ne!(drawn(&mut app), app_theme, "the written default is drawn");

        profiles.set_default(None).expect("clear");
        changed(&mut app);
        assert_eq!(drawn(&mut app), app_theme, "cleared, the app theme again");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tab_on_a_deleted_color_profile_takes_the_colors_of_the_protocol_default() {
        use crate::widgets::terminal::TerminalTheme;
        use transitus_core::model::{
            ColorProfile, ColorProfileId, ProfileChoice, Rgb, Session, TelnetProtocolProfile,
        };
        use transitus_core::profiles::{ProfileStore, Profiles};
        use transitus_core::storage::TypedStore;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let saved = telnet_session(&dir);
        let sessions = TypedStore::<Session>::open(dir.path(), 5).expect("store");
        let mut session = sessions.load(saved).expect("load").into_value();
        session.terminal.color_profile = Some(ProfileChoice::Use(ColorProfileId::random()));
        sessions.save(&session).expect("save");
        let color = ColorProfile {
            id: ColorProfileId::random(),
            name: "Default colors".into(),
            palette: [Rgb { r: 9, g: 9, b: 9 }; 16],
            background: Rgb { r: 1, g: 2, b: 3 },
            foreground: Rgb {
                r: 250,
                g: 250,
                b: 250,
            },
            cursor: Rgb { r: 200, g: 0, b: 0 },
            schema_version: ColorProfile::SCHEMA_VERSION,
        };
        ProfileStore::<ColorProfile>::open(dir.path())
            .expect("open")
            .save(&color)
            .expect("save color");
        let mut telnet = TelnetProtocolProfile::empty("Default".to_owned());
        telnet.terminal.color_profile = Some(ProfileChoice::Use(color.id));
        let mut profiles = Profiles::<TelnetProtocolProfile>::open(dir.path()).expect("open");
        profiles.store.save(&telnet).expect("save telnet");
        profiles.set_default(Some(telnet.id)).expect("default");

        let _ = app.session_tree_action(session_tree::Action::Connect(saved));
        let tab = app.sessions.tabs().last().expect("the saved session's tab");

        let app_theme = TerminalTheme::default();
        let drawn = app
            .windows
            .terminal_mut(tab)
            .expect("terminal")
            .effective_theme(app_theme);
        assert_eq!(drawn.background, transitus_term::osc::Rgb::new(1, 2, 3));
    }

    /// Makes the one stored color profile under `dir` the color of the Telnet default profile.
    fn default_telnet_color(dir: &std::path::Path) {
        use transitus_core::model::{ColorProfile, ProfileChoice, TelnetProtocolProfile};
        use transitus_core::profiles::{ProfileStore, Profiles};

        let colors = ProfileStore::<ColorProfile>::open(dir).expect("open");
        let color = colors.list().expect("list")[0].id;
        let mut telnet = TelnetProtocolProfile::empty("Default".to_owned());
        telnet.terminal.color_profile = Some(ProfileChoice::Use(color));
        let mut profiles = Profiles::<TelnetProtocolProfile>::open(dir).expect("open");
        profiles.store.save(&telnet).expect("save");
        profiles.set_default(Some(telnet.id)).expect("default");
    }

    /// What the host allows: the four actions it decides. The workspace decides the bulk closes.
    fn offers(app: &App, tab: TabId) -> [bool; 4] {
        let state = app.tab_menu_state(tab);
        assert!(
            TabAction::BULK_CLOSE
                .into_iter()
                .all(|action| !state.enabled(action)),
            "the host leaves the bulk closes to the workspace"
        );
        [
            TabAction::Disconnect,
            TabAction::Reconnect,
            TabAction::Properties,
            TabAction::Close,
        ]
        .map(|action| state.enabled(action))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connect_opens_an_unattended_tab_only_when_automation_initiates_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let saved = telnet_session(&dir);

        for (initiator, unattended) in [(Initiator::User, false), (Initiator::Automation, true)] {
            let before: Vec<_> = app.sessions.tabs().collect();
            let _ = app.session_tree_action_from(session_tree::Action::Connect(saved), initiator);
            let opened: Vec<_> = app
                .sessions
                .tabs()
                .filter(|tab| !before.contains(tab))
                .collect();
            assert_eq!(opened.len(), 1, "one tab opens per connect");
            assert_eq!(
                app.sessions.spec(opened[0]).expect("spec").unattended,
                unattended
            );
            connected(&mut app, opened[0]).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_the_users_connects_of_saved_sessions_go_into_the_session_history() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let first = telnet_session(&dir);
        let second = telnet_session(&dir);
        app.panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
            .expect("the tree")
            .open_loaded(dir.path());
        let history = |app: &App| {
            app.panels
                .host::<SessionTree>(&SessionTree::panel_id())
                .expect("the tree")
                .history_entries()
        };

        let _ = app
            .session_tree_action_from(session_tree::Action::Connect(first), Initiator::Automation);
        // What a connect resumed after the unlock dialog runs; its request was recorded before.
        let _ = app.session_tree_action(session_tree::Action::Connect(first));
        let _ = app.unlock_or_session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Telnet,
                username: None,
                host: "switch".into(),
                port: 23,
                port_typed: true,
            },
        ));
        assert!(
            history(&app).is_empty(),
            "a script's, a resumed and a quick connect are not recorded"
        );

        let _ = app.update(Message::SessionTree(
            session_tree::Message::HistoryActivated(first),
        ));
        let _ = app.unlock_or_session_tree_action(session_tree::Action::Connect(second));
        assert_eq!(history(&app), [second, first]);
        let _ = app.unlock_or_session_tree_action(session_tree::Action::Connect(first));
        assert_eq!(history(&app), [first, second], "a reconnect moves it up");
        let _ =
            app.unlock_or_session_tree_action(session_tree::Action::Connect(SessionId::random()));
        assert_eq!(
            history(&app),
            [first, second],
            "a session the tree does not hold"
        );
    }

    #[test]
    fn the_history_follows_the_size_setting_and_clears_at_exit_only_when_asked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let sessions: Vec<_> = (0..3)
            .map(|n| {
                crate::panels::session_tree::test_support::root_session(&format!("s{n}"), "h", &[])
            })
            .collect();
        let ids: Vec<_> = sessions.iter().map(|session| session.id).collect();
        fn tree(app: &mut App) -> &mut SessionTree {
            app.panels
                .host_mut::<SessionTree>(&SessionTree::panel_id())
                .expect("the tree")
        }
        tree(&mut app).show_sessions(Vec::new(), sessions);
        app.restore_tree_history(dir.path());
        for id in &ids {
            tree(&mut app).record_connect(*id);
        }
        let file = dir.path().join("session-history.toml");
        assert!(file.exists(), "written as it changes");

        let _ = app.update(Message::Settings(
            settings_screen::Message::HistoryMaxEdited("2".to_owned()),
        ));
        let _ = app.update(Message::Settings(
            settings_screen::Message::HistoryMaxSubmitted,
        ));
        assert_eq!(tree(&mut app).history_entries(), [ids[2], ids[1]]);

        let _ = app.update(Message::Settings(
            settings_screen::Message::HistoryClearOnExitToggled(false),
        ));
        app.exit_tree_history();
        assert_eq!(tree(&mut app).history_entries().len(), 2, "kept");
        assert!(file.exists());

        let _ = app.update(Message::Settings(
            settings_screen::Message::HistoryClearOnExitToggled(true),
        ));
        app.exit_tree_history();
        assert!(tree(&mut app).history_entries().is_empty());
        assert!(!file.exists(), "nothing is left on disk");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_menu_of_a_tab_offers_what_its_connection_and_session_allow() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let saved = telnet_session(&dir);
        let plain = app
            .windows
            .workspace(main)
            .and_then(workspace::Workspace::active_tab)
            .map(workspace::Tab::id)
            .expect("the first tab");
        let quick = quick_telnet(&mut app, 23);
        let _ = app.session_tree_action(session_tree::Action::Connect(saved));
        let linked = app.sessions.tabs().last().expect("the saved session's tab");
        let placeholder = app.windows.workspace_mut(main).expect("main").open_content(
            "gone",
            Some(crate::vnc::VncKey::Saved(saved).to_string()),
            workspace::Content::Placeholder { kind: "x".into() },
        );
        connected(&mut app, quick).await;
        connected(&mut app, linked).await;

        // [Disconnect, Reconnect, Properties, Close]
        assert_eq!(
            offers(&app, plain),
            [false, false, false, true],
            "no session"
        );
        assert_eq!(offers(&app, placeholder), [false, false, false, true]);
        assert_eq!(
            offers(&app, TabId::test(u64::MAX)),
            [false, false, false, true]
        );
        assert_eq!(
            offers(&app, quick),
            [true, false, false, true],
            "connected, and a quick connection is not saved"
        );
        assert_eq!(offers(&app, linked), [true, false, true, true]);

        app.sessions.disconnect(quick);
        assert_eq!(offers(&app, quick), [false, true, false, true], "ended");
    }

    /// Makes a run of `wait.lua` the holder of `tab`, as the host does when it starts one.
    fn hold_tab(app: &App, tab: TabId) {
        app.automation.holds().hold(
            transitus_script::api::TabId(tab.get()),
            crate::automation::holds::Hold {
                run: crate::automation::panel::RunId(1),
                key: transitus_script::api::RunKey::generate(),
                script: "wait.lua".into(),
            },
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tab_a_script_holds_neither_offers_nor_runs_disconnect_reconnect_and_send_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let live = quick_telnet(&mut app, 23);
        let ended = quick_telnet(&mut app, 23);
        connected(&mut app, live).await;
        connected(&mut app, ended).await;
        app.sessions.disconnect(ended);
        assert_eq!(offers(&app, live)[..2], [true, false]);
        assert_eq!(offers(&app, ended)[..2], [false, true]);

        hold_tab(&app, live);
        hold_tab(&app, ended);
        let _ = app.refresh_tab_status();

        assert_eq!(
            offers(&app, live),
            [false, false, false, true],
            "Close stays"
        );
        assert_eq!(offers(&app, ended), [false, false, false, true]);
        assert!(
            app.status_bar_message(live, BarAction::Disconnect)
                .is_none()
        );
        assert!(
            app.status_bar_message(ended, BarAction::Reconnect)
                .is_none()
        );
        let _ = app.tab_action(live, TabAction::Disconnect);
        assert!(app.sessions.is_connected(live), "the held session stays up");
        let _ = app.tab_action(ended, TabAction::Reconnect);
        assert!(!app.sessions.is_connected(ended), "no reconnect either");
        let _ = app.update(Message::Session(session::Message::Bar(
            ended,
            BarAction::Reconnect,
        )));
        assert!(!app.sessions.is_connected(ended), "nor from the bar");

        app.automation
            .holds()
            .release_tab(transitus_script::api::TabId(ended.get()));
        let _ = app.refresh_tab_status();
        assert_eq!(
            offers(&app, ended)[..2],
            [false, true],
            "back once released"
        );
        let _ = app.tab_action(ended, TabAction::Reconnect);
        connected(&mut app, ended).await;
    }

    #[test]
    fn a_review_answered_after_a_script_took_the_tab_pastes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let (tab, received) = main_terminal(&mut app);
        app.windows
            .terminal_mut(tab)
            .expect("terminal")
            .paste("one\ntwo");
        settle(&mut app);
        assert!(app.paste_reviews.is_open());

        hold_tab(&app, tab);
        let _ = app.update(Message::PasteReview(paste_review::Message::Paste(tab)));

        assert!(received.take().is_empty());
    }

    /// Closes `tab` the way its close button does, in `window`.
    fn click_close(app: &mut App, window: window::Id, tab: TabId) {
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            window,
            workspace::Message::CloseTab(tab),
        )));
    }

    fn release_tab(app: &App, tab: TabId) {
        app.automation
            .holds()
            .release_tab(transitus_script::api::TabId(tab.get()));
    }

    /// Whether `window` draws the question before a held tab closes.
    fn shows_close_held(app: &App, window: window::Id) -> bool {
        let mut ui = crate::dialogs::keys::harness::Ui::new(app.view(window));
        ui.focus(popup::focus_id(close_held::SCOPE));
        ui.focused().is_some()
    }

    #[test]
    fn closing_a_held_tab_asks_first_and_the_answer_decides() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let (tab, _received) = main_terminal(&mut app);
        let main = app.windows.main_window();
        hold_tab(&app, tab);
        let _ = app.refresh_tab_status();

        click_close(&mut app, main, tab);

        assert!(app.find_tab(tab).is_some(), "nothing closed yet");
        assert!(app.pending_close.is_some() && app.modal_open() && app.modal_in(main));
        assert!(shows_close_held(&app, main));
        let shown = crate::credential_origin::probe::texts(app.view(main));
        assert!(shown.contains(&strings::close_held_confirm(&["wait.lua".to_owned()])));
        assert!(shown.contains(&strings::CLOSE_HELD_ACCEPT.to_owned()));

        let _ = app.update(Message::CloseHeld(close_held::Answer::Declined));
        assert!(app.find_tab(tab).is_some() && app.pending_close.is_none());
        assert!(!app.modal_open() && !shows_close_held(&app, main));
        assert!(app.tab_held(tab), "the run is untouched");

        click_close(&mut app, main, tab);
        let _ = app.update(Message::CloseHeld(close_held::Answer::Confirmed));
        assert!(app.find_tab(tab).is_none(), "closed once confirmed");
        assert!(
            !app.tab_held(tab),
            "its run was cancelled through the closed tab"
        );
        assert!(!app.modal_open());
    }

    #[test]
    fn a_newer_question_replaces_an_older_one_and_an_ended_run_drops_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let (first, _received) = main_terminal(&mut app);
        let main = app.windows.main_window();
        let second = app.windows.workspace_mut(main).expect("main").open_content(
            "second",
            None,
            workspace::Content::Placeholder { kind: "x".into() },
        );
        hold_tab(&app, first);
        hold_tab(&app, second);
        let _ = app.refresh_tab_status();

        click_close(&mut app, main, first);
        click_close(&mut app, main, second);
        assert_eq!(
            app.pending_close,
            Some(PendingClose::new(
                main,
                workspace::CloseRequest::Tab(second),
                vec![(second, "wait.lua".to_owned())]
            ))
        );

        release_tab(&app, second);
        let _ = app.refresh_tab_status();
        assert!(app.pending_close.is_none(), "the run ended: nothing to ask");
        assert!(app.find_tab(first).is_some() && app.find_tab(second).is_some());
    }

    /// A detached window holding one placeholder tab, and that tab.
    fn detached_tab(app: &mut App) -> (window::Id, TabId) {
        let main = app.windows.main_window();
        let tab = app.windows.workspace_mut(main).expect("main").open_content(
            "detached",
            None,
            workspace::Content::Placeholder { kind: "x".into() },
        );
        let _ = app.windows.move_tab_to_new_window(tab);
        let window = app.windows.find_tab(tab).expect("its window");
        assert_ne!(window, main);
        (window, tab)
    }

    fn os_close(app: &mut App, window: window::Id) {
        let _ = app.update(Message::SessionProperties(
            window,
            session_editor::Message::CloseRequested,
        ));
    }

    #[test]
    fn closing_a_detached_window_over_a_held_tab_asks_and_cancels_nothing_until_answered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let (window, tab) = detached_tab(&mut app);
        hold_tab(&app, tab);
        let _ = app.refresh_tab_status();

        os_close(&mut app, window);

        assert!(app.pending_close.is_some() && app.modal_in(window));
        assert!(shows_close_held(&app, window));
        assert!(app.find_tab(tab).is_some() && app.tab_held(tab));
        assert!(!closing(&app, window));

        let _ = app.update(Message::CloseHeld(close_held::Answer::Declined));
        assert!(app.find_tab(tab).is_some() && app.tab_held(tab) && !closing(&app, window));

        os_close(&mut app, window);
        let _ = app.update(Message::CloseHeld(close_held::Answer::Confirmed));
        assert!(app.find_tab(tab).is_none());
        assert!(!app.tab_held(tab), "its run was cancelled");
        assert!(closing(&app, window), "the emptied window goes");
    }

    #[test]
    fn closing_a_detached_window_without_a_held_tab_closes_it_at_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let (window, tab) = detached_tab(&mut app);

        os_close(&mut app, window);

        assert!(app.pending_close.is_none());
        assert!(app.find_tab(tab).is_none() && closing(&app, window));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_question_shows_only_in_the_window_of_the_held_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        let window = app.windows.find_tab(tab).expect("its window");
        assert_ne!(window, main);
        hold_tab(&app, tab);
        let _ = app.refresh_tab_status();

        click_close(&mut app, window, tab);

        assert!(app.modal_open());
        assert!(shows_close_held(&app, window));
        assert!(!shows_close_held(&app, main), "not over the main window");
        assert!(app.find_tab(tab).is_some() && app.sessions.is_connected(tab));
    }

    fn main_closing(app: &App) -> bool {
        app.windows
            .registry()
            .info(app.windows.main_window())
            .is_some_and(|info| info.lifecycle == windows::Lifecycle::Closing)
    }

    fn close_main(app: &mut App) {
        let main = app.windows.main_window();
        let _ = app.update(Message::SessionProperties(
            main,
            session_editor::Message::CloseRequested,
        ));
    }

    #[test]
    fn closing_the_main_window_without_sessions_exits_at_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        assert_eq!(app.active_session_count(), 0, "a plain terminal tab");

        close_main(&mut app);

        assert!(main_closing(&app));
        assert_eq!(app.windows.pending_exit(), None);
    }

    fn pending(sessions: usize, unsaved: usize) -> window_modes::PendingExit {
        window_modes::PendingExit { sessions, unsaved }
    }

    fn open_loaded_new_session(app: &mut App) -> window::Id {
        let before = properties_windows(app);
        let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
        let window = properties_windows(app)
            .into_iter()
            .find(|window| !before.contains(window))
            .expect("a new editor window");
        app.session_editors.finish_loading(window);
        window
    }

    #[test]
    fn closing_the_main_window_over_an_unmodified_session_editor_exits_at_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        open_loaded_new_session(&mut app);
        assert_eq!(app.unsaved_editor_count(), 0);

        close_main(&mut app);

        assert!(main_closing(&app));
        assert_eq!(app.windows.pending_exit(), None);
    }

    #[test]
    fn closing_the_main_window_over_an_unsaved_session_editor_asks_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        let main = app.windows.main_window();
        let window = open_loaded_new_session(&mut app);
        assert_eq!(app.active_session_count(), 0);

        app.session_editors.type_name(window, "draft");
        assert_eq!(app.unsaved_editor_count(), 1);
        close_main(&mut app);

        assert!(!main_closing(&app));
        assert_eq!(app.windows.pending_exit(), Some(pending(0, 1)));
        assert!(app.modal_open(), "the question blocks the window");
        drop(app.view(main));

        let _ = app.update(Message::Windows(window_modes::Message::CancelExit));
        app.session_editors.type_name(window, "");
        assert_eq!(app.unsaved_editor_count(), 0, "typed back to the start");
        close_main(&mut app);
        assert!(main_closing(&app), "the cause of the question is gone");
    }

    #[test]
    fn every_kind_of_unsaved_editor_window_is_counted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_editors(&dir);
        let first = open_loaded_new_session(&mut app);
        let second = open_loaded_new_session(&mut app);
        app.session_editors.type_name(first, "one");
        app.session_editors.type_name(second, "two");
        assert_eq!(app.unsaved_editor_count(), 2);

        let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
        assert_eq!(
            app.unsaved_editor_count(),
            2,
            "a fresh theme editor is clean"
        );
        let _ = app.update(theme_message(theme_editor::Edit::Name(
            "Changed".to_owned(),
        )));
        assert_eq!(app.unsaved_editor_count(), 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsaved_editors_and_active_sessions_are_asked_about_together() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        app.session_editors.set_data_dir(dir.path());
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        let window = open_loaded_new_session(&mut app);
        app.session_editors.type_name(window, "draft");

        close_main(&mut app);

        assert_eq!(app.windows.pending_exit(), Some(pending(1, 1)));
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmExit));
        assert!(main_closing(&app));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_the_main_window_with_an_active_session_asks_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let first = quick_telnet(&mut app, 23);
        let second = quick_telnet(&mut app, 24);
        connected(&mut app, first).await;
        connected(&mut app, second).await;
        assert_eq!(app.active_session_count(), 2);

        // The OS close button and the title bar's Close ask alike; Cancel keeps everything.
        close_main(&mut app);
        assert!(!main_closing(&app));
        assert_eq!(app.windows.pending_exit(), Some(pending(2, 0)));
        assert!(app.modal_open(), "the question blocks the window");
        drop(app.view(main));
        let _ = app.update(Message::Windows(window_modes::Message::CancelExit));
        assert_eq!(app.windows.pending_exit(), None);
        assert!(!app.modal_open());
        assert!(!main_closing(&app));

        app.sessions.disconnect(first);
        let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
            main,
            title_bar::Message::Close,
        )));
        assert!(!main_closing(&app), "one session is still active");
        assert_eq!(app.windows.pending_exit(), Some(pending(1, 0)));

        let _ = app.update(Message::Windows(window_modes::Message::ConfirmExit));
        assert!(main_closing(&app));
        assert_eq!(app.windows.pending_exit(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_disconnected_session_does_not_hold_the_app_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        app.sessions.disconnect(tab);
        assert_eq!(app.active_session_count(), 0);

        close_main(&mut app);

        assert!(main_closing(&app));
        assert_eq!(app.windows.pending_exit(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_main_window_closed_without_a_request_exits_without_asking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        let main = app.windows.main_window();

        // What the update flows end in: a plain window close, which no request precedes.
        let _ = app.update(Message::Windows(window_modes::Message::Window(
            windows::Message::Event(main, window::Event::Closed),
        )));

        assert_eq!(app.windows.pending_exit(), None);
        assert!(app.windows.is_shutting_down());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_menu_acts_on_its_own_tab_and_not_on_the_active_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let first = quick_telnet(&mut app, 23);
        let active = quick_telnet(&mut app, 24);
        connected(&mut app, first).await;
        connected(&mut app, active).await;
        let main = app.windows.main_window();
        assert_eq!(
            app.windows
                .workspace(main)
                .and_then(workspace::Workspace::active_tab)
                .map(workspace::Tab::id),
            Some(active)
        );

        // The item as the tab bar's menu publishes it, through the workspace and its events.
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            workspace::Message::TabAction(first, TabAction::Disconnect),
        )));

        assert!(!app.sessions.is_connected(first));
        assert!(app.sessions.is_connected(active), "the active tab stays");
        assert!(offers(&app, first)[1], "Reconnect is on once it ended");

        let stale = app.tab_action(active, TabAction::Reconnect);
        assert_eq!(stale.units(), 0, "a connected tab has nothing to reconnect");
        assert!(app.sessions.is_connected(active));

        let _ = app.tab_action(first, TabAction::Reconnect);
        connected(&mut app, first).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_menu_chords_act_on_the_active_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let first = quick_telnet(&mut app, 23);
        let active = quick_telnet(&mut app, 24);
        connected(&mut app, first).await;
        connected(&mut app, active).await;

        let _ = app.update(Message::Chrome(Some(main), Chord::Disconnect));

        assert!(!app.sessions.is_connected(active));
        assert!(app.sessions.is_connected(first));

        let _ = app.update(Message::Chrome(Some(main), Chord::Reconnect));
        connected(&mut app, active).await;
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_disconnected_session_tab_ends_its_terminal_cursor_and_a_reconnect_restores_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        let ended = |app: &App| {
            app.windows
                .workspace(main)
                .and_then(|workspace| workspace.tabs().find(|t| t.id() == tab))
                .and_then(|t| t.content().terminal())
                .map(crate::widgets::terminal::Terminal::is_session_ended)
        };
        assert_eq!(ended(&app), Some(false));

        let _ = app.update(Message::Chrome(Some(main), Chord::Disconnect));
        assert_eq!(ended(&app), Some(true));

        let _ = app.update(Message::Chrome(Some(main), Chord::Reconnect));
        connected(&mut app, tab).await;
        assert_eq!(ended(&app), Some(false));
    }

    /// Types Enter into the main window's view and hands the messages it publishes to the app.
    fn press_enter(app: &mut App) {
        let main = app.windows.main_window();
        let messages = crate::dialogs::keys::harness::Ui::new(app.view(main))
            .send(&[crate::workspace::test_support::enter()], None);
        for message in messages {
            let _ = app.update(message);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enter_in_an_ended_terminal_tab_reconnects_it_like_the_chord() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;

        press_enter(&mut app);
        assert!(
            app.sessions.is_connected(tab),
            "Enter on a live tab is typed"
        );

        app.sessions.disconnect(tab);
        app.refresh_tab_status();
        assert!(!app.sessions.is_connected(tab));

        press_enter(&mut app);
        connected(&mut app, tab).await;
    }

    /// Connects the saved Telnet session of `dir`, then saves it with host `host` and ends the
    /// tab, ready to be reconnected.
    async fn saved_tab_edited_to(app: &mut App, dir: &tempfile::TempDir, host: &str) -> TabId {
        use transitus_core::model::{ProtocolConfig, Session};

        let id = telnet_session(dir);
        let _ = app.session_tree_action(session_tree::Action::Connect(id));
        let tab = app.sessions.tabs().last().expect("the saved session's tab");
        connected(app, tab).await;
        let store =
            transitus_core::storage::TypedStore::<Session>::open(dir.path(), 5).expect("store");
        let mut session = store.load(id).expect("saved").into_value();
        if let ProtocolConfig::Telnet(telnet) = &mut session.protocol {
            telnet.host = host.into();
        }
        store.save(&session).expect("edit");
        app.sessions.disconnect(tab);
        app.refresh_tab_status();
        tab
    }

    fn connects_to(app: &App, tab: TabId) -> Option<&str> {
        app.sessions
            .spec(tab)
            .and_then(crate::session::spec::ConnectSpec::host_port)
            .map(|(host, _)| host)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enter_reconnects_a_saved_tab_with_the_session_as_it_is_now() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = saved_tab_edited_to(&mut app, &dir, "edited.lan").await;
        assert_eq!(connects_to(&app, tab), Some("switch.lan"));

        press_enter(&mut app);

        assert_eq!(connects_to(&app, tab), Some("edited.lan"));
        connected(&mut app, tab).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_reconnect_chord_reads_the_saved_session_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = saved_tab_edited_to(&mut app, &dir, "edited.lan").await;
        let main = app.windows.main_window();

        let _ = app.update(Message::Chrome(Some(main), Chord::Reconnect));

        assert_eq!(connects_to(&app, tab), Some("edited.lan"));
        connected(&mut app, tab).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reconnect_request_does_nothing_when_the_session_does_not_offer_reconnect() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let tab = quick_telnet(&mut app, 23);
        connected(&mut app, tab).await;
        let main = app.windows.main_window();
        // The tab claims to be down while its session is still connected.
        app.windows
            .workspace_mut(main)
            .expect("main")
            .set_tab_signals(|_| workspace::TabSignal {
                connection: workspace::ConnState::Down,
                prompting: false,
            });
        let tabs = app.sessions.tabs().count();

        press_enter(&mut app);

        assert!(app.sessions.is_connected(tab), "not reconnected or ended");
        assert_eq!(app.sessions.tabs().count(), tabs);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn properties_opens_the_window_of_a_saved_tab_and_close_ends_any_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let saved = telnet_session(&dir);
        let quick = quick_telnet(&mut app, 23);
        let _ = app.session_tree_action(session_tree::Action::Connect(saved));
        let linked = app.sessions.tabs().last().expect("the saved session's tab");
        connected(&mut app, linked).await;

        let _ = app.tab_action(quick, TabAction::Properties);
        assert!(properties_windows(&app).is_empty(), "a quick tab has none");

        let _ = app.tab_action(linked, TabAction::Properties);
        let opened = properties_windows(&app);
        assert_eq!(opened.len(), 1);
        assert_eq!(
            app.session_editors.window_for(saved),
            opened.first().copied()
        );
        let _ = app.tab_action(linked, TabAction::Properties);
        assert_eq!(properties_windows(&app), opened, "the open one is reused");

        for tab in [quick, linked] {
            let _ = app.tab_action(tab, TabAction::Close);
            assert!(app.find_tab(tab).is_none());
            assert!(app.sessions.state(tab).is_none(), "its session is gone");
        }
    }

    /// Opens the convert editor of `tab`, finished loading, and returns its window.
    fn convert_editor(app: &mut App, tab: TabId) -> window::Id {
        let _ = app.tab_action(tab, TabAction::ConvertToSaved);
        let window = *properties_windows(app).last().expect("an editor window");
        app.session_editors.finish_loading(window);
        window
    }

    fn saved_session_ids(dir: &tempfile::TempDir) -> Vec<SessionId> {
        let data = session_editor::EditorStore::open(dir.path())
            .expect("store")
            .load_data(None, None)
            .expect("data");
        data.context.sessions.iter().map(|saved| saved.id).collect()
    }

    fn convert_app(dir: &tempfile::TempDir) -> App {
        let mut app = app_with_links(dir);
        app.session_editors.set_data_dir(dir.path());
        app
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn converting_a_quick_tab_opens_the_editor_and_saving_it_rebinds_the_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = convert_app(&dir);
        let quick = quick_telnet(&mut app, 2323);
        connected(&mut app, quick).await;
        assert!(app.tab_menu_state(quick).enabled(TabAction::ConvertToSaved));
        assert!(!app.tab_menu_state(quick).enabled(TabAction::Properties));

        let window = convert_editor(&mut app, quick);
        assert_eq!(properties_windows(&app), [window]);
        assert!(
            app.sessions
                .spec(quick)
                .is_some_and(|spec| matches!(spec.key, SessionKey::Quick(_))),
            "still ad-hoc until the editor saves"
        );
        let _ = app.update(Message::SessionProperties(
            window,
            session_editor::Message::Save,
        ));

        let spec = app.sessions.spec(quick).expect("the tab's session");
        let SessionKey::Saved(id) = spec.key else {
            panic!("the tab did not take the saved key");
        };
        assert_eq!(
            app.find_tab(quick).and_then(workspace::Tab::session),
            Some(SessionKey::Saved(id).to_string().as_str())
        );
        assert!(app.sessions.is_connected(quick), "the connection stays");
        assert!(app.tab_menu_state(quick).enabled(TabAction::Properties));
        assert!(!app.tab_menu_state(quick).enabled(TabAction::ConvertToSaved));
        assert_eq!(saved_session_ids(&dir), [id]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_the_convert_editor_leaves_the_tab_ad_hoc() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = convert_app(&dir);
        let quick = quick_telnet(&mut app, 2323);
        connected(&mut app, quick).await;
        let window = convert_editor(&mut app, quick);

        let _ = app.update(Message::SessionProperties(
            window,
            session_editor::Message::Cancel,
        ));

        assert!(
            app.sessions
                .spec(quick)
                .is_some_and(|spec| matches!(spec.key, SessionKey::Quick(_)))
        );
        assert!(app.tab_menu_state(quick).enabled(TabAction::ConvertToSaved));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_the_tab_before_the_editor_saves_still_saves_the_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = convert_app(&dir);
        let quick = quick_telnet(&mut app, 2323);
        connected(&mut app, quick).await;
        let window = convert_editor(&mut app, quick);
        let _ = app.tab_action(quick, TabAction::Close);
        assert!(app.find_tab(quick).is_none());

        let _ = app.update(Message::SessionProperties(
            window,
            session_editor::Message::Save,
        ));

        assert!(app.find_tab(quick).is_none());
        assert_eq!(saved_session_ids(&dir).len(), 1);
    }

    // ---- Modal keyboard isolation ----

    fn main_terminal_focused(app: &App) -> bool {
        app.windows
            .main_workspace()
            .and_then(crate::workspace::Workspace::active_tab)
            .and_then(|tab| tab.content().terminal())
            .is_some_and(crate::widgets::terminal::Terminal::is_focused)
    }

    fn main_tabs(app: &App) -> usize {
        app.windows
            .main_workspace()
            .map_or(0, |workspace| workspace.tabs().count())
    }

    #[test]
    fn a_modal_silences_the_workspace_and_panel_shortcuts_until_it_closes() {
        use crate::workspace::test_support::{close_tab_chord, deliver, key_press};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());
        let main = app.windows.main_window();
        let f6 = key_press(
            iced::keyboard::Key::Named(iced::keyboard::key::Named::F6),
            iced::keyboard::Modifiers::empty(),
            None,
        );
        let heard = |app: &App| {
            let panels = deliver(app.panels_subscription(), main, std::slice::from_ref(&f6));
            let workspace = app.windows.main_workspace().expect("central");
            let shortcuts = deliver(workspace.subscription(), main, &[close_tab_chord()]);
            (panels.len(), shortcuts.len())
        };
        assert!(main_terminal_focused(&app));
        assert_eq!(heard(&app), (1, 1), "F6 and Ctrl+Shift+W are heard");

        open_modal(&mut app);
        assert!(!main_terminal_focused(&app));
        assert!(
            app.windows
                .workspaces()
                .all(|(_, workspace)| !workspace.has_keyboard_focus())
        );
        assert_eq!(heard(&app), (0, 0), "nothing acts behind the dialog");
        let tabs = main_tabs(&app);
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            crate::workspace::Message::Action(crate::workspace::Action::CloseTab),
        )));
        assert_eq!(main_tabs(&app), tabs, "a shortcut in flight is dropped");

        close_modal(&mut app);
        assert!(
            main_terminal_focused(&app),
            "closing hands the keyboard back without a click"
        );
        assert_eq!(heard(&app), (1, 1));
    }

    #[test]
    fn a_connection_prompt_takes_the_keyboard_like_the_editors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        assert!(!app.modal_open());

        // What a double click in the tree runs (`route_session_tree`); then any message, here
        // an unrelated one, re-derives the keyboard owner.
        let _ = app.session_tree_action(session_tree::Action::Connect(
            transitus_core::model::SessionId::random(),
        ));
        let _ = app.update(Message::SystemThemeMode(Mode::None));

        assert!(app.sessions.has_prompt(), "a prompt is up");
        assert!(!main_terminal_focused(&app));
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Modal);
    }

    // ---- Windows ----

    fn pick_mode(app: &mut App, mode: WindowMode) {
        let _ = app.update(Message::Settings(
            settings_screen::Message::WindowModeSelected(mode),
        ));
    }

    #[test]
    fn the_window_mode_switches_through_the_settings_route_with_confirmation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        assert_eq!(app.windows.mode(), WindowMode::Central);

        pick_mode(&mut app, WindowMode::SessionList);
        assert_eq!(app.windows.pending_switch(), Some(WindowMode::SessionList));
        assert!(app.modal_open(), "the question is a blocking popup");
        let _ = app.update(Message::OpenSettings);
        drop(app.view(app.windows.main_window()));

        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        assert!(!app.modal_open());
        assert_eq!(app.windows.mode(), WindowMode::SessionList);
        assert_eq!(
            app.settings.effective().window_mode,
            WindowMode::SessionList
        );
        for window in app.windows.registry().ids().collect::<Vec<_>>() {
            drop(app.view(window));
        }
        drop(app.subscription());

        pick_mode(&mut app, WindowMode::Central);
        assert_eq!(
            app.windows.mode(),
            WindowMode::Central,
            "nothing to confirm"
        );
        assert_eq!(
            app.windows.registry().len(),
            2,
            "the main window and the open settings window"
        );
    }

    #[test]
    fn a_locked_window_mode_cannot_be_switched_through_the_message_route() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(
            &dir,
            LockedFields {
                window_mode: true,
                ..LockedFields::default()
            },
        );

        pick_mode(&mut app, WindowMode::SessionList);

        assert_eq!(app.windows.pending_switch(), None);
        assert_eq!(app.windows.mode(), WindowMode::Central);
    }

    #[test]
    fn a_focused_panel_keeps_keys_from_the_terminal_until_the_workspace_is_clicked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let keyboard = |app: &App| {
            app.windows
                .main_workspace()
                .map(crate::workspace::Workspace::has_keyboard_focus)
        };
        assert_eq!(keyboard(&app), Some(true));

        let _ = app.update(Message::Panels(panels::Message::FocusNext));
        assert!(app.panels.dock().focus().is_some(), "F6 focused the tree");
        assert_eq!(keyboard(&app), Some(false));

        let pane = app
            .windows
            .main_workspace()
            .expect("central")
            .focused_pane();
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            crate::workspace::Message::Focus(pane),
        )));
        assert!(app.panels.dock().focus().is_none());
        assert_eq!(keyboard(&app), Some(true));
    }

    /// What the main terminal wrote to its session.
    #[derive(Clone, Default)]
    struct Written(Arc<Mutex<Vec<u8>>>);

    impl Written {
        fn bytes(&self) -> Vec<u8> {
            self.0.lock().expect("recorder").clone()
        }
    }

    impl crate::widgets::terminal::InputSink for Written {
        fn send(&mut self, bytes: &[u8]) {
            self.0.lock().expect("recorder").extend_from_slice(bytes);
        }
    }

    /// Finds the bounds of one focusable widget.
    struct FindField {
        id: iced::advanced::widget::Id,
        found: Option<iced::Rectangle>,
    }

    impl iced::advanced::widget::Operation for FindField {
        fn focusable(
            &mut self,
            id: Option<&iced::advanced::widget::Id>,
            bounds: iced::Rectangle,
            _: &mut dyn iced::advanced::widget::operation::focusable::Focusable,
        ) {
            if id == Some(&self.id) {
                self.found = Some(bounds);
            }
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    /// The main window of an app whose terminal records its output, driven through its real
    /// view: pointer and key events go in, what the view published goes back into the app.
    struct Typing {
        app: App,
        cache: iced_runtime::user_interface::Cache,
        written: Written,
        _dir: tempfile::TempDir,
    }

    impl Typing {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut app = app_in(&dir, LockedFields::default());
            let written = Written::default();
            let main = app.windows.main_window();
            let workspace = app.windows.workspace_mut(main).expect("main workspace");
            let tab = workspace.active_tab().map(workspace::Tab::id).expect("tab");
            workspace
                .terminal_mut(tab)
                .expect("terminal")
                .set_input_sink(Box::new(written.clone()));
            Self {
                app,
                cache: iced_runtime::user_interface::Cache::default(),
                written,
                _dir: dir,
            }
        }

        fn send(&mut self, events: &[iced::Event], at: iced::Point) -> Vec<String> {
            let main = self.app.windows.main_window();
            let cache = std::mem::take(&mut self.cache);
            let mut probe =
                crate::panels::focus_probe::Probe::with_cache(self.app.view(main), cache);
            let messages = probe.send_at(events, at);
            self.cache = probe.into_cache();
            let shown = messages.iter().map(|m| format!("{m:?}")).collect();
            for message in messages {
                let _ = self.app.update(message);
            }
            shown
        }

        /// The middle of the focusable widget `id` in the main window.
        fn centre_of(&self, id: &'static str) -> iced::Point {
            let main = self.app.windows.main_window();
            let mut find = FindField {
                id: iced::advanced::widget::Id::new(id),
                found: None,
            };
            crate::panels::focus_probe::Probe::new(self.app.view(main)).operate(&mut find);
            find.found.expect("the field is on screen").center()
        }

        fn click(&mut self, at: iced::Point) -> Vec<String> {
            let button = iced::mouse::Button::Left;
            self.send(
                &[
                    iced::Event::Mouse(iced::mouse::Event::CursorMoved { position: at }),
                    iced::Event::Mouse(iced::mouse::Event::ButtonPressed(button)),
                    iced::Event::Mouse(iced::mouse::Event::ButtonReleased(button)),
                ],
                at,
            )
        }

        fn type_a(&mut self, at: iced::Point) -> Vec<String> {
            let key = iced::keyboard::Key::Character("a".into());
            let typed = crate::workspace::test_support::key_press(
                key,
                iced::keyboard::Modifiers::empty(),
                Some("a"),
            );
            self.send(&[typed], at)
        }

        fn terminal_has_keys(&self) -> bool {
            self.app
                .windows
                .main_workspace()
                .is_some_and(crate::workspace::Workspace::has_keyboard_focus)
        }
    }

    #[test]
    fn typing_in_a_strip_field_or_the_drawer_editor_never_reaches_the_session() {
        use crate::automation::panel::ScriptsPanel;
        use crate::panels::command_panel::CommandPanel;

        let cases = [
            (
                CommandPanel::panel_id(),
                "command-panel-input",
                true,
                "Edit(",
            ),
            (
                CommandPanel::panel_id(),
                "command-panel-bar-input",
                false,
                "InputChanged",
            ),
            (
                ScriptsPanel::panel_id(),
                "scripts-bar-filter",
                false,
                "FilterChanged",
            ),
        ];
        for (panel, field, drawer, edit) in cases {
            let mut ui = Typing::new();
            if drawer {
                let _ = ui.app.panels.open_drawer(&panel);
            } else {
                let _ = ui.app.update(Message::Panels(panels::Message::TabActivated(
                    panel.clone(),
                )));
            }
            assert!(
                ui.terminal_has_keys(),
                "{field}: the terminal starts with the keys"
            );
            let field_at = ui.centre_of(field);

            ui.click(field_at);
            assert!(ui.app.panels.holds_keyboard(), "{field}");
            assert!(
                !ui.terminal_has_keys(),
                "{field}: clicking the field takes the keys"
            );
            assert_eq!(
                ui.app.panels.dock().drawer().is_some(),
                drawer,
                "{field}: clicking never opens or closes the drawer"
            );

            let published = ui.type_a(field_at);
            assert!(
                published.iter().any(|m| m.contains(edit)),
                "{field}: the field takes the key: {published:?}"
            );
            assert_eq!(
                ui.written.bytes(),
                b"",
                "{field}: nothing reached the session"
            );

            let terminal_at = iced::Point::new(450.0, 300.0);
            ui.click(terminal_at);
            assert!(
                !ui.app.panels.holds_keyboard(),
                "{field}: the terminal click wins"
            );
            assert!(ui.terminal_has_keys(), "{field}");
            let published = ui.type_a(terminal_at);
            assert_eq!(
                ui.written.bytes(),
                b"a",
                "{field}: the session has the keys back"
            );
            assert!(
                !published
                    .iter()
                    .any(|m| m.contains("Automation") || m.contains("CommandPanel")),
                "{field}: the field no longer takes keys: {published:?}"
            );
        }
    }

    // ---- Sessions ----

    #[test]
    fn a_quick_connect_opens_a_session_tab_that_closes_with_its_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let tabs_before = app.windows.main_workspace().map_or(0, |w| w.tabs().count());

        let _ = app.session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Telnet,
                username: None,
                host: "switch".into(),
                port: 23,
                port_typed: true,
            },
        ));

        let tab = app.sessions.tabs().next().expect("a session tab");
        assert_eq!(
            app.windows.main_workspace().map(|w| w.tabs().count()),
            Some(tabs_before + 1)
        );
        assert_eq!(app.windows.find_tab(tab), Some(main));
        // No connector outside `boot`: the tab says why instead of hanging in Connecting.
        assert!(
            app.sessions
                .state(tab)
                .is_some_and(session::connect::ConnectionState::is_disconnected)
        );
        drop(app.view(main));

        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            crate::workspace::Message::CloseTab(tab),
        )));

        assert_eq!(
            app.sessions.tabs().count(),
            0,
            "TabClosed tore the session down"
        );
    }

    // ---- Connect bar ----

    fn bar(app: &mut App, message: connect_bar::Message) {
        let _ = app.update(Message::ConnectBar(message));
    }

    #[test]
    fn resizing_the_toolbar_bar_saves_its_width_in_the_panel_layout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.panels.load_persisted(dir.path());
        let saved = || std::fs::read_to_string(dir.path().join("panel-layout.toml")).ok();
        assert_eq!(app.connect_bar.width(), app.panels.connect_width());

        bar(&mut app, connect_bar::Message::ResizeStarted);
        bar(&mut app, connect_bar::Message::ResizeMoved(500.0));
        bar(&mut app, connect_bar::Message::ResizeMoved(560.0));
        assert!(
            saved().is_none_or(|text| !text.contains("connect_width")),
            "nothing is written while the handle is held"
        );
        bar(&mut app, connect_bar::Message::ResizeEnded);

        let expected = 960.0;
        assert_eq!(app.connect_bar.width(), expected);
        assert_eq!(app.panels.connect_width(), expected);
        let text = saved().expect("the layout file");
        assert!(text.contains("connect_width = 960.0"), "{text}");
        drop(app.view(app.windows.main_window()));
    }

    #[test]
    fn resizing_the_profile_list_saves_its_share_in_the_panel_layout_and_the_next_open_uses_it() {
        use crate::dialogs::profile_editors::shell::ShellMessage;
        use crate::widgets::split::SplitChange;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.panels.load_persisted(dir.path());
        app.profile_editors.set_data_dir(dir.path());
        let saved = || std::fs::read_to_string(dir.path().join("panel-layout.toml")).ok();
        let resize = |app: &mut App, fraction, finished| {
            let change = SplitChange { fraction, finished };
            let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
                ShellMessage::ListSplit(change),
            )));
        };
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
            profile_editors::ProfileType::Color,
        )));

        resize(&mut app, 0.3, false);
        assert!(
            saved().is_none_or(|text| !text.contains("profile_list_split")),
            "nothing is written while the handle is held"
        );
        resize(&mut app, 0.3, true);
        assert_eq!(app.panels.profile_list_split(), 0.3);
        let text = saved().expect("the layout file");
        assert!(text.contains("profile_list_split = 0.3"), "{text}");

        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Switch(
            profile_editors::ProfileType::Highlight,
        )));
        let change = SplitChange {
            fraction: 0.4,
            finished: true,
        };
        let _ = app.update(Message::ProfileEditors(
            profile_editors::Message::Highlight(ShellMessage::ListSplit(change)),
        ));
        assert_eq!(app.panels.profile_list_split(), 0.4);
    }

    #[test]
    fn the_divider_chord_sizes_the_focused_connect_bar_and_otherwise_the_panels() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.panels.load_persisted(dir.path());
        let chord = |app: &mut App, heading| {
            let _ = app.update(Message::Panels(panels::Message::ResizeDivider(heading)));
        };
        let start = app.connect_bar.width();

        chord(&mut app, panels::Heading::Left);
        assert_eq!(
            app.connect_bar.width(),
            start,
            "the bar does not have focus"
        );

        let _ = app.connect_bar.focus::<Message>();
        chord(&mut app, panels::Heading::Left);
        assert_eq!(app.connect_bar.width(), start - panels::RESIZE_STEP);
        assert_eq!(app.panels.connect_width(), start - panels::RESIZE_STEP);
        chord(&mut app, panels::Heading::Right);
        chord(&mut app, panels::Heading::Right);
        assert_eq!(app.connect_bar.width(), start + panels::RESIZE_STEP);
        chord(&mut app, panels::Heading::Up);
        assert_eq!(
            app.connect_bar.width(),
            start + panels::RESIZE_STEP,
            "up and down are for the drawer"
        );
    }

    fn tile_prompt(app: &mut App, message: crate::workspace::Message) {
        let main = app.windows.main_window();
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main, message,
        )));
    }

    /// The session keys of the open terminal tabs.
    fn session_keys(app: &App) -> Vec<String> {
        app.sessions
            .tabs()
            .filter_map(|tab| Some(app.sessions.spec(tab)?.key.to_string()))
            .collect()
    }

    #[test]
    fn the_toolbar_bar_connects_a_typed_user_without_asking_for_a_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());

        bar(
            &mut app,
            connect_bar::Message::Input("alice@db.example:2222".into()),
        );
        bar(&mut app, connect_bar::Message::Submit);

        assert_eq!(session_keys(&app), ["quick:ssh:alice@db.example:2222"]);
        assert!(!app.sessions.has_prompt(), "no username prompt");
        assert_eq!(app.connect_bar.input(), "");
    }

    #[test]
    fn the_toolbar_bar_opens_a_local_shell_tab_for_bare_localhost() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());

        bar(&mut app, connect_bar::Message::Input("localhost".into()));
        bar(&mut app, connect_bar::Message::Submit);

        assert_eq!(session_keys(&app), ["quick:local:localhost"]);
        assert!(!app.sessions.has_prompt(), "no username prompt");
        assert_eq!(app.connect_bar.input(), "");
    }

    #[test]
    fn the_toolbar_bar_keeps_localhost_a_network_host_when_local_shells_are_off() {
        let dir = tempfile::tempdir().expect("tempdir");
        let locked = LockedFields {
            local_shell_sessions: true,
            ..LockedFields::default()
        };
        let mut app = app_in(&dir, locked);
        let mut effective = app.settings.effective().clone();
        effective.local_shells_allowed = false;
        app.settings =
            SettingsModel::from_resolved(dir.path().to_owned(), effective, locked, Vec::new());

        bar(&mut app, connect_bar::Message::Input("localhost".into()));
        bar(&mut app, connect_bar::Message::Submit);

        // The SSH meaning: the connect asks for a user name instead of starting a shell.
        assert!(app.sessions.has_prompt());
        assert!(
            session_keys(&app)
                .iter()
                .all(|key| key != "quick:local:localhost")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tile_prompt_opens_a_local_shell_for_bare_localhost() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let other = central_with_second_window(&mut app);

        answer_tile_prompt(
            &mut app,
            other,
            vec![
                connect_bar::Message::Protocol(session_tree::QuickProtocol::Rdp),
                connect_bar::Message::Input("localhost".into()),
                connect_bar::Message::Submit,
            ],
        );

        assert_eq!(session_keys(&app), ["quick:local:localhost"]);
        assert_eq!(tab_count(&app, other), 2, "the placeholder and the shell");
    }

    #[test]
    fn the_toolbar_bar_opens_a_picked_session_the_way_the_tree_does() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let gone = session_tree::ConnectMatch {
            id: transitus_core::model::SessionId::random(),
            name: "gone".into(),
            host: "h".into(),
            protocol: "SSH",
            parent: None,
        };

        bar(&mut app, connect_bar::Message::Input("gone".into()));
        app.connect_bar.set_matches(vec![gone]);
        bar(&mut app, connect_bar::Message::Submit);

        // The tree's connect of a session that is not in the store: its notice, no tab.
        assert!(app.sessions.has_prompt());
        assert_eq!(app.sessions.tabs().count(), 0);
    }

    #[test]
    fn the_chord_focuses_the_toolbar_bar_which_keeps_keys_from_the_terminal_until_escape() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        assert!(main_terminal_focused(&app));

        let focus = app.update(Message::Chrome(Some(main), Chord::ConnectBar));

        assert!(focus.units() >= 1, "the focus operation");
        assert!(app.connect_bar.is_focused());
        assert!(!main_terminal_focused(&app));
        assert_eq!(
            app.keyboard_owner(),
            KeyboardOwner::Panel,
            "Tab moves focus"
        );

        bar(&mut app, connect_bar::Message::Escape);
        assert!(main_terminal_focused(&app));
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    }

    #[test]
    fn a_tile_prompt_opens_the_new_tab_in_its_tile() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let pane = app
            .windows
            .main_workspace()
            .expect("central")
            .focused_pane();

        tile_prompt(&mut app, crate::workspace::Message::NewTab(pane));
        assert!(!main_terminal_focused(&app));
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);
        tile_prompt(
            &mut app,
            crate::workspace::Message::ConnectBar(connect_bar::Message::Input(
                "alice@db.example:2222".into(),
            )),
        );
        tile_prompt(
            &mut app,
            crate::workspace::Message::ConnectBar(connect_bar::Message::Submit),
        );

        assert_eq!(session_keys(&app), ["quick:ssh:alice@db.example:2222"]);
        let workspace = app.windows.main_workspace().expect("central");
        assert_eq!(workspace.prompt_pane(), None);
        assert_eq!(workspace.focused_pane(), pane);
        let tab = app.sessions.tabs().next().expect("the session tab");
        assert_eq!(
            workspace.active_tab().map(crate::workspace::Tab::id),
            Some(tab)
        );
    }

    #[test]
    fn the_bar_is_in_the_toolbar_in_both_window_modes_and_the_chord_opens_a_window_prompt() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let has_bar = |app: &App| {
            collect::<ControlName, Message>(app.view(main))
                .iter()
                .any(|name| name.name == strings::connect_bar_name())
        };
        assert!(has_bar(&app), "Central");

        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        assert_eq!(app.windows.mode(), WindowMode::SessionList);
        assert!(has_bar(&app), "Session list");

        let _ = app.session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Telnet,
                username: None,
                host: "switch".into(),
                port: 23,
                port_typed: true,
            },
        ));
        let tab = app.sessions.tabs().next().expect("a session tab");
        let window = app.windows.find_tab(tab).expect("its window");
        assert_ne!(window, main);

        let _ = app.update(Message::Chrome(Some(window), Chord::ConnectBar));

        assert!(!app.connect_bar.is_focused(), "not the main window's bar");
        assert!(
            app.windows
                .workspace(window)
                .and_then(crate::workspace::Workspace::prompt_pane)
                .is_some()
        );
    }

    #[test]
    fn a_saved_session_that_is_gone_shows_a_notice_instead_of_a_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());

        let _ = app.session_tree_action(session_tree::Action::Connect(
            transitus_core::model::SessionId::random(),
        ));

        assert_eq!(app.sessions.tabs().count(), 0);
        assert!(app.sessions.has_prompt());
        drop(app.view(app.windows.main_window()));
    }

    #[test]
    fn closing_the_main_window_shuts_the_app_down() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();

        let _ = app.update(Message::Windows(window_modes::Message::Window(
            windows::Message::Event(main, window::Event::Closed),
        )));

        assert!(app.windows.is_shutting_down());
        assert_eq!(app.windows.live_tracker().live(), 0);
        drop(app.view(main));
    }

    // ---- SFTP panel ----

    #[tokio::test]
    async fn a_connected_session_gets_an_sftp_panel_in_the_bottom_slot_until_it_closes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let key = sftp_panel::SftpKey::new("tab-1");
        let id = key.panel_id();
        let remote: std::sync::Arc<dyn transitus_ssh::sftp::RemoteFs> =
            std::sync::Arc::new(transitus_ssh::sftp::MemoryFs::new());
        let spec = sftp_panel::OpenSpec {
            key: key.clone(),
            tab: TabId::test(1),
            session_name: "prod".to_owned(),
            remote,
            queue: transitus_ssh::transfer::TransferQueue::current(),
            protocol: transitus_ssh::transfer::TransferProtocol::Sftp,
            local_start: Some(dir.path().to_owned()),
        };

        let _ = app.open_sftp_for_session(spec).expect("registers");

        assert_eq!(app.panels.dock().slot_of(&id), Some(Slot::Bottom));
        drop(app.view(main));
        drop(app.subscription());
        let typed = sftp_panel::Message::PathEdited(sftp_panel::Side::Local, "typed".to_owned());
        let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(id.clone(), typed)));
        let panel = app
            .panels
            .host::<sftp_panel::SftpPanel>(&id)
            .expect("the message went to the session's panel");
        assert_eq!(panel.pane(sftp_panel::Side::Local).input(), "typed");

        assert!(app.close_sftp_for_session(&key).is_some());
        assert!(app.panels.host::<sftp_panel::SftpPanel>(&id).is_none());
        assert_eq!(app.panels.dock().slot_of(&id), None);
        drop(app.view(main));
        assert!(app.close_sftp_for_session(&key).is_none());
    }

    #[tokio::test]
    async fn starting_a_name_edit_in_the_sftp_drawer_takes_the_keys_from_the_terminal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let key = sftp_panel::SftpKey::new("tab-1");
        let id = key.panel_id();
        let remote: std::sync::Arc<dyn transitus_ssh::sftp::RemoteFs> =
            std::sync::Arc::new(transitus_ssh::sftp::MemoryFs::new());
        let _ = app
            .open_sftp_for_session(sftp_panel::OpenSpec {
                key,
                tab: TabId::test(1),
                session_name: "prod".to_owned(),
                remote,
                queue: transitus_ssh::transfer::TransferQueue::current(),
                protocol: transitus_ssh::transfer::TransferProtocol::Sftp,
                local_start: Some(dir.path().to_owned()),
            })
            .expect("registers");
        let keyboard = |app: &App| {
            app.windows
                .main_workspace()
                .map(crate::workspace::Workspace::has_keyboard_focus)
        };
        assert_eq!(app.panels.dock().drawer(), Some(&id), "the drawer is open");
        assert_eq!(app.panels.dock().focus(), None, "opening it takes no focus");
        assert_eq!(keyboard(&app), Some(true));

        let click_workspace = |app: &mut App| {
            let main = app.windows.main_window();
            let pane = app
                .windows
                .main_workspace()
                .expect("central")
                .focused_pane();
            let _ = app.update(Message::Windows(window_modes::Message::Workspace(
                main,
                crate::workspace::Message::Focus(pane),
            )));
        };

        for start in [
            sftp_panel::Message::NewFolderStart(sftp_panel::Side::Remote),
            sftp_panel::Message::RenameStart(sftp_panel::Side::Remote),
            sftp_panel::Message::ChmodFocus,
        ] {
            click_workspace(&mut app);
            let _ = app.panels.open_drawer(&id);
            assert_eq!(keyboard(&app), Some(true), "keys are back before {start:?}");

            let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(id.clone(), start)));

            assert_eq!(app.panels.dock().focus(), Some(&id));
            assert_eq!(keyboard(&app), Some(false));
        }

        click_workspace(&mut app);
        assert_eq!(
            keyboard(&app),
            Some(true),
            "a click in the workspace returns the keys"
        );
    }

    #[tokio::test]
    async fn a_modal_dialog_loses_file_drops_and_ends_a_drag_in_flight() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());
        let key = sftp_panel::SftpKey::new("tab-1");
        let id = key.panel_id();
        let _ = app
            .sftp
            .open_typed_for_session(
                &mut app.panels,
                sftp_panel::TypedSpec {
                    key,
                    tab: TabId::test(1),
                    session_name: "router".to_owned(),
                    queue: transitus_ssh::transfer::TransferQueue::current(),
                    local_start: Some(dir.path().to_owned()),
                    probe: None,
                },
            )
            .expect("registers");
        let notice = |app: &App| {
            app.panels
                .host::<sftp_panel::SftpPanel>(&id)
                .and_then(|panel| panel.notice().map(ToOwned::to_owned))
        };
        let drop_file = |app: &mut App| {
            let _ = app.update(Message::Sftp(sftp_panel::Event::FileDropped(
                dir.path().join("a.txt"),
            )));
        };
        // No typed folder yet: a drop that reaches the panel says so in its notice.
        let before = notice(&app);
        drop_file(&mut app);
        assert_ne!(notice(&app), before, "a drop is acted on without a dialog");

        let pressed = sftp_panel::Message::Pressed(sftp_panel::Side::Local, "a.txt".to_owned());
        let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(id.clone(), pressed)));
        let dragging = |app: &App| {
            app.panels
                .host::<sftp_panel::SftpPanel>(&id)
                .is_some_and(sftp_panel::SftpPanel::drag_active)
        };
        assert!(dragging(&app));
        let _ = app.update(Message::SessionTree(session_tree::Message::NewSession));
        assert!(dragging(&app), "a properties window is no modal");
        open_modal(&mut app);
        assert!(!dragging(&app), "a drag started before the dialog ends");

        let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(
            id.clone(),
            sftp_panel::Message::DismissNotice,
        )));
        let quiet = notice(&app);
        drop_file(&mut app);
        assert_eq!(notice(&app), quiet, "a drop under the dialog is lost");

        close_modal(&mut app);
        drop_file(&mut app);
        assert_ne!(notice(&app), quiet, "closing the dialog restores drops");
    }

    #[tokio::test]
    async fn a_visible_scripts_panel_takes_the_file_drop_from_the_sftp_panel_and_a_dialog_ends_it()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.profile_editors.set_data_dir(dir.path());
        let key = sftp_panel::SftpKey::new("tab-1");
        let sftp_id = key.panel_id();
        let _ = app
            .sftp
            .open_typed_for_session(
                &mut app.panels,
                sftp_panel::TypedSpec {
                    key,
                    tab: TabId::test(1),
                    session_name: "router".to_owned(),
                    queue: transitus_ssh::transfer::TransferQueue::current(),
                    local_start: Some(dir.path().to_owned()),
                    probe: None,
                },
            )
            .expect("registers");
        let scripts = ScriptsPanel::panel_id();
        let notice = |app: &App| {
            app.panels
                .host::<sftp_panel::SftpPanel>(&sftp_id)
                .and_then(|panel| panel.notice().map(ToOwned::to_owned))
        };
        let drop_file = |app: &mut App| {
            let _ = app.update(Message::Sftp(sftp_panel::Event::FileDropped(
                dir.path().join("a.txt"),
            )));
        };
        assert!(!app.scripts_take_drop(), "the SFTP drawer is the one open");
        drop_file(&mut app);
        let acted = notice(&app);
        assert!(acted.is_some(), "the SFTP panel acts on a drop");

        let _ = app.update(Message::Panels(panels::Message::TabClicked(
            scripts.clone(),
        )));
        assert!(app.scripts_take_drop());
        let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(
            sftp_id.clone(),
            sftp_panel::Message::DismissNotice,
        )));
        drop_file(&mut app);
        assert_eq!(notice(&app), None, "the open Scripts drawer takes the drop");

        open_modal(&mut app);
        assert!(!app.scripts_take_drop(), "a dialog takes drops away");
        close_modal(&mut app);

        let _ = app.update(Message::Panels(panels::Message::CloseDrawer));
        assert!(!app.scripts_take_drop(), "a closed drawer takes none");
        let _ = app.update(Message::Panels(panels::Message::TabClicked(
            sftp_id.clone(),
        )));
        assert!(!app.scripts_take_drop(), "the SFTP drawer is open again");
        drop_file(&mut app);
        assert_eq!(notice(&app), acted, "the SFTP panel gets drops again");
    }

    #[tokio::test]
    async fn closing_a_session_tab_closes_its_sftp_panel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let _ = app.session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Telnet,
                username: None,
                host: "switch".into(),
                port: 23,
                port_typed: true,
            },
        ));
        let tab = app.sessions.tabs().next().expect("a session tab");
        let key = sftp_panel::SftpKey::new("tab-panel");
        let id = key.panel_id();
        let remote: std::sync::Arc<dyn transitus_ssh::sftp::RemoteFs> =
            std::sync::Arc::new(transitus_ssh::sftp::MemoryFs::new());
        let _ = app
            .open_sftp_for_session(sftp_panel::OpenSpec {
                key: key.clone(),
                tab: TabId::test(1),
                session_name: "switch".to_owned(),
                remote,
                queue: transitus_ssh::transfer::TransferQueue::current(),
                protocol: transitus_ssh::transfer::TransferProtocol::Sftp,
                local_start: Some(dir.path().to_owned()),
            })
            .expect("registers");
        app.session_sftp.adopt(tab, key, std::sync::Weak::new());
        assert!(app.session_sftp.is_open(tab));
        drop(app.view(main));

        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            crate::workspace::Message::CloseTab(tab),
        )));

        assert!(!app.session_sftp.is_open(tab));
        assert!(app.panels.host::<sftp_panel::SftpPanel>(&id).is_none());
        assert_eq!(app.panels.dock().slot_of(&id), None);
    }

    /// A quick SSH tab to `name`.
    fn quick_ssh(app: &mut App, name: &str) -> TabId {
        let before: Vec<_> = app.sessions.tabs().collect();
        let _ = app.session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Ssh,
                username: Some("alice".into()),
                host: name.into(),
                port: 22,
                port_typed: true,
            },
        ));
        app.sessions
            .tabs()
            .find(|tab| !before.contains(tab))
            .expect("a session tab opened")
    }

    /// Opens an SFTP panel for `tab` and records it as the tab's, as a finished open does.
    fn adopt_sftp_panel(app: &mut App, dir: &Path, tab: TabId, name: &str) -> sftp_panel::SftpKey {
        let key = sftp_panel::SftpKey::new(name);
        let remote: std::sync::Arc<dyn transitus_ssh::sftp::RemoteFs> =
            std::sync::Arc::new(transitus_ssh::sftp::MemoryFs::new());
        let _ = app
            .open_sftp_for_session(sftp_panel::OpenSpec {
                key: key.clone(),
                tab,
                session_name: name.to_owned(),
                remote,
                queue: transitus_ssh::transfer::TransferQueue::current(),
                protocol: transitus_ssh::transfer::TransferProtocol::Sftp,
                local_start: Some(dir.to_owned()),
            })
            .expect("registers");
        app.session_sftp
            .adopt(tab, key.clone(), std::sync::Weak::new());
        app.sync_sftp_launcher();
        key
    }

    fn launcher_target(app: &App) -> Option<sftp_launcher::Target> {
        app.panels
            .host::<SftpLauncher>(&SftpLauncher::panel_id())
            .expect("registered")
            .target()
            .cloned()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sftp_launcher_is_the_fourth_bottom_tab_and_sftp_panels_come_after_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let bottom = |app: &App| -> Vec<panels::PanelId> {
            app.panels
                .dock()
                .plan(Slot::Bottom)
                .tabs
                .into_iter()
                .map(|tab| tab.id)
                .collect()
        };
        let launcher = SftpLauncher::panel_id();
        assert_eq!(bottom(&app).iter().position(|id| *id == launcher), Some(3));

        let tab = quick_ssh(&mut app, "switch");
        let key = adopt_sftp_panel(&mut app, dir.path(), tab, "switch");

        let order = bottom(&app);
        assert_eq!(order.iter().position(|id| *id == launcher), Some(3));
        assert_eq!(order.last(), Some(&key.panel_id()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sftp_launcher_follows_the_active_tab_of_the_focused_window() {
        use crate::session::status_bar::SftpButton;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        assert_eq!(launcher_target(&app), None, "no tab, no target");

        let telnet = quick_telnet(&mut app, 23);
        let target = launcher_target(&app).expect("the active tab");
        assert_eq!((target.tab, target.button), (telnet, SftpButton::Hidden));

        let ssh = quick_ssh(&mut app, "switch");
        adopt_sftp_panel(&mut app, dir.path(), ssh, "switch");
        let target = launcher_target(&app).expect("the active tab");
        assert_eq!((target.tab, target.button), (ssh, SftpButton::Close));
        assert_eq!(target.panel.as_deref(), Some("SFTP - switch"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sftp_launcher_acts_on_the_focused_window_and_never_on_another_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let [(alpha, alpha_window), (bravo, bravo_window)] =
            session_windows(&mut app, ["alpha", "bravo"]);
        let acts_on = |app: &App| launcher_target(app).map(|target| target.tab);

        focus_window(&mut app, alpha_window);
        assert_eq!(acts_on(&app), Some(alpha));
        focus_window(&mut app, bravo_window);
        assert_eq!(acts_on(&app), Some(bravo));
        focus_window(&mut app, main);
        assert_eq!(
            acts_on(&app),
            None,
            "the main window has no tab: no fall-through"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_sftp_from_the_launcher_or_a_panel_header_unregisters_only_that_panel() {
        use crate::session::status_bar::SftpButton;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let first = quick_ssh(&mut app, "alpha");
        let second = quick_ssh(&mut app, "bravo");
        let first_key = adopt_sftp_panel(&mut app, dir.path(), first, "alpha");
        let second_key = adopt_sftp_panel(&mut app, dir.path(), second, "bravo");

        // The header Close SFTP of the panel of `first` while `second` is the active tab.
        let pressed = {
            let header = app
                .panels
                .host::<SftpPanel>(&first_key.panel_id())
                .expect("panel")
                .header_actions()
                .expect("a header control");
            crate::panels::focus_probe::Probe::new(header)
                .activate_each(iced::keyboard::key::Named::Enter)
        };
        let [messages] = &pressed[..] else {
            panic!("one control: {pressed:?}");
        };
        for message in messages.clone() {
            let _ = app.update(message);
        }

        assert!(!app.session_sftp.is_open(first));
        assert!(
            app.panels
                .host::<SftpPanel>(&first_key.panel_id())
                .is_none()
        );
        assert!(app.session_sftp.is_open(second), "the other panel stays");
        assert!(
            app.panels
                .host::<SftpPanel>(&second_key.panel_id())
                .is_some()
        );
        assert!(
            app.panels
                .host::<SftpLauncher>(&SftpLauncher::panel_id())
                .is_some(),
            "the launcher stays"
        );

        // The launcher's own Close SFTP closes the panel of the tab it names.
        let target = launcher_target(&app).expect("the active tab");
        assert_eq!(target.tab, second);
        assert_eq!(target.button, SftpButton::Close);
        let _ = app.update(Message::Session(session::Message::Bar(
            second,
            BarAction::Sftp,
        )));
        assert!(!app.session_sftp.is_open(second));
        assert_eq!(
            launcher_target(&app).map(|target| target.button),
            Some(SftpButton::Hidden)
        );
        assert!(
            app.panels
                .host::<SftpLauncher>(&SftpLauncher::panel_id())
                .is_some()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sftp_chord_opens_nothing_while_the_drawer_is_hidden_but_still_closes_a_panel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let tab = quick_ssh(&mut app, "switch");
        connected(&mut app, tab).await;
        let sftp = |app: &App| app.status_bar_message(tab, BarAction::Sftp);
        let toggle_drawer = |app: &mut App| {
            let _ = app.update(Message::Panels(panels::Message::ToggleView(
                ViewItem::Drawer,
            )));
        };
        assert!(sftp(&app).is_some(), "the drawer is shown: the chord opens");

        toggle_drawer(&mut app);
        assert!(sftp(&app).is_none(), "hidden: nothing to open");
        assert_eq!(
            app.update(Message::Chrome(Some(main), Chord::Sftp)).units(),
            0
        );
        assert!(!app.session_sftp.is_open(tab));
        assert!(!app.sessions.has_prompt(), "it does not even try");

        let key = adopt_sftp_panel(&mut app, dir.path(), tab, "switch");
        assert!(
            sftp(&app).is_some(),
            "an open panel can be closed with the drawer hidden"
        );
        let _ = app.update(Message::Chrome(Some(main), Chord::Sftp));
        assert!(!app.session_sftp.is_open(tab));
        assert!(app.panels.host::<SftpPanel>(&key.panel_id()).is_none());

        toggle_drawer(&mut app);
        assert!(sftp(&app).is_some(), "shown again: the chord opens");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_sftp_panel_opened_while_the_drawer_is_shown_is_listed_again_after_hiding_and_showing()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let tab = quick_ssh(&mut app, "switch");
        let key = adopt_sftp_panel(&mut app, dir.path(), tab, "switch");
        let id = key.panel_id();
        assert!(app.panels.host::<SftpPanel>(&id).is_some(), "registered");
        // The panel layer alone: the app would also drop a panel whose connection is a stand-in.
        let toggle_drawer = |app: &mut App| {
            let _ = app
                .panels
                .update(panels::Message::ToggleView(ViewItem::Drawer));
        };

        toggle_drawer(&mut app);
        toggle_drawer(&mut app);

        assert!(app.panels.host::<SftpPanel>(&id).is_some());
        assert_eq!(app.panels.dock().slot_of(&id), Some(Slot::Bottom));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_the_ssh_tab_takes_the_launcher_off_it() {
        use crate::session::status_bar::SftpButton;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let tab = quick_ssh(&mut app, "switch");
        adopt_sftp_panel(&mut app, dir.path(), tab, "switch");
        assert_eq!(
            launcher_target(&app).map(|target| target.button),
            Some(SftpButton::Close)
        );

        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            crate::workspace::Message::CloseTab(tab),
        )));

        let target = launcher_target(&app);
        assert!(target.is_none_or(|target| target.tab != tab));
    }

    // ---- Multi-session send ----

    #[test]
    fn the_send_panel_is_docked_at_the_bottom_and_its_sends_reach_the_session_registry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let id = CommandPanel::panel_id();
        assert_eq!(app.panels.dock().slot_of(&id), Some(Slot::Bottom));
        let _ = app.session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Telnet,
                username: None,
                host: "switch".into(),
                port: 23,
                port_typed: true,
            },
        ));
        let tab = app.sessions.tabs().next().expect("a session tab");

        let route = |app: &mut App, message| {
            let _ = app.update(Message::CommandPanel(message));
        };
        route(
            &mut app,
            command_panel::Message::TargetChosen(command_panel::TargetChoice::Window),
        );
        route(
            &mut app,
            command_panel::Message::InputChanged(command_panel::Typed("show".to_owned())),
        );
        route(&mut app, command_panel::Message::Send);

        // Without a connector the tab is disconnected, so the registry refused the write.
        assert!(!app.sessions.is_connected(tab));
        let panel = app.panels.host::<CommandPanel>(&id).expect("registered");
        assert_eq!(panel.notice(), Some(strings::command_sent(0, 1).as_str()));
        drop(app.view(app.windows.main_window()));
    }

    #[test]
    fn a_send_that_needs_confirming_opens_a_popup_and_focuses_its_cancel_button() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let id = CommandPanel::panel_id();
        app.panels
            .host_mut::<CommandPanel>(&id)
            .expect("registered")
            .open(dir.path(), &dir.path().join("data"));
        // A question is only drawn for a panel that is on screen.
        let _ = app.panels.open_drawer(&id);
        for host in ["one", "two"] {
            let _ = app.session_tree_action(session_tree::Action::QuickConnect(
                session_tree::QuickConnect {
                    protocol: session_tree::QuickProtocol::Telnet,
                    username: None,
                    host: host.into(),
                    port: 23,
                    port_typed: true,
                },
            ));
        }
        let _ = app.update(Message::Settings(
            settings_screen::Message::SendThresholdEdited("1".to_owned()),
        ));
        let _ = app.update(Message::Settings(
            settings_screen::Message::SendThresholdSubmitted,
        ));
        let mut route = |message| app.update(Message::CommandPanel(message));
        let _ = route(command_panel::Message::TargetChosen(
            command_panel::TargetChoice::Window,
        ));
        let _ = route(command_panel::Message::InputChanged(command_panel::Typed(
            "show".to_owned(),
        )));
        assert!(!app.panels.has_popup());

        let task = app.update(Message::CommandPanel(command_panel::Message::Send));

        assert!(app.panels.has_popup(), "the question is a popup");
        assert_eq!(task.units(), 1, "its safe button takes focus");
        let task = app.update(Message::CommandPanel(command_panel::Message::Cancel));
        assert!(!app.panels.has_popup());
        assert_eq!(task.units(), 0);
    }

    #[test]
    fn a_key_chip_press_hands_focus_back_to_the_send_text_box() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(Message::CommandPanel(command_panel::Message::RawToggled(
            true,
        )));

        let chip = app.update(Message::CommandPanel(command_panel::Message::InsertKey(
            transitus_core::button_bar::KeyToken::Tab,
        )));
        let typing = app.update(Message::CommandPanel(command_panel::Message::InputChanged(
            command_panel::Typed("x".to_owned()),
        )));

        assert_eq!(chip.units(), 1, "the text box takes focus back");
        assert_eq!(typing.units(), 0, "typing leaves focus alone");
    }

    /// Switches Close on action of the send drawer on, opens the drawer and types `show`.
    fn arm_the_send_drawer(app: &mut App, close_on_action: bool) {
        let id = CommandPanel::panel_id();
        if app.panels.dock().close_on_action(&id) != close_on_action {
            let _ = app.update(Message::Panels(panels::Message::ToggleCloseOnAction(
                id.clone(),
            )));
        }
        let _ = app.panels.open_drawer(&id);
        for message in [
            command_panel::Message::TargetChosen(command_panel::TargetChoice::Window),
            command_panel::Message::InputChanged(command_panel::Typed("show".to_owned())),
        ] {
            let _ = app.update(Message::CommandPanel(message));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_send_closes_the_send_drawer_only_with_close_on_action_and_even_when_it_failed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let id = CommandPanel::panel_id();
        let tab = quick_telnet(&mut app, 23);
        assert!(!app.sessions.is_connected(tab), "the write will fail");

        arm_the_send_drawer(&mut app, false);
        let _ = app.update(Message::CommandPanel(command_panel::Message::Send));
        assert_eq!(app.panels.dock().drawer(), Some(&id), "off: stays open");

        arm_the_send_drawer(&mut app, true);
        let _ = app.update(Message::CommandPanel(command_panel::Message::Send));
        assert_eq!(
            app.panels.dock().drawer(),
            None,
            "on: an attempted send closes it"
        );
        let panel = app.panels.host::<CommandPanel>(&id).expect("registered");
        assert_eq!(
            panel.notice(),
            Some(strings::command_sent(0, 1).as_str()),
            "the failure stays readable after the drawer closed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_send_that_needs_confirming_closes_the_drawer_only_after_the_confirm() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let id = CommandPanel::panel_id();
        app.panels
            .host_mut::<CommandPanel>(&id)
            .expect("registered")
            .open(dir.path(), &dir.path().join("data"));
        for port in [23, 24] {
            let _ = quick_telnet(&mut app, port);
        }
        for message in [
            settings_screen::Message::SendThresholdEdited("1".to_owned()),
            settings_screen::Message::SendThresholdSubmitted,
        ] {
            let _ = app.update(Message::Settings(message));
        }
        arm_the_send_drawer(&mut app, true);

        let _ = app.update(Message::CommandPanel(command_panel::Message::Send));
        assert!(app.panels.has_popup(), "the question is up");
        assert_eq!(app.panels.dock().drawer(), Some(&id), "nothing sent yet");

        let _ = app.update(Message::CommandPanel(command_panel::Message::Cancel));
        assert_eq!(app.panels.dock().drawer(), Some(&id), "a declined confirm");

        let _ = app.update(Message::CommandPanel(command_panel::Message::Send));
        let _ = app.update(Message::CommandPanel(command_panel::Message::Confirm));
        assert_eq!(
            app.panels.dock().drawer(),
            None,
            "the confirmed send closes it"
        );
    }

    // ---- Settings rows owned by the panels ----

    #[test]
    fn the_panel_opening_rows_set_the_triggers_and_folder_memory_and_save_the_layout() {
        use crate::panels::state::{FolderMode, OpenOn};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.panels.load_persisted(dir.path());
        let saved = || std::fs::read_to_string(dir.path().join("panel-layout.toml")).unwrap();
        assert_eq!(app.panels.open_on(Slot::Left), OpenOn::Hover);
        assert_eq!(app.panels.open_on(Slot::Bottom), OpenOn::Click);
        assert_eq!(app.panels.folder_mode(), FolderMode::Remember);

        for message in [
            settings_screen::Message::SessionListOpenOnSelected(OpenOn::Click),
            settings_screen::Message::DrawerOpenOnSelected(OpenOn::Hover),
            settings_screen::Message::FolderModeSelected(FolderMode::Expanded),
        ] {
            let _ = app.update(Message::Settings(message));
        }

        assert_eq!(app.panels.open_on(Slot::Left), OpenOn::Click);
        assert_eq!(app.panels.open_on(Slot::Bottom), OpenOn::Hover);
        assert_eq!(app.panels.folder_mode(), FolderMode::Expanded);
        let text = saved();
        assert!(text.contains("left_open_on = \"click\""), "{text}");
        assert!(text.contains("bottom_open_on = \"hover\""), "{text}");
        assert!(text.contains("folder_mode = \"expanded\""), "{text}");
        assert!(!text.contains("remember_folders"), "{text}");
    }

    #[test]
    fn the_send_defaults_rows_reach_the_send_panel_and_its_file() {
        use transitus_core::broadcast::LineEnding;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let id = CommandPanel::panel_id();
        app.panels
            .host_mut::<CommandPanel>(&id)
            .expect("registered")
            .open(dir.path(), &dir.path().join("data"));

        let mut settings = |message| {
            let _ = app.update(Message::Settings(message));
        };
        settings(settings_screen::Message::SendLineEndingSelected(
            LineEnding::CrLf,
        ));
        settings(settings_screen::Message::SendThresholdEdited(
            "25".to_owned(),
        ));
        settings(settings_screen::Message::SendThresholdSubmitted);

        let panel = app.panels.host::<CommandPanel>(&id).expect("registered");
        assert_eq!(
            panel.defaults(),
            command_panel::SendDefaults {
                ending: LineEnding::CrLf,
                threshold: 25
            }
        );
        let saved = std::fs::read_to_string(dir.path().join(command_panel::PREFS_FILE)).unwrap();
        assert!(
            saved.contains("CrLf") && saved.contains("confirm_threshold = 25"),
            "{saved}"
        );
    }

    // ---- Local automation API ----

    use crate::automation::local_api::LocalApi;
    use crate::automation::local_api::test_support::{TestEndpoint, client_token, runtime};

    /// An app whose automation API is open and whose local API server listens at `local_api`'s
    /// endpoint, started the way `boot` starts it.
    fn app_serving(
        dir: &tempfile::TempDir,
        enabled: bool,
        locked: bool,
        local_api: LocalApi,
    ) -> App {
        let mut effective = SettingsModel::load(dir.path()).effective().clone();
        effective.local_api_enabled = enabled;
        let locked = LockedFields {
            local_api_enabled: locked,
            ..LockedFields::default()
        };
        let settings =
            SettingsModel::from_resolved(dir.path().to_owned(), effective, locked, Vec::new());
        let mut app = App::with_parts(
            settings,
            ThemeCatalog::builtin(),
            None,
            ChildWindows::default(),
        )
        .0;
        let _ = app.automation.open(
            dir.path(),
            dir.path(),
            &dir.path().join("scripts"),
            locked,
            PolicyBaseline::default(),
            VaultSlot::default(),
            &mut app.panels,
        );
        app.automation.set_local_api(local_api);
        app.sync_local_api();
        app
    }

    fn toggle_local_api(app: &mut App, enabled: bool) {
        let _ = app.update(Message::Settings(
            settings_screen::Message::LocalApiToggled(enabled),
        ));
    }

    fn serves(rt: &tokio::runtime::Runtime, fixture: &TestEndpoint) -> bool {
        rt.block_on(transitus_script::rpc::RpcClient::open(&fixture.endpoint))
            .is_ok()
    }

    #[test]
    fn the_local_api_starts_with_the_app_when_enabled() {
        let (rt, dir, fixture) = (
            runtime(),
            tempfile::tempdir().expect("tempdir"),
            TestEndpoint::new(),
        );
        let _guard = rt.enter();

        let app = app_serving(&dir, true, false, fixture.local_api());

        assert!(app.automation.local_api_running());
        assert!(serves(&rt, &fixture));
        assert!(app.automation.authenticator().is_some());
        let token = client_token(&app.automation.authenticator().expect("authenticator"));
        let listed = rt.block_on(async {
            let mut client =
                transitus_script::rpc::RpcClient::connect(&fixture.endpoint, &token).await?;
            client.call("sessions.list", serde_json::json!({})).await
        });
        assert_eq!(listed.expect("sessions"), serde_json::json!([]));
    }

    #[test]
    fn a_policy_that_turns_the_local_api_off_keeps_it_down() {
        let (rt, dir, fixture) = (
            runtime(),
            tempfile::tempdir().expect("tempdir"),
            TestEndpoint::new(),
        );
        let _guard = rt.enter();

        let mut app = app_serving(&dir, false, true, fixture.local_api());
        toggle_local_api(&mut app, true);

        assert!(!app.automation.local_api_running());
        assert!(!serves(&rt, &fixture));
        assert!(!app.settings.effective().local_api_enabled);
    }

    #[test]
    fn the_settings_toggle_stops_and_starts_the_server_live() {
        let (rt, dir, fixture) = (
            runtime(),
            tempfile::tempdir().expect("tempdir"),
            TestEndpoint::new(),
        );
        let _guard = rt.enter();
        let mut app = app_serving(&dir, true, false, fixture.local_api());

        toggle_local_api(&mut app, false);

        assert!(!app.settings.effective().local_api_enabled);
        assert!(!app.automation.local_api_running());
        assert!(!serves(&rt, &fixture), "the endpoint is released");

        toggle_local_api(&mut app, true);

        assert!(app.automation.local_api_running());
        assert!(serves(&rt, &fixture));
    }

    #[test]
    fn a_locked_local_api_toggle_cannot_stop_the_server() {
        let (rt, dir, fixture) = (
            runtime(),
            tempfile::tempdir().expect("tempdir"),
            TestEndpoint::new(),
        );
        let _guard = rt.enter();
        let mut app = app_serving(&dir, true, true, fixture.local_api());

        toggle_local_api(&mut app, false);

        assert!(app.settings.effective().local_api_enabled);
        assert!(app.automation.local_api_running());
        assert!(serves(&rt, &fixture));
    }

    #[test]
    fn closing_the_main_window_stops_the_local_api_and_frees_its_endpoint() {
        let (rt, dir, fixture) = (
            runtime(),
            tempfile::tempdir().expect("tempdir"),
            TestEndpoint::new(),
        );
        let _guard = rt.enter();
        let mut app = app_serving(&dir, true, false, fixture.local_api());
        let main = app.windows.main_window();

        let _ = app.update(Message::Windows(window_modes::Message::Window(
            windows::Message::Event(main, window::Event::Closed),
        )));

        assert!(app.windows.is_shutting_down());
        assert!(!app.automation.local_api_running());
        assert!(!serves(&rt, &fixture));
    }

    #[test]
    fn a_local_api_that_cannot_start_shows_a_notice_and_the_app_carries_on() {
        let (rt, dir) = (runtime(), tempfile::tempdir().expect("tempdir"));
        let _guard = rt.enter();
        let no_keyring = LocalApi::new(
            Box::new(|| {
                Err(transitus_script::rpc::AuthError::Keyring(
                    "unavailable".into(),
                ))
            }),
            Box::new(|| Err(transitus_script::rpc::RpcError::NoRuntimeDir)),
        );

        let app = app_serving(&dir, true, false, no_keyring);

        assert!(!app.automation.local_api_running());
        assert!(app.sessions.has_prompt());
        drop(app.view(app.windows.main_window()));
    }

    // ---- View menu ----

    /// The items of the View menu as its view reports them: label and box state.
    fn view_menu_items(app: &App) -> Vec<(String, Option<bool>)> {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::context_menu::MenuNode;

        collect::<MenuNode, Message>(app.view_button())
            .into_iter()
            .filter_map(|node| match node {
                MenuNode::Item { label, checked, .. } => Some((label, checked)),
                MenuNode::Menu { .. } => None,
            })
            .collect()
    }

    /// Picks item `index` of the open View menu with the keyboard and gives the app what the
    /// menu published.
    fn pick_view_item(app: &mut App, index: usize) {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        let sent = {
            let mut probe = Probe::new(app.view_button());
            for _ in 0..index {
                assert!(probe.tap(Named::ArrowDown).is_empty());
            }
            probe.tap(Named::Enter)
        };
        for message in sent {
            let _ = app.update(message);
        }
    }

    fn saved_layout(dir: &tempfile::TempDir) -> String {
        std::fs::read_to_string(dir.path().join("panel-layout.toml")).expect("the layout file")
    }

    fn view_item_row(label: &str, shown: bool) -> (String, Option<bool>) {
        (label.to_owned(), Some(shown))
    }

    #[test]
    fn the_view_menu_toggles_each_part_and_saves_the_choice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.panels.load_persisted(dir.path());
        let labels = [
            strings::VIEW_MENU_SESSION_LIST,
            strings::VIEW_MENU_DRAWER,
            strings::VIEW_MENU_STATUS_BAR,
            strings::VIEW_MENU_SESSION_HISTORY,
        ];
        let _ = app.update(Message::OpenViewMenu);
        assert!(app.view_menu.is_open());
        assert_eq!(
            view_menu_items(&app),
            labels
                .map(|label| view_item_row(label, true))
                .into_iter()
                .chain([view_item_row(strings::VIEW_MENU_KEYMAPS, false)])
                .collect::<Vec<_>>()
        );

        let parts = [
            (ViewItem::SessionList, "session_list = false"),
            (ViewItem::Drawer, "drawer = false"),
            (ViewItem::StatusBar, "status_bar = false"),
            (ViewItem::SessionHistory, "session_history = false"),
        ];
        for (index, (item, saved)) in parts.into_iter().enumerate() {
            let _ = app.update(Message::OpenViewMenu);
            pick_view_item(&mut app, index);

            assert!(!app.panels.view_prefs().shows(item), "{item:?}");
            assert!(!app.view_menu.is_open(), "{item:?}: the pick closes it");
            let text = saved_layout(&dir);
            assert!(text.contains(saved), "{item:?}: {text}");
        }

        let _ = app.update(Message::OpenViewMenu);
        assert_eq!(
            view_menu_items(&app),
            labels
                .map(|label| view_item_row(label, false))
                .into_iter()
                .chain([view_item_row(strings::VIEW_MENU_KEYMAPS, false)])
                .collect::<Vec<_>>()
        );
        pick_view_item(&mut app, 1);
        assert!(app.panels.view_prefs().shows(ViewItem::Drawer));
        assert!(saved_layout(&dir).contains("drawer = true"));
    }

    #[test]
    fn closing_the_view_menu_gives_focus_back_to_the_view_button() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let _ = app.update(Message::OpenViewMenu);

        let closed = app.update(Message::CloseViewMenu);

        assert!(!app.view_menu.is_open());
        assert_eq!(closed.units(), 1, "only the focus request");
    }

    #[test]
    fn in_session_list_mode_the_view_menu_offers_only_the_status_bar_and_the_history() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.panels.load_persisted(dir.path());
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        assert_eq!(app.windows.mode(), WindowMode::SessionList);

        let _ = app.update(Message::OpenViewMenu);

        assert_eq!(
            view_menu_items(&app),
            [
                view_item_row(strings::VIEW_MENU_STATUS_BAR, true),
                view_item_row(strings::VIEW_MENU_SESSION_HISTORY, true),
                view_item_row(strings::VIEW_MENU_KEYMAPS, false),
            ],
            "the session list and the drawer are absent, not disabled"
        );
        pick_view_item(&mut app, 0);
        assert!(!app.panels.view_prefs().shows(ViewItem::StatusBar));
        assert!(saved_layout(&dir).contains("status_bar = false"));
    }

    #[test]
    fn the_session_history_and_its_divider_show_in_both_modes_until_the_view_menu_hides_them() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.panels.load_persisted(dir.path());
        app.restore_tree_history(dir.path());
        let has_divider = |app: &App| {
            collect::<ControlName, Message>(app.main_view(app.active_theme().terminal_theme()))
                .iter()
                .any(|control| control.name == strings::SESSION_HISTORY_SPLIT_NAME)
        };
        assert!(has_divider(&app));

        let _ = app.update(Message::Panels(panels::Message::ToggleView(
            ViewItem::SessionHistory,
        )));
        assert!(!has_divider(&app), "the tree takes the whole list");
        assert!(saved_layout(&dir).contains("session_history = false"));

        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        assert!(!has_divider(&app));
        let _ = app.update(Message::Panels(panels::Message::ToggleView(
            ViewItem::SessionHistory,
        )));
        assert!(has_divider(&app), "shown in the session list mode too");
    }

    #[test]
    fn a_finished_divider_move_saves_the_history_share_and_the_next_start_uses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        app.panels.load_persisted(dir.path());
        let moved = |fraction, finished| {
            Message::SessionTree(session_tree::Message::HistoryResized(
                crate::widgets::split::SplitChange { fraction, finished },
            ))
        };

        let _ = app.update(moved(0.5, false));
        assert_eq!(app.panels.history_split(), 0.25, "not while dragging");
        let _ = app.update(moved(0.6, true));
        assert!((app.panels.history_split() - 0.4).abs() < 1e-6);
        assert!(saved_layout(&dir).contains("history_split = "));

        let mut next = app_in(&dir, LockedFields::default());
        next.panels.load_persisted(dir.path());
        next.restore_tree_history(dir.path());
        let tree = next
            .panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .expect("the tree");
        assert!((tree.history_split() - 0.4).abs() < 1e-6);
    }

    #[test]
    fn hiding_a_part_removes_it_from_the_main_window() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let tabs = |app: &App| -> Vec<String> {
            collect::<ControlName, Message>(app.main_view(app.active_theme().terminal_theme()))
                .into_iter()
                .map(|control| control.name)
                .collect()
        };
        let shows_status = |app: &App| status_strips(app, main) > 0;
        let toggle = |app: &mut App, item| {
            let _ = app.update(Message::Panels(panels::Message::ToggleView(item)));
        };
        let sessions = strings::SESSION_HEADER_UNPIN.to_owned();
        let drawer = strings::COMMAND_PANEL_TITLE.to_owned();
        assert!(
            tabs(&app).contains(&sessions) && tabs(&app).contains(&drawer),
            "{:?}",
            tabs(&app)
        );
        assert!(shows_status(&app));

        toggle(&mut app, ViewItem::SessionList);
        assert!(!tabs(&app).contains(&sessions), "no session list");
        assert!(tabs(&app).contains(&drawer));

        toggle(&mut app, ViewItem::Drawer);
        assert!(!tabs(&app).contains(&drawer), "no bottom strip");
        assert!(shows_status(&app));

        toggle(&mut app, ViewItem::StatusBar);
        assert!(!shows_status(&app));
        toggle(&mut app, ViewItem::SessionList);
        assert!(tabs(&app).contains(&sessions), "shown again");
    }

    /// How far the window frame's border keeps its content from the window edge.
    const WINDOW_BORDER: f32 = 2.0;

    /// Counts the containers of the status bar's height at the bottom edge of a window of `size`.
    struct StatusStrips {
        size: iced::Size,
        found: usize,
    }

    impl iced::advanced::widget::Operation for StatusStrips {
        fn container(&mut self, _: Option<&iced::advanced::widget::Id>, bounds: iced::Rectangle) {
            if bounds.height == layout::STATUS_BAR_HEIGHT
                && bounds.y + bounds.height >= self.size.height - WINDOW_BORDER
            {
                self.found += 1;
            }
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    /// How many status bar strips `window` draws at its bottom edge.
    fn status_strips(app: &App, window: window::Id) -> usize {
        use crate::panels::focus_probe::Probe;

        let mut strips = StatusStrips {
            size: iced::Size::new(900.0, 700.0),
            found: 0,
        };
        Probe::new(app.view(window)).operate(&mut strips);
        strips.found
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_detached_window_follows_the_status_bar_choice_and_has_no_view_button() {
        use crate::credential_origin::probe::texts;
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let has_view_button = |app: &App, window| {
            collect::<ControlName, Message>(app.view(window))
                .iter()
                .any(|control| control.name == strings::NAV_VIEW)
        };
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let tab = quick_telnet(&mut app, 23);
        let window = app.windows.find_tab(tab).expect("the tab's window");
        assert_ne!(window, main);
        let strips = |app: &App| status_strips(app, window);
        assert!(strips(&app) > 0, "the status bar of the window");
        assert!(!has_view_button(&app, window));
        assert!(has_view_button(&app, main));

        let _ = app.update(Message::Panels(panels::Message::ToggleView(
            ViewItem::StatusBar,
        )));

        assert!(
            !texts(app.view(window))
                .iter()
                .any(|text| text.contains("Telnet")),
            "the status bar is gone; only the warnings pill strip is left"
        );
    }

    /// The focusable controls of `window` in tab order with their bounds.
    #[derive(Default)]
    struct FocusOrder(Vec<(Option<iced::advanced::widget::Id>, iced::Rectangle)>);

    impl iced::advanced::widget::Operation for FocusOrder {
        fn focusable(
            &mut self,
            id: Option<&iced::advanced::widget::Id>,
            bounds: iced::Rectangle,
            _: &mut dyn iced::advanced::widget::operation::focusable::Focusable,
        ) {
            self.0.push((id.cloned(), bounds));
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    fn focus_order(app: &App, window: window::Id) -> FocusOrder {
        let mut order = FocusOrder::default();
        crate::panels::focus_probe::Probe::new(app.view(window)).operate(&mut order);
        order
    }

    impl FocusOrder {
        fn position(&self, id: &'static str) -> Option<usize> {
            let id = iced::advanced::widget::Id::new(id);
            self.0
                .iter()
                .position(|(found, _)| found.as_ref() == Some(&id))
        }

        fn bounds(&self, id: &'static str) -> Option<iced::Rectangle> {
            self.position(id).map(|at| self.0[at].1)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hidden_status_bar_moves_the_pill_to_the_toolbar_before_the_view_button() {
        use crate::credential_origin::probe::texts;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let pill = strings::session_warnings_pill(1);
        let count = |app: &App| {
            texts(app.view(main))
                .iter()
                .filter(|text| **text == pill)
                .count()
        };
        let focus = |app: &App| focus_order(app, main);
        assert_eq!(count(&app), 0, "no session tab, no pill");

        let tab = quick_telnet(&mut app, 23);
        assert_eq!(count(&app), 1);
        assert!(status_strips(&app, main) > 0);
        let shown = focus(&app);
        let at = shown.bounds(status_bar::WARNINGS_PILL).expect("the pill");
        assert!(at.y > 400.0, "the pill is in the status bar: {at:?}");

        let _ = app.update(Message::Panels(panels::Message::ToggleView(
            ViewItem::StatusBar,
        )));

        assert_eq!(status_strips(&app, main), 0, "the status strip is gone");
        assert_eq!(count(&app), 1, "never both");
        let hidden = focus(&app);
        let at = hidden.bounds(status_bar::WARNINGS_PILL).expect("the pill");
        assert!(
            at.y < layout::TOOLBAR_HEIGHT + 2.0,
            "the toolbar holds it: {at:?}"
        );
        assert!(
            hidden.position(status_bar::WARNINGS_PILL) < hidden.position(layout::VIEW_BUTTON),
            "before the View button in the tab order"
        );
        assert!(hidden.position(layout::VIEW_BUTTON).is_some());

        let mut narrow = FocusOrder::default();
        crate::panels::focus_probe::Probe::sized(app.view(main), iced::Size::new(700.0, 500.0))
            .operate(&mut narrow);
        for id in [status_bar::WARNINGS_PILL, layout::VIEW_BUTTON] {
            let at = narrow.bounds(id).expect(id);
            assert!(
                at.x >= 0.0 && at.x + at.width <= 700.0,
                "{id} stays inside at 700: {at:?}"
            );
        }

        let _ = app.update(Message::OpenSessionWarnings(tab));
        assert_eq!(
            warnings_windows(&app).len(),
            1,
            "the toolbar pill opens the window"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hidden_status_bar_without_warnings_shows_no_pill_in_the_toolbar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let (_plain, _received) = main_terminal(&mut app);
        let _ = app.update(Message::Panels(panels::Message::ToggleView(
            ViewItem::StatusBar,
        )));

        assert!(
            focus_order(&app, main)
                .position(status_bar::WARNINGS_PILL)
                .is_none()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_detached_window_without_its_status_bar_keeps_a_pill_strip_while_its_tab_has_warnings()
     {
        use crate::credential_origin::probe::texts;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        pick_mode(&mut app, WindowMode::SessionList);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let tab = quick_telnet(&mut app, 23);
        let window = app.windows.find_tab(tab).expect("the tab's window");
        assert_ne!(window, main);
        let pill = strings::session_warnings_pill(1);

        let _ = app.update(Message::Panels(panels::Message::ToggleView(
            ViewItem::StatusBar,
        )));

        assert!(status_strips(&app, window) > 0, "the pill strip");
        let shown = texts(app.view(window));
        assert!(shown.contains(&pill), "{shown:?}");
        assert!(
            !shown.iter().any(|text| text.contains("Telnet")),
            "no status bar content, only the pill: {shown:?}"
        );
        let order = focus_order(&app, window);
        let at = order.bounds(status_bar::WARNINGS_PILL).expect("the pill");
        assert!(
            at.x + at.width > 800.0,
            "at the right edge of the strip: {at:?}"
        );
        let _ = app.update(Message::OpenSessionWarnings(tab));
        assert_eq!(
            warnings_windows(&app).len(),
            1,
            "the strip pill opens the window"
        );

        let plain = {
            let files = crate::workspace::Content::Files(Box::new(crate::files::FilesTab::new(
                "alice@files:22",
                "SFTP",
                std::sync::Arc::new(crate::file_browser::OsFs),
                None,
            )));
            app.windows.open_session("files", None, files).0
        };
        assert_eq!(
            status_strips(&app, plain.window),
            0,
            "no warnings, no strip: the tabs have the full height"
        );

        let _ = app.update(Message::Panels(panels::Message::ToggleView(
            ViewItem::StatusBar,
        )));
        assert!(
            texts(app.view(window)).contains(&pill),
            "with the status bar shown the pill is in it"
        );
    }

    #[test]
    fn the_view_chord_opens_the_menu_from_the_main_window_only_and_not_over_a_modal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();

        let _ = app.update(Message::Chrome(Some(window::Id::unique()), Chord::View));
        assert!(!app.view_menu.is_open(), "another window has no toolbar");

        open_modal(&mut app);
        let _ = app.update(Message::Chrome(Some(main), Chord::View));
        assert!(!app.view_menu.is_open(), "a dialog covers the chord");
        close_modal(&mut app);

        let _ = app.update(Message::Chrome(Some(main), Chord::View));
        assert!(app.view_menu.is_open());
    }

    #[test]
    fn a_menu_opened_by_the_chord_hands_the_keyboard_to_the_workspace_when_it_closes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let _ = app.update(Message::Panels(panels::Message::FocusNext));
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);

        let _ = app.update(Message::Chrome(Some(main), Chord::View));
        let _ = app.update(Message::CloseViewMenu);

        assert!(!app.view_menu.is_open());
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
        assert!(main_terminal_focused(&app));
    }

    #[test]
    fn a_menu_opened_by_the_button_leaves_the_keyboard_with_the_panel_when_it_closes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let main = app.windows.main_window();
        let _ = app.update(Message::Chrome(Some(main), Chord::View));
        let _ = app.update(Message::CloseViewMenu);
        let _ = app.update(Message::Panels(panels::Message::FocusNext));
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);

        let _ = app.update(Message::OpenViewMenu);
        let closed = app.update(Message::CloseViewMenu);

        assert_eq!(closed.units(), 1, "only the focus request for the button");
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);
    }

    #[test]
    fn the_connect_confirmation_setting_reaches_the_session_tree_at_start_and_on_a_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = |above: u32| {
            transitus_core::settings::open_store(dir.path())
                .expect("open store")
                .update::<(), transitus_core::settings::SettingsError, _>(|current| {
                    let mut user = current
                        .map(transitus_core::storage::Loaded::into_value)
                        .unwrap_or_default();
                    user.connect_confirm_above = above;
                    Ok((user, ()))
                })
                .expect("save the setting");
        };
        let limit = |app: &App| {
            app.panels
                .host::<SessionTree>(&SessionTree::panel_id())
                .expect("the session tree")
                .confirm_connect_above()
        };
        store(9);
        let mut app = app_in(&dir, LockedFields::default());
        assert_eq!(limit(&app), 9, "the stored value at start");

        // Any settings message reads the resolved settings again, a policy value included.
        store(2);
        let _ = app.update(Message::Settings(
            settings_screen::Message::TooltipDelaySubmitted,
        ));

        assert_eq!(limit(&app), 2);
    }

    // ---- Resizable file browser ----

    /// An app whose drawers and file tabs share the sizes saved in `dir`, as after boot.
    fn app_sharing_file_splits(dir: &tempfile::TempDir) -> (App, crate::file_browser::FileSplits) {
        let mut app = app_in(dir, LockedFields::default());
        app.panels.load_persisted(dir.path());
        let splits = crate::file_browser::FileSplits::new(app.panels.files_split());
        app.files.use_splits(splits.clone());
        app.sftp.use_splits(splits.clone());
        (app, splits)
    }

    /// A connected file tab on an in-memory server, drawn with `splits`.
    fn open_connected_file_tab(
        app: &mut App,
        splits: &crate::file_browser::FileSplits,
        local: &std::path::Path,
    ) -> (workspace::TabId, u64) {
        use transitus_ssh::sftp::{MemoryFs, RemoteFs};
        use transitus_ssh::transfer::TransferProtocol;

        let fs = MemoryFs::new();
        let queue = crate::file_browser::tests::sftp_queue(&fs);
        let mut files = crate::files::FilesTab::new(
            "alice@files:22",
            "SFTP",
            std::sync::Arc::new(crate::file_browser::OsFs),
            Some(local.to_owned()),
        )
        .with_splits(splits.clone());
        let remote: std::sync::Arc<dyn RemoteFs> = std::sync::Arc::new(fs);
        drop(files.connected(crate::files::Link {
            queue,
            remote: crate::file_browser::RemoteSide::Browse {
                fs: remote,
                protocol: TransferProtocol::Sftp,
            },
            warnings: Vec::new(),
            identity: None,
            ended: Box::pin(std::future::pending()),
            connection: Box::new(()),
        }));
        let id = files.id();
        let (placement, _) = app.windows.open_session(
            "files",
            None,
            crate::workspace::Content::Files(Box::new(files)),
        );
        (placement.tab, id)
    }

    fn resize_file_tab(
        app: &mut App,
        tab: workspace::TabId,
        id: u64,
        handle: crate::file_browser::SplitHandle,
        fraction: f32,
        finished: bool,
    ) {
        let window = app.windows.find_tab(tab).expect("the tab's window");
        let change = crate::widgets::split::SplitChange { fraction, finished };
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            window,
            workspace::Message::Files(crate::files::TabMessage::browser(
                id,
                crate::file_browser::Message::Resized(handle, change),
            )),
        )));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_file_tab_has_session_details() {
        let dir = tempfile::tempdir().expect("tempdir");
        let local = tempfile::tempdir().expect("local folder");
        let (mut app, splits) = app_sharing_file_splits(&dir);
        let (tab, _) = open_connected_file_tab(&mut app, &splits, local.path());

        let details = app.session_details_of(tab).expect("details of a file tab");

        assert!(
            details
                .lines_of(strings::SESSION_DETAILS_CONNECTION)
                .expect("connection rows")
                .contains(&strings::session_detail_row(
                    strings::SESSION_DETAIL_PROTOCOL,
                    "SFTP"
                ))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_finished_file_tab_resize_is_saved_shared_and_kept_apart_from_the_drawer() {
        use crate::file_browser::{Arrangement, SplitHandle};
        use crate::panels::state::FileSplitPrefs;

        let dir = tempfile::tempdir().expect("tempdir");
        let local = tempfile::tempdir().expect("local folder");
        let (mut app, splits) = app_sharing_file_splits(&dir);
        let (first, first_id) = open_connected_file_tab(&mut app, &splits, local.path());
        let (second, _) = open_connected_file_tab(&mut app, &splits, local.path());
        let tab_sizes = |app: &App, tab| app.windows.files_tab(tab).expect("tab").splits().get();

        let tabs =
            Arrangement::Stacked.resized(FileSplitPrefs::default(), SplitHandle::Transfers, 0.6);
        resize_file_tab(
            &mut app,
            first,
            first_id,
            SplitHandle::Transfers,
            0.6,
            false,
        );
        assert_eq!(
            tab_sizes(&app, second),
            tabs,
            "the other tab follows at once"
        );
        assert_eq!(
            app.panels.files_split(),
            FileSplitPrefs::default(),
            "nothing is saved mid-drag"
        );

        resize_file_tab(&mut app, first, first_id, SplitHandle::Transfers, 0.6, true);
        assert_eq!(app.panels.files_split(), tabs, "the saved layout keeps it");
        let mut restarted = Panels::<Message>::default();
        restarted.load_persisted(dir.path());
        assert_eq!(restarted.files_split(), tabs, "the next run starts there");

        let fs = transitus_ssh::sftp::MemoryFs::new();
        let queue = crate::file_browser::tests::sftp_queue(&fs);
        let remote: std::sync::Arc<dyn transitus_ssh::sftp::RemoteFs> = std::sync::Arc::new(fs);
        let key = crate::panels::sftp_panel::SftpKey::new("drawer");
        let _ = app
            .sftp
            .open_for_session(
                &mut app.panels,
                crate::panels::sftp_panel::OpenSpec {
                    key: key.clone(),
                    tab: workspace::TabId::test(1),
                    session_name: "test server".to_owned(),
                    remote,
                    queue,
                    protocol: transitus_ssh::transfer::TransferProtocol::Sftp,
                    local_start: Some(local.path().to_owned()),
                },
            )
            .expect("the drawer opens");
        let finished = crate::widgets::split::SplitChange {
            fraction: 0.25,
            finished: true,
        };
        let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(
            key.panel_id(),
            crate::file_browser::Message::Resized(SplitHandle::Panes, finished),
        )));

        let both = Arrangement::Columns.resized(tabs, SplitHandle::Panes, 0.25);
        assert_eq!(app.panels.files_split(), both);
        assert_eq!(both.tab, tabs.tab, "the drawer leaves the tabs' sizes");
        assert_ne!(both.drawer, tabs.drawer);
        assert_eq!(
            tab_sizes(&app, first),
            both,
            "a tab draws the drawer's new sizes too"
        );
    }
}
