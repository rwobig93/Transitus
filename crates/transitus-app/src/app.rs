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
mod tests;
