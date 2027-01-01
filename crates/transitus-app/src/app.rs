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
//! 4. Add one arm to the `match` in [`App::route`] (`app/route.rs`, called by [`App::update`]) that
//!    hands the message to your module and maps the returned `Task` back, for example
//!    `Message::Panels(m) => self.panels.update(m).map(Message::Panels)`.
//! 5. Render it by setting the region you own in [`App::view`]'s [`layout::Slots`], for example
//!    `left: Some(self.panels.view().map(Message::Panels))`; a region left unset shows a
//!    placeholder.
//! 6. Put every user-facing string in `strings/`, never inline.
//!
//! Do not restructure existing arms, and keep logic in your module: `app.rs` and `app/` only route.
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
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use iced::theme::Mode;
use iced::widget::{mouse_area, row, space, stack};
use iced::{Element, Length, Subscription, Task, system, window};
use transitus_core::logging::{GraphicsSignals, LogHandle};
use transitus_core::model::{CredentialRef, ProfileProtocol, Session, SessionId};
use transitus_core::paths::AppPaths;
use transitus_core::profiles::PolicyBaseline;
use transitus_core::seed::ExampleSeed;
use transitus_core::settings::{TypographySettings, WindowMode};
use transitus_core::sync::MutexExt;
use transitus_script::api::Event as StoreEvent;
use transitus_ssh::jump::ChainConnector;
use transitus_term::security_gate::SharedEscapePolicy;
use transitus_term::session_log::SessionLogPolicy;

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
use crate::dialogs::close_confirm::{self, PendingClose};
use crate::dialogs::folder_picker::{self, FolderPicker};
use crate::dialogs::home::DialogOwner;
use crate::dialogs::keymaps::{self, KeymapsWindow};
use crate::dialogs::live_forwards::{self, LiveForwardWindows};
use crate::dialogs::log_format_help::{self, LogFormatHelp};
use crate::dialogs::one_time_connect::{self, OneTimeConnectDialog};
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
use crate::session::prompt::{KeyFileHistory, SavedCredentials};
use crate::session::sftp::SessionSftp;
use crate::session::spec::{
    ConnectOverride, OneTimeConnect, OneTimeLogin, OneTimeOrigin, OneTimePlan, OneTimeQueue,
    SessionKey, saved_session_id,
};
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
use crate::widgets::named_button::TipDelay;
use crate::widgets::terminal::{Fonts, InputConfig, TerminalTheme};
use crate::widgets::ui::{Pill, PillKind};
use crate::window_modes::{self, ModeDecision, MoveTarget, WindowModes};
use crate::windows::{self, WindowRole};
use crate::workspace::{self, TabAction, TabId, TabMenuState};

mod auto_close;
mod boot;
#[cfg(feature = "screenshots")]
mod dev_screenshots;
mod remote_display_demo;
mod route;
mod tab_status;
mod trigger_failures;
mod view;
mod windows_open;

pub use self::boot::run;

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
    /// The one-time connect dialog opened from a session or a session tab menu.
    OneTimeDialog(one_time_connect::Message),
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
    /// A right click on the failed runs pill: counts the failures as seen without opening them.
    DismissFailuresPill,
    /// A right click on the warnings pill of a tab: hides it until the tab's warnings change.
    DismissWarningsPill(TabId),
    /// A right click on the no graphics device pill: hides it until the render health changes.
    DismissGraphicsPill,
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
    /// The wait after a click on the title bar's app name is over: it counts if no double click
    /// followed.
    NameClickDue,
    /// Once per second while the Settings update row shows the check cooldown: refreshes the row
    /// so the note goes when the cooldown ends.
    CooldownTick,
    /// The allowed scripts the consent file holds, read off the UI thread for the Settings list.
    AllowedScriptsRead(Result<Vec<automation::allowed_scripts::AllowedScript>, String>),
    /// The answer to a revoke of an allowed script from the Settings list.
    AllowedScriptRevoked(Result<(), String>),
    /// The scheduled triggers the settings file holds, read off the UI thread for the Settings
    /// list.
    ScheduledTriggersRead(Result<Vec<automation::scheduled::ScheduledTrigger>, String>),
    /// The answer to a switch or removal of a scheduled trigger from the Settings list.
    ScheduledTriggerChanged(Result<(), String>),
    /// Opens the details window of a tab, or brings the open one forward.
    OpenSessionDetails(TabId),
    /// The content of a session details window.
    SessionDetails(window::Id, session_details_window::Message),
    /// The review popup of a multi-line paste: its editor, checkbox and answer.
    PasteReview(paste_review::Message),
    /// The answer to the question before tabs a script run holds are closed.
    CloseConfirm(close_confirm::Answer),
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

impl Message {
    /// The tab whose terminal output or remote display frame this message is about. Such
    /// messages come at a high rate.
    fn traffic_tab(&self) -> Option<TabId> {
        match self {
            Self::Session(message) => message.traffic_tab(),
            Self::Rdp(message) => message.traffic_tab(),
            Self::Vnc(message) => message.traffic_tab(),
            _ => None,
        }
    }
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
    /// A script, a trigger or the local API: never opens the vault unlock dialog, and is refused
    /// a session whose tag credential is not known without it.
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

/// The one-time connect dialog, the session it connects and the window that draws it.
struct OneTimeDialog {
    dialog: OneTimeConnectDialog,
    session: SessionId,
    owner: DialogOwner,
}

/// The application state.
pub struct App {
    settings: SettingsModel,
    /// The search of the keyboard shortcuts window; reset whenever the window opens.
    keymaps_filter: crate::widgets::field_filter::FieldFilter,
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
    /// The one-time connect dialog, a modal over the window of the tab or the session list that
    /// asked.
    one_time_dialog: Option<OneTimeDialog>,
    /// One-time connects waiting for an unlock dialog.
    one_time: OneTimeQueue,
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
    /// When the consent file is looked at for the Settings list, and what was read last.
    allowed_scripts_watch: automation::allowed_scripts::ConsentWatch,
    scheduled_watch: automation::allowed_scripts::FileWatch<transitus_core::model::SettingsStamp>,
    /// Whether the Settings list of scheduled triggers must be read again: set while the window
    /// is closed and whenever the saved triggers changed.
    scheduled_stale: bool,
    /// Whether a timer is already out that polls a pending title bar name click again.
    name_click_timer: bool,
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
    /// The warnings each tab had when the user dismissed its pill; the pill returns when they change.
    dismissed_warnings: HashMap<TabId, Vec<String>>,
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
    /// Routes `message` ([`App::route`]), then re-derives who owns the keyboard: any message
    /// may open or close a modal dialog (see the module docs).
    pub fn update(&mut self, message: Message) -> Task<Message> {
        crate::watchdog::Heartbeat::process().beat();
        #[cfg(feature = "gpu-fault-injection")]
        crate::widgets::gpu_probe::FaultInjection::on_update();
        let pointer_move = matches!(&message, Message::Windows(inner) if inner.is_pointer_move());
        let mut pass = self.update_timing.begin(&message, pointer_move);
        let vault = self.session_lock.state();
        let profiles_focused = self.is_profiles_focus(&message);
        let ticked = matches!(message, Message::SessionLock(session_lock::Message::Tick));
        let traffic = message
            .traffic_tab()
            .map(|tab| (tab, self.link_of(tab), self.modal_open()));
        let task = self.route(message);
        pass.routed();
        // A pointer move over a display only goes to its session, which routing did. Terminal
        // output and display frames only change what is drawn, unless the tab's connection, the
        // vault or an open dialog changed with them (a frame closes questions that were
        // withdrawn). The next other message, at the latest the render health tick once a second,
        // runs the passes below.
        let only_drawn = traffic.is_some_and(|(tab, link, modal)| {
            self.link_of(tab) == link
                && self.modal_open() == modal
                && self.session_lock.state() == vault
        });
        if pointer_move || only_drawn {
            self.update_timing.end(pass);
            return task;
        }
        #[cfg(test)]
        {
            self.update_timing.catch_ups += 1;
        }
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
        if self.session_lock.take_unlisted() {
            self.refresh_editor_credentials();
            self.refresh_saved_credentials();
        }
        if self.session_lock.state() != vault {
            self.refresh_editor_credentials();
            self.refresh_saved_credentials();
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
        if self.settings_window().is_some() {
            self.settings.sync_updates(&self.updates);
            self.settings.set_graphics_in_use(self.graphics_in_use());
            self.sync_settings_panels();
        }
        let allowed_scripts = self.refresh_allowed_scripts();
        let scheduled = self.refresh_scheduled_triggers();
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
            allowed_scripts,
            scheduled,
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
        self.update_timing.end(pass);
        batch
    }

    /// The connection state of `tab` as its owner has it now. A terminal or RDP tab's mark is
    /// only as new as the last catch-up, so their sessions are asked too; a VNC tab keeps its
    /// own mark.
    fn link_of(&self, tab: TabId) -> (Option<ConnectionState>, Option<workspace::ConnState>) {
        let session = self.sessions.state(tab).or_else(|| self.rdp.state(tab));
        let mark = self.find_tab(tab).map(workspace::Tab::connection);
        (session.cloned(), mark)
    }

    /// Reads the consent file again, off the UI thread, when the Settings window is open and the
    /// file changed since the list was read: an allow, a revoke in a Properties window or the
    /// CLI all end here. The file is
    /// looked at once per second at most, however many messages arrive.
    fn refresh_allowed_scripts(&mut self) -> Task<Message> {
        if self.settings_window().is_none() {
            return Task::none();
        }
        let Some(allowed) = self.automation.allowed_scripts() else {
            return Task::none();
        };
        if !self
            .allowed_scripts_watch
            .stale(std::time::Instant::now(), || allowed.stamp())
        {
            return Task::none();
        }
        Task::perform(allowed.read_off_thread(), Message::AllowedScriptsRead)
    }

    /// Reads the scheduled triggers again, off the UI thread, when the Settings window is open
    /// and the saved triggers changed since the list was read (a Properties or bulk window saved,
    /// or the list's own switch or removal). While the window is closed the list only goes
    /// stale, so opening it reads at once.
    fn refresh_scheduled_triggers(&mut self) -> Task<Message> {
        if self.settings_window().is_none() {
            self.scheduled_stale = true;
            return Task::none();
        }
        let Some(scheduled) = self.automation.scheduled_triggers() else {
            return Task::none();
        };
        if !self.scheduled_stale
            && self
                .scheduled_watch
                .stale(std::time::Instant::now(), || scheduled.stamp())
        {
            self.scheduled_stale = true;
        }
        if !self.scheduled_stale {
            return Task::none();
        }
        self.scheduled_stale = false;
        Task::perform(scheduled.read_off_thread(), Message::ScheduledTriggersRead)
    }

    /// Shows the open run windows the latest state of their runs.
    fn sync_script_runs(&mut self) {
        if let Some(panel) = self.panels.host::<ScriptsPanel>(&ScriptsPanel::panel_id()) {
            self.script_windows.sync_runs(panel);
        }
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
    fn answer_close_confirm(&mut self, answer: close_confirm::Answer) -> Task<Message> {
        let Some(pending) = self.pending_close.take() else {
            return Task::none();
        };
        let window = pending.window();
        if answer == close_confirm::Answer::Confirmed
            && let Some(workspace) = self.windows.workspace_mut(window)
        {
            workspace.perform_close(pending.into_request());
            return self.windows.close_if_emptied(window).map(Message::Windows);
        }
        Task::none()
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

    /// How many open properties windows (session, bulk, profile, theme, credential manager, the
    /// settings of one or several scripts) hold changes that are not saved.
    fn unsaved_editor_count(&self) -> usize {
        self.session_editors.dirty_count()
            + self.bulk_editors.dirty_count()
            + self.profile_editors.dirty_count()
            + self.theme_editors.dirty_count()
            + self.session_lock.manager_dirty_count()
            + self.script_windows.dirty_count()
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
        self.focus(main).chain(window_modes::focus_exit_question())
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

    /// Brings the main window forward and gives the keyboard back to the workspace's terminal, as
    /// when it is clicked.
    fn focus_main_workspace(&mut self) -> Task<Message> {
        let main = self.windows.main_window();
        let shown = self.focus(main).chain(self.panels.focus_workspace());
        let sessions = self.after_windows_changed();
        Task::batch([shown, sessions])
    }

    /// Tells the toolbar's connect bar and every window's prompt whether bare `localhost` opens
    /// a local shell, which is while the administrator allows local shells; and every window
    /// whether closing several live sessions asks first.
    fn sync_local_shells(&mut self) {
        let allowed = self.settings.effective().local_shells_allowed;
        let confirm = self.settings.effective().confirm_close_live_sessions;
        self.connect_bar.set_local_shells(allowed);
        let windows: Vec<_> = self.windows.workspaces().map(|(id, _)| id).collect();
        for id in windows {
            if let Some(workspace) = self.windows.workspace_mut(id) {
                workspace.set_local_shells(allowed);
                workspace.set_confirm_live_close(confirm);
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

    /// Gives every open tab of a saved session the color and tooltip text the session has now,
    /// so editing the session shows on open tabs without a reconnect. Waits for the tree to
    /// have loaded: until then no session is known.
    fn refresh_tab_session_marks(&mut self) {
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
                    let tip = tree.tip_of(id);
                    (accent != tab.accent() || tip.as_ref() != tab.session_tip()).then_some((
                        window,
                        tab.id(),
                        accent,
                        tip,
                    ))
                })
            })
            .collect();
        for (window, tab, accent, tip) in changes {
            if let Some(workspace) = self.windows.workspace_mut(window) {
                workspace.set_tab_accent(tab, accent);
                workspace.set_tab_session_tip(tab, tip);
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
        self.windows.tab(tab)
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
        // Properties and One-time connect need the saved session behind the tab.
        let placeholder = matches!(found.content(), workspace::Content::Placeholder { .. });
        let saved = found.session().and_then(saved_session_id).is_some() && !placeholder;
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
                TabAction::OneTimeConnect,
                !placeholder && self.one_time_session(tab).is_some(),
            )
            .allowing(TabAction::Properties, saved)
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
    /// `None` for a saved tab, a local shell and a tab without a session. A one-time connect's
    /// tab saves what it connected, without a typed secret.
    fn adhoc_session(&self, tab: TabId) -> Option<Session> {
        if let Some(spec) = self.sessions.spec(tab).or_else(|| self.files.spec(tab)) {
            if let Some(session) = spec
                .one_time
                .as_ref()
                .and_then(OneTimeLogin::to_saved_session)
            {
                return Some(session);
            }
            return match &spec.key {
                SessionKey::Quick(request) => request.to_saved_session(),
                SessionKey::Saved(_) => None,
            };
        }
        if self.rdp.key(tab).is_some() {
            return self.rdp.adhoc_session(tab);
        }
        self.find_tab(tab)?.chrome_as::<VncTab>()?.adhoc_session()
    }

    /// The saved session One-time connect starts from on tab `tab`: the tab's own, else the one
    /// its one-time connect came from.
    fn one_time_session(&self, tab: TabId) -> Option<SessionId> {
        let found = self.find_tab(tab)?;
        found.session().and_then(saved_session_id).or_else(|| {
            if let Some(spec) = self.sessions.spec(tab).or_else(|| self.files.spec(tab)) {
                return spec.one_time.as_ref()?.source;
            }
            self.rdp
                .one_time_source(tab)
                .or_else(|| found.chrome_as::<VncTab>()?.one_time_source())
        })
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
            TabAction::OneTimeConnect => self.one_time_session(tab).map_or_else(Task::none, |id| {
                self.open_one_time_dialog(id, DialogOwner::Tab(tab))
            }),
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
            // One signing in as its saved session does reads that session's credential.
            Deferred::OneTime(number) => match self.one_time.get(number) {
                Some(OneTimeConnect {
                    origin: OneTimeOrigin::Saved(id),
                    with:
                        ConnectOverride {
                            credential: None, ..
                        },
                }) => vec![*id],
                _ => Vec::new(),
            },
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
            Deferred::OneTime(number) => self.resume_one_time(number),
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
        let focus = if effects.notices.is_empty() {
            self.leave_session_list()
        } else {
            Task::none()
        };
        Task::batch([focus, self.rdp_effects(effects, true)])
    }

    /// Runs what an RDP call asks for, then, when it may have opened a tab, hands on what it
    /// did to the windows.
    fn rdp_effects(&mut self, effects: rdp_session::Effects, opened: bool) -> Task<Message> {
        let task = self.run_effects(effects, Message::Rdp);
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
                SettingsRequest::RevokeAllowedScript(identity) => {
                    if let Some(allowed) = self.automation.allowed_scripts() {
                        tasks.push(Task::perform(
                            allowed.revoke_off_thread(identity),
                            Message::AllowedScriptRevoked,
                        ));
                    }
                }
                SettingsRequest::SetScheduledEnabled(trigger, enabled) => {
                    if let Some(scheduled) = self.automation.scheduled_triggers() {
                        tasks.push(Task::perform(
                            scheduled.set_enabled_off_thread(trigger, enabled),
                            Message::ScheduledTriggerChanged,
                        ));
                    }
                }
                SettingsRequest::RemoveScheduled(trigger) => {
                    if let Some(scheduled) = self.automation.scheduled_triggers() {
                        tasks.push(Task::perform(
                            scheduled.remove_off_thread(trigger),
                            Message::ScheduledTriggerChanged,
                        ));
                    }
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
        let snapshot = self.collect_tab_status();
        self.apply_tab_status(&snapshot)
    }

    /// Reads what the tab status derives from, changing nothing.
    fn collect_tab_status(&self) -> tab_status::TabStatusSnapshot {
        let mut asking = self.sessions.tabs_waiting();
        asking.extend(self.rdp.tabs_waiting());
        tab_status::TabStatusSnapshot::new(asking, self.session_lock.is_dialog_open())
            .with_files_waiting(
                self.files
                    .connecting(&self.windows)
                    .filter(|(_, spec)| self.sessions.waits_on(spec))
                    .map(|(tab, _)| tab),
            )
    }

    /// Starts or stops the connect clocks of the session and RDP tabs by `snapshot`.
    fn sync_connect_clocks(&mut self, snapshot: &tab_status::TabStatusSnapshot) {
        let now = std::time::Instant::now();
        let paused = |tab| snapshot.clock_paused(tab);
        self.sessions.sync_connect_clocks(now, paused);
        self.rdp.sync_connect_clocks(now, paused);
    }

    /// Applies `snapshot` to the prompts, the clocks, the tab marks, the holds and the menus.
    fn apply_tab_status(&mut self, snapshot: &tab_status::TabStatusSnapshot) -> bool {
        // VNC questions of closed or replaced connections go; their tabs pause their clocks.
        self.vnc.sync_prompts(&mut self.windows);
        self.sync_connect_clocks(snapshot);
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
            prompting: snapshot.prompting(tab),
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
        // The run the question was about ended, or the sessions did: nothing is left to ask.
        // Until then its text follows what the close would end now.
        if let Some(mut pending) = self.pending_close.take() {
            let stakes = self
                .windows
                .workspace(pending.window())
                .map(|workspace| workspace.close_stakes(pending.request()));
            if stakes.is_some_and(|stakes| pending.refresh(stakes)) {
                self.pending_close = Some(pending);
            }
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
    #[cfg(test)]
    pub fn open_sftp_for_session(
        &mut self,
        spec: sftp_panel::OpenSpec,
    ) -> Result<Task<Message>, panels::RegisterError> {
        self.sftp.open_for_session(&mut self.panels, spec)
    }

    /// Closes a session's SFTP panel: cancels its unfinished transfers and unregisters it.
    /// `None` when it has no panel.
    #[cfg(test)]
    pub fn close_sftp_for_session(&mut self, key: &sftp_panel::SftpKey) -> Option<Task<Message>> {
        self.sftp.close_for_session(&mut self.panels, key)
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
            tasks.push(self.run_effects(opened, Message::Files));
        }
        tasks.push(self.leave_session_list());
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
        let task = self.run_effects(effects, Message::Session);
        let windows = self.after_windows_changed();
        Task::batch([task, windows])
    }

    /// A session tab just opened: leave the session list for it.
    fn focus_new_session(&mut self, tabs_before: usize) -> Task<Message> {
        if self.sessions.tabs().count() > tabs_before {
            self.leave_session_list()
        } else {
            Task::none()
        }
    }

    /// A tab opened from the session list: an unpinned list slides away in every window mode,
    /// unless the settings keep it open. In Central mode, with no prompt waiting, the keyboard
    /// also moves from the panel to the new tab; in the other modes the tab lives in a window
    /// of its own that takes the keyboard.
    fn leave_session_list(&mut self) -> Task<Message> {
        let collapse = self.settings.effective().collapse_session_list_on_open;
        let central = self.windows.mode() == WindowMode::Central && !self.sessions.has_prompt();
        match (central, collapse) {
            (true, true) => self.panels.focus_workspace(),
            (true, false) => self.panels.focus_workspace_keeping_overlay(),
            (false, true) => self.panels.collapse_unpinned_overlay(),
            (false, false) => Task::none(),
        }
    }

    /// Runs what a call into a session integration asks for: its own task, its messages wrapped
    /// by `wrap`, and the windows' task; its notices are shown.
    fn run_effects<M: Send + 'static>(
        &mut self,
        effects: window_modes::Effects<M>,
        wrap: fn(M) -> Message,
    ) -> Task<Message> {
        for notice in effects.notices {
            self.sessions.notify(notice);
        }
        Task::batch([
            effects.task.map(wrap),
            effects.windows.map(Message::Windows),
        ])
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
            self.cooldown_subscription(),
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
        Task::batch([self.close(main), iced::exit()])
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

    /// Whether the Settings window is open and shows the check cooldown note at `now`.
    fn cooldown_tick_wanted(&self, now: std::time::Instant) -> bool {
        self.settings_window().is_some() && self.updates.is_cooling_down(now)
    }

    /// Refreshes the Settings update row once a second while its cooldown note shows, so the
    /// note goes at the deadline without a message from the user.
    fn cooldown_subscription(&self) -> Subscription<Message> {
        if self.cooldown_tick_wanted(std::time::Instant::now()) {
            iced::time::every(std::time::Duration::from_secs(1)).map(|_| Message::CooldownTick)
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
            || self.one_time_dialog.is_some()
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
            self.one_time_dialog.as_ref().map(|open| open.owner),
        ];
        (window == self.windows.main_window() && self.main_modal_open())
            || prompts
                .into_iter()
                .flatten()
                .any(|owner| self.windows.window_for(owner) == window)
            || self.paste_review_in(window).is_some()
            || self.close_confirm_in(window)
    }

    /// Whether `window` draws the question before tabs a script run holds are closed.
    fn close_confirm_in(&self, window: window::Id) -> bool {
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
        let details = self
            .sessions
            .details(tab)
            .or_else(|| self.rdp.details(tab))
            .or_else(|| {
                let found = self.find_tab(tab)?;
                match found.chrome_as::<VncTab>() {
                    Some(vnc) => Some(vnc.details()),
                    None => found.content().files().map(crate::files::FilesTab::details),
                }
            })?;
        Some(details.add_warnings(self.sessions.tunnel_warnings().lines(tab)))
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

    /// Opens the folder picker for a move the session tree asked about.
    fn open_folder_picker(&mut self, request: session_tree::MoveRequest) -> Task<Message> {
        let picker = FolderPicker::new(request.subject(), request.folders(), request.here());
        let opening = picker.opening().map(Message::FolderPicker);
        self.folder_picker = Some(MovePicker { picker, request });
        opening
    }

    /// Opens the one-time connect dialog for saved session `session`, drawn in the window of
    /// `owner`. A session that cannot be read or has no host to connect to says so instead.
    fn open_one_time_dialog(&mut self, session: SessionId, owner: DialogOwner) -> Task<Message> {
        let subject = match self.sessions.one_time_subject(
            session,
            self.settings.effective(),
            self.settings.locked(),
        ) {
            Ok(subject) => subject,
            Err(error) => {
                self.sessions.notify(strings::spec_error(&error));
                return Task::none();
            }
        };
        let history = self
            .sessions
            .data_dir()
            .map(|dir| KeyFileHistory::open(dir).existing())
            .unwrap_or_default();
        let Some(dialog) = OneTimeConnectDialog::new(subject, history, self.saved_credentials())
        else {
            return Task::none();
        };
        let opening = dialog.opening().map(Message::OneTimeDialog);
        self.one_time_dialog = Some(OneTimeDialog {
            dialog,
            session,
            owner,
        });
        opening
    }

    /// The vault credentials a credential entry lists: all of them while the vault is unlocked,
    /// as the vault keeps their kind sealed.
    fn saved_credentials(&self) -> SavedCredentials {
        match self.session_lock.state() {
            session_lock::VaultState::Locked => SavedCredentials::Locked,
            session_lock::VaultState::Unopened => SavedCredentials::Unopened,
            session_lock::VaultState::Missing | session_lock::VaultState::Unlocked => {
                SavedCredentials::Available(self.session_lock.credential_names())
            }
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
        if let Some(task) = self.vnc_action(&action, initiator) {
            return task;
        }
        match action {
            // (terminal session integration) opens a terminal tab for the session; the
            // quick connect has no saved session and connects to the host directly.
            // An RDP session opens a remote display tab instead.
            session_tree::Action::Connect(id) => {
                let connect_rdp = match initiator {
                    Initiator::User => RdpSessions::connect_saved,
                    Initiator::Automation => RdpSessions::connect_unattended,
                };
                if let Some(effects) = connect_rdp(
                    &mut self.rdp,
                    id,
                    self.settings.effective(),
                    self.settings.locked(),
                ) {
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
                if let Some(effects) = self.rdp.connect_quick(
                    &request,
                    self.settings.effective(),
                    self.settings.locked(),
                ) {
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
            session_tree::Action::OneTimeConnect {
                session,
                protocol,
                credential,
            } => self.one_time_connect(OneTimeConnect {
                origin: OneTimeOrigin::Saved(session),
                with: ConnectOverride {
                    protocol: Some(protocol),
                    credential,
                },
            }),
            session_tree::Action::Edit(id) => self.open_session_properties(id),
            session_tree::Action::ChooseFolder(request) => self.open_folder_picker(request),
            session_tree::Action::ChooseOneTimeConnect(session) => {
                self.open_one_time_dialog(session, DialogOwner::Recent)
            }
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
                self.refresh_tab_session_marks();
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

    /// Connects `request` once with what it overrides (`spec::one_time`): it goes in no session
    /// history and changes nothing stored. An RDP or VNC connect signing in with a vault
    /// credential (the chosen one, or its saved session's) first asks to unlock the vault or the
    /// credential's source, as a saved session's connect does, and goes on once the dialog
    /// closes.
    fn one_time_connect(&mut self, request: OneTimeConnect) -> Task<Message> {
        let plan = match self.sessions.one_time_plan(
            &request,
            self.settings.effective(),
            self.settings.locked(),
        ) {
            Ok(plan) => plan,
            Err(error) => {
                self.sessions.notify(strings::spec_error(&error));
                return Task::none();
            }
        };
        if matches!(plan.protocol(), ProfileProtocol::Rdp | ProfileProtocol::Vnc) {
            let own = request.with.credential.is_none();
            let number = self.one_time.hold(request);
            let deferred = Deferred::OneTime(number);
            let waiting = match (self.one_time_credential(number), plan.saved_id()) {
                (Some(_), _) => self
                    .session_lock
                    .defer_credential(deferred)
                    .map(|task| task.map(Message::VaultUnlock))
                    .or_else(|| self.defer_for_sources_of(deferred)),
                (None, Some(id)) if own => self.defer_ids(vec![id], deferred),
                _ => None,
            };
            if let Some(task) = waiting {
                return task;
            }
            self.one_time.take(number);
        }
        self.one_time_now(plan)
    }

    /// The vault credential the one-time connect held under `number` signs in with.
    fn one_time_credential(&self, number: u64) -> Option<CredentialRef> {
        self.one_time.get(number)?.with.saved_credential()
    }

    /// Holds `deferred` for the unlock dialog of a locked credential source it needs: the
    /// chosen credential's of a one-time connect, else its saved sessions'.
    fn defer_for_sources_of(&mut self, deferred: Deferred) -> Option<Task<Message>> {
        if let Deferred::OneTime(number) = deferred
            && let Some(credential) = self.one_time_credential(number)
        {
            return self
                .session_lock
                .defer_credential_source(credential, deferred)
                .map(|task| task.map(Message::SourceUnlock));
        }
        let ids = self.deferred_sessions(deferred);
        self.defer_for_sources(ids, deferred)
    }

    /// The one-time connect held under `number` goes on after its unlock dialog.
    fn resume_one_time(&mut self, number: u64) -> Task<Message> {
        let Some(request) = self.one_time.take(number) else {
            return Task::none();
        };
        match self.sessions.one_time_plan(
            &request,
            self.settings.effective(),
            self.settings.locked(),
        ) {
            Ok(plan) => self.one_time_now(plan),
            Err(error) => {
                self.sessions.notify(strings::spec_error(&error));
                Task::none()
            }
        }
    }

    /// Opens the tab of one-time connect `plan` in the integration of its protocol.
    fn one_time_now(&mut self, plan: OneTimePlan) -> Task<Message> {
        let (effective, locked) = (self.settings.effective(), self.settings.locked());
        if let Some(effects) = self.rdp.connect_one_time(&plan, effective, locked) {
            return self.rdp_opened(effects);
        }
        let sessions = &self.sessions;
        let chains = |username: &str, tab| sessions.chain_connector(username, tab);
        let env = Self::vnc_env(sessions, &self.session_lock, &self.settings, &chains);
        if let Some(opened) = self.vnc.connect_one_time(&plan, &env, &mut self.windows) {
            return self.vnc_opened(opened);
        }
        let before = self.sessions.tabs().count();
        let effects = self.sessions.connect_one_time(
            plan,
            self.settings.effective(),
            self.settings.locked(),
            &mut self.windows,
        );
        let focus = self.focus_new_session(before);
        Task::batch([focus, self.session_effects(effects)])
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

    /// Whether any window has a tab of the saved session `session` (terminal, RDP or VNC).
    fn has_open_tabs(&self, session: SessionId) -> bool {
        self.windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .filter_map(|tab| tab.session())
            .any(|key| saved_session_id(key) == Some(session))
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
            .with_sections(session_editor::SectionSettings {
                collapse: effective.editor_collapse_sections,
                expand_on_search: effective.editor_expand_on_search,
            })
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
    fn vnc_action(
        &mut self,
        action: &session_tree::Action,
        initiator: Initiator,
    ) -> Option<Task<Message>> {
        let sessions = &self.sessions;
        let chains = |username: &str, tab| sessions.chain_connector(username, tab);
        let env = Self::vnc_env(sessions, &self.session_lock, &self.settings, &chains);
        let opened = match action {
            session_tree::Action::Connect(id) => {
                let connect = match initiator {
                    Initiator::User => crate::vnc::VncSessions::connect_saved,
                    Initiator::Automation => crate::vnc::VncSessions::connect_unattended,
                };
                connect(&mut self.vnc, *id, &env, &mut self.windows)?
            }
            session_tree::Action::QuickConnect(request) => {
                self.vnc.connect_quick(request, &env, &mut self.windows)?
            }
            _ => return None,
        };
        Some(self.vnc_opened(opened))
    }

    /// Runs what opening a VNC tab asked for.
    fn vnc_opened(&mut self, opened: crate::vnc::Effects) -> Task<Message> {
        // A notice means the tab could not be opened. Like a new terminal tab: the keyboard leaves
        // the session tree for the new tab.
        let new_tab = opened.notices.is_empty();
        let tabs = self.run_effects(opened, Message::Vnc);
        let focus = if new_tab {
            self.leave_session_list()
        } else {
            Task::none()
        };
        Task::batch([tabs, focus, self.after_windows_changed()])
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
        self.run_effects(restored, Message::Vnc)
    }
}

#[cfg(test)]
mod tests;
