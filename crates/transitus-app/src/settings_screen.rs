//! The settings screen: a first slice of the settings (theme, OSC 52 clipboard write, PKCS#11
//! module path) plus the read-only escape-sequence rows, showing what an administrator policy
//! controls.
//!
//! Values come from `settings::load_effective` (`policy > user > default`). A field the policy
//! locks is shown as text with a lock badge and cannot be edited; policy values that were
//! present but invalid are listed under [`strings::SECTION_POLICY_ISSUES`], and values of the
//! user's own settings file that were not used under [`strings::SECTION_SETTINGS_ISSUES`].
//!
//! The lock here is a courtesy, not the security boundary: `EffectiveSettings` already holds
//! the policy value whatever the UI does, and [`SettingsModel::update`] refuses edits to locked
//! fields as a second guard. Nothing else may assume a greyed-out control means a setting is
//! protected.
//!
//! Screen state is [`SettingsModel`]; [`SettingsModel::rows`] turns it into plain [`Row`] values
//! that [`SettingsModel::view`] renders and the tests inspect, so the locking rules are tested
//! without a window.

mod choices;
mod drafts;
mod edit;
mod find;
mod model_rows;
mod proxy;
mod row_view;
mod rows;
mod sections;
mod update;
mod update_info;
mod view;

pub use self::choices::*;
pub use self::drafts::*;
use self::edit::*;
use self::find::*;
use self::row_view::*;
pub use self::rows::*;
pub use self::sections::*;
pub use self::update_info::*;

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use iced::advanced::widget::operation::{Focusable, Outcome, Scrollable};
use iced::advanced::widget::{Id, Operation};
use iced::widget::scrollable::AbsoluteOffset;
use iced::widget::tooltip::Position;
use iced::widget::{container, row, space, text};
use iced::{Element, Length, Padding, Rectangle, Task, Vector};
use transitus_core::broadcast::LineEnding;
use transitus_core::model::{CredentialRef, ScriptIdentity, SocksVersion};
use transitus_core::paths::AppPaths;
use transitus_core::settings::{
    self, AdminPolicy, ConnectBarChord, EffectiveSettings, GraphicsBackend, LoadedSettings,
    LockedFields, LogLevel, MAX_CONNECT_CONFIRM_ABOVE, MAX_FONT_SIZE, MAX_HISTORY_MAX,
    MAX_KEEPALIVE_MISS_LIMIT, MAX_LETTER_SPACING, MAX_LINE_HEIGHT, MAX_SESSION_LOG_RETENTION_DAYS,
    MAX_TOOLTIP_DELAY_MS, MAX_UI_FONT_SIZE, MAX_ZOOM_PERCENT_PER_NOTCH, MAX_ZOOM_PX, MIN_FONT_SIZE,
    MIN_LETTER_SPACING, MIN_LINE_HEIGHT, MIN_UI_FONT_SIZE, MIN_ZOOM_PERCENT_PER_NOTCH, MIN_ZOOM_PX,
    Osc52Policy, Pkcs11ModuleSetting, Pkcs11PathProblem, PolicyIssue, PolicyTightening, ProxyKind,
    ProxyMode, ResultWindowSetting, SettingsError, ThemeChoice, Tightened, TimeWindow,
    TitleBarStyle, UpdateMode, UserSettings, Weekday, Weekdays, WindowMode,
};
use transitus_core::storage::{Loaded, LockError, StoreError};
use transitus_proto::restriction::{RestrictedSetting, Restriction};
use transitus_term::gate::{ClipboardRead, Query, TitleKind, Verdict};
use transitus_term::osc::Hyperlink;
use transitus_term::security_gate::EscapePolicy;
use transitus_term::session_log::{DEFAULT_FILENAME_TEMPLATE, validate_template};
use transitus_update::{InstallKind, LastCheck, UpdateStatus};

use self::proxy::ProxyForm;
use crate::automation::allowed_scripts::AllowedScript;
use crate::automation::scheduled::ScheduledTrigger;
use crate::child_window::ChildKind;
use crate::dialogs::popup::{self, Popup};
use crate::dialogs::session_editor::{
    Choice as PickerChoice, FieldId, ProxyEdit, credential_choices,
};
use crate::import_export::Direction;
use crate::local_time::LocalTime;
use crate::opener::{Opener, ProjectLink, SystemOpener};
use crate::panels::Slot;
use crate::panels::command_panel::SendDefaults;
use crate::panels::state::{FolderMode, OpenOn, PanelLayout};
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::theme::{AppTheme, Derived, ThemeCatalog, secondary_text};
use crate::updates::{UpdateControl, Updates};
use crate::widgets::field_filter::{FieldFilter, search_bar};
use crate::widgets::icon::Icon;
use crate::widgets::key_button::key_button;
use crate::widgets::key_check::key_check;
use crate::widgets::key_hook::{ArrowKey, key_hook};
use crate::widgets::key_select::key_select;
use crate::widgets::named_button::{
    ControlName, focus_tip, named_icon, tip, tip_element, with_reason,
};
use crate::widgets::section_card::SectionCard;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::tab_strip::{TAB_GAP, TAB_PADDING};
use crate::widgets::ui::ButtonKind;

/// A change is saved on the UI thread, so a lock held by another program freezes the window for
/// at most this long. The lock is normally held for milliseconds.
const SAVE_LOCK_WAIT: Duration = Duration::from_millis(500);

/// The install window offered when the user first picks Automatic: 02:00 to 04:00.
const DEFAULT_INSTALL_WINDOW: TimeWindow = TimeWindow {
    start_hour: 2,
    start_minute: 0,
    end_hour: 4,
    end_minute: 0,
    days: Weekdays::ALL,
};

/// A change the app carries out for a preference another module owns. The screen only records
/// it ([`SettingsModel::take_requests`]); it never reaches into the panels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsRequest {
    /// What opens the auto-hiding panels of a slot: the pointer or a click.
    PanelOpenOn(Slot, OpenOn),
    /// How the session list's folders start.
    FolderMode(FolderMode),
    /// New starting line ending and confirmation threshold of the send panel.
    SendDefaults(SendDefaults),
    /// Open the theme editor on a custom theme by id, or on a new theme.
    OpenThemeEditor(Option<String>),
    /// Delete the custom theme with this id, after the user confirmed.
    DeleteTheme(String),
    /// Delete this theme file that failed to load, after the user confirmed.
    DeleteThemeFile(PathBuf),
    /// Open the import and export window in this mode, or switch the open one to it.
    OpenImportExport(Direction),
    /// Open the update window on the update on offer (Update now).
    OpenUpdateWindow,
    /// Show the folder dialog for the script library, starting in this folder when given; the
    /// answer comes back as [`Message::ScriptLibraryPicked`].
    PickScriptLibrary(Option<PathBuf>),
    /// Take back the consent of this script.
    RevokeAllowedScript(ScriptIdentity),
    /// Switch this scheduled trigger on or off.
    SetScheduledEnabled(ScheduledTrigger, bool),
    /// Delete this scheduled trigger.
    RemoveScheduled(ScheduledTrigger),
    /// Open the profile editors on the Protocols tab, where the protocol default profiles hold
    /// what the terminal input, remote desktop and tab text sections used to.
    OpenProtocolProfiles,
    /// Open the session log file name help window, or focus it when it is open.
    OpenLogFormatHelp,
    /// The application log level now in effect (a policy lock can differ from the choice).
    LogLevel(LogLevel),
    /// The typography values changed; open terminals follow the effective ones.
    Typography,
}

/// Messages of the settings screen.
#[derive(Clone, Debug)]
pub enum Message {
    /// The Reset button of a row whose setting is not at its default.
    ResetRow(RowId),
    /// An entry of the section list was chosen.
    SectionSelected(SettingsSection),
    /// Up or Down in the section list moved the selection one entry.
    SectionStepped(ArrowKey),
    /// The search box text changed.
    SearchChanged(String),
    /// The search box was cleared, by its button or Escape.
    SearchCleared,
    /// Up or Down in the search box moved the selection one entry; the box keeps the focus.
    SearchStepped(ArrowKey),
    /// Ctrl+F: the app moves the keyboard focus to the search box.
    FocusSearch,
    /// The Open button of a folder in the File system section.
    OpenFolder(FolderKind),
    /// A button that opens a project page in the web browser.
    OpenLink(ProjectLink),
    /// The Export... or Import... button; the app opens the import and export window.
    OpenImportExport(Direction),
    ThemeSelected(ThemeChoice),
    /// A custom theme was picked, by id.
    CustomThemeSelected(String),
    /// The New custom theme button; the app opens the theme editor.
    NewCustomTheme,
    /// The Edit button of a custom theme, by id.
    EditCustomTheme(String),
    /// The Delete button of a custom theme, by id; asks first.
    DeleteCustomTheme(String),
    /// The Delete button of a theme file that failed to load, by path; asks first.
    DeleteBrokenTheme(PathBuf),
    /// "Delete" on the question: the app deletes the theme.
    DeleteThemeConfirmed,
    /// "Cancel" on the question.
    DeleteThemeCancelled,
    /// A window mode was picked. Not saved here: the app may first ask the user to confirm
    /// (see [`SettingsModel::take_window_mode_request`]).
    WindowModeSelected(WindowMode),
    /// Saved at once; the app applies it to the open windows (`WindowModes::set_title_bar`).
    TitleBarSelected(TitleBarStyle),
    TooltipDelayEdited(String),
    /// Saved when the draft is a valid delay; the app applies it to every tooltip
    /// (`TipDelay::set_global`).
    TooltipDelaySubmitted,
    ConnectConfirmEdited(String),
    /// Saved when the draft is a valid number of sessions.
    ConnectConfirmSubmitted,
    KeepaliveMissLimitEdited(String),
    /// Saved when the draft is a valid number of probes; the next connection uses it.
    KeepaliveMissLimitSubmitted,
    HistoryMaxEdited(String),
    /// Saved when the draft is a valid number of sessions; the session history drops the oldest
    /// beyond it at once.
    HistoryMaxSubmitted,
    HistoryClearOnExitToggled(bool),
    MarkDownloadsToggled(bool),
    UseX11Toggled(bool),
    /// Saved at once; the app applies it to every window (`ConnectBarChordSetting::set_global`).
    ConnectBarChordSelected(ConnectBarChord),
    /// A window kind's switch; saved at once and applied by `WindowModes::set_window_memory`.
    WindowMemoryToggled(ChildKind, bool),
    /// The Enable all and Disable all buttons of the window switches; saved at once.
    WindowMemoryAll(bool),
    Osc52Selected(Osc52Policy),
    Pkcs11Edited(String),
    Pkcs11Submitted,
    ScriptLibraryEdited(String),
    /// Saves the typed folder; empty or "Default" restores `<data dir>/scripts`.
    ScriptLibrarySubmitted,
    /// The Browse button: the app shows the folder dialog.
    ScriptLibraryBrowse,
    /// The folder dialog's answer (`None` when it was cancelled); a folder is saved at once.
    ScriptLibraryPicked(Option<PathBuf>),
    /// The local automation API switch; the app starts or stops the server to match.
    LocalApiToggled(bool),
    /// Whether owner connections of the local API may act as a script; the app applies it to
    /// the running server.
    LocalApiScriptIdentitiesToggled(bool),
    /// The Open protocol profiles button; the app opens the profile editors on the Protocols
    /// tab.
    OpenProtocolProfiles,
    /// The background update checks switch.
    UpdateChecksToggled(bool),
    UpdateModeSelected(UpdateModeKind),
    UpdateWindowStartSelected(ClockChoice),
    UpdateWindowEndSelected(ClockChoice),
    /// A weekday box of the install window; the last selected day cannot be cleared.
    UpdateWindowDayToggled(Weekday),
    /// The Check now button. Not sent to the service here: the app takes the request with
    /// [`SettingsModel::take_check_request`].
    CheckForUpdates,
    /// The Update now button; the app opens the update window.
    UpdateNow,
    /// The Revoke button of an allowed script; the app takes its consent back.
    RevokeAllowedScript(ScriptIdentity),
    /// The checkbox of a scheduled trigger; the app saves it and reloads the triggers.
    ScheduledToggled(ScheduledTrigger, bool),
    /// The Remove button of a scheduled trigger; the app deletes that trigger at once.
    RemoveScheduled(ScheduledTrigger),
    VaultIdleLockSelected(IdleLockChoice),
    VaultScreenLockToggled(bool),
    CollapseSessionListOnOpenToggled(bool),
    EditorCollapseSectionsToggled(bool),
    EditorExpandOnSearchToggled(bool),
    CloseTabOnDisconnectToggled(bool),
    ConfirmCloseLiveSessionsToggled(bool),
    ClearScrollbackOnReconnectToggled(bool),
    /// A family row was picked; the empty family is the default.
    UiFontFamilySelected(String),
    TerminalFontFamilySelected(String),
    BoldIsBrightToggled(bool),
    BoldWeightToggled(bool),
    ZoomResetShortcutToggled(bool),
    NumberEdited(NumberField, String),
    /// Saved when the draft is a number in the field's range.
    NumberSubmitted(NumberField),
    SessionLogRetentionEdited(String),
    SessionLogRetentionSubmitted,
    AppLogRetentionEdited(String),
    AppLogRetentionSubmitted,
    SessionListOpenOnSelected(OpenOn),
    DrawerOpenOnSelected(OpenOn),
    FolderModeSelected(FolderMode),
    SendLineEndingSelected(LineEnding),
    SendThresholdEdited(String),
    SendThresholdSubmitted,
    HostKeyTofuSelected(HostKeyChoice),
    HostKeyStrictKexSelected(HostKeyChoice),
    HostKeyLegacySelected(HostKeyChoice),
    /// System or Custom. System is saved at once; Custom waits for [`Message::ProxyApplied`].
    ProxyModeSelected(ProxyModeChoice),
    ProxyKindSelected(ProxyKind),
    ProxyVersionSelected(SocksVersion),
    ProxyHostEdited(String),
    ProxyPortEdited(String),
    ProxyUserEdited(String),
    ProxyCredentialSelected(Option<CredentialRef>),
    /// The Apply button or Enter in a proxy field: saves the custom proxy when it is valid.
    ProxyApplied,
    /// The info icon of a row was pressed; its description is the tip, so nothing changes.
    DescriptionPressed,
    /// The settings file was changed from outside the screen (an import); read it again.
    Reload,
    /// Saved at once; the app applies it to the next script run that ends.
    ResultWindowSelected(ResultWindowSetting),
    /// The Enable built-in scripts switch; the app relists the Scripts panel to match.
    BuiltinScriptsToggled(bool),
    SessionLogNameFormatEdited(String),
    /// Saves the typed format when it makes a file name; empty restores the default.
    SessionLogNameFormatSubmitted,
    /// The info button of the log file name row; the app opens the format help window.
    OpenLogFormatHelp,
    /// The Allow running built-in scripts switch.
    BuiltinScriptRunsToggled(bool),
    /// Saved at once; applies from the next start.
    GraphicsBackendSelected(GraphicsBackend),
    LogLevelSelected(LogLevel),
    /// The Pause automatic script runs switch.
    PauseScriptTriggersToggled(bool),
}

/// A folder the File system section lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderKind {
    Application,
    Configuration,
    Data,
    Logs,
    Backups,
    Vault,
    Scripts,
    SessionLogs,
    Themes,
}

impl FolderKind {
    /// Every folder in the order the section lists them.
    pub const ALL: [Self; 9] = [
        Self::Application,
        Self::Configuration,
        Self::Data,
        Self::Logs,
        Self::Backups,
        Self::Vault,
        Self::Scripts,
        Self::SessionLogs,
        Self::Themes,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Application => strings::FOLDER_APPLICATION,
            Self::Configuration => strings::FOLDER_CONFIGURATION,
            Self::Data => strings::FOLDER_DATA,
            Self::Logs => strings::FOLDER_LOGS,
            Self::Backups => strings::FOLDER_BACKUPS,
            Self::Vault => strings::FOLDER_VAULT,
            Self::Scripts => strings::FOLDER_SCRIPTS,
            Self::SessionLogs => strings::FOLDER_SESSION_LOGS,
            Self::Themes => strings::FOLDER_THEMES,
        }
    }

    /// Where the folder is for `paths`; the script library follows the user's setting.
    pub fn path(self, paths: &AppPaths, effective: &EffectiveSettings) -> PathBuf {
        match self {
            Self::Application => paths.app_dir().to_path_buf(),
            Self::Configuration => paths.config_dir().to_path_buf(),
            Self::Data => paths.data_dir().to_path_buf(),
            Self::Logs => paths.log_dir().to_path_buf(),
            Self::Backups => paths.backup_dir().to_path_buf(),
            Self::Vault => paths.vault_dir(),
            Self::Scripts => effective.script_library_root(paths),
            Self::SessionLogs => paths.session_log_dir(),
            Self::Themes => paths.themes_dir(),
        }
    }
}

/// One folder of the File system section: where it is and whether it exists yet.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FolderRow {
    kind: FolderKind,
    path: PathBuf,
    exists: bool,
}

/// What a Delete button of the Custom themes card asked to delete.
enum PendingThemeDelete {
    /// A loaded custom theme, by id.
    Theme(String),
    /// A theme file that failed to load.
    File(PathBuf),
}

/// State of the settings screen.
pub struct SettingsModel {
    config_dir: PathBuf,
    effective: EffectiveSettings,
    /// What the user's file holds, without policy.
    user: UserSettings,
    /// The loaded custom themes as (id, name), offered in the Theme list.
    custom_themes: Vec<(String, String)>,
    locked: LockedFields,
    policy_issues: Vec<PolicyIssue>,
    /// Set when the settings could not be loaded; every field is then read-only, so a save
    /// cannot overwrite a file that was only unreadable.
    load_error: Option<String>,
    /// Why the last change was not saved, as shown.
    save_error: Option<String>,
    /// How long a save waits for another program that writes the settings.
    lock_wait: Duration,
    pkcs11_draft: String,
    /// Why the submitted PKCS#11 module path was not saved, until the draft changes.
    pkcs11_invalid: Option<&'static str>,
    script_library_draft: String,
    /// The backend and adapter the renderer uses now, shown under the Graphics Backend row.
    graphics_in_use: Option<String>,
    /// A window mode the user picked that the app has not handled yet.
    window_mode_request: Option<WindowMode>,
    /// What the Updates section shows of the update service.
    updates: UpdateInfo,
    /// Check now was pressed and the app has not sent the check yet.
    check_request: bool,
    /// The scripts the user allowed, as the Allowed scripts card lists them.
    allowed_scripts: Vec<AllowedScript>,
    /// Why the last revoke or read of the allowed scripts failed, until the next one succeeds.
    allowed_scripts_error: Option<String>,
    /// The scheduled script triggers, as the Scheduled card lists them.
    scheduled: Vec<ScheduledTrigger>,
    /// Why the last read, switch or removal of a scheduled trigger failed, until the next read
    /// succeeds.
    scheduled_error: Option<String>,
    /// The gates the latest reload made stricter, until the app takes them
    /// ([`SettingsModel::take_tightened`]).
    tightened: Vec<Tightened>,
    /// What the panels show now, read from their owners ([`SettingsModel::sync_panels`]).
    session_list_open_on: OpenOn,
    drawer_open_on: OpenOn,
    folder_mode: FolderMode,
    send: SendDefaults,
    threshold_draft: String,
    /// The last submitted threshold was not a number from 0 to 1000.
    threshold_invalid: bool,
    /// The session log retention being typed.
    retention: DraftField,
    /// The app log retention being typed.
    app_retention: DraftField,
    /// The session log name format being typed, and why the last submitted one was refused.
    name_format_draft: String,
    name_format_error: Option<String>,
    /// The tooltip delay being typed.
    tooltip: DraftField,
    /// The connect confirmation threshold being typed.
    connect_confirm: DraftField,
    /// The keepalive miss limit being typed.
    keepalive: DraftField,
    /// The session history size being typed.
    history_max: DraftField,
    /// The numbers being typed into the typography and mouse rows.
    number_drafts: NumberDrafts,
    /// The font families the family rows offer.
    font_families: FontFamilies,
    /// The proxy rows' draft, and the vault credentials its picker offers.
    proxy: ProxyForm,
    credentials: Vec<CredentialName>,
    /// The vault could not be opened, so the proxy picker has nothing to offer.
    vault_unopened: bool,
    /// Changes the app has to carry out for the panels and the theme files.
    requests: Vec<SettingsRequest>,
    /// The Delete button of a theme that asked a question that is not answered yet.
    pending_theme_delete: Option<PendingThemeDelete>,
    /// The theme files that failed to load, which the Custom themes card offers to delete.
    broken_themes: Vec<PathBuf>,
    /// The section shown on the right.
    selected: SettingsSection,
    /// The text typed in the search box; it only narrows what the screen shows.
    filter: FieldFilter,
    /// The folders the File system section lists; none until the app hands them over.
    paths: Option<AppPaths>,
    opener: Box<dyn Opener>,
    /// Why the last Open button press failed.
    open_error: Option<String>,
    /// Why the last button that opens a web page failed.
    link_error: Option<String>,
}

impl SettingsModel {
    /// Loads the settings for `config_dir`.
    pub fn load(config_dir: &Path) -> Self {
        Self::load_with(config_dir, AdminPolicy::load)
    }

    /// [`load`](Self::load) with `policy` instead of the platform's admin policy.
    fn load_with(
        config_dir: &Path,
        policy: impl FnOnce() -> (AdminPolicy, Vec<PolicyIssue>),
    ) -> Self {
        let loaded = LoadedSettings::load_with(config_dir, policy);
        let mut model = Self::from_resolved(
            config_dir.to_owned(),
            loaded.effective,
            loaded.locked,
            loaded.issues,
        );
        if let Some(err) = loaded.unreadable {
            tracing::error!(error = %err, "settings could not be loaded");
            model.load_error = Some(err.to_string());
        }
        model.read_user_file();
        model
    }

    /// Why the user's settings file could not be read.
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// Builds the model from already resolved settings.
    pub fn from_resolved(
        config_dir: PathBuf,
        effective: EffectiveSettings,
        locked: LockedFields,
        policy_issues: Vec<PolicyIssue>,
    ) -> Self {
        let pkcs11_draft = path_text(effective.pkcs11_module_path.as_deref());
        let script_library_draft = path_text(effective.script_library_dir.as_deref());
        let retention = DraftField::new(RetentionDays::text(effective.session_log_retention_days));
        let app_retention = DraftField::new(RetentionDays::text(effective.app_log_retention_days));
        let name_format_draft = effective
            .session_log_name_format
            .clone()
            .unwrap_or_default();
        let tooltip = DraftField::new(effective.tooltip_delay_ms.to_string());
        let connect_confirm = DraftField::new(effective.connect_confirm_above.to_string());
        let keepalive = DraftField::new(effective.keepalive_miss_limit.to_string());
        let history_max = DraftField::new(effective.history_max.to_string());
        let number_drafts = NumberDrafts::of(&effective);
        let selected = SettingsSection::first(
            policy_issues.iter().any(|issue| !issue.is_user_setting()),
            policy_issues.iter().any(PolicyIssue::is_user_setting),
        );
        let layout = PanelLayout::default();
        let proxy = ProxyForm::of(&effective.proxy);
        Self {
            config_dir,
            effective,
            user: UserSettings::default(),
            custom_themes: Vec::new(),
            locked,
            policy_issues,
            load_error: None,
            save_error: None,
            lock_wait: SAVE_LOCK_WAIT,
            pkcs11_draft,
            pkcs11_invalid: None,
            script_library_draft,
            window_mode_request: None,
            updates: UpdateInfo::default(),
            check_request: false,
            allowed_scripts: Vec::new(),
            allowed_scripts_error: None,
            scheduled: Vec::new(),
            scheduled_error: None,
            tightened: Vec::new(),
            session_list_open_on: layout.left_open_on,
            drawer_open_on: layout.bottom_open_on,
            folder_mode: layout.folder_mode,
            send: SendDefaults::default(),
            threshold_draft: SendDefaults::default().threshold.to_string(),
            threshold_invalid: false,
            retention,
            app_retention,
            name_format_draft,
            name_format_error: None,
            tooltip,
            graphics_in_use: None,
            connect_confirm,
            keepalive,
            history_max,
            number_drafts,
            font_families: FontFamilies::default(),
            proxy,
            credentials: Vec::new(),
            vault_unopened: false,
            requests: Vec::new(),
            pending_theme_delete: None,
            broken_themes: Vec::new(),
            selected,
            filter: FieldFilter::default(),
            paths: None,
            opener: Box::new(SystemOpener),
            open_error: None,
            link_error: None,
        }
    }

    /// Sets the folders the File system section lists.
    pub fn set_paths(&mut self, paths: AppPaths) {
        self.paths = Some(paths);
    }

    /// Sets the vault credentials the proxy credential list offers; the app calls it whenever
    /// the vault's entries or lock state change.
    pub fn set_credentials(&mut self, credentials: Vec<CredentialName>) {
        self.credentials = credentials;
    }

    /// Says that the vault could not be opened; that holds until the app ends.
    pub fn set_vault_unopened(&mut self, unopened: bool) {
        self.vault_unopened = unopened;
    }

    /// Sets the font families the family rows offer, from the installed fonts; the app calls it
    /// when the window opens.
    pub fn set_font_families(&mut self, interface: Vec<String>, terminal: Vec<String>) {
        self.font_families = FontFamilies {
            interface,
            terminal,
        };
    }

    /// Replaces what the Open buttons open folders with.
    #[cfg(test)]
    fn with_opener(mut self, opener: impl Opener + 'static) -> Self {
        self.opener = Box::new(opener);
        self
    }

    /// The folders of the File system section, each with whether it exists.
    fn folders(&self) -> Vec<FolderRow> {
        let Some(paths) = &self.paths else {
            return Vec::new();
        };
        FolderKind::ALL
            .into_iter()
            .map(|kind| {
                let path = kind.path(paths, &self.effective);
                let exists = path.is_dir();
                FolderRow { kind, path, exists }
            })
            .collect()
    }

    /// Shows a folder in the file manager. A folder that does not exist is not opened, and
    /// nothing here creates one.
    fn open_folder(&mut self, kind: FolderKind) {
        let Some(paths) = &self.paths else {
            return;
        };
        let path = kind.path(paths, &self.effective);
        self.open_error = match self.opener.open_folder(&path) {
            Ok(()) => None,
            Err(err) => {
                tracing::warn!(error = %err, folder = ?kind, "could not open a folder");
                Some(err.to_string())
            }
        };
    }

    /// Opens a project page in the web browser.
    fn open_link(&mut self, link: ProjectLink) {
        self.link_error = match self.opener.open_url(&link.url()) {
            Ok(()) => None,
            Err(err) => {
                tracing::warn!(error = %err, ?link, "could not open a link");
                Some(err.to_string())
            }
        };
    }

    /// The section shown on the right.
    #[cfg(test)]
    pub(crate) fn selected_section(&self) -> SettingsSection {
        self.selected
    }

    /// Shows the section that holds `row`, clearing a search that would hide it.
    pub fn reveal(&mut self, row: RowId) {
        let Some(section) = SettingsSection::of(row) else {
            return;
        };
        if !self.sections().contains(&section) {
            self.filter.clear();
        }
        self.selected = section;
    }

    /// Scrolls the page to `row` and focuses its first control. Runs against the page as it is
    /// drawn, so the row's section has to be showing (see [`reveal`](Self::reveal)).
    pub fn show_row<M: Send + 'static>(row: RowId) -> Task<M> {
        iced::advanced::widget::operate(FindRow::new(row.widget_id()))
    }

    /// Moves keyboard focus to the selected entry of the section list, after Up or Down changed
    /// the selection.
    pub fn focus_selected_section<M: Send + 'static>(&self) -> Task<M> {
        iced::widget::operation::focus(self.selected.id())
    }

    /// The directory the settings are loaded from and saved to.
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Sets the custom themes (id, name) the Theme list offers; the app calls it whenever the
    /// theme catalog is loaded.
    pub fn set_custom_themes(&mut self, themes: Vec<(String, String)>) {
        self.custom_themes = themes;
    }

    /// Sets the theme files that failed to load; the app calls it whenever the theme catalog is
    /// loaded.
    pub fn set_broken_themes(&mut self, files: Vec<PathBuf>) {
        self.broken_themes = files;
    }

    /// Whether `path` is a theme file that failed to load.
    fn knows_broken_theme(&self, path: &Path) -> bool {
        self.broken_themes.iter().any(|broken| broken == path)
    }

    /// Whether `id` is a loaded custom theme.
    fn knows_custom_theme(&self, id: &str) -> bool {
        self.custom_themes.iter().any(|(custom, _)| custom == id)
    }

    /// Forgets the user's selection of the custom theme `id`, which was deleted: the id would
    /// otherwise select a later theme that gets the same id. Saved even when the administrator
    /// locks the theme, since the stale id stays in the user's file.
    pub fn forget_custom_theme(&mut self, id: &str) {
        match self.persist(&Edit::ForgetCustomTheme(id.to_owned())) {
            Ok(()) => self.save_error = None,
            Err(err) => self.save_failed(&err),
        }
    }

    /// Whether the Delete button of a theme asked a question that waits for its answer.
    pub fn is_asking_theme_delete(&self) -> bool {
        self.pending_theme_delete.is_some()
    }

    /// The custom theme in use: the one the effective settings name, when it is loaded.
    fn selected_custom_theme(&self) -> Option<&(String, String)> {
        let id = self.effective.custom_theme.as_deref()?;
        self.custom_themes.iter().find(|(custom, _)| custom == id)
    }

    /// The Theme list: every built-in choice, then each loaded custom theme.
    fn theme_options(&self) -> Vec<ThemeOption> {
        let custom = self.custom_themes.iter().map(ThemeOption::custom);
        ThemeChoice::ALL
            .map(ThemeOption::Builtin)
            .into_iter()
            .chain(custom)
            .collect()
    }

    /// The Theme list entry in use: the custom theme when one is selected and loaded, else the
    /// chosen built-in.
    fn selected_theme_option(&self) -> ThemeOption {
        match self.selected_custom_theme() {
            Some(theme) => ThemeOption::custom(theme),
            None => ThemeOption::Builtin(self.effective.theme),
        }
    }

    /// Takes the panel changes the user made since the last call, in order; the app carries
    /// them out.
    pub fn take_requests(&mut self) -> Vec<SettingsRequest> {
        std::mem::take(&mut self.requests)
    }

    /// Shows what the panels currently use. A threshold being typed stays as typed until the
    /// panel's value changes.
    pub fn sync_panels(&mut self, send: SendDefaults) {
        if send.threshold != self.send.threshold {
            self.threshold_draft = send.threshold.to_string();
            self.threshold_invalid = false;
        }
        self.send = send;
    }

    /// Shows how the panels open and how the session list's folders start.
    pub fn sync_panel_opening(
        &mut self,
        session_list: OpenOn,
        drawer: OpenOn,
        folder_mode: FolderMode,
    ) {
        self.session_list_open_on = session_list;
        self.drawer_open_on = drawer;
        self.folder_mode = folder_mode;
    }

    /// Takes the gates that reloads since the last call made stricter, in the fixed order of
    /// `PolicyTightening`; the app warns the open tabs that still hold them.
    pub fn take_tightened(&mut self) -> Vec<Tightened> {
        std::mem::take(&mut self.tightened)
    }

    /// Takes the Check now request, if the button was pressed while it was usable; the app then
    /// asks the update service for exactly one check.
    pub fn take_check_request(&mut self) -> bool {
        std::mem::take(&mut self.check_request)
    }

    /// Shows the allowed scripts `read` found; a failed read keeps the list and shows why.
    pub fn set_allowed_scripts(&mut self, read: Result<Vec<AllowedScript>, String>) {
        match read {
            Ok(scripts) => {
                self.allowed_scripts = scripts;
                self.allowed_scripts_error = None;
            }
            Err(reason) => self.allowed_scripts_error = Some(reason),
        }
    }

    /// Shows why a revoke failed.
    pub fn set_allowed_scripts_error(&mut self, reason: String) {
        self.allowed_scripts_error = Some(reason);
    }

    /// Shows the scheduled triggers `read` found; a failed read keeps the list and shows why.
    pub fn set_scheduled(&mut self, read: Result<Vec<ScheduledTrigger>, String>) {
        match read {
            Ok(triggers) => {
                self.scheduled = triggers;
                self.scheduled_error = None;
            }
            Err(reason) => self.scheduled_error = Some(reason),
        }
    }

    /// Shows why a switch or removal of a scheduled trigger failed.
    pub fn set_scheduled_error(&mut self, reason: String) {
        self.scheduled_error = Some(reason);
    }

    /// Shows `info` in the Updates section.
    pub fn set_updates(&mut self, info: UpdateInfo) {
        self.updates = info;
    }

    /// Sets the line under the Graphics Backend row that names the adapter in use.
    pub fn set_graphics_in_use(&mut self, in_use: Option<String>) {
        self.graphics_in_use = in_use;
    }

    /// Refreshes the Updates section from the live update service.
    pub fn sync_updates(&mut self, updates: &Updates) {
        self.sync_updates_at(updates, std::time::Instant::now());
    }

    /// [`Self::sync_updates`] as of `now`.
    fn sync_updates_at(&mut self, updates: &Updates, now: std::time::Instant) {
        let cooling = updates.is_cooling_down(now);
        self.set_updates(UpdateInfo::read(updates.control()).with_cooldown(cooling));
    }

    /// Takes the window mode the user picked, if any. Switching modes may close tabs, so the
    /// app decides (and may ask) before calling [`save_window_mode`](Self::save_window_mode).
    /// A locked or unchanged mode is never requested.
    pub fn take_window_mode_request(&mut self) -> Option<WindowMode> {
        self.window_mode_request.take()
    }

    /// Saves the window mode; true when the effective mode is now `mode` (false when the row
    /// is locked or the save failed, see the save error).
    pub fn save_window_mode(&mut self, mode: WindowMode) -> bool {
        self.apply(Edit::WindowMode(mode));
        self.effective.window_mode == mode
    }

    /// Saves whether the built-in scripts are listed, for the switch in the Scripts drawer; true
    /// when the effective value is now `enabled` (false when the save failed, see the save
    /// error).
    pub fn save_builtin_scripts(&mut self, enabled: bool) -> bool {
        self.apply(Edit::BuiltinScripts(enabled));
        self.effective.enable_builtin_scripts == enabled
    }

    /// Saves whether every script trigger is paused, for the check box in the Scripts drawer; true
    /// when the saved value is now `paused` (false when an administrator policy locks the row or
    /// the save failed, see the save error).
    pub fn save_pause_script_triggers(&mut self, paused: bool) -> bool {
        self.apply(Edit::PauseScriptTriggers(paused));
        self.effective.pause_script_triggers == paused
    }

    /// Makes the settings as if an administrator policy forbade (or allowed) script triggers.
    #[cfg(test)]
    pub fn set_forbid_script_triggers_for_test(&mut self, forbidden: bool) {
        self.effective.forbid_script_triggers = forbidden;
    }

    pub fn effective(&self) -> &EffectiveSettings {
        &self.effective
    }

    /// Which settings an administrator policy locks, for features that follow the same policy
    /// (the session editor's locked fields).
    pub fn locked(&self) -> &LockedFields {
        &self.locked
    }

    /// The escape-sequence policy for the current settings; the terminals' shared policy is
    /// updated from this after every change.
    pub fn escape_policy(&self) -> EscapePolicy {
        EscapePolicy::from_settings(
            &self.effective,
            &self.locked,
            self.effective.escape_strict_mode,
        )
    }
}

/// The kind of the popup that asks before a custom theme is deleted.
pub const THEME_DELETE_POPUP: &str = "settings-theme-delete";

/// Width of the section list on the left.
const SECTION_LIST_WIDTH: f32 = 232.0;

/// The widget id of the search box above the section list.
const SEARCH_ID: Id = Id::new("settings-search");

/// The widget id of the scrollable page on the right.
pub(crate) const SCROLL_ID: Id = Id::new("settings-scroll");

fn path_text(path: Option<&Path>) -> String {
    path.map(|p| p.display().to_string()).unwrap_or_default()
}

#[cfg(test)]
mod tests;
