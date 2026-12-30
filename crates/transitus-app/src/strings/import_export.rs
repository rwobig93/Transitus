//! Text for importing and exporting settings and sessions.

use std::path::Path;

use super::chrome::APP_NAME;

// Import and export: the settings section and its window
pub const SECTION_IMPORT_EXPORT: &str = "Import and export";
pub const IMPORT_EXPORT_INTRO: &str = "Export saves sessions, folders, profiles, button bars and, if you choose, credentials to one encrypted file. Import brings them into this install";
pub const BUTTON_EXPORT: &str = "Export...";
pub const BUTTON_IMPORT: &str = "Import...";
pub const IMPORT_NOT_AVAILABLE: &str = "Import is not available yet";
pub const IMPORT_EXPORT_CLOSE_TITLE: &str = "Export running";
pub const IMPORT_EXPORT_CLOSE_PROMPT: &str =
    "The export file has not been written yet. Closing stops the export";
pub const IMPORT_EXPORT_KEEP_WAITING: &str = "Keep waiting";
pub const IMPORT_EXPORT_CLOSE: &str = "Close";
pub const IMPORT_EXPORT_CLOSE_ANYWAY: &str = "Close and stop";

/// The title of the import and export window, after the mode it shows.
pub fn import_export_title(mode: Option<crate::import_export::Direction>) -> String {
    match mode {
        Some(direction) => format!("{} - {APP_NAME}", import_export_mode(direction)),
        None => format!("{SECTION_IMPORT_EXPORT} - {APP_NAME}"),
    }
}

pub const fn import_export_mode(direction: crate::import_export::Direction) -> &'static str {
    match direction {
        crate::import_export::Direction::Export => "Export",
        crate::import_export::Direction::Import => "Import",
    }
}

pub const EXPORT_INTRO: &str =
    "Choose what goes into the file. It is always encrypted with a passphrase you choose for it";
pub const EXPORT_CATEGORIES: &str = "What to export";
pub const EXPORT_CREDENTIALS_NOTE: &str =
    "The passwords and keys the exported sessions and button bars use";
pub const EXPORT_CREDENTIALS_LOCKED: &str = "The vault is locked. Unlock it to include credentials";
pub const EXPORT_CREDENTIALS_NO_VAULT: &str = "Unavailable: there is no credential vault";
pub const EXPORT_CREDENTIALS_UNOPENED: &str = "The vault could not be opened, so credentials, and \
     the vault entries script parameters read, are left out";
pub const EXPORT_UNLOCK: &str = "Unlock";
pub const EXPORT_PREVIEW: &str = "In the file";
pub const EXPORT_PREVIEW_LOADING: &str = "Reading what will be exported...";
pub const EXPORT_PREVIEW_EMPTY: &str = "Nothing to export";
pub const EXPORT_REFERENCED: &str = "Unticked, but included because exported sessions use them";
pub const EXPORT_PROTOCOL_PROFILES_NOTE: &str = "Unticked: a session that uses no profile of its own takes the default profile of the computer that imports the file, which may use another credential or jump host";
pub const EXPORT_UNNAMED: &str = "(no name)";
pub const EXPORT_PASSPHRASE: &str = "Passphrase";
pub const EXPORT_PASSPHRASE_NOTE: &str =
    "Needed to import the file. It cannot be recovered, and it is not your vault master password";
pub const EXPORT_PASSPHRASE_PLACEHOLDER: &str = "Passphrase";
pub const EXPORT_CONFIRM_PLACEHOLDER: &str = "Passphrase again";
pub const EXPORT_BUTTON: &str = "Export...";
pub const EXPORT_SAVE_TITLE: &str = "Save the export file";
pub const EXPORT_FILE_NAME: &str = "transitus-export.txexport";
pub const EXPORT_FILE_FILTER: &str = "Transitus export";
pub const EXPORT_PICKING: &str = "Choose where to save the file";
pub const EXPORT_RUNNING: &str = "Encrypting and writing the file...";
pub const EXPORT_NOTHING_SELECTED: &str = "Nothing is selected to export";
pub const EXPORT_PREVIEW_PENDING: &str = "Wait until the list of what will be exported is ready";
pub const EXPORT_PASSPHRASE_EMPTY: &str = "Enter a passphrase";
pub const EXPORT_PASSPHRASE_MISMATCH: &str = "The two passphrases differ";
pub const EXPORT_VAULT_LOCKED: &str =
    "The vault is locked, so credentials cannot be exported. Unlock it or untick Credentials";
pub const EXPORT_CANCELLED: &str = "The export was stopped before the file was written";
pub const EXPORT_INTERRUPTED: &str = "The export stopped unexpectedly. Nothing was written";
pub const EXPORT_NO_DATA_FOLDER: &str = "the data folder is not known";
pub const EXPORT_DONE: &str = "Export finished";
pub const EXPORT_ANOTHER: &str = "Export again";

pub fn export_passphrase_too_short(typed: usize) -> String {
    format!(
        "With credentials the passphrase needs at least {} characters ({typed} so far)",
        transitus_import::MIN_CREDENTIAL_PASSPHRASE_CHARS
    )
}

pub fn export_failed(reason: &str) -> String {
    format!("The export failed: {reason}")
}

pub fn export_done(path: &Path, total: usize) -> String {
    let items = if total == 1 { "item" } else { "items" };
    format!("Saved {total} {items} to {}", path.display())
}

pub const fn export_category(category: crate::import_export::service::Category) -> &'static str {
    use crate::import_export::service::Category;
    match category {
        Category::FoldersAndSessions => "Folders and sessions",
        Category::ColorProfiles => "Color profiles",
        Category::HighlightProfiles => "Highlight profiles",
        Category::KeepaliveProfiles => "Keepalive profiles",
        Category::KeyMappingProfiles => "Key mapping profiles",
        Category::SshConfigProfiles => "SSH config profiles",
        Category::ProtocolProfiles => "Protocol profiles",
        Category::ButtonBars => "Button bars",
        Category::BroadcastGroups => "Broadcast groups",
        Category::BarAssignments => "Button bar assignments",
        Category::Settings => "Settings",
        Category::ScriptSettings => "Script settings",
        Category::Credentials => "Credentials",
    }
}

/// The name of a setting in a settings export or import.
pub const fn setting_label(key: transitus_import::SettingKey) -> &'static str {
    use transitus_import::SettingKey;
    match key {
        SettingKey::Theme => "Theme",
        SettingKey::ConnectBarChord => "Connect bar shortcut",
        SettingKey::TooltipDelay => "Tooltip delay",
        SettingKey::ConnectConfirm => "Confirm connect above",
        SettingKey::UpdateMode => "Update mode",
        SettingKey::UpdateChecks => "Background update checks",
        SettingKey::VaultIdleLock => "Vault idle lock",
        SettingKey::LockOnScreenLock => "Lock the vault on screen lock and sleep",
        SettingKey::CloseTabOnDisconnect => "Close tab on disconnect",
        SettingKey::ConfirmCloseLiveSessions => "Ask before closing live sessions",
        SettingKey::CollapseSessionListOnOpen => "Collapse session list on open",
        SettingKey::EditorCollapseSections => "Collapse editor sections",
        SettingKey::EditorExpandOnSearch => "Expand sections that match a search",
        SettingKey::ClearScrollbackOnReconnect => "Clear session scrollback on reconnect",
        SettingKey::HistoryMax => "Session history size",
        SettingKey::HistoryClearOnExit => "Clear session history on exit",
        SettingKey::MarkDownloads => "Mark downloaded files",
        SettingKey::SessionLogRetention => "Session log retention",
        SettingKey::AppLogRetention => "App log retention",
        SettingKey::Osc52Policy => "OSC 52 clipboard writes",
        SettingKey::Proxy => "Proxy",
        SettingKey::HostKeyTofu => "SSH: ask about unknown hosts",
        SettingKey::HostKeyStrictKex => "SSH: require strict key exchange",
        SettingKey::HostKeyLegacyAlgorithms => "SSH: accept legacy host key algorithms",
        SettingKey::SessionLogNameFormat => "Session log file name",
    }
}

/// A preview line for the default bar of the exported assignments.
pub fn export_default_bar(bar: &str) -> String {
    format!("Default bar: {bar}")
}

/// A preview line for the bar one exported session shows.
pub fn export_session_bar(session: &str, bar: &str) -> String {
    format!("{session}: {bar}")
}

/// One setting an import would change; an administrator-managed one is left alone.
pub fn import_setting_change(
    key: transitus_import::SettingKey,
    old: &str,
    new: &str,
    locked: bool,
) -> String {
    let label = setting_label(key);
    if locked {
        format!("{label}: {old} (managed by an administrator, stays; the file has {new})")
    } else {
        format!("{label}: {old} to {new}")
    }
}

/// The settings an import changed or left alone, by name.
pub fn import_settings_line(label: &str, names: &[&str]) -> String {
    format!("{label}: {}", names.join(", "))
}

/// One script of an imported script settings section; a script that is not installed here keeps
/// nothing, and triggers that cannot be used leave the ones here as they are.
pub fn import_script_change(
    change: &transitus_import::ScriptChange,
    vault_unopened: bool,
) -> String {
    use transitus_import::ScriptState;
    let id = change.id.as_str();
    let scoped = match change.scopes_added {
        0 => String::new(),
        1 => "; defaults for 1 more session or protocol profile".to_owned(),
        added => format!("; defaults for {added} more sessions or protocol profiles"),
    };
    let scoped = match change.vault_unmatched.as_slice() {
        [] => scoped,
        names => {
            let problem = if vault_unopened {
                "the vault could not be opened, so the vault entry cannot be looked up"
            } else {
                "the vault entry is not found here"
            };
            let names = names
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{scoped}; {problem} for {names}, which use their next default")
        }
    };
    const KEPT: &str =
        "the triggers here stay because the ones of the file or the ones here cannot be used";
    match change.state {
        ScriptState::Changed if change.triggers_dropped => {
            format!("{id}: choices change{scoped}; {KEPT}")
        }
        ScriptState::Changed => format!("{id}: choices change{scoped}"),
        ScriptState::Same if change.triggers_dropped => format!("{id}: same as here; {KEPT}"),
        ScriptState::Same => format!("{id}: same as here"),
        ScriptState::Missing => format!("{id}: not installed here, skipped"),
    }
}

const fn item_kind_plural(kind: transitus_import::ItemKind) -> &'static str {
    use transitus_import::ItemKind;
    match kind {
        ItemKind::Folder => "Folders",
        ItemKind::Session => "Sessions",
        ItemKind::ColorProfile => "Color profiles",
        ItemKind::HighlightProfile => "Highlight profiles",
        ItemKind::KeepaliveProfile => "Keepalive profiles",
        ItemKind::KeyMappingProfile => "Key mapping profiles",
        ItemKind::SshConfigProfile => "SSH config profiles",
        ItemKind::ProtocolProfile => "Protocol profiles",
        ItemKind::ButtonBar => "Button bars",
        ItemKind::BroadcastGroup => "Broadcast groups",
        ItemKind::BarAssignments => "Button bar assignments",
        ItemKind::Settings => "Settings",
        ItemKind::ScriptSettings => "Script settings",
        ItemKind::Credential => "Credentials",
    }
}

/// A preview group's header; the marker says whether its names are shown.
pub fn export_group(kind: transitus_import::ItemKind, count: usize, expanded: bool) -> String {
    let marker = if expanded { "\u{25BE}" } else { "\u{25B8}" };
    format!("{marker} {}", export_group_count(kind, count))
}

pub fn export_group_count(kind: transitus_import::ItemKind, count: usize) -> String {
    format!("{}: {count}", item_kind_plural(kind))
}

pub const IMPORT_INTRO: &str = "Choose where to import from. Nothing changes until you have checked the preview and pressed Import";
pub const IMPORT_SOURCE: &str = "Source";
pub const IMPORT_FROM: &str = "Import from";
pub const IMPORT_READ: &str = "Read";
pub const IMPORT_BROWSE: &str = "Browse...";
pub const IMPORT_PASSPHRASE: &str = "Passphrase of the export file";
pub const IMPORT_REMMINA_PASSWORDS: &str = "Import saved passwords";
pub const IMPORT_REMMINA_PASSWORDS_NOTE: &str = "Remmina's remmina.pref holds the key its saved passwords are encrypted with. They are decrypted in memory and go straight into the vault, which must be unlocked";
pub const IMPORT_USERNAMES: &str = "Import user names";
pub const IMPORT_USERNAMES_NOTE: &str =
    "The SSH login names of the source are saved as the user name of each imported session";
pub const IMPORT_PREF_PLACEHOLDER: &str = "Path to remmina.pref";
pub const IMPORT_PREVIEW_BUTTON: &str = "Preview";
pub const IMPORT_READING: &str = "Reading the source...";
pub const IMPORT_PICKING: &str = "Choose in the dialog";
pub const IMPORT_PICK_FILE: &str = "Choose the file to import";
pub const IMPORT_PICK_FOLDER: &str = "Choose the folder to import";
pub const IMPORT_FILTER_SECURECRT: &str = "SecureCRT export or session";
pub const IMPORT_FILTER_PUTTY: &str = "Registry export";
pub const IMPORT_FILTER_REMMINA: &str = "Remmina profile";
pub const IMPORT_FILTER_PREF: &str = "Remmina settings";
pub const IMPORT_FILE_EMPTY: &str = "Enter or choose a file";
pub const IMPORT_FOLDER_EMPTY: &str = "Enter or choose a folder";
pub const IMPORT_PREF_EMPTY: &str =
    "Enter or choose remmina.pref, or untick Import saved passwords";
#[cfg(not(windows))]
pub const IMPORT_REGISTRY_WINDOWS: &str = "the registry exists only on Windows";
pub const IMPORT_ITEMS: &str = "What the source holds";
pub const IMPORT_NOTHING: &str = "The source holds nothing to import";
pub const IMPORT_CONFLICTS: &str = "Conflicts";
pub const IMPORT_CONFLICTS_NOTE: &str = "These items exist with other content. Skip keeps yours, Rename imports a copy named \"(imported)\", Overwrite replaces yours. Credentials cannot be renamed";
pub const IMPORT_ALL: &str = "Apply to all";
pub const IMPORT_CHOOSE: &str = "Choose...";
pub const IMPORT_UNMAPPED: &str = "Not imported";
pub const IMPORT_UNMAPPED_NOTE: &str =
    "Fields Transitus has no place for. Only their names are listed, never their values";
pub const IMPORT_HOST_KEYS: &str = "PuTTY host keys";
pub const IMPORT_HOST_KEYS_NOTE: &str = "These are the host keys PuTTY trusts. Unless you tick the box below none of them is trusted here, and Transitus asks about each host when you first connect";
pub const IMPORT_TRUST_HOST_KEYS: &str = "Trust these host keys";
pub const IMPORT_TRUST_HOST_KEYS_NOTE: &str = "Adds them to the host keys Transitus trusts, so these hosts connect without the first-connect question. Tick it only when you trust the computer the keys come from";
pub const IMPORT_HOST_KEYS_NO_FOLDER: &str = "there is no data folder to keep host keys in";

/// The line on the import result about the PuTTY host keys.
pub fn import_host_keys_result(outcome: &crate::import_export::service::HostKeyOutcome) -> String {
    use crate::import_export::service::HostKeyOutcome;
    match outcome {
        HostKeyOutcome::Trusted {
            added,
            already_present,
            skipped,
        } => format!(
            "Host keys trusted: {added} added, {already_present} already trusted, {skipped} could not be converted"
        ),
        HostKeyOutcome::Failed(reason) => {
            format!("The host keys were not trusted ({reason}); the rest of the import is done")
        }
    }
}
pub const IMPORT_DEFAULTS: &str = "Default profiles";
pub const IMPORT_DEFAULTS_OPTION: &str =
    "Make the imported default profiles the defaults on this computer";
pub const IMPORT_DEFAULTS_NOTE: &str = "The file names the profile that was the default of a protocol where it was exported. Left unticked, they are imported as ordinary profiles and the defaults here stay as they are";
pub const IMPORT_SETTINGS: &str = "Settings";
pub const IMPORT_SETTINGS_OPTION: &str = "Apply imported settings";
pub const IMPORT_SETTINGS_NOTE: &str = "The file holds settings. Left unticked, the settings here stay as they are. Settings an administrator manages are never changed";
pub const IMPORT_SETTINGS_SAME: &str = "The settings in the file match the ones here";
pub const IMPORT_SCRIPTS: &str = "Script settings and triggers";
pub const IMPORT_SCRIPTS_OPTION: &str = "Apply script settings and triggers";
pub const IMPORT_SCRIPTS_NOTE: &str = "Triggers start scripts on their own. Script settings apply to the scripts installed here; secret bindings are never part of a file";
pub const IMPORT_RISKS: &str = "Check before importing";
pub const IMPORT_RISKS_NOTE: &str =
    "What the new and changed items send, run, forward, route or share once used";
pub const IMPORT_SETTINGS_APPLIED: &str = "Settings changed";
pub const IMPORT_SETTINGS_LOCKED: &str = "Settings left alone (managed by an administrator)";
pub const IMPORT_SCRIPTS_APPLIED: &str = "Script settings changed";
pub const IMPORT_SCRIPTS_MISSING: &str = "Script settings skipped (script not installed here)";
pub const IMPORT_CREDENTIALS: &str = "Credentials";
pub const IMPORT_CREDENTIALS_LOCKED: &str =
    "The vault is locked. Unlock it to check and import them, or import without them";
pub const IMPORT_CREDENTIALS_NO_VAULT: &str =
    "There is no credential vault, so they can only be left out";
pub const IMPORT_CREDENTIALS_UNOPENED: &str =
    "The vault could not be opened, so they can only be left out";
pub const IMPORT_WITHOUT_CREDENTIALS: &str = "Import without credentials";
pub const IMPORT_BUTTON: &str = "Import";
pub const IMPORT_BACK: &str = "Back";
pub const IMPORT_APPLYING: &str = "Importing...";
pub const IMPORT_DONE: &str = "Import finished";
pub const IMPORT_DONE_NOTE: &str = "Imported sessions show in the session tree";
pub const IMPORT_MORE: &str = "Import more";
pub const IMPORT_FAILED_TITLE: &str = "Import failed";
pub const IMPORT_ADDED: &str = "Added";
pub const IMPORT_OVERWRITTEN: &str = "Overwritten";
pub const IMPORT_RENAMED: &str = "Imported as copies";
pub const IMPORT_SKIPPED: &str = "Skipped";
pub const IMPORT_NOT_IMPORTED: &str = "Fields not imported";
pub const IMPORT_VAULT_LOCKED: &str =
    "The vault is locked, so credentials cannot be imported. Unlock it or import without them";
pub const IMPORT_CANCELLED: &str = "The import was stopped before anything was written";
pub const IMPORT_INTERRUPTED: &str = "The import stopped unexpectedly. Nothing was written";
pub const IMPORT_CLOSE_TITLE: &str = "Import running";
pub const IMPORT_CLOSE_PROMPT: &str = "Closing stops the import if it has not started writing. Once it writes, it finishes, all or nothing";

pub fn import_read_failed(reason: &str) -> String {
    format!("The source could not be read: {reason}")
}

pub fn import_check_failed(reason: &str) -> String {
    format!("The import cannot go ahead: {reason}")
}

pub fn import_failed(reason: &str) -> String {
    format!("The import failed: {reason}")
}

pub const fn import_source(kind: crate::import_export::import_wizard::SourceKind) -> &'static str {
    use crate::import_export::import_wizard::SourceKind;
    match kind {
        SourceKind::Transitus => "Transitus export file",
        SourceKind::SecureCrt => "SecureCRT",
        SourceKind::Putty => "PuTTY",
        SourceKind::Remmina => "Remmina",
        SourceKind::SshConfig => "OpenSSH config",
    }
}

pub const fn import_origin(
    kind: crate::import_export::import_wizard::SourceKind,
    origin: crate::import_export::import_wizard::Origin,
) -> &'static str {
    use crate::import_export::import_wizard::{Origin, SourceKind};
    match (kind, origin) {
        (SourceKind::SecureCrt, Origin::Folder) => "The Config or Sessions folder",
        (SourceKind::SecureCrt, Origin::File) => "An Export Settings XML file or one session file",
        (SourceKind::Putty, Origin::Registry) => "The Windows registry",
        (SourceKind::Putty, Origin::File) => "A .reg export",
        (SourceKind::Putty, Origin::Folder) => "A PuTTY folder (~/.putty)",
        (SourceKind::Remmina, Origin::Folder) => "A folder of profiles",
        (SourceKind::Remmina, Origin::File) => "One .remmina profile",
        (_, Origin::Folder) => "A folder",
        (_, Origin::File | Origin::Registry) => "A file",
    }
}

pub const fn import_path_placeholder(
    origin: crate::import_export::import_wizard::Origin,
) -> &'static str {
    match origin {
        crate::import_export::import_wizard::Origin::Folder => "Path to the folder",
        _ => "Path to the file",
    }
}

/// What to choose for a source, under its path.
pub const fn import_source_note(
    kind: crate::import_export::import_wizard::SourceKind,
    origin: crate::import_export::import_wizard::Origin,
) -> &'static str {
    use crate::import_export::import_wizard::{Origin, SourceKind};
    match (kind, origin) {
        (SourceKind::Transitus, _) => {
            "A .txexport file saved by Export, and the passphrase it was saved with"
        }
        (SourceKind::SecureCrt, Origin::Folder) => {
            "SecureCRT keeps it in %APPDATA%\\VanDyke\\Config on Windows and ~/.vandyke/SecureCRT/Config on Linux. Passwords are not imported"
        }
        (SourceKind::SecureCrt, _) => {
            "The XML file of Tools > Export Settings, or one session .ini file. Passwords are not imported"
        }
        (SourceKind::Putty, Origin::Registry) => "The sessions PuTTY saved for your Windows user",
        (SourceKind::Putty, Origin::File) => {
            "A file saved with regedit's Export of HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY"
        }
        (SourceKind::Putty, _) => "The folder that holds PuTTY's sessions folder",
        (SourceKind::Remmina, Origin::Folder) => {
            "Every .remmina profile in the folder, normally ~/.local/share/remmina"
        }
        (SourceKind::Remmina, _) => "One .remmina profile",
        (SourceKind::SshConfig, _) => {
            "An OpenSSH client configuration, normally ~/.ssh/config. Its Include files are read too"
        }
    }
}

pub const fn import_resolution(resolution: transitus_import::ConflictResolution) -> &'static str {
    use transitus_import::ConflictResolution;
    match resolution {
        ConflictResolution::Skip => "Skip",
        ConflictResolution::Rename => "Rename",
        ConflictResolution::Overwrite => "Overwrite",
    }
}

const fn item_kind_singular(kind: transitus_import::ItemKind) -> &'static str {
    use transitus_import::ItemKind;
    match kind {
        ItemKind::Folder => "Folder",
        ItemKind::Session => "Session",
        ItemKind::ColorProfile => "Color profile",
        ItemKind::HighlightProfile => "Highlight profile",
        ItemKind::KeepaliveProfile => "Keepalive profile",
        ItemKind::KeyMappingProfile => "Key mapping profile",
        ItemKind::SshConfigProfile => "SSH config profile",
        ItemKind::ProtocolProfile => "Protocol profile",
        ItemKind::ButtonBar => "Button bar",
        ItemKind::BroadcastGroup => "Broadcast group",
        ItemKind::BarAssignments => "Button bar assignments",
        ItemKind::Settings => "Settings",
        ItemKind::ScriptSettings => "Script settings",
        ItemKind::Credential => "Credential",
    }
}

/// One previewed item: its kind and name; the one item of a kind without names is just the kind.
pub fn import_item(kind: transitus_import::ItemKind, name: &str) -> String {
    if kind.is_singleton() {
        return item_kind_singular(kind).to_owned();
    }
    format!("{}: {name}", item_kind_singular(kind))
}

pub fn import_host_key(host: &str, port: u16, algorithm: &str) -> String {
    format!("{host}:{port} ({algorithm})")
}

pub fn import_summary(new: usize, identical: usize, conflicts: usize) -> String {
    let conflicts_word = if conflicts == 1 {
        "conflict"
    } else {
        "conflicts"
    };
    format!("{new} new, {identical} identical (skipped), {conflicts} {conflicts_word}")
}

/// A preview group's header; the marker says whether its lines are shown.
pub fn import_group(
    group: crate::import_export::import_wizard::Group,
    count: usize,
    expanded: bool,
) -> String {
    use crate::import_export::import_wizard::Group;
    let marker = if expanded { "\u{25BE}" } else { "\u{25B8}" };
    let label = match group {
        Group::New => "New",
        Group::Identical => "Identical, skipped",
        Group::Unmapped => "Fields",
        Group::HostKeys => "Host keys",
    };
    format!("{marker} {label}: {count}")
}

pub fn import_unmapped_field(field: &str, count: usize) -> String {
    format!("{field} ({count})")
}

pub fn import_more(count: usize) -> String {
    format!("and {count} more")
}

pub fn import_more_conflicts(count: usize) -> String {
    let word = if count == 1 { "conflict" } else { "conflicts" };
    format!("and {count} more {word}, which follow Apply to all")
}

pub fn import_unresolved(count: usize) -> String {
    let word = if count == 1 {
        "conflict needs"
    } else {
        "conflicts need"
    };
    format!("{count} {word} a choice before Import")
}

pub fn import_credentials_waiting(count: usize) -> String {
    let word = if count == 1 {
        "credential"
    } else {
        "credentials"
    };
    format!("The source holds {count} {word}")
}

pub fn import_count(label: &str, count: usize) -> String {
    format!("{label}: {count}")
}
pub const FOLDER_SCRIPTS: &str = "Scripts";
pub const FOLDER_SESSION_LOGS: &str = "Session logs";
pub const FOLDER_THEMES: &str = "Themes";

pub fn folder_open_failed(reason: &str) -> String {
    format!("The folder could not be opened: {reason}")
}

pub fn link_open_failed(reason: &str) -> String {
    format!("The link could not be opened: {reason}")
}
