//! Text for the vault and the credential manager.

use std::path::Path;

use transitus_core::model::CredentialRef;

use crate::dialogs::vault_manager::{EntryChoice, KeyFailure, Uses};
use crate::dialogs::vault_setup::{MIN_PASSWORD_CHARS, PasswordProblem, SetupFailure};

use super::chrome::APP_NAME;
use super::credential_label;

// Vault unlock
pub const VAULT_LOCKED_BUTTON: &str = "Vault: locked";
pub const VAULT_LOCK_BUTTON: &str = "Lock vault";
pub const VAULT_UNLOCK_TITLE: &str = "Unlock the credential vault";
pub const VAULT_UNLOCK_PASSWORD_INTRO: &str = "Type the vault's master password. With Skip the vault stays locked and connections ask for their passwords";
pub const VAULT_UNLOCK_KEYRING_INTRO: &str = "This vault opens with a key kept in your system keyring. With Skip the vault stays locked and connections ask for their passwords";
pub const VAULT_UNLOCK_UNAVAILABLE: &str =
    "This vault has no key slot this window can open, so connections ask for their passwords";
pub const VAULT_UNLOCK_PLACEHOLDER: &str = "Master password";
pub const VAULT_UNLOCK_BUTTON: &str = "Unlock";
pub const VAULT_UNLOCK_SKIP: &str = "Skip";
pub const VAULT_UNLOCK_USE_CREDENTIALS: &str = "Enter credentials instead";
pub const VAULT_UNLOCK_PASSWORD_ON_DEMAND_INTRO: &str = "A connection needs a stored credential. Type the vault's master password to use it, or enter credentials instead: the vault stays locked and the connections waiting now ask for their own login, used once";
pub const VAULT_UNLOCK_KEYRING_ON_DEMAND_INTRO: &str = "A connection needs a stored credential. Unlock the vault, whose key is kept in your system keyring, to use it, or enter credentials instead: the vault stays locked and the connections waiting now ask for their own login, used once";
pub const VAULT_UNLOCK_CLOSE: &str = "Close";
pub const VAULT_UNLOCK_BUSY: &str = "Unlocking...";
pub const VAULT_UNLOCK_INTERRUPTED: &str = "the unlock was interrupted";
pub const VAULT_UNLOCK_LOCKED_AGAIN: &str =
    "the vault was locked again while it was being unlocked";
pub const VAULT_UNLOCK_NO_VAULT: &str = "there is no vault";
pub const SECTION_VAULT: &str = "Credential vault";
pub const LABEL_VAULT_IDLE_LOCK: &str = "Lock vault when idle";
pub const LABEL_VAULT_SCREEN_LOCK: &str = "Lock vault on screen lock or sleep";
pub const VAULT_SCREEN_LOCK_ENABLE: &str =
    "Lock the vault when the screen locks or the machine sleeps";

pub fn vault_wrong_password(failures: u32) -> String {
    if failures == 1 {
        "Wrong password (1 failed attempt)".to_owned()
    } else {
        format!("Wrong password ({failures} failed attempts)")
    }
}

pub fn vault_unlock_failed(reason: &str) -> String {
    format!("The vault could not be unlocked: {reason}")
}

// Credential source unlock
pub const SOURCE_UNLOCK_TITLE: &str = "Unlock a credential source";
pub const SOURCE_UNLOCK_PLACEHOLDER: &str = "Password";
pub const SOURCE_UNLOCK_PLACEHOLDER_OPTIONAL: &str =
    "Password (empty when the key file alone opens it)";
pub const SOURCE_UNLOCK_INTERRUPTED: &str = "the unlock was interrupted";
pub const SOURCE_UNLOCK_GONE: &str = "the credential source is no longer set up";
/// A stored credential links to a source the administrator policy blocks: RDP and VNC dialogs
/// and the button bar say so instead of "locked or not available".
pub const CREDENTIAL_SOURCE_BLOCKED: &str =
    "The stored credential comes from a credential source that is blocked by policy";

/// The source unlock dialog's intro for source `name`; `on_demand` when a connection asked.
pub fn source_unlock_intro(name: &str, on_demand: bool) -> String {
    if on_demand {
        format!(
            "A connection needs a credential from {name}. Type its password to use it, or enter credentials instead: the source stays locked and the connections waiting now ask for their own login, used once"
        )
    } else {
        format!("Type the password of {name}. With Skip it stays locked")
    }
}

pub fn source_unlock_failed(reason: &str) -> String {
    format!("The credential source could not be unlocked: {reason}")
}

// Credential manager: sources tab, link picker and source badges
pub const VAULT_MANAGER_TAB_SOURCES: &str = "Sources";
pub const VAULT_MANAGER_ADD_FROM_SOURCE: &str = "Add from source...";
pub const VAULT_MANAGER_LINK_ADDED: &str =
    "The credential was added. Its secret stays in the source";
pub const VAULT_ENTRY_LINKED_SECRET: &str = "Secret";

/// The badge a credential that reads its secret from an external source carries.
pub const fn source_badge(kind: Option<transitus_vault::SourceKind>) -> &'static str {
    match kind {
        Some(transitus_vault::SourceKind::KeePass) => "KeePass",
        Some(transitus_vault::SourceKind::BitwardenCli) => "Bitwarden",
        None => "External",
    }
}

pub fn credential_with_source(name: &str, badge: &str) -> String {
    format!("{name} [{badge}]")
}

pub fn vault_entry_linked_note(badge: &str) -> String {
    format!(
        "The secret stays in the {badge} source and is read from it each time it is used; it cannot be changed here"
    )
}

pub fn vault_entry_linked_value(badge: &str) -> String {
    format!("Read from {badge} when used")
}

pub const LINK_PICKER_TITLE: &str = "Add from a credential source";
pub const LINK_PICKER_NOTE: &str = "Adds a credential that reads its secret from the source each time it is used. Only its title and user name are kept in the vault";
pub const LINK_PICKER_SOURCE: &str = "Source";
pub const LINK_PICKER_QUERY: &str = "Search";
pub const LINK_PICKER_QUERY_PLACEHOLDER: &str = "Part of the item's title";
pub const LINK_PICKER_SEARCH: &str = "Search";
pub const LINK_PICKER_SEARCHING: &str = "Searching...";
pub const LINK_PICKER_NO_RESULTS: &str = "No item matches";
pub const LINK_PICKER_NO_SOURCES: &str =
    "No credential source is in use. Add one on the Sources tab first";
pub const LINK_PICKER_LOCKED: &str = "The source is locked. Unlock it, then search again";

pub fn link_picker_failed(reason: &str) -> String {
    format!("The source could not be searched: {reason}")
}

pub fn link_picker_item(title: &str, username: Option<&str>) -> String {
    match username {
        Some(username) => credential_with_username(title, username),
        None => title.to_owned(),
    }
}

pub const SOURCES_EMPTY: &str = "No credential sources yet. A source lets you use passwords stored in a KeePass database or a Bitwarden account without copying them into the vault";
pub const SOURCES_SEARCH: &str = "Search name, kind or path";
pub const SOURCES_NO_MATCHES: &str = "No source matches the search";
pub const SOURCES_NEW_TITLE: &str = "New credential source";
pub const SOURCES_EDIT_TITLE: &str = "Edit credential source";
pub const SOURCES_NAME: &str = "Name";
pub const SOURCES_NAME_PLACEHOLDER: &str = "Work passwords";
pub const SOURCES_KIND: &str = "Kind";
pub const SOURCES_DATABASE: &str = "Database";
pub const SOURCES_DATABASE_PLACEHOLDER: &str = "Full path of the .kdbx file";
pub const SOURCES_KEY_FILE: &str = "Key file";
pub const SOURCES_KEY_FILE_PLACEHOLDER: &str = "Optional, full path";
pub const SOURCES_EXECUTABLE: &str = "bw program";
pub const SOURCES_EXECUTABLE_PLACEHOLDER: &str = "Empty finds bw on PATH";
pub const SOURCES_DATA_DIR: &str = "bw data";
pub const SOURCES_CUSTOM_DIR: &str = "Folder";
pub const SOURCES_CUSTOM_DIR_PLACEHOLDER: &str = "Full path of the folder";
pub const SOURCES_UNLOCK_MODE: &str = "Unlock";
pub const SOURCES_UNLOCK_ENTRY: &str = "Password entry";
pub const SOURCES_UNLOCK_ASK_NOTE: &str =
    "You are asked for the password when a connection needs the source";
pub const SOURCES_UNLOCK_ENTRY_NOTE: &str = "The password is read from that vault entry when the source is used, so scripts and reconnects can unlock it too";
pub const SOURCES_BROWSE: &str = "Browse...";
pub const SOURCES_UNLOCK: &str = "Unlock source";
pub const SOURCES_LOCK: &str = "Lock source";
pub const SOURCES_POLICY_KINDS: &str = "Your administrator does not allow every kind of source";
pub const SOURCES_POLICY_NO_KINDS: &str =
    "Your administrator does not allow any kind of credential source, so none can be added";
pub const SOURCES_POLICY_EXECUTABLE: &str =
    "Your administrator chose the bw program; it cannot be changed here";
pub const SOURCES_BW_DETECTING: &str = "Looking for bw...";
pub const SOURCES_BW_NOT_FOUND: &str =
    "bw was not found. Install the Bitwarden CLI or choose its file";
pub const SOURCES_ISOLATED_NOTE: &str = "bw keeps this source's data in a folder of its own, so locking it never locks your own bw sessions";
pub const SOURCES_USER_DEFAULT_WARNING: &str = "Warning: locking this source also locks every bw session you use in your own terminals, because they share one data folder";
pub const SOURCES_LOGIN_HEADING: &str =
    "Sign in once by running this in a terminal, then unlock the source here";
pub const SOURCES_LOGIN_COPY: &str = "Copy command";
pub const SOURCES_LOGIN_UNAVAILABLE: &str =
    "Choose the bw program first to get the sign-in command";
pub const SOURCES_LOGIN_USER_DEFAULT: &str =
    "Sign in with `bw login` in your own terminal, then unlock the source here";
pub const SOURCES_DELETE_TITLE: &str = "Delete credential source";
pub const SOURCES_UNLOCK_ENTRY_REFUSED: &str =
    "That entry cannot unlock a source: choose a stored password, not a linked credential";
pub const SOURCES_PICK_DATABASE_TITLE: &str = "Choose the KeePass database";
pub const SOURCES_PICK_KEY_TITLE: &str = "Choose the key file";
pub const SOURCES_PICK_EXECUTABLE_TITLE: &str = "Choose the bw program";
pub const SOURCES_PICK_DIR_TITLE: &str = "Choose the folder for bw's data";
pub const SOURCES_DATABASE_FILTER: &str = "KeePass databases";
pub const SOURCES_NAME_REQUIRED: &str = "Give the source a name";
pub const SOURCES_DATABASE_REQUIRED: &str = "Give the full path of the database";
pub const SOURCES_CUSTOM_DIR_REQUIRED: &str = "Give the full path of the folder";
pub const SOURCES_UNLOCK_ENTRY_REQUIRED: &str = "Choose the password entry that unlocks the source";

pub const fn sources_kind(kind: crate::dialogs::vault_manager::KindChoice) -> &'static str {
    use crate::dialogs::vault_manager::KindChoice;
    match kind {
        KindChoice::KeePass => "KeePass database",
        KindChoice::Bitwarden => "Bitwarden CLI",
    }
}

pub const fn sources_data_dir(mode: crate::dialogs::vault_manager::DataDirChoice) -> &'static str {
    use crate::dialogs::vault_manager::DataDirChoice;
    match mode {
        DataDirChoice::Isolated => "Its own folder (recommended)",
        DataDirChoice::UserDefault => "The bw default folder",
        DataDirChoice::Custom => "A folder I choose",
    }
}

pub const fn sources_unlock_mode(
    mode: crate::dialogs::vault_manager::UnlockChoice,
) -> &'static str {
    use crate::dialogs::vault_manager::UnlockChoice;
    match mode {
        UnlockChoice::Ask => "Ask me for the password",
        UnlockChoice::VaultEntry => "Use a password stored in the vault",
    }
}

pub fn sources_state(state: &crate::dialogs::vault_manager::SourceStateText) -> String {
    use crate::dialogs::vault_manager::SourceStateText;
    match state {
        SourceStateText::Locked => "Locked".to_owned(),
        SourceStateText::Unlocked => "Unlocked".to_owned(),
        SourceStateText::Unavailable(reason) => format!("Unavailable: {reason}"),
        SourceStateText::Blocked => "Blocked by policy".to_owned(),
        SourceStateText::NotInUse => "Not in use".to_owned(),
    }
}

pub fn sources_row(name: &str, kind: &str, state: &str) -> String {
    format!("{name} - {kind} - {state}")
}

pub fn sources_bw_found(path: &Path, version: Option<&str>) -> String {
    match version {
        Some(version) => format!("bw {version} at {}", path.display()),
        None => format!("bw at {}", path.display()),
    }
}

pub fn sources_problem(error: &transitus_core::model::CredentialSourceError) -> String {
    use transitus_core::model::CredentialSourceError;
    match error {
        CredentialSourceError::EmptyName => SOURCES_NAME_REQUIRED.to_owned(),
        CredentialSourceError::DuplicateId(_) => {
            "Another source already has this identity".to_owned()
        }
        CredentialSourceError::NotAbsolute { path, .. } => {
            format!("`{}` is not a full path", path.display())
        }
    }
}

pub fn sources_unreadable(reason: &str) -> String {
    format!("The credential sources could not be read, so they cannot be changed: {reason}")
}

pub fn sources_save_failed(reason: &str) -> String {
    format!("The credential sources could not be saved: {reason}")
}

pub fn sources_delete_question(name: &str, linked: usize) -> String {
    match linked {
        0 => format!("Delete the credential source {name}?"),
        1 => format!(
            "Delete the credential source {name}? One credential links to it and cannot be read until the source is added again"
        ),
        count => format!(
            "Delete the credential source {name}? {count} credentials link to it and cannot be read until the source is added again"
        ),
    }
}

pub fn vault_open_failed(reason: &str) -> String {
    format!("The credential vault could not be opened, so Transitus runs without it: {reason}")
}

pub const VAULT_UNOPENED_BUTTON: &str = "Vault: cannot be opened";
pub const EDITOR_VAULT_UNOPENED: &str =
    "The vault could not be opened, so its credentials cannot be picked";

pub fn credential_unopened_label(id: CredentialRef) -> String {
    format!("{} (vault cannot be opened, kept)", credential_label(id))
}

/// Why a tagged session without a credential of its own is not connected while the vault cannot be
/// opened.
pub const VAULT_TAGS_UNREADABLE: &str = "the vault could not be opened, so the credential the \
     session's tags choose is not known. Give the session a credential of its own or None, use \
     One-time connect with a credential you type, or make the vault readable and start Transitus \
     again";

/// Why a script or the local API does not connect such a session before the vault's first unlock.
pub const VAULT_TAGS_LOCKED_UNATTENDED: &str = "the vault is locked, so the credential the \
     session's tags choose is not known. A script or the local API does not connect such a \
     session: unlock the vault once, or give the session a credential of its own or None";

// Vault creation and the credential manager
pub const VAULT_CREATE_BUTTON: &str = "Create vault";
pub const VAULT_MANAGE_BUTTON: &str = "Credentials";
pub const VAULT_CREATED: &str = "The vault was created and is in use";
pub const VAULT_SETUP_TITLE: &str = "Create a credential vault";
pub const VAULT_SETUP_INTRO: &str =
    "The vault keeps passwords and keys encrypted on this computer. Choose how it opens";
pub const VAULT_SETUP_PASSWORD: &str = "With a master password";
pub const VAULT_SETUP_KEYRING: &str = "With the system keyring";
pub const VAULT_SETUP_PASSWORD_PLACEHOLDER: &str = "Master password";
pub const VAULT_SETUP_CONFIRM_PLACEHOLDER: &str = "Master password again";
pub const VAULT_SETUP_NO_RECOVERY: &str =
    "Nothing opens the vault without this password, and it cannot be recovered";
pub const VAULT_SETUP_KEYRING_NOTE: &str = "The vault's key is kept in your system keyring (Windows Credential Manager or the Secret Service), so the vault opens without a password whenever you are signed in";
pub const VAULT_SETUP_EXISTS: &str = "This folder already holds a vault. Transitus never replaces one; move it away by hand to start over";
pub const VAULT_SETUP_BUSY: &str = "Creating the vault...";
pub const VAULT_SETUP_CANCEL: &str = "Cancel";
pub const VAULT_SETUP_CREATE: &str = "Create";
pub const VAULT_SETUP_INTERRUPTED: &str = "the creation was interrupted";

/// The strength hint under the master password: its length, and what still keeps Create off.
pub fn vault_password_hint(
    problem: Option<PasswordProblem>,
    typed: usize,
    confirmation_typed: bool,
) -> String {
    match problem {
        Some(PasswordProblem::TooShort { typed }) => {
            format!("At least {MIN_PASSWORD_CHARS} characters ({typed} so far)")
        }
        Some(PasswordProblem::Mismatch) if confirmation_typed => {
            "The two passwords are not the same".to_owned()
        }
        Some(PasswordProblem::Mismatch) => "Type the password again below".to_owned(),
        None => format!("{typed} characters"),
    }
}

pub fn vault_setup_failed(failure: &SetupFailure) -> String {
    match failure {
        SetupFailure::Exists => VAULT_SETUP_EXISTS.to_owned(),
        SetupFailure::KeyringUnavailable(reason) => format!(
            "The system keyring cannot keep the vault's key ({reason}). Choose a master password instead"
        ),
        SetupFailure::Other(reason) => format!("The vault was not created: {reason}"),
    }
}

pub const VAULT_MANAGER_TITLE: &str = "Credentials";

/// The title of the credential manager window.
pub fn credentials_window_title() -> String {
    format!("{VAULT_MANAGER_TITLE} - {APP_NAME}")
}

pub const VAULT_MANAGER_EMPTY: &str = "The vault holds no credentials yet";
pub const VAULT_MANAGER_SEARCH: &str = "Search name, user, tag or source";
pub const VAULT_MANAGER_NO_MATCHES: &str = "No credential matches the search";
pub const VAULT_MANAGER_CLEAR_SEARCH: &str = "Clear";
pub const VAULT_MANAGER_NEW: &str = "New";
pub const VAULT_MANAGER_EDIT: &str = "Edit";
pub const VAULT_MANAGER_RENAME: &str = "Rename";
pub const VAULT_MANAGER_DELETE: &str = "Delete";
pub const VAULT_MANAGER_NEW_TITLE: &str = "New credential";
pub const VAULT_MANAGER_EDIT_TITLE: &str = "Edit credential";
pub const VAULT_MANAGER_RENAME_TITLE: &str = "Rename credential";
pub const VAULT_MANAGER_DELETE_TITLE: &str = "Delete credential";
pub const VAULT_MANAGER_BACK: &str = "Back";
pub const VAULT_MANAGER_SAVE: &str = "Save";
pub const VAULT_MANAGER_ADD: &str = "Add";
pub const VAULT_MANAGER_KEEP: &str = "Keep";
pub const VAULT_MANAGER_DISCARD_QUESTION: &str = "Discard what you typed?";
pub const VAULT_MANAGER_DISCARD: &str = "Discard";
pub const VAULT_MANAGER_KEEP_EDITING: &str = "Keep editing";
pub const VAULT_MANAGER_UNATTENDED_ON: &str = "Unattended unlock: On - scheduled runs of the account that turned it on can open this vault without the master password";
pub const VAULT_MANAGER_UNATTENDED_ON_FORBIDDEN: &str = "Unattended unlock: On, but your administrator does not allow it - scheduled runs cannot open this vault";
pub const VAULT_MANAGER_UNATTENDED_OFF_FORBIDDEN: &str =
    "Unattended unlock: Off - your administrator does not allow turning it on";
pub const VAULT_MANAGER_UNATTENDED_OFF: &str = "Unattended unlock: Off";
pub const VAULT_MANAGER_UNATTENDED_OFF_HINT: &str =
    "Turn it on with transitus-cli vault unattended enable, run as the scheduler account";
pub const VAULT_MANAGER_UNATTENDED_UNKNOWN: &str = "Unattended unlock: unknown";
pub const VAULT_MANAGER_TURN_OFF: &str = "Turn off";
pub const VAULT_MANAGER_TURN_OFF_TITLE: &str = "Turn off unattended unlock?";
pub const VAULT_MANAGER_TURN_OFF_QUESTION: &str = "Scheduled runs that read credentials from this vault fail until it is turned on again with transitus-cli. The key in the keyring of the account that turned it on no longer opens this vault. Copies of this vault folder share that key, so unattended runs stop opening them too";
pub const VAULT_MANAGER_TURNED_OFF: &str = "Unattended unlock is off";
pub const VAULT_MANAGER_CHANGE_PASSWORD: &str = "Change master password";
pub const VAULT_MANAGER_CHANGE_PASSWORD_TITLE: &str = "Change master password";
pub const VAULT_MANAGER_CHANGE_PASSWORD_NOTE: &str = "Only the key that opens the vault changes; no credential is encrypted again. Unattended unlock is turned off by this change";
pub const VAULT_MANAGER_CURRENT_PASSWORD: &str = "Current password";
pub const VAULT_MANAGER_NEW_MASTER_PASSWORD: &str = "New password";
pub const VAULT_MANAGER_CONFIRM_MASTER_PASSWORD: &str = "New password again";
pub const VAULT_MANAGER_CURRENT_REQUIRED: &str = "Type the current password";
pub const VAULT_MANAGER_PASSWORD_SAME: &str = "The new password is the same as the current one";
pub const VAULT_MANAGER_PASSWORD_CHANGING: &str = "Changing the password...";
pub const VAULT_MANAGER_PASSWORD_CHANGED: &str = "The master password was changed";
pub const VAULT_MANAGER_PASSWORD_CHANGED_UNATTENDED: &str =
    "The master password was changed. Unattended unlock is now off";
pub const VAULT_MANAGER_BUSY_TITLE: &str = "Close while the change runs?";
pub const VAULT_MANAGER_BUSY_QUESTION: &str =
    "The change is still running and finishes even if this window closes";
pub const VAULT_MANAGER_STAY_OPEN: &str = "Keep open";
pub const VAULT_MANAGER_KEYS_UNKNOWN: &str = "The vault's key slots could not be read";
pub const VAULT_MANAGER_ROTATE: &str = "Rotate data key";
pub const VAULT_MANAGER_ROTATE_TITLE: &str = "Rotate the data key?";
pub const VAULT_MANAGER_ROTATE_QUESTION: &str = "Every credential and script secret is encrypted again under a new data key, and the old copies kept for recovery are deleted. This can take a while, and everything else that uses the vault waits until it is done. If it stops half-way nothing is lost: rotate again to finish. Copies of this vault folder made earlier keep working for what they hold, with the password or key that opened the vault then";
pub const VAULT_MANAGER_ROTATE_START: &str = "Rotate";
pub const VAULT_MANAGER_ROTATE_PASSWORD: &str = "Master password";
pub const VAULT_MANAGER_ROTATING: &str = "Rotating the data key...";
pub const VAULT_MANAGER_ROTATED: &str = "The data key was rotated";
pub const VAULT_MANAGER_ROTATE_PENDING: &str = "A data key rotation was left unfinished";
pub const VAULT_MANAGER_ROTATE_FINISH: &str = "Finish rotation";
pub const VAULT_MANAGER_ROTATE_FINISH_TITLE: &str = "Finish the data key rotation?";
pub const VAULT_MANAGER_ROTATE_FINISH_QUESTION: &str = "An earlier rotation stopped before it was done. Finishing it continues with the same new data key and re-encrypts what is left";
pub const VAULT_MANAGER_ROTATE_RESUME: &str = "Rotating again continues where it stopped";
pub const VAULT_MANAGER_ROTATE_UNATTENDED_TITLE: &str = "Turn off unattended unlock first";
pub const VAULT_MANAGER_ROTATE_UNATTENDED: &str = "Unattended unlock keeps a key in the keyring of another account, which this window cannot update, so the data key cannot be rotated while it is on. Turn it off, rotate, then turn it on again with transitus-cli";
pub const VAULT_MANAGER_ROTATE_UNATTENDED_BUTTON: &str = "Turn off unattended unlock";

/// The notice for a master password change or a data key rotation that failed after the vault
/// was locked.
pub fn vault_key_failed_locked(failure: &KeyFailure) -> String {
    format!(
        "The vault's keys were not changed as asked. {}",
        vault_key_failed(failure)
    )
}

/// The notice for a data key rotation that stopped half-way while no window showed it.
pub fn vault_rotation_unfinished(failure: &KeyFailure) -> String {
    format!(
        "The data key rotation did not finish. {}. {VAULT_MANAGER_ROTATE_RESUME}",
        vault_key_failed(failure)
    )
}

/// Why a master password change or a data key rotation failed.
pub fn vault_key_failed(failure: &KeyFailure) -> String {
    match failure {
        KeyFailure::WrongPassword => "The current password is not right".to_owned(),
        KeyFailure::RotationPending => {
            "A data key rotation is unfinished. Finish it before changing keys".to_owned()
        }
        KeyFailure::NotPassword => "The vault does not open with a master password".to_owned(),
        KeyFailure::UnattendedSlot => {
            "Turn off unattended unlock first, its key cannot be changed from here".to_owned()
        }
        KeyFailure::Interrupted => {
            "The change was interrupted. Close and open the credential manager to see where it stands".to_owned()
        }
        KeyFailure::Other(reason) => format!("The vault could not do that: {reason}"),
    }
}
pub const VAULT_MANAGER_TAB_CREDENTIALS: &str = "Credentials";
pub const VAULT_MANAGER_TAB_SCRIPT_SECRETS: &str = "Script secrets";
pub const SCRIPT_SECRETS_EMPTY: &str = "No script secrets yet. A script secret is a value, such as an API token, that allowed scripts read by name";
pub const SCRIPT_SECRETS_SEARCH: &str = "Search name or script";
pub const SCRIPT_SECRETS_NO_MATCHES: &str = "No script secret matches the search";
pub const SCRIPT_SECRETS_NEW_TITLE: &str = "New script secret";
pub const SCRIPT_SECRETS_EDIT_TITLE: &str = "Edit script secret";
pub const SCRIPT_SECRETS_RENAME_TITLE: &str = "Rename script secret";
pub const SCRIPT_SECRETS_DELETE_TITLE: &str = "Delete script secret";
pub const SCRIPT_SECRETS_NAME_LABEL: &str = "Name";
pub const SCRIPT_SECRETS_NAME_PLACEHOLDER: &str = "For example: netbox";
pub const SCRIPT_SECRETS_NAME_RULE: &str = "Use lowercase letters, digits, \".\", \"_\" and \"-\", starting with a letter or digit, up to 64 characters";
pub const SCRIPT_SECRETS_VALUE_LABEL: &str = "Value";
pub const SCRIPT_SECRETS_NEW_VALUE_LABEL: &str = "New value";
pub const SCRIPT_SECRETS_KEEP_VALUE: &str = "Leave it empty to keep the stored value";
pub const SCRIPT_SECRETS_VALUE_REQUIRED: &str = "Type the value to store";
pub const SCRIPT_SECRETS_RENAME_NOTE: &str = "Scripts find a secret by its name, so scripts and button arguments that use the old name stop finding it. The allowed scripts stay with the secret";
pub const SCRIPT_SECRETS_NOTE: &str = "A script reads a secret only when its manifest lists the secret's name and the script is on the secret's allowed list. See Script secrets in the scripting guide";
pub const SCRIPT_SECRETS_FORBIDDEN: &str = "Scripts may not read script secrets on this computer";
pub const SCRIPT_SECRETS_NONE_ALLOWED: &str = "no scripts allowed";

pub fn script_secrets_allowed_count(count: usize) -> String {
    match count {
        1 => "1 allowed script".to_owned(),
        count => format!("{count} allowed scripts"),
    }
}

pub fn script_secrets_list_failed(reason: &str) -> String {
    format!("The script secrets could not be listed: {reason}")
}

pub fn script_secrets_delete_question(name: &str) -> String {
    format!(
        "Delete \"{name}\"? Scripts that read it fail until a secret with this name is stored again. This cannot be undone"
    )
}

pub const ALLOWED_SCRIPTS_HEADING: &str = "Allowed scripts";
pub const ALLOWED_SCRIPTS_NEW_VALUE_HEADING: &str =
    "These scripts will be able to read the new value";
pub const ALLOWED_SCRIPTS_NONE: &str = "No script is allowed, so no script can read this secret";
pub const ALLOWED_SCRIPTS_LIBRARY_LABEL: &str = "Add from library";
pub const ALLOWED_SCRIPTS_LIBRARY_PLACEHOLDER: &str = "Search the script library";
pub const ALLOWED_SCRIPTS_LIBRARY_EMPTY: &str = "No more scripts to add";
pub const ALLOWED_SCRIPTS_NO_LIBRARY: &str = "The script library is not available";
pub const ALLOWED_SCRIPTS_PATH_LABEL: &str = "Add by path";
pub const ALLOWED_SCRIPTS_PATH_PLACEHOLDER: &str = "Full path of a script outside the library";
pub const ALLOWED_SCRIPTS_BROWSE: &str = "Browse...";
pub const ALLOWED_SCRIPTS_BROWSE_TITLE: &str = "Choose a script";
pub const ALLOWED_SCRIPTS_FILTER_NAME: &str = "Scripts";
pub const ALLOWED_SCRIPTS_ADD: &str = "Add";
pub const ALLOWED_SCRIPTS_REMOVE: &str = "Remove";
pub const ALLOWED_SCRIPTS_NOT_FOUND: &str = "not found - renamed, moved or turned off?";
pub const ALLOWED_SCRIPTS_BUILTIN_TAG: &str = "Built-in";
pub const ALLOWED_SCRIPTS_MISSING_FILE: &str = "There is no script file at that path";
pub const ALLOWED_SCRIPTS_UNUSABLE_PATH: &str =
    "That path cannot be used as a script name: it is too long or not plain text";
pub const ALLOWED_SCRIPTS_DUPLICATE: &str = "That script is already allowed";

pub fn allowed_scripts_limit() -> String {
    format!(
        "At most {} scripts can be allowed",
        transitus_vault::MAX_ALLOWED_SCRIPTS
    )
}
pub const VAULT_ENTRY_NAME: &str = "Name";
pub const VAULT_ENTRY_NAME_PLACEHOLDER: &str = "For example: prod bastion key";
pub const VAULT_ENTRY_NAME_PROBLEM: &str =
    "Give a name of 1 to 128 characters without control characters";
pub const VAULT_ENTRY_KIND: &str = "Kind";
pub const VAULT_ENTRY_PASSWORD: &str = "Password";
pub const VAULT_ENTRY_NEW_PASSWORD: &str = "New password";
pub const VAULT_ENTRY_KEEP_PASSWORD: &str = "Leave it empty to keep the stored password";
pub const VAULT_ENTRY_PAGE_DETAILS: &str = "Details";
pub const VAULT_ENTRY_TAGS_NOTE: &str = "A session that has one of these tags and no credential of \
     its own signs in with this credential, ahead of a credential its protocol profile gives. Tags \
     match exactly: Core does not match core";
pub const VAULT_ENTRY_PRIVATE_KEY: &str = "Private key";
pub const VAULT_ENTRY_PASTE_KEY: &str = "Paste from clipboard";
pub const VAULT_ENTRY_PASTE_KEY_HINT: &str = "Reading the key from a file is safer: Transitus empties the clipboard after a paste, but a clipboard history can keep the key";
pub const VAULT_ENTRY_CLEAR_KEY: &str = "Clear";
pub const VAULT_ENTRY_KEY_FILE: &str = "Or read from file";
pub const VAULT_ENTRY_PATH: &str = "Key file";
pub const VAULT_ENTRY_PATH_PLACEHOLDER: &str = "Full path of the file";
pub const VAULT_ENTRY_KEY_FILE_REF_PLACEHOLDER: &str =
    "Full path of the file, ~ is your home folder";
pub const VAULT_ENTRY_PASSPHRASE: &str = "Passphrase";
pub const VAULT_ENTRY_KEY_NOTE: &str = "Give the file of the private key (OpenSSH, PuTTY or PEM), or copy the key and paste it. Leave the passphrase empty when the key has none";
pub const VAULT_ENTRY_KEEP_KEY: &str =
    "Leave the key empty to keep the stored one; give the key again to change it or its passphrase";
pub const VAULT_ENTRY_PASSWORD_REQUIRED: &str = "Type the password to store";
pub const VAULT_ENTRY_KEY_REQUIRED: &str = "Paste the private key or give its file";
pub const VAULT_ENTRY_KEY_FOR_PASSPHRASE: &str = "Give the key again to change its passphrase";
pub const VAULT_ENTRY_PATH_REQUIRED: &str = "Give the path of the key file";
pub const VAULT_ENTRY_KEY_TOO_LARGE: &str = "That file is too large to be a private key";
pub const VAULT_ENTRY_KEY_NOT_A_FILE: &str = "That path is not a regular file";
pub const VAULT_ENTRY_NOT_A_KEY: &str =
    "That is not a private key Transitus can read (OpenSSH, PuTTY or PEM)";

pub const fn vault_entry_kind(kind: EntryChoice) -> &'static str {
    match kind {
        EntryChoice::Password => "Password",
        EntryChoice::SshKey => "SSH key",
        EntryChoice::KeyFile => "Key file reference",
        EntryChoice::Linked => "Linked to a source",
    }
}

pub fn vault_key_pasted(bytes: usize) -> String {
    format!("A key is ready to save ({bytes} bytes)")
}

pub fn vault_entry_unreadable(reason: &str) -> String {
    format!("The credential could not be read: {reason}")
}

pub fn vault_key_file_unreadable(reason: &str) -> String {
    format!("The key file could not be read: {reason}")
}

pub fn vault_list_failed(reason: &str) -> String {
    format!("The credentials could not be listed: {reason}")
}

/// A vault write that failed. The vault's errors carry no key material or entry text.
pub fn vault_change_failed(err: &transitus_vault::VaultError) -> String {
    format!("Nothing was changed: {err}")
}

/// The saved sessions that sign in with an entry because of one of their tags.
pub fn vault_use_tagged_sessions(count: usize) -> String {
    match count {
        1 => "1 saved session through a tag".to_owned(),
        count => format!("{count} saved sessions through a tag"),
    }
}

pub fn vault_use_sessions(count: usize) -> String {
    match count {
        1 => "1 saved session".to_owned(),
        count => format!("{count} saved sessions"),
    }
}

pub fn vault_use_button_bars(count: usize) -> String {
    match count {
        1 => "1 button bar".to_owned(),
        count => format!("{count} button bars"),
    }
}

pub fn vault_use_scripts(count: usize) -> String {
    match count {
        1 => "1 script".to_owned(),
        count => format!("{count} scripts"),
    }
}

/// The protocol profiles that hold an entry; `names` are already quoted, a default one marked.
/// Up to three are named, more end in a count.
pub fn vault_use_protocol_profiles(names: &[String]) -> String {
    const NAMED: usize = 3;
    match names {
        [] => String::new(),
        [only] => format!("protocol profile {only}"),
        [first, second] => format!("protocol profiles {first} and {second}"),
        [first, second, third] => {
            format!("protocol profiles {first}, {second} and {third}")
        }
        _ => format!(
            "protocol profiles {} and {} more",
            names[..NAMED].join(", "),
            names.len() - NAMED
        ),
    }
}

pub const VAULT_USE_PROFILES_UNCHECKED: &str = "protocol profiles";
pub const VAULT_USE_DEFAULT_PROXY: &str = "the default proxy";
pub const VAULT_USE_SESSIONS_UNCHECKED: &str = "saved sessions";
pub const VAULT_USE_TAGGED_SESSIONS_UNCHECKED: &str = "saved sessions that sign in by tag";
pub const VAULT_USE_DEFAULT_PROXY_UNCHECKED: &str = "the default proxy";
pub const VAULT_USE_POLICY_PROXY: &str = "the administrator's proxy";
pub const VAULT_USE_POLICY_PROXY_UNCHECKED: &str = "the administrator's proxy";
pub const VAULT_USE_BUTTON_BARS_UNCHECKED: &str = "button bars";
pub const VAULT_USE_SCRIPTS_UNCHECKED: &str = "scripts";

/// The delete question: the entry, what still uses it and what could not be checked.
pub fn vault_delete_question(name: &str, uses: &Uses) -> String {
    let (used, unchecked) = uses.report();
    let mut question = format!("Delete \"{name}\"?");
    if !used.is_empty() {
        question.push_str(&format!(
            " Still used by {}, which will not find it any more.",
            used.join(", ")
        ));
    }
    if !unchecked.is_empty() {
        question.push_str(&format!(
            " Not checked, because they could not be read: {}.",
            unchecked.join(", ")
        ));
    }
    if used.is_empty() && unchecked.is_empty() {
        question.push_str(" Nothing uses it.");
    }
    question.push_str(" This cannot be undone");
    question
}

/// "Never", or the time in the largest whole unit: days, hours, else minutes.
pub fn vault_idle_lock_label(minutes: Option<u32>) -> String {
    const HOUR: u32 = 60;
    const DAY: u32 = 24 * HOUR;
    let unit = |count: u32, name: &str| match count {
        1 => format!("1 {name}"),
        count => format!("{count} {name}s"),
    };
    match minutes {
        None => "Never".to_owned(),
        Some(minutes) if minutes >= DAY && minutes % DAY == 0 => unit(minutes / DAY, "day"),
        Some(minutes) if minutes >= HOUR && minutes % HOUR == 0 => unit(minutes / HOUR, "hour"),
        Some(minutes) => unit(minutes, "minute"),
    }
}

// Credential username
pub const VAULT_ENTRY_USERNAME: &str = "Username";
pub const VAULT_ENTRY_USERNAME_PLACEHOLDER: &str = "Optional";
pub const VAULT_ENTRY_USERNAME_PROBLEM: &str =
    "Give a username of up to 256 characters without control characters, or leave it empty";

// Credential host and custom fields
pub const VAULT_ENTRY_HOST: &str = "Host";
pub const VAULT_ENTRY_HOST_PLACEHOLDER: &str = "Optional";
pub const VAULT_ENTRY_HOST_PROBLEM: &str =
    "Give a host of up to 255 characters without control characters, or leave it empty";
pub const VAULT_ENTRY_PAGE_FIELDS: &str = "Custom fields";
pub const VAULT_ENTRY_FIELDS_NOTE: &str = "Custom fields are not secret: they are listed, exported and handed to scripts as plain text. Keep passwords and keys out of them";
pub const VAULT_ENTRY_PAGE_SCRIPTS: &str = "Scripts";
pub const VAULT_ENTRY_SCRIPTS_NOTE: &str = "When scripts are listed here, only they can read this credential's secret, even if another script's manifest names it. Buttons and sessions are not affected";
pub const VAULT_ENTRY_SCRIPTS_NONE: &str =
    "No script is listed, so every script whose manifest names this credential can read it";
pub const VAULT_ENTRY_SCRIPTS_CHECK: &str =
    "The list of allowed scripts was damaged or removed. Check it before you save";
pub const VAULT_ENTRY_FIELD_NAME_PLACEHOLDER: &str = "Name";
pub const VAULT_ENTRY_FIELD_VALUE_PLACEHOLDER: &str = "Value";
pub const VAULT_ENTRY_FIELD_ADD: &str = "Add field";
pub const VAULT_ENTRY_FIELD_REMOVE: &str = "Remove";
pub const VAULT_ENTRY_FIELD_NAME_PROBLEM: &str =
    "Give every custom field a name of up to 128 characters without control characters";
pub const VAULT_ENTRY_FIELD_TWICE: &str =
    "Two custom fields have the same name; capital letters do not make names differ";
pub const VAULT_ENTRY_FIELD_VALUE_PROBLEM: &str =
    "Give custom field values of up to 4096 characters without control characters";
pub const VAULT_ENTRY_FIELDS_TOO_MANY: &str = "An entry holds at most 64 custom fields";

/// A host or field the source of a linked entry supplies where the entry has none of its own.
pub fn vault_entry_from_source(name: &str, value: &str) -> String {
    const SHOWN: usize = 120;
    if value.chars().count() > SHOWN {
        let cut: String = value.chars().take(SHOWN).collect();
        format!("From the source: {name} = {cut}...")
    } else {
        format!("From the source: {name} = {value}")
    }
}

/// A credential in a list: its name followed by its username.
pub fn credential_with_username(name: &str, username: &str) -> String {
    format!("{name} ({username})")
}
