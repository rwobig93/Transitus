//! Text for scripts, their panel and windows, triggers and the local automation API.

use super::ui::{percent_done, scripts_elapsed};
use std::path::Path;

use super::chrome::APP_NAME;
use super::updates::weekdays_text;

// Scripting
pub const SCRIPTS_TITLE: &str = "Scripts";
pub const SCRIPTS_ICON: &str = "Sc";
pub const SCRIPTS_REFRESH: &str = "Refresh";
pub const SCRIPTS_RUN: &str = "Run";
pub const SCRIPTS_CANCEL: &str = "Cancel";
pub const SCRIPTS_DISMISS: &str = "Dismiss";
pub const SCRIPTS_EMPTY_LIBRARY: &str =
    "No scripts yet: put .lua, .js, .mjs or .py files in the scripts folder and press Refresh";
pub const SCRIPTS_NO_SCRIPTS: &str = "No scripts";
pub const SCRIPTS_NO_RUNS: &str = "No script has run yet";
pub const SCRIPTS_CAPS_READING: &str = "Reading the manifest";
pub const SCRIPTS_UNAVAILABLE: &str =
    "Scripting is not available: the automation API could not be opened";
pub const SCRIPTS_LOG_TRUNCATED: &str = "Further output of this run is not shown";
pub const SCRIPTS_PYTHON_NEEDS_LOCAL_API: &str = "Python scripts reach Transitus only through the local automation API, which is not running: turn it on under Settings - Automation (an administrator policy can keep it off)";
pub const SCRIPTS_PYTHON_NO_INSTALL_DIR: &str = "Python scripts cannot run: the folder Transitus runs from is unknown, so its bundled Python cannot be found";

pub fn scripts_folder(root: &Path) -> String {
    format!("Folder: {}", root.display())
}

/// How to add scripts, as it follows the folder link on the same line.
pub fn scripts_folder_drop_hint() -> String {
    format!("- {SCRIPTS_DROP_HINT}")
}

pub const SCRIPTS_OPEN_FOLDER_TIP: &str = "Open in file explorer";

pub fn scripts_folder_open_error(error: &std::io::Error) -> String {
    format!("The scripts folder could not be opened: {error}")
}

pub fn scripts_list_error(error: &std::io::Error) -> String {
    format!("The scripts folder could not be read: {error}")
}

pub fn scripts_start_error(error: &std::io::Error) -> String {
    format!("The script could not be started: {error}")
}

/// How far a script run got, for its row in the scripts panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptRunState {
    Running,
    Succeeded,
    Failed,
    Cancelled,
    /// A built-in script ended because the user declined its plan; nothing was changed.
    Declined,
}

pub const SCRIPTS_HISTORY_TITLE: &str = "Script run history";
pub const SCRIPTS_RUNNING: &str = "Running";
pub const SCRIPTS_RUN_FINISHED: &str = "Finished";
pub const SCRIPTS_RUN_FAILED: &str = "Failed";
pub const SCRIPTS_RUN_CANCELLED: &str = "Cancelled";
pub const SCRIPTS_RUN_DECLINED: &str = "Declined";

/// A run in the history list: its number, when it started and the script.
pub fn scripts_run_item(number: u64, started: &str, name: &str) -> String {
    format!("#{number}  {started}  {name}")
}

/// The trailing text of a running pill: the percent done when the run says, then the elapsed
/// time. The percent is rounded down, so a run never shows 100% before it is done.
pub fn scripts_running_trailing(fraction: Option<f32>, elapsed: std::time::Duration) -> String {
    let elapsed = scripts_elapsed(elapsed);
    match fraction {
        Some(fraction) => format!("{}% {elapsed}", percent_done(fraction)),
        None => elapsed,
    }
}

/// Why a script cannot start in a tab another script is running in.
pub fn scripts_tab_busy(script: &str) -> String {
    format!("A script is running in this tab: {script}. Wait for it to end or cancel it first")
}

pub fn scripts_error_line(text: &str) -> String {
    format!("Error: {text}")
}

pub const SCRIPTS_NO_API: &str = "Asks for no API access";
pub const SCRIPTS_ALSO_EXEC: &str = "runs programs";
pub const SCRIPTS_ALSO_FILES: &str = "reads and writes files";
pub const SCRIPTS_ALSO_NETWORK: &str = "opens network connections";
pub const SCRIPTS_ALSO_VAULT: &str = "reads vault entries";

/// What a scope lets a script do, for the scopes whose name does not say it plainly enough.
pub fn scripts_scope_hint(scope: transitus_script::rpc::Scope) -> Option<&'static str> {
    use transitus_script::rpc::Scope;
    match scope {
        Scope::TabsExec => Some("can run commands on tabs"),
        Scope::TabsRead => Some("can read terminal output"),
        Scope::TabsAny => Some("can act on any tab"),
        Scope::TabsLocal => Some("can run commands in local shells on this computer"),
        Scope::TabsForward => Some("can open port forwards other programs or computers may use"),
        Scope::CredentialsWrite => Some("can change which credential tagged sessions sign in with"),
        Scope::CredentialsAssign => Some(
            "can use any saved credential in the sessions, profiles, buttons, tags and forwards it sets up",
        ),
        _ => None,
    }
}

// Scripts panel list

pub const SCRIPTS_LIST_RUN_DEFAULTS: &str = "Run (Defaults)";
/// Opens the parameter form whatever the script's `ask` mode says.
pub const SCRIPTS_LIST_RUN_PROMPT_ALL: &str = "Run (Prompt All)";
pub const SCRIPTS_LIST_PROPERTIES: &str = "Properties";
pub const SCRIPTS_LIST_FILTER_PLACEHOLDER: &str = "Filter scripts";
pub const SCRIPTS_LIST_FILTER_CLEAR: &str = "Clear";
pub const SCRIPTS_NO_MATCH: &str = "No scripts match";

/// The list's empty text for a filter that matches nothing.
pub fn scripts_no_match(filter: &str) -> String {
    format!("{SCRIPTS_NO_MATCH} \"{filter}\"")
}

pub const SCRIPTS_SEARCH_PLACEHOLDER: &str = "Search scripts";
pub const SCRIPTS_BUILTIN_TAG: &str = "built-in";

/// How the bar's search list names a built-in script, so it differs from a library script of
/// the same name.
pub fn scripts_builtin_choice(name: &str) -> String {
    format!("{name} - {SCRIPTS_BUILTIN_TAG}")
}

// Scripts panel parameters

/// Shown once when a run starts with no tab open.
pub const SCRIPTS_NO_TAB_HINT: &str =
    "No tab is open: calls that act on a tab will fail with tab_not_bound";

/// Why a run did not start, with the script it was for.
pub fn scripts_not_started(script: &str, reason: &str) -> String {
    format!("{script} was not started: {reason}")
}

/// A required parameter without a value that the script does not ask for by itself.
pub fn scripts_parameter_missing(name: &str) -> String {
    format!("it needs a value for `{name}`; Run... asks for it")
}

/// Why a run whose parameter `name` reads its default from a vault field did not start: the
/// vault could not be read, `reason` says why (locked and not unlocked, for one).
pub fn scripts_parameter_vault_unread(name: &str, reason: &str) -> String {
    format!("`{name}` takes its default from a vault field, but {reason}")
}

/// The note on a form field whose secret parameter is bound to a script secret; the value is
/// never read for it.
pub fn scripts_parameter_bound(secret: &str) -> String {
    format!("Bound to {secret} - leave it empty to use it, or type a value for this run only")
}

/// A button set to ask for values, for a script that declares no parameters to ask for.
pub const SCRIPTS_NOTHING_TO_ASK: &str = "it declares no parameters, so there is nothing to ask for; clear \"Ask for values when pressed\" on the button";

pub fn scripts_manifest_error(message: &str) -> String {
    format!("Manifest error: {message}")
}

pub const SCRIPTS_GRANTED: &str = "Granted by the grants file";
pub const SCRIPTS_GRANT_VOID: &str = "Grant void: the script changed since it was granted";

pub fn scripts_grants_invalid(problem: &str) -> String {
    format!("Grants file invalid: {problem}")
}

pub fn scripts_grants_notice(problem: &str) -> String {
    format!("The grants file script-grants.toml is invalid and grants nothing: {problem}")
}

// Scripts panel built-in group

pub const SCRIPTS_BUILTIN_HEADING: &str = "Built-in";

/// A folder header of the scripts list: the folder and how many scripts it holds.
pub fn scripts_folder_title(folder: &str, scripts: usize) -> String {
    format!("{folder} ({scripts})")
}
pub const SCRIPTS_COPY_BUILTIN: &str = "Copy to my library";
/// The label of the setting and of the check box in the Scripts drawer that flips it.
pub const SCRIPTS_ENABLE_BUILTIN: &str = "Enable built-in scripts";
pub const DESC_BUILTIN_SCRIPTS: &str = "Lists the built-in scripts in the Scripts panel and the button bar editor. Off only hides them";
/// The label of the check box in the Scripts drawer; the settings list uses the same text.
pub const SCRIPTS_ALLOW_BUILTIN_RUNS: &str = "Allow running built-in scripts";
pub const LABEL_BUILTIN_RUNS: &str = "Allow running built-in scripts";
pub const DESC_BUILTIN_RUNS: &str =
    "Lets button bars and transitus-cli run the built-in scripts. Off makes those runs fail";

// Pausing automatic script runs

/// The label of the settings row.
pub const LABEL_PAUSE_TRIGGERS: &str = "Pause automatic runs";
pub const DESC_PAUSE_TRIGGERS: &str = "Stops scripts from running by themselves (start-up, lock, schedule, interval). Runs you start are not affected";
/// The label of the check box in the Scripts drawer that flips the same setting.
pub const SCRIPTS_PAUSE_TRIGGERS: &str = "Pause automatic runs";
pub const SCRIPTS_PAUSE_TRIGGERS_TIP: &str = "Stop scripts from running by themselves until this is cleared; runs you start are not affected";
pub const SCRIPTS_TRIGGERS_LOCKED_TIP: &str = "An administrator turned automatic script runs off";

pub fn scripts_builtin_copied(destination: &Path) -> String {
    format!("Copied to {}", destination.display())
}

pub fn scripts_builtin_copy_failed(script: &str, error: &std::io::Error) -> String {
    format!("{script} could not be copied: {error}")
}

// Scripts panel file drops

pub const SCRIPTS_DROP_HINT: &str = "Drop script files here to add them to the library, then press Refresh after adding or updating a script";

pub fn scripts_imported(destination: &Path) -> String {
    format!("Added to the library as {}", destination.display())
}

pub fn scripts_import_failed(reason: &str) -> String {
    format!("Not added: {reason}")
}

pub fn scripts_import_summary(copied: usize, failed: usize, first_problem: Option<&str>) -> String {
    let summary = format!("Added {copied}, not added {failed}");
    match first_problem {
        Some(problem) => format!("{summary}. First problem: {problem}"),
        None => summary,
    }
}

// Script properties window

pub const SCRIPT_PROPS_OVERVIEW: &str = "Overview";
pub const SCRIPT_PROPS_PERMISSIONS: &str = "Permissions";
pub const SCRIPT_PROPS_PARAMETERS: &str = "Parameters";
pub const SCRIPT_PROPS_NAME: &str = "Name";
pub const SCRIPT_PROPS_LOCATION: &str = "Location";
pub const SCRIPT_PROPS_PATH: &str = "Path";
pub const SCRIPT_PROPS_LANGUAGE: &str = "Language";
pub const SCRIPT_PROPS_NO_DESCRIPTION: &str = "No description";
pub const SCRIPT_PROPS_LIBRARY: &str = "Library";
pub const SCRIPT_PROPS_OWN_MANIFEST: &str = "Declared by the script's own manifest";
pub const SCRIPT_PROPS_NO_MANIFEST: &str =
    "The script has no manifest, so it gets no access until the grants file pins this SHA-256";
pub const SCRIPT_PROPS_SHA256: &str = "SHA-256";
pub const SCRIPT_PROPS_COPY: &str = "Copy SHA-256";
pub const SCRIPT_PROPS_NO_PARAMETERS: &str = "Prompts for no values";
pub const SCRIPT_PROPS_REQUIRED: &str = "required";
pub const SCRIPT_PROPS_OPTIONAL: &str = "optional";
pub const SCRIPT_PROPS_ASK_MISSING: &str = "Asks only when a required value is missing";
pub const SCRIPT_PROPS_ASK_ALWAYS: &str = "Asks on every run";
pub const SCRIPT_PROPS_ASK_NEVER: &str = "Never asks";

/// The type of a declared parameter.
pub fn script_props_kind(kind: transitus_script::api::FormFieldType) -> &'static str {
    use transitus_script::api::FormFieldType;
    match kind {
        FormFieldType::String => "text",
        FormFieldType::Integer => "whole number",
        FormFieldType::Number => "number",
        FormFieldType::Boolean => "yes or no",
        FormFieldType::Choice => "one choice",
        FormFieldType::Multichoice => "several choices",
        FormFieldType::Secret => "secret",
    }
}

// Script properties window: Behaviors section and saving the user's choices

pub const SCRIPT_PROPS_BEHAVIORS: &str = "Behaviors";
pub const SCRIPT_PROPS_ASK_ROW: &str = "Ask for parameters";
pub const SCRIPT_PROPS_RESULT_ROW: &str = "Open result window";
pub const SCRIPT_PROPS_USE_SCRIPT: &str = "Use script setting";
pub const SCRIPT_PROPS_CHOOSE_ASK_MISSING: &str = "When a value is missing";
pub const SCRIPT_PROPS_CHOOSE_ASK_ALWAYS: &str = "Every run";
pub const SCRIPT_PROPS_CHOOSE_ASK_NEVER: &str = "Never";
pub const SCRIPT_PROPS_CHOOSE_RESULT_AUTO: &str = "When a run ends";
pub const SCRIPT_PROPS_CHOOSE_RESULT_NEVER: &str = "Only when I ask";
pub const SCRIPT_PROPS_ASK_NOTHING: &str =
    "The script declares no parameters, so there is nothing to ask for";
pub const SCRIPT_PROPS_NO_IDENTITY: &str =
    "This script file cannot be named in the script settings, so choices for it cannot be saved";
pub const SCRIPT_PROPS_REMOVE_STALE: &str = "Remove stale settings";
pub const SCRIPT_PROPS_SAVE: &str = "Save";
pub const SCRIPT_PROPS_RESET: &str = "Reset";

/// What the script itself declares, under a Behaviors choice.
pub fn script_props_declared(setting: &str) -> String {
    format!("Script setting: {setting}")
}

/// What runs use now, under a Behaviors choice.
pub fn script_props_in_use(setting: &str) -> String {
    format!("In use: {setting}")
}

/// The script settings file cannot be used.
pub fn script_props_settings_problem(problem: &str) -> String {
    format!("The script settings file is ignored: {problem}")
}

/// A saved choice for parameter `name` that the script no longer accepts.
pub fn script_props_stale(name: &str, reason: &str) -> String {
    format!("The saved choice for `{name}` is ignored: {reason}")
}

/// Saving the choices failed; the window stays open.
pub fn script_props_save_failed(error: &str) -> String {
    format!("Not saved: {error}")
}

/// How the script's `ask` mode reads.
pub fn script_props_ask(ask: transitus_script::host::AskMode) -> &'static str {
    use transitus_script::host::AskMode;
    match ask {
        AskMode::Missing => SCRIPT_PROPS_ASK_MISSING,
        AskMode::Always => SCRIPT_PROPS_ASK_ALWAYS,
        AskMode::Never => SCRIPT_PROPS_ASK_NEVER,
    }
}

/// Whether the script wants its result window opened when a run from the panel ends.
pub fn script_props_result_window(window: transitus_script::host::ResultWindow) -> &'static str {
    use transitus_script::host::ResultWindow;
    match window {
        ResultWindow::Auto => "Opens its result window when a run ends",
        ResultWindow::Never => "Opens its result window only when asked",
    }
}

/// A grant beyond the API scopes: what it allows and how many entries the manifest lists.
pub fn script_props_extra(allows: &str, count: usize) -> String {
    format!("Also {allows}: {count}")
}

/// The default a parameter's declaration gives it.
pub fn script_props_declared_default(value: &str) -> String {
    format!("Declared default: {value}")
}

// Script properties window: a parameter's default and vault secret

pub const SCRIPT_PROPS_USE_DEFAULT: &str = "Use default";
/// What a parameter without a default shows while Use default is on.
pub const SCRIPT_PROPS_NO_DEFAULT: &str = "No default";
/// Between the parts of a parameter header.
pub const SCRIPT_PROPS_SEPARATOR: &str = "|";
pub const SCRIPT_PROPS_NO_DEFAULT_ASKS: &str = "No default, so a run asks for a value";
pub const SCRIPT_PROPS_NO_DEFAULT_REFUSED: &str =
    "No default, so a run that is not given a value does not start";
pub const SCRIPT_PROPS_VAULT_SECRET: &str = "Vault secret";
pub const SCRIPT_PROPS_SECRET_NAME: &str = "Script secret name";
pub const SCRIPT_PROPS_UNLOCK_TO_CHOOSE: &str = "Unlock vault to choose";
pub const SCRIPT_PROPS_NO_VAULT: &str =
    "There is no vault yet, so there are no script secrets to choose from";
pub const SCRIPT_PROPS_SECRETS_FORBIDDEN: &str =
    "Your administrator does not allow scripts to use script secrets";
pub const SCRIPT_PROPS_SECRET_HELP: &str = "Only the secret's name is saved here. A run reads the secret from the vault, so it must list this script under Credentials. When a run asks for every value, its form shows the binding, and a value typed there is used for that run only";
pub const SCRIPT_PROPS_ALLOW: &str = "Allow";

// Script properties window: a parameter default read from a vault entry field

pub const SCRIPT_PROPS_SOURCE_LITERAL: &str = "A value typed here";
pub const SCRIPT_PROPS_SOURCE_VAULT: &str = "A vault entry field";
pub const SCRIPT_PROPS_VAULT_ENTRY: &str = "Vault entry";
pub const SCRIPT_PROPS_VAULT_FIELD: &str = "Field";
pub const SCRIPT_PROPS_VAULT_FIELD_USERNAME: &str = "Username";
pub const SCRIPT_PROPS_VAULT_FIELD_HOST: &str = "Host";
pub const SCRIPT_PROPS_VAULT_FIELD_LABEL: &str = "Label";
pub const SCRIPT_PROPS_VAULT_FIELD_TAGS: &str = "Tags";
pub const SCRIPT_PROPS_VAULT_INCOMPLETE: &str = "Choose a vault entry and a field";
pub const SCRIPT_PROPS_VAULT_NO_VAULT: &str =
    "There is no vault yet, so there are no entries to choose from";
pub const SCRIPT_PROPS_VAULT_HELP: &str = "Only the entry and the field's name are saved here. A run reads the field when it starts, asking to unlock the vault if it is locked; an entry or field that is gone or empty is skipped and the next default applies. Passwords are never offered";

/// A custom field of a vault entry in the field list.
pub fn script_props_vault_custom_field(name: &str) -> String {
    format!("Custom: {name}")
}

/// The vault entries could not be listed.
pub fn script_props_vault_entries_failed(error: &str) -> String {
    format!("The vault entries could not be read: {error}")
}

// Script properties window: defaults for one session or protocol profile

pub const SCRIPT_PROPS_SCOPE_ROW: &str = "Defaults for";
pub const SCRIPT_PROPS_SCOPE_EVERYWHERE: &str = "Everywhere";
pub const SCRIPT_PROPS_SCOPE_NOTE: &str = "A default set for a session or protocol profile applies to the runs on that session. The session's wins over its protocol profile's, which wins over the script's own. A control without a value of its own shows the default it would take instead";
pub const SCRIPT_PROPS_SCOPE_SECRET: &str =
    "A script secret is bound for every run of the script, not for one session or protocol profile";
pub const SCRIPT_PROPS_SCOPED_DEFAULTS: &str = "Scoped defaults";
pub const SCRIPT_PROPS_SCOPE_REMOVE: &str = "Remove";
pub const SCRIPT_PROPS_SCOPE_MISSING_SESSION: &str = "missing session";
pub const SCRIPT_PROPS_SCOPE_MISSING_PROFILE: &str = "missing protocol profile";

/// The picker entry and summary row of the defaults of one session.
pub fn script_props_scope_session(name: &str) -> String {
    format!("Session {name}")
}

/// The picker entry and summary row of the defaults of one protocol profile.
pub fn script_props_scope_profile(name: &str) -> String {
    format!("Protocol profile {name}")
}

/// How many parameters a scope sets a default for.
pub fn script_props_scope_count(count: usize) -> String {
    match count {
        1 => "1 default".to_owned(),
        count => format!("{count} defaults"),
    }
}

/// The script secrets cannot be listed although the vault is unlocked.
pub fn script_props_secrets_failed(error: &str) -> String {
    format!("The script secrets cannot be listed: {error}")
}

/// The typed text is not a script secret name.
pub fn script_props_secret_name_invalid(error: &str) -> String {
    format!("Not a script secret name: {error}")
}

/// The bound script secret is not in the unlocked vault.
pub fn script_props_secret_missing(name: &str) -> String {
    format!("The vault has no script secret named {name}")
}

/// The bound script secret does not list this script, so runs cannot read it.
pub fn script_props_secret_not_allowed(name: &str) -> String {
    format!("{name} does not list this script under Credentials, so runs cannot read it")
}

/// The button that adds this script to a script secret's allowed list.
pub fn script_props_allow(name: &str) -> String {
    format!("Allow this script to use {name}")
}

/// The title of the question before a script is added to a secret's allowed list.
pub fn script_props_allow_title(name: &str) -> String {
    format!("Allow this script to use {name}?")
}

/// The question before `script` is added to the allowed list of the script secret `name`.
pub fn script_props_allow_question(script: &str, name: &str) -> String {
    format!(
        "{script} will be able to read the script secret {name} on every run. This widens who can read the secret; its value stays as it is"
    )
}

/// Adding this script to a secret's allowed list failed.
pub fn script_props_allow_failed(name: &str, error: &str) -> String {
    format!("{name} was not changed: {error}")
}

// Script triggers: the runs a trigger starts with nobody there to answer

/// A trigger's run has no value for the required parameter `name` and cannot ask for one.
pub fn triggers_parameter_missing(name: &str) -> String {
    format!(
        "it needs a value for `{name}` and a trigger cannot ask for one; set a default for it in the script's Properties, under Parameters"
    )
}

/// Why a trigger did not start its script.
pub fn trigger_skip_reason(reason: crate::automation::triggers::SkipReason) -> &'static str {
    use crate::automation::triggers::SkipReason;
    match reason {
        SkipReason::PolicyOff => "Your administrator does not allow scripts to run by themselves",
        SkipReason::PausedByUser => "Automatic script runs are paused",
        SkipReason::VaultLockedAtRun => {
            "The script reads the vault, which is locked when this trigger runs"
        }
        SkipReason::BuiltinNotAllowed => {
            "Built-in scripts are not allowed to run; turn on \"Allow running built-in scripts\" in Settings > Automation"
        }
        SkipReason::AlreadyRunning => "The script was still running",
        SkipReason::ScriptMissing => "The script file is gone",
        SkipReason::EngineUnavailable => "Scripts cannot run right now",
        SkipReason::OnBattery => {
            "The computer was running on battery and this trigger runs only on AC power"
        }
    }
}

/// The trigger that started a run, in words ("First unlock of the day").
pub fn trigger_kind_label(trigger: &transitus_core::model::TriggerKindId) -> String {
    let id = trigger.as_str();
    if let Some(time) = id.strip_prefix("daily_at:") {
        return format!("Every day at {time}");
    }
    match id {
        "app_start" => "App start",
        "first_unlock_of_day" => "First unlock of the day",
        "every_unlock" => "Every unlock",
        "on_vault_lock" => "Vault lock",
        "every" => "On a schedule",
        _ => "Trigger",
    }
    .to_owned()
}

/// Marks a run that a trigger started, in the run history: "Automatic - first unlock of the day".
pub fn trigger_run_label(trigger: &transitus_core::model::TriggerKindId) -> String {
    let kind = trigger_kind_label(trigger);
    let mut chars = kind.chars();
    let lowered: String = chars
        .next()
        .map(|first| first.to_lowercase().chain(chars).collect())
        .unwrap_or_default();
    format!("Automatic - {lowered}")
}

/// Why a triggered run is recorded as failed when its log has no error line.
pub const TRIGGER_RUN_FAILED: &str = "The script stopped with an error";
/// How a triggered run that was cancelled is recorded.
pub const TRIGGER_RUN_CANCELLED: &str = "The run was cancelled";
pub const TRIGGER_RUN_DECLINED: &str = "The run was declined";

// Script triggers: the Schedule section of the properties window and the drawer marker

pub const SCRIPT_PROPS_SCHEDULE: &str = "Schedule";
pub const SCHEDULE_APP_START: &str = "On app start";
pub const SCHEDULE_FIRST_UNLOCK: &str = "First unlock of the day";
pub const SCHEDULE_EVERY_UNLOCK: &str = "Every unlock";
pub const SCHEDULE_VAULT_LOCK: &str = "On vault lock";
pub const SCHEDULE_SESSION_CONNECTED: &str = "When a session connects";
pub const SCHEDULE_SESSION_DISCONNECTED: &str = "When a session disconnects";
pub const SCHEDULE_NETWORK_CHANGE: &str = "When the network changes";
pub const SCHEDULE_APP_EXIT: &str = "When Transitus closes";
pub const SCHEDULE_CRON: &str = "Cron";
pub const SCHEDULE_CRON_HINT: &str = "min hour day month weekday";
pub const SCHEDULE_SCOPE_ANY: &str = "Any session";
pub const SCHEDULE_DAILY: &str = "Daily at";
pub const SCHEDULE_TIME_HINT: &str = "HH:MM";
pub const SCHEDULE_CATCH_UP: &str = "Also run when Transitus starts later that day";
pub const SCHEDULE_REMOVE: &str = "Remove";
pub const SCHEDULE_AC_ONLY: &str = "Only run on AC power";
pub const SCHEDULE_JITTER: &str = "Spread starts at random by up to";
pub const SCHEDULE_JITTER_HINT: &str = "Seconds";
pub const SCHEDULE_JITTER_UNIT: &str = "seconds";
pub const SCHEDULE_ERR_JITTER: &str =
    "The random spread needs a whole number of seconds, 3600 at most";
pub const SCHEDULE_EVERY: &str = "Every";
pub const SCHEDULE_MINUTES_HINT: &str = "Minutes";
pub const SCHEDULE_EVERY_UNIT: &str = "minutes while Transitus is running";
pub const SCHEDULE_ADD: &str = "Add schedule";
pub const SCHEDULE_NO_RUN: &str = "No automatic run yet";
pub const SCHEDULE_LOCKED: &str = "An administrator turned automatic script runs off, so these choices cannot change and nothing runs by itself";
pub const SCHEDULE_ERR_TIME: &str = "A daily time needs the form HH:MM, for example 08:30";
pub const SCHEDULE_ERR_INTERVAL_NUMBER: &str = "Run every needs a whole number of minutes";
pub const SCHEDULE_ERR_INTERVAL_LOW: &str = "Run every needs 5 minutes or more";
pub const SCHEDULE_ERR_INTERVAL_HIGH: &str = "Run every allows at most 1440 minutes (one day)";
pub const SCHEDULE_PAUSED: &str = "Automatic runs are paused (Pause automatic runs in Settings or in the Scripts panel), so none of these run until you resume them";
pub const SCHEDULE_WAITS_FOR_VAULT: &str =
    "This script reads the vault, so its automatic runs wait until the vault is unlocked";
pub const SCHEDULE_VAULT_UNOPENED: &str = "This script reads the vault, so its automatic runs cannot \
     start: the vault could not be opened";
pub const SCHEDULE_LOCK_SKIPS: &str = "This script reads the vault, which is already locked when On vault lock fires, so that run is skipped";
pub const SCHEDULE_SECRETS_OFF: &str = "An administrator policy stops scripts from reading vault secrets, so this script's automatic runs cannot use its secret parameters";
pub const SCHEDULE_BUILTIN_OFF: &str = "Running built-in scripts is turned off (Allow running built-in scripts in Settings), so automatic runs of this script are skipped";
/// The drawer tooltip prefix of a script that runs by itself.
pub const SCHEDULE_DRAWER_RUNS: &str = "Runs";

/// Why a set of triggers is refused, in words.
pub fn schedule_error(error: transitus_core::model::TriggersError) -> &'static str {
    use transitus_core::model::TriggersError;
    match error {
        TriggersError::TooMany => "A script has at most 8 triggers",
        TriggersError::Duplicate => {
            "Each kind can be used once, and each daily time once (up to 3 daily times)"
        }
        TriggersError::BadTime => SCHEDULE_ERR_TIME,
        TriggersError::BadInterval => SCHEDULE_ERR_INTERVAL_LOW,
        TriggersError::BadDelay => "A start delay is longer than 10 minutes",
        TriggersError::BadJitter => "A start jitter is longer than 60 minutes",
        TriggersError::BadScope => "A session trigger names 1 to 64 sessions",
        TriggersError::BadCron => {
            "The cron expression cannot be read. It needs 5 fields with valid values: minute hour \
             day-of-month month day-of-week"
        }
    }
}

/// The Schedule note about triggers the script keeps that cannot be read.
pub fn schedule_unread(count: usize) -> String {
    if count == 1 {
        "1 trigger of this script cannot be read by this version of Transitus. It is kept in script-settings.toml and does not run".to_owned()
    } else {
        format!(
            "{count} triggers of this script cannot be read by this version of Transitus. They are kept in script-settings.toml and do not run"
        )
    }
}

/// A session trigger's choice of sessions in the Schedule list: a saved folder path or session
/// name.
pub fn schedule_scope_folder(path: &str) -> String {
    format!("Folder {path}")
}

pub fn schedule_scope_session(name: &str) -> String {
    format!("Session {name}")
}

/// A saved choice the lists of folders and sessions do not hold: several sessions, or one that
/// is gone.
pub fn schedule_scope_other(scope: &transitus_core::model::SessionScope) -> String {
    use transitus_core::model::SessionScope;
    match scope {
        SessionScope::Any => SCHEDULE_SCOPE_ANY.to_owned(),
        SessionScope::Sessions(ids) if ids.len() == 1 => "1 other session".to_owned(),
        SessionScope::Sessions(ids) => format!("{} sessions", ids.len()),
        SessionScope::Folder(_) => "A folder that no longer exists".to_owned(),
    }
}

pub fn schedule_param_needs_default(name: &str) -> String {
    format!(
        "Parameter {name} is required and has no default, so an automatic run cannot start; set a default under Behaviors"
    )
}

pub fn schedule_param_needs_secret(name: &str) -> String {
    format!(
        "Parameter {name} needs a vault secret and has none bound, so an automatic run cannot start; bind one under Behaviors"
    )
}

/// A trigger in a few lower case words, for a tooltip or a sentence.
pub fn trigger_phrase(kind: &transitus_core::model::TriggerKind) -> String {
    use transitus_core::model::TriggerKind;
    match kind {
        TriggerKind::AppStart => "app start".to_owned(),
        TriggerKind::FirstUnlockOfDay => "first unlock of the day".to_owned(),
        TriggerKind::EveryUnlock => "every unlock".to_owned(),
        TriggerKind::OnVaultLock => "vault lock".to_owned(),
        TriggerKind::DailyAt { hour, minute } => format!("daily {hour:02}:{minute:02}"),
        TriggerKind::Every { minutes } => format!("every {minutes} min"),
        TriggerKind::SessionConnected => "session connects".to_owned(),
        TriggerKind::SessionDisconnected => "session disconnects".to_owned(),
        TriggerKind::NetworkChange => "network change".to_owned(),
        TriggerKind::Cron => "cron".to_owned(),
        TriggerKind::AppExit => "app exit".to_owned(),
    }
}

/// A trigger in words for the tooltip: its kind, the weekdays of a daily time and an AC power
/// requirement.
pub fn trigger_spec_phrase(spec: &transitus_core::model::TriggerSpec) -> String {
    use transitus_core::model::TriggerKind;
    let mut phrase = trigger_phrase(&spec.kind);
    if spec.kind == TriggerKind::Cron {
        phrase = format!("{phrase} {}", spec.cron);
    }
    if matches!(spec.kind, TriggerKind::DailyAt { .. }) && !spec.days.is_all() {
        phrase = format!("{phrase} ({})", weekdays_text(spec.days));
    }
    if spec.kind.is_session() {
        use transitus_core::model::SessionScope;
        match &spec.scope {
            SessionScope::Any => {}
            SessionScope::Sessions(ids) if ids.len() == 1 => phrase.push_str(" (1 session)"),
            SessionScope::Sessions(ids) => phrase.push_str(&format!(" ({} sessions)", ids.len())),
            SessionScope::Folder(_) => phrase.push_str(" (one folder)"),
        }
    }
    if spec.ac_power_only {
        phrase.push_str(", AC power only");
    }
    phrase
}

/// How a trigger's last run ended, in words; `None` has not reported.
pub fn schedule_outcome(outcome: Option<&crate::automation::triggers::state::Outcome>) -> String {
    use crate::automation::triggers::SkipReason;
    use crate::automation::triggers::state::Outcome;
    match outcome {
        None => "started, no result yet".to_owned(),
        Some(Outcome::Succeeded) => "Succeeded".to_owned(),
        Some(Outcome::Failed { reason }) => format!("Failed - {reason}"),
        Some(Outcome::Skipped { reason }) => match SkipReason::from_id(reason) {
            Some(reason) => format!("Skipped - {}", trigger_skip_short(reason)),
            None => "Skipped".to_owned(),
        },
    }
}

fn trigger_skip_short(reason: crate::automation::triggers::SkipReason) -> &'static str {
    use crate::automation::triggers::SkipReason;
    match reason {
        SkipReason::PolicyOff => "turned off by your administrator",
        SkipReason::PausedByUser => "automatic runs were paused",
        SkipReason::VaultLockedAtRun => "vault was locked",
        SkipReason::BuiltinNotAllowed => "built-in script runs are off",
        SkipReason::AlreadyRunning => "the script was still running",
        SkipReason::ScriptMissing => "the script file is gone",
        SkipReason::EngineUnavailable => "scripts could not run",
        SkipReason::OnBattery => "the computer was on battery",
    }
}

/// The tooltip of the marker on a script that runs by itself: the triggers in `list`, and why
/// they do not run now.
pub fn scripts_trigger_tip(
    list: &str,
    suppressed: Option<crate::automation::triggers::Suppressed>,
    next: Option<&str>,
) -> String {
    use crate::automation::triggers::Suppressed;
    match suppressed {
        None => format!(
            "{SCHEDULE_DRAWER_RUNS}: {list}. {}",
            schedule_next_run(next)
        ),
        Some(Suppressed::Policy) => format!(
            "{SCHEDULE_DRAWER_RUNS}: {list} - off, your administrator turned automatic runs off"
        ),
        Some(Suppressed::Paused) => {
            format!("{SCHEDULE_DRAWER_RUNS}: {list} - paused, Pause automatic runs is on")
        }
    }
}

/// The next automatic start in local time, or `-` when there is none.
pub fn schedule_next_run(next: Option<&str>) -> String {
    format!("Next automatic run: {}", next.unwrap_or("-"))
}

/// The notice for a failed automatic run of `script`, started by the trigger `trigger`.
pub fn trigger_failure_notice(script: &str, trigger: &str) -> String {
    format!(
        "The automatic run of {script} failed (trigger: {trigger}). Click the script failures pill in the status bar for details"
    )
}

/// The marker on a script of the Scripts list that runs by itself.
pub const SCRIPTS_AUTO_MARKER: &str = "Auto";

/// The marker on a script of the Scripts list whose risky permissions the user has not allowed
/// yet; a run by hand asks for them first.
pub const SCRIPTS_CONSENT_MARKER_NEEDED: &str = "Asks on first run";

/// The marker on a script of the Scripts list whose risky permissions the user allowed.
pub const SCRIPTS_CONSENT_MARKER_ALLOWED: &str = "Allowed";

/// What the list's consent marker explains on hover, and the Properties window states.
pub fn scripts_consent(state: crate::automation::caps::ConsentState) -> &'static str {
    use crate::automation::caps::ConsentState;

    match state {
        ConsentState::NotRequired => {
            "Consent: not required, the script asks for no risky permissions"
        }
        ConsentState::Needed => {
            "Consent: asks on first run, the script asks once before it runs for risky permissions you have not allowed yet. A run started by a trigger cannot ask, so review and allow them first"
        }
        ConsentState::Allowed => {
            "Consent: allowed, you allowed the risky permissions the script asks for now"
        }
    }
}

/// The hover text of the list's consent marker when the permissions can be allowed from it.
pub const SCRIPTS_CONSENT_MARKER_REVIEW_TIP: &str = "The script asks once before it runs for risky permissions you have not allowed yet. A run started by a trigger cannot ask. Click to review and allow them now";

/// The button beside the consent state in the Properties window.
pub const SCRIPT_CONSENT_REVIEW: &str = "Review and allow";

/// The button beside the consent state in the Properties window once the permissions are allowed.
pub const SCRIPT_CONSENT_REVOKE: &str = "Revoke";

/// Taking the consent back failed.
pub fn script_consent_revoke_failed(error: &str) -> String {
    format!("The permissions were not revoked: {error}")
}

/// The confirming button of the consent review, as the run-time question labels it.
pub const SCRIPT_CONSENT_REVIEW_ALLOW: &str = "Allow";

/// The title of the consent review, as the run-time question words it.
pub fn script_consent_review_title(script: &str) -> String {
    transitus_script::host::consent_title(script)
}

/// The body of the consent review: the `question` lines the run-time question lists, then its
/// closing advice word for word.
pub fn script_consent_review_question(question: &[String]) -> String {
    format!(
        "{}\n\n{}",
        question.join("\n"),
        transitus_script::host::QUESTION_CLOSING
    )
}

/// Recording the consent of the review failed.
pub fn script_consent_review_failed(error: &str) -> String {
    format!("The permissions were not allowed: {error}")
}

/// What an unattended run refused for want of consent tells the user to do; starts with a verb.
pub const SCRIPTS_CONSENT_APPROVAL_HINT: &str = "run the script once from the Scripts panel, or use Review and allow in its Properties window, to allow them";

/// One line of the last-run block: `phrase` names the trigger, `when` is a local time.
pub fn schedule_last_run(phrase: &str, when: &str, outcome: &str) -> String {
    let mut chars = phrase.chars();
    let phrase = chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect::<String>())
        .unwrap_or_default();
    format!("{phrase} - last ran {when}: {outcome}")
}

// Script windows (properties and run result)

pub const SCRIPT_WINDOW_CLOSE: &str = "Close";

/// The title of a script's properties window.
pub fn script_properties_title(name: &str) -> String {
    format!("{name} - {APP_NAME}")
}

// Script windows: the settings of several scripts at once

pub const SCRIPTS_EDIT_SEVERAL: &str = "Edit several";
pub const SCRIPTS_EDIT_SEVERAL_TIP: &str =
    "Change ask mode, result window, triggers and shared parameters of many scripts at once";
pub const BULK_HEADER: &str = "Edit several scripts";
pub const BULK_FILTER_HINT: &str = "Filter scripts";
pub const BULK_SELECT_ALL: &str = "Select all";
pub const BULK_COL_SCRIPT: &str = "Script";
pub const BULK_COL_ASK: &str = "Ask";
pub const BULK_COL_RESULT: &str = "Result window";
pub const BULK_COL_TRIGGERS: &str = "Triggers";
pub const BULK_NO_SCRIPTS: &str = "No scripts match";
pub const BULK_UNAVAILABLE: &str = "Cannot be edited";
pub const BULK_CHANGES: &str = "Changes for the selected scripts";
pub const BULK_LEAVE: &str = "Leave as is";
pub const BULK_TRIGGERS_ROW: &str = "Triggers";
pub const BULK_TRIGGERS_PAUSE: &str = "Pause";
pub const BULK_TRIGGERS_RESUME: &str = "Resume";
pub const BULK_TRIGGERS_NONE: &str = "None";
pub const BULK_PARAMS_NOTE: &str = "A default or secret binding is set by parameter name for every selected script that declares it. Defaults for a session or protocol profile are not changed here";
pub const BULK_PARAMS_NONE: &str = "The selected scripts declare no parameters";
pub const BULK_MIXED: &str = "(mixed)";
pub const BULK_MISMATCH_TYPES: &str = "Declared with different types, so it cannot be edited here";
pub const BULK_MISMATCH_SECRET: &str =
    "A secret in some scripts and not in others, so it cannot be edited here";
pub const BULK_WILL_SET: &str = "Will be set";
pub const BULK_WILL_CLEAR: &str = "Will be cleared";
pub const BULK_WILL_UNBIND: &str = "Will be unbound";
pub const BULK_CLEAR: &str = "Clear";
pub const BULK_UNBIND: &str = "Unbind";
pub const BULK_SECRET_NAME: &str = "Script secret name";
pub const BULK_VALUE_NEEDED: &str = "needs a value; use Clear to remove the default";
pub const BULK_NOTHING_TO_APPLY: &str = "Select scripts and choose something to change";
pub const BULK_APPLY: &str = "Apply";

/// The title of the window that edits several scripts.
pub fn script_bulk_title() -> String {
    format!("{BULK_HEADER} - {APP_NAME}")
}

/// How many of the listed scripts are selected.
pub fn bulk_selected(selected: usize, total: usize) -> String {
    format!("{selected} of {total} selected")
}

/// The Triggers column: how many triggers a script has and how many of them are paused.
pub fn bulk_triggers(total: usize, paused: usize) -> String {
    if paused == 0 {
        total.to_string()
    } else {
        format!("{total} ({paused} paused)")
    }
}

/// A script's name in the table, marked when it is a built-in one.
pub fn bulk_script_name(name: &str, builtin: bool) -> String {
    if builtin {
        format!("{name} (built-in)")
    } else {
        name.to_owned()
    }
}

/// How many scripts declare a parameter.
pub fn bulk_declared_by(count: usize) -> String {
    if count == 1 {
        "declared by 1 script".to_owned()
    } else {
        format!("declared by {count} scripts")
    }
}

/// Why `script` refuses the value typed for parameter `name`.
pub fn bulk_default_refused(script: &str, name: &str, problem: &str) -> String {
    format!("{script}: {name} {problem}")
}

/// Why the script secret name typed for parameter `name` is refused.
pub fn bulk_secret_refused(name: &str, problem: &str) -> String {
    format!("{name}: {problem}")
}

/// The summary after the changes were written.
pub fn bulk_applied(count: usize) -> String {
    if count == 1 {
        "Applied to 1 script".to_owned()
    } else {
        format!("Applied to {count} scripts")
    }
}

/// A script that does not declare a parameter that was changed for the others.
pub fn bulk_skipped(script: &str, name: &str) -> String {
    format!("{script} does not declare {name}: skipped")
}

/// A script that keeps a saved choice for a parameter it no longer declares.
pub fn bulk_stale(script: &str, name: &str) -> String {
    format!("{script} keeps a saved choice for {name}, which it no longer declares: left as it is")
}

/// A script whose triggers that cannot be read Pause switched off as well.
pub fn bulk_unread_paused(script: &str, count: usize) -> String {
    if count == 1 {
        format!(
            "{script}: 1 trigger this version cannot read was switched off too. Resume does not switch it on again"
        )
    } else {
        format!(
            "{script}: {count} triggers this version cannot read were switched off too. Resume does not switch them on again"
        )
    }
}

/// A script whose triggers that cannot be read Resume did not touch.
pub fn bulk_unread_left(script: &str, count: usize) -> String {
    if count == 1 {
        format!("{script}: 1 trigger this version cannot read was left as it is")
    } else {
        format!("{script}: {count} triggers this version cannot read were left as they are")
    }
}

pub fn bulk_failed(error: &str) -> String {
    format!("Nothing was changed: {error}")
}

/// The heading of a run's window: its number and script.
pub fn script_run_heading(number: u64, name: &str) -> String {
    format!("#{number} {name}")
}

/// The title of a run's window.
pub fn script_run_title(number: u64, name: &str) -> String {
    format!("{} - {APP_NAME}", script_run_heading(number, name))
}

pub const SCRIPT_RUN_SCRIPT: &str = "Script";
pub const SCRIPT_RUN_NUMBER: &str = "Run number";
pub const SCRIPT_RUN_STARTED: &str = "Started";
pub const SCRIPT_RUN_FINISHED_AT: &str = "Finished";
pub const SCRIPT_RUN_STILL_RUNNING: &str = "Still running";
pub const SCRIPT_RUN_DURATION: &str = "Duration";
pub const SCRIPT_RUN_RESULT: &str = "Result";
pub const SCRIPT_RUN_TRIGGER: &str = "Started by";
pub const SCRIPT_RUN_OUTPUT: &str = "Output";
pub const SCRIPT_RUN_NO_OUTPUT: &str = "No output";
pub const SCRIPT_RUN_COPY: &str = "Copy output";
pub const SCRIPT_RUN_COPIED: &str = "Copied";
pub const SCRIPT_RUN_GONE: &str = "This run is no longer kept in the history";

// Script hold: a run holds its tab

/// Over the monitor windows of a tab a script's run holds.
pub const SCRIPT_HOLD_BANNER: &str =
    "A script is running in this tab; it takes no input until the script ends";

pub const CLOSE_HELD_TITLE: &str = "Cancel the running script?";
pub const CLOSE_HELD_ACCEPT: &str = "Cancel script and close";

/// The question before closing tabs scripts run in; `held` has the script of each held tab.
pub fn close_held_confirm(held: &[String]) -> String {
    const LISTED: usize = 3;
    if let [only] = held {
        return format!("{only} is running in this tab. Closing the tab cancels it.");
    }
    let mut scripts: Vec<&str> = Vec::new();
    for script in held {
        if !scripts.contains(&script.as_str()) {
            scripts.push(script);
        }
    }
    let mut list = scripts[..scripts.len().min(LISTED)].join(", ");
    if scripts.len() > LISTED {
        list.push_str(&format!(" and {} more", scripts.len() - LISTED));
    }
    format!(
        "{} tabs have a running script ({list}). Closing them cancels the scripts.",
        held.len()
    )
}

// Script prompt dialogs (`ui.*`)

/// The banner when the asking script has no name.
pub const SCRIPT_PROMPT_UNNAMED: &str = "A script asks";
pub const SCRIPT_PROMPT_YES: &str = "Yes";
pub const SCRIPT_PROMPT_NO: &str = "No";
pub const SCRIPT_PROMPT_OK: &str = "OK";
pub const SCRIPT_PROMPT_CANCEL: &str = "Cancel";
pub const SCRIPT_PROMPT_SELECT_ALL: &str = "Select all";
pub const SCRIPT_PROMPT_SELECT_NONE: &str = "Select none";
pub const SCRIPT_PROMPT_FILTER: &str = "Filter";
pub const SCRIPT_PROMPT_NO_MATCHES: &str = "Nothing matches the filter";
pub const SCRIPT_PROMPT_NOT_A_WHOLE_NUMBER: &str = "Enter a whole number";
pub const SCRIPT_PROMPT_NOT_A_NUMBER: &str = "Enter a number";
pub const SCRIPT_PROMPT_TOO_MANY: &str = "too many open script prompts";
/// The label of a `ui.secret` field when the script gave none.
pub const SCRIPT_PROMPT_SECRET: &str = "Password";
pub const SCRIPT_PROMPT_SECRET_AGAIN: &str = "Type it again";
pub const SCRIPT_PROMPT_SECRET_MISMATCH: &str = "The two entries differ";
/// Under every secret a script asks for: what happens to it.
pub const SCRIPT_PROMPT_SECRET_NOTE: &str = "Kept in memory for this run only; the script cannot read it, it can only type it into a command on a tab";

/// The banner of a script's dialog; `label` is the name the run's trusted side gave the script,
/// never text from the request.
pub fn script_prompt_banner(label: &str) -> String {
    format!("Script {label} asks")
}

/// A form field's label, marked when it needs a value.
pub fn script_prompt_field(label: &str, required: bool) -> String {
    if required {
        format!("{label} *")
    } else {
        label.to_owned()
    }
}

/// How many entries are checked and how many the checklist allows.
pub fn script_prompt_checked(count: usize, min: Option<u32>, max: Option<u32>) -> String {
    let allowed = match (min, max) {
        (Some(min), Some(max)) => format!("choose {min} to {max}"),
        (Some(min), None) => format!("choose at least {min}"),
        (None, Some(max)) => format!("choose at most {max}"),
        (None, None) => return format!("{count} checked"),
    };
    format!("{count} checked, {allowed}")
}

// Local automation API
pub const SECTION_AUTOMATION: &str = "Automation";
pub const LABEL_LOCAL_API: &str = "Automation API";
pub const LABEL_SCRIPT_LIBRARY_DIR: &str = "Script folder";
pub const DESC_SCRIPT_LIBRARY_DIR: &str = "The folder the Scripts panel and button bar script buttons read scripts from, an absolute path. Moving existing scripts there is up to you";
pub const NOTE_SCRIPT_LIBRARY_RESTART: &str =
    "A changed script folder applies after Transitus restarts";
pub const SCRIPT_LIBRARY_DEFAULT: &str = "Default";
pub const LABEL_RESULT_WINDOW: &str = "Open result window";
pub const DESC_RESULT_WINDOW: &str =
    "Opens the result window when a run ends. Default lets each script decide";
pub fn result_window_label(setting: transitus_core::settings::ResultWindowSetting) -> &'static str {
    use transitus_core::settings::ResultWindowSetting;
    match setting {
        ResultWindowSetting::ScriptDefault => "Use the script's setting",
        ResultWindowSetting::Always => "Always open",
        ResultWindowSetting::Never => "Never open",
    }
}
pub const LABEL_GRAPHICS_BACKEND: &str = "Graphics backend";
pub const DESC_GRAPHICS_BACKEND: &str = "The renderer Transitus draws with. Pick one or Software to work around a driver problem. Applies after a restart";
pub const LABEL_USE_X11: &str = "Use X11 on Linux";
pub const USE_X11_ENABLE: &str = "Connect to X11 so window positions are restored";
pub const DESC_USE_X11: &str = "Linux only. Wayland gives apps no window position, so Transitus restores only the size there. On connects through X11 (XWayland) instead, which restores the position too. Applies after a restart";
pub const NOTE_GRAPHICS_RESTART: &str = "Takes effect after a restart";
pub const NOTE_FONT_RESTART: &str = NOTE_GRAPHICS_RESTART;
pub const SECTION_TYPOGRAPHY: &str = "Typography";
pub const KEYWORDS_TYPOGRAPHY: &str = "typography font family size line height letter spacing bold bright weight text terminal interface monospace";
pub const LABEL_UI_FONT_FAMILY: &str = "Interface font";
pub const DESC_UI_FONT_FAMILY: &str = "The font the interface text is drawn with. Default is the bundled JetBrains Mono. A font that is not installed any more falls back to the default. Applies after a restart";
pub const LABEL_UI_FONT_SIZE: &str = "Interface font size";
pub const DESC_UI_FONT_SIZE: &str = "The size of the interface text in pixels, from 9 to 24. The default is 13. The whole interface scales with it. Applies after a restart";
pub const LABEL_TERMINAL_FONT_FAMILY: &str = "Terminal font";
pub const DESC_TERMINAL_FONT_FAMILY: &str = "The monospace font the terminals draw with. Default is the bundled JetBrains Mono. Open terminals follow at once";
pub const LABEL_TERMINAL_FONT_SIZE: &str = "Terminal font size";
pub const DESC_TERMINAL_FONT_SIZE: &str = "The size of the terminal text in pixels, from 6 to 72. The default is 14. Open terminals follow at once";
pub const LABEL_LINE_HEIGHT: &str = "Terminal line height";
pub const DESC_LINE_HEIGHT: &str = "The height of a terminal line as a multiple of the font's natural line height, from 0.8 to 2. The default is 1";
pub const LABEL_LETTER_SPACING: &str = "Terminal letter spacing";
pub const DESC_LETTER_SPACING: &str =
    "Extra space after each terminal character in pixels, from -2 to 8. The default is 0";
pub const LABEL_BOLD_IS_BRIGHT: &str = "Bold uses bright colors";
pub const BOLD_IS_BRIGHT_ENABLE: &str = "Draw bold text in the bright variant of its color";
pub const DESC_BOLD_IS_BRIGHT: &str = "Bold terminal text in one of the eight normal ANSI colors is drawn in the matching bright color";
pub const LABEL_BOLD_WEIGHT: &str = "Use bold font face";
pub const BOLD_WEIGHT_ENABLE: &str = "Draw bold text with the font's bold weight";
pub const DESC_BOLD_WEIGHT: &str =
    "Bold terminal text uses the bold face of the font. Off draws it in the regular weight";
pub const FONT_FAMILY_DEFAULT: &str = "Default (JetBrains Mono)";
pub const FONT_SIZE_PLACEHOLDER: &str = "6-72";
pub const NOTE_FONT_SIZE_INVALID: &str = "Enter a size in pixels from 6 to 72";
pub const UI_FONT_SIZE_PLACEHOLDER: &str = "9-24";
pub const NOTE_UI_FONT_SIZE_INVALID: &str = "Enter a size in pixels from 9 to 24";
pub const LINE_HEIGHT_PLACEHOLDER: &str = "0.8-2";
pub const NOTE_LINE_HEIGHT_INVALID: &str = "Enter a number from 0.8 to 2";
pub const LETTER_SPACING_PLACEHOLDER: &str = "-2 to 8";
pub const NOTE_LETTER_SPACING_INVALID: &str = "Enter a number of pixels from -2 to 8";
pub const UNIT_PX: &str = "px";

/// The value of a font family row: the family, or the default's name.
pub fn font_family_label(family: &str) -> String {
    if family.is_empty() {
        FONT_FAMILY_DEFAULT.to_owned()
    } else {
        family.to_owned()
    }
}

/// A pixel measure without trailing zeros, such as "14 px" or "1.5 px".
pub fn px_label(px: f32) -> String {
    format!("{px} px")
}

/// The line height multiple, such as "1" or "1.25".
pub fn line_height_label(multiple: f32) -> String {
    format!("{multiple}")
}
pub fn graphics_backend_label(backend: transitus_core::settings::GraphicsBackend) -> &'static str {
    use transitus_core::settings::GraphicsBackend;
    match backend {
        GraphicsBackend::Auto => "Automatic",
        GraphicsBackend::Direct3D12 => "Direct3D 12",
        GraphicsBackend::Vulkan => "Vulkan",
        GraphicsBackend::OpenGl => "OpenGL",
        GraphicsBackend::Software => "Software",
    }
}
pub const GRAPHICS_SOFTWARE_ADAPTER: &str = "a software adapter, so drawing is slow";
pub fn graphics_in_use(backend: &str, adapter: &str) -> String {
    format!("Drawing with {adapter} ({backend})")
}
pub const SCRIPT_LIBRARY_PICK_TITLE: &str = "Choose the script folder";
pub const LOCAL_API_ENABLE: &str = "Let scripts and command-line tools drive this app";
pub const LABEL_LOCAL_API_SCRIPT_IDENTITIES: &str = "Script secrets for forwarded runs";
pub const LOCAL_API_SCRIPT_IDENTITIES_ENABLE: &str =
    "Let transitus-cli runs forwarded to this app read script secrets";
pub const LOCAL_API_ALREADY_RUNNING: &str = "The local automation API is already served by another running Transitus instance, which scripts and command-line tools will reach instead";
pub const LOCAL_API_NO_API: &str =
    "The local automation API is not available: the automation API could not be opened";

pub fn local_api_failed(reason: &str) -> String {
    format!("The local automation API could not start: {reason}")
}
