//! Every API method with its parameters and result type, declared once in [`methods!`] so the
//! request enum, the method table the schema and typings are generated from, and the method
//! names engines register cannot disagree.

use std::borrow::Cow;
use std::time::Duration;

use regex::{Regex, RegexBuilder};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

use super::effective::EffectiveSession;
use super::error::{ApiError, ErrorKind};
use super::export::{ExportWriteRequest, ExportWritten};
use super::forwards::{AddForwardRequest, ForwardInfo, RemoveForwardRequest};
use super::import::{ImportApplyRequest, ImportReport};
use super::model::{
    BroadcastResult, BroadcastTarget, ButtonBarSummary, CommandOutput, FindVaultRequest, Folder,
    GetScriptSecretRequest, LineEnding, Profile, ProfileDeleted, ProfileSummary, RunInfo,
    ScreenText, ScriptSecretAnswer, ScriptSecretSaved, SendResult, Session, SetScriptSecretRequest,
    SetVaultTagsRequest, TabId, TabInfo, VaultEntryRequest, VaultMatches, VaultRef, VaultTags,
    WaitMatch,
};
use super::report::{SetProgressRequest, SetResultRequest};
use super::text::{ReadTextRequest, TextPage};
use super::version::ApiVersion;

mod folder;
mod profile;
mod run_command;
mod session;
mod ui;

pub use folder::*;
pub use profile::*;
pub use run_command::*;
pub use session::*;
pub use ui::*;

/// The longest wait-for timeout.
pub const MAX_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

/// The most scrollback lines one read returns.
pub const MAX_SCROLLBACK_LINES: u32 = 10_000;

/// Compiled-size cap for a wait-for regex, so a pattern cannot make matching expensive.
pub(crate) const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Parameters of a method that takes none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TabRequest {
    pub tab: TabId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendTextRequest {
    pub tab: TabId,
    /// Sent exactly as given, as if typed; add `\r` to press Enter.
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendKeysRequest {
    pub tab: TabId,
    /// Key names as in a button bar's `{key:...}`: `enter`, `ctrl-c`, `f5`, `up`.
    pub keys: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadScrollbackRequest {
    pub tab: TabId,
    /// How many of the newest scrollback lines to return.
    #[schemars(range(min = 1, max = MAX_SCROLLBACK_LINES))]
    pub lines: u32,
}

/// What a wait-for looks for: a literal substring or a regular expression, compiled (and so
/// validated) when the request is built.
#[derive(Clone, Debug)]
pub struct WaitPattern {
    source: String,
    regex: Option<Regex>,
}

impl WaitPattern {
    pub fn literal(text: impl Into<String>) -> Result<Self, ApiError> {
        let source = text.into();
        if source.is_empty() {
            return Err(ApiError::invalid("the wait-for pattern is empty"));
        }
        Ok(Self {
            source,
            regex: None,
        })
    }

    pub fn regex(pattern: impl Into<String>) -> Result<Self, ApiError> {
        let source = pattern.into();
        if source.is_empty() {
            return Err(ApiError::invalid("the wait-for pattern is empty"));
        }
        let regex = RegexBuilder::new(&source)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|err| ApiError::invalid(format!("invalid wait-for regex: {err}")))?;
        Ok(Self {
            source,
            regex: Some(regex),
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn is_regex(&self) -> bool {
        self.regex.is_some()
    }

    /// The first match in `haystack`.
    pub fn find<'h>(&self, haystack: &'h str) -> Option<&'h str> {
        match &self.regex {
            Some(regex) => regex.find(haystack).map(|found| found.as_str()),
            None => haystack
                .find(&self.source)
                .map(|start| &haystack[start..start + self.source.len()]),
        }
    }
}

impl PartialEq for WaitPattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source && self.is_regex() == other.is_regex()
    }
}

impl Eq for WaitPattern {}

/// Waits until a terminal tab shows a pattern. The timeout is mandatory (CVE-2026-41253
/// design-around): there is no constructor or wire form without one, and it is bounded by
/// [`MAX_WAIT`]. A match only returns to the caller; it never triggers anything by itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WaitForParams", into = "WaitForParams")]
pub struct WaitForRequest {
    tab: TabId,
    pattern: WaitPattern,
    timeout: Duration,
}

impl WaitForRequest {
    pub fn new(tab: TabId, pattern: WaitPattern, timeout: Duration) -> Result<Self, ApiError> {
        if timeout.is_zero() || timeout > MAX_WAIT {
            return Err(ApiError::invalid(format!(
                "the wait-for timeout must be between 1 ms and {} s",
                MAX_WAIT.as_secs()
            )));
        }
        Ok(Self {
            tab,
            pattern,
            timeout,
        })
    }

    pub fn tab(&self) -> TabId {
        self.tab
    }

    pub fn pattern(&self) -> &WaitPattern {
        &self.pattern
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// Waits until a terminal tab shows `pattern`, failing after `timeout_ms`, which is required.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct WaitForParams {
    tab: TabId,
    /// Text to wait for.
    pattern: String,
    /// Treat `pattern` as a regular expression instead of literal text.
    #[serde(default)]
    regex: bool,
    /// Required: give up after this many milliseconds (at most one day).
    #[schemars(range(min = 1, max = 86_400_000))]
    timeout_ms: u64,
}

impl TryFrom<WaitForParams> for WaitForRequest {
    type Error = ApiError;

    fn try_from(params: WaitForParams) -> Result<Self, Self::Error> {
        let pattern = if params.regex {
            WaitPattern::regex(params.pattern)?
        } else {
            WaitPattern::literal(params.pattern)?
        };
        Self::new(
            params.tab,
            pattern,
            Duration::from_millis(params.timeout_ms),
        )
    }
}

impl From<WaitForRequest> for WaitForParams {
    fn from(request: WaitForRequest) -> Self {
        Self {
            tab: request.tab,
            regex: request.pattern.is_regex(),
            pattern: request.pattern.source,
            timeout_ms: u64::try_from(request.timeout.as_millis()).unwrap_or(u64::MAX),
        }
    }
}

impl JsonSchema for WaitForRequest {
    fn schema_name() -> Cow<'static, str> {
        "WaitForRequest".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        WaitForParams::json_schema(generator)
    }
}

/// Compiles `pattern` under [`REGEX_SIZE_LIMIT`]; `what` names the field in the error.
fn compile_regex(what: &str, pattern: &str) -> Result<Regex, ApiError> {
    if pattern.is_empty() {
        return Err(ApiError::invalid(format!("{what} is empty")));
    }
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|err| ApiError::invalid(format!("invalid {what} regex: {err}")))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BroadcastRequest {
    pub target: BroadcastTarget,
    pub text: String,
    /// Sent after `text` to complete a line; the text goes as typed when absent.
    #[serde(default)]
    pub line_ending: Option<LineEnding>,
    /// Reads `text` for `{key:NAME}` tokens as the Send to several sessions panel does, with `{{`
    /// and `}}` as literal braces; cannot be combined with `line_ending`. Off by default.
    #[serde(default)]
    pub keys: bool,
}

/// One entry of [`Request::METHODS`].
#[derive(Clone, Copy, Debug)]
pub struct MethodInfo {
    /// Dotted name, `<namespace>.<function>`, e.g. `sessions.create`.
    pub name: &'static str,
    description: &'static str,
    /// The call runs alone: an engine finishes the calls started before it first and starts
    /// none until it ends, so a script's dialogs appear one at a time in the order it asked.
    pub serial: bool,
    pub(crate) params: fn(&mut SchemaGenerator) -> Schema,
    pub(crate) result: fn(&mut SchemaGenerator) -> Schema,
}

impl MethodInfo {
    pub fn description(&self) -> &'static str {
        self.description.trim()
    }

    /// The part before the dot, e.g. `sessions`.
    pub fn namespace(&self) -> &'static str {
        self.name.split_once('.').map_or(self.name, |(ns, _)| ns)
    }

    /// The part after the dot, e.g. `create`.
    pub fn function(&self) -> &'static str {
        self.name.split_once('.').map_or(self.name, |(_, f)| f)
    }
}

macro_rules! methods {
    (@serial serial) => { true };
    ($( #[doc = $doc:literal] $variant:ident = $name:literal, $params:ty => $result:ty $(, $flag:ident)?; )+) => {
        /// One API call. Its JSON form, `{"method": "...", "params": {...}}`, is the method and
        /// params of a JSON-RPC request.
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[serde(tag = "method", content = "params")]
        pub enum Request {
            $( #[doc = $doc] #[serde(rename = $name)] $variant($params), )+
        }

        impl Request {
            /// Every method, in declaration order.
            pub const METHODS: &'static [MethodInfo] = &[
                $( MethodInfo {
                    name: $name,
                    description: $doc,
                    serial: false $( || methods!(@serial $flag) )?,
                    params: SchemaGenerator::subschema_for::<$params>,
                    result: SchemaGenerator::subschema_for::<$result>,
                }, )+
            ];

            pub fn method(&self) -> &'static str {
                match self {
                    $( Self::$variant(_) => $name, )+
                }
            }
        }
    };
}

methods! {
    /// The API version this build serves.
    Version = "api.version", NoParams => ApiVersion;
    /// The calling run's own binding: its tab, whether it may act on every tab, whether a user is attending and its label. Needs no scope, as it reveals only the caller's own origin.
    RunInfo = "run.info", NoParams => RunInfo;
    /// Tells Transitus how far the calling run is and what it is doing, shown with the run. Needs no scope. Each call replaces the previous one. A caller that is not a Transitus run is accepted and nothing is shown. Text that holds a secret handle, a secret typed in this run or a script secret it read or wrote shows `<secret>` instead.
    SetProgress = "run.set_progress", SetProgressRequest => (), serial;
    /// Tells Transitus what the calling run found, shown with the run. Needs no scope. Each call replaces the previous one. A caller that is not a Transitus run is accepted and nothing is shown. Text that holds a secret handle, a secret typed in this run or a script secret it read or wrote shows `<secret>` instead.
    SetResult = "run.set_result", SetResultRequest => (), serial;
    /// Saved sessions, optionally only those directly in one folder.
    ListSessions = "sessions.list", ListSessionsRequest => Vec<Session>;
    /// One saved session, as stored: a setting the session leaves out inherits from its protocol profile and is absent here, and an explicit `"direct"`, `"none"` or `[]` is overridden to nothing.
    GetSession = "sessions.get", SessionRequest => Session;
    /// A saved session's settings as a connect resolves them: every unit taken from the session itself, its protocol profile or the default profile of its protocol, or the built-in baseline, with the layer each value came from. Credentials are vault ids, never secrets.
    GetEffectiveSession = "sessions.get_effective", SessionRequest => EffectiveSession;
    /// Saves a new session in an existing folder or at the top level; a setting left out inherits from the session's protocol profile, and a setting an admin policy locks cannot be turned on, directly or through the profile.
    CreateSession = "sessions.create", CreateSessionRequest => Session;
    /// Replaces a saved session; fields an admin policy locks must stay unchanged, directly or through the protocol profile, and `allow_cleartext_credential` cannot be turned on from a script.
    UpdateSession = "sessions.update", UpdateSessionRequest => Session;
    /// Moves a session to another folder or to the top level.
    MoveSession = "sessions.move", MoveSessionRequest => Session;
    /// Deletes a saved session; its file keeps the usual backups.
    DeleteSession = "sessions.delete", SessionRequest => ();
    /// Opens a tab for a saved session and starts connecting, as a double click in the tree does.
    Connect = "sessions.connect", SessionRequest => TabInfo;
    /// Every folder.
    ListFolders = "folders.list", NoParams => Vec<Folder>;
    /// Creates a folder.
    CreateFolder = "folders.create", CreateFolderRequest => Folder;
    /// Renames a folder.
    RenameFolder = "folders.rename", RenameFolderRequest => Folder;
    /// Moves a folder under another folder or to the top level; never into itself.
    MoveFolder = "folders.move", MoveFolderRequest => Folder;
    /// Deletes an empty folder.
    DeleteFolder = "folders.delete", FolderRequest => ();
    /// Profiles of one kind by id and name; the built-in profile of a protocol kind is listed too.
    ListProfiles = "profiles.list", ListProfilesRequest => Vec<ProfileSummary>;
    /// The default profile of a kind by id and name, or null while the kind has none. Only the button bar and the `protocol_*` kinds keep a default of their own; for a `protocol_*` kind it is the profile that sessions of that protocol inherit from when they name none. Color, highlight, keepalive and ssh_config profiles have no default of their own: it is a unit of the protocol default profiles, and asking for it fails with an error saying so.
    GetDefaultProfile = "profiles.get_default", GetDefaultProfileRequest => Option<ProfileSummary>;
    /// One saved profile in full; the built-in profile of a protocol kind is readable.
    GetProfile = "profiles.get", ProfileRequest => Profile;
    /// Saves a new profile; its name must be unused among the kind and its settings valid, as in the profile editor. A `protocol_*` profile may not turn on what an admin policy locks, make a session connect through itself or turn `allow_cleartext_credential` on.
    CreateProfile = "profiles.create", CreateProfileRequest => Profile;
    /// Replaces a saved profile under the same checks as creating one; a built-in profile is refused.
    UpdateProfile = "profiles.update", UpdateProfileRequest => Profile;
    /// Deletes a profile; while sessions use it a replacement or the default must be named, and they are pointed there first (to the default profile of the protocol for a `protocol_*` kind). A built-in profile is refused.
    DeleteProfile = "profiles.delete", DeleteProfileRequest => ProfileDeleted;
    /// Makes a profile the default of its kind, or leaves the kind without a default. Only the button bar and the `protocol_*` kinds have one; color, highlight, keepalive and ssh_config profiles fail with an error: their default is a unit of the protocol default profiles, which `profiles.update` of a `protocol_*` profile sets.
    SetDefaultProfile = "profiles.set_default", SetDefaultProfileRequest => ();
    /// Every open tab.
    ListTabs = "tabs.list", NoParams => Vec<TabInfo>;
    /// Disconnects a tab and leaves it open.
    Disconnect = "tabs.disconnect", TabRequest => ();
    /// Sends text to a terminal tab as if typed, or to a VNC tab as key presses (text that is not UTF-8 is refused). Characters with no VNC key are left out and counted in `skipped`; a terminal tab skips nothing.
    SendText = "tabs.send_text", SendTextRequest => SendResult;
    /// Sends named keys to a terminal tab, or to a VNC tab as key presses; what a VNC desktop has no key for is left out and counted in `skipped`.
    SendKeys = "tabs.send_keys", SendKeysRequest => SendResult;
    /// The visible screen of a terminal tab. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
    ReadScreen = "tabs.read_screen", TabRequest => ScreenText;
    /// The newest scrollback lines of a terminal tab, oldest first. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
    ReadScrollback = "tabs.read_scrollback", ReadScrollbackRequest => Vec<String>;
    /// A page of a terminal tab's text (the history, and the screen when asked) from an absolute row index, so a script continues where its last read ended and learns when rows were evicted in between. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
    ReadText = "tabs.read_text", ReadTextRequest => TextPage;
    /// Waits until a terminal tab shows a pattern, failing after the mandatory timeout. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
    WaitFor = "tabs.wait_for", WaitForRequest => WaitMatch;
    /// Runs a command on a terminal tab and returns what it printed, failing after the mandatory timeout: in exec mode on its own SSH channel, in shell mode typed into the tab. Remote display and file manager tabs are refused. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
    RunCommand = "tabs.run_command", RunCommandRequest => CommandOutput, serial;
    /// Sends text to several tabs at once (multi-session send); a VNC tab is typed as key presses, and one that cannot take the text is left out of the result.
    Broadcast = "broadcast.send", BroadcastRequest => BroadcastResult;
    /// Every button bar with its button labels.
    ListButtonBars = "button_bars.list", NoParams => Vec<ButtonBarSummary>;
    /// Runs one button of a bar against a tab, as a click does. The first chunk is written at once, also while a dialog is open; delayed sends after it wait for the dialog to close.
    InvokeButton = "button_bars.invoke", InvokeButtonRequest => ();
    /// Vault entries by id; an in-app script also gets the user name of the entries its manifest `vault` list names while the vault is unlocked. No password is ever returned.
    ListVault = "vault.list", NoParams => Vec<VaultRef>;
    /// Looks up vault entries by label without unlocking the vault: for each label (exact, case-sensitive after trimming) the id of the one entry that has it, or `id` null with a `reason` of `missing`, `ambiguous` (several entries share the label) or `unavailable` (the vault was not unlocked since the app started, or there is none). Labels are read when the vault is unlocked, so a rename made by another process shows after the next unlock. Only the labels asked for are answered; no list of labels, user name or secret is returned.
    FindVault = "vault.find", FindVaultRequest => VaultMatches;
    /// Replaces the tags of a vault entry, the tags that pick the credential of a session that names none. Needs the `credentials:write` scope, which no other scope includes: a tag can make such a session sign in with this entry. The tags follow the rules of the session editor; an empty list is refused, `vault.clear_tags` removes them. A script or a scoped token also needs the entry in its `vault` list or the `credentials:assign` scope to add a tag, and the same for every other entry the change makes a session sign in with; the scripts those entries allow apply too. Only the tags change: the secret, label and user name stay as they are and never come back. The vault must be unlocked: a locked vault is `unavailable` (an attended run in the app asks to unlock it first, a headless run unlocks with the unattended key), an id no entry has is `not_found`.
    SetVaultTags = "vault.set_tags", SetVaultTagsRequest => VaultTags, serial;
    /// Removes every tag of a vault entry, under the checks of `vault.set_tags` with the `credentials:write` scope: an entry that sessions sign in with once the tags are gone has to be allowed.
    ClearVaultTags = "vault.clear_tags", VaultEntryRequest => VaultTags, serial;
    /// The value of a script secret, a value the user stored in the vault for scripts (such as an API token). Needs the `secrets:read` scope, the name listed under the `secrets` key of the script's manifest, and the script on the secret's allowed scripts (Credentials > Script secrets), checked in that order; a script without the scope learns nothing about which secrets exist. A caller that is not a script run is refused, and so is every call while an admin policy forbids script secrets. A locked vault is `unavailable` (an attended run in the app asks to unlock it first), a name no secret has is `not_found`. The run's progress and result show `<secret>` instead of the value, and so does output the app or a headless `transitus-cli` run captures; a run forwarded by `transitus-cli` to the running app cannot hide it in its own output, so never print it.
    GetScriptSecret = "secrets.get", GetScriptSecretRequest => ScriptSecretAnswer;
    /// Creates or replaces the value of a script secret, under the checks of `secrets.get` with the `secrets:write` scope. A new secret allows only the writing script; an existing one is replaced only when its allowed scripts name the writing script, and its allowed scripts never change. Scripts cannot list, rename or delete script secrets.
    SetScriptSecret = "secrets.set", SetScriptSecretRequest => ScriptSecretSaved, serial;
    /// Writes an encrypted export file of the saved configuration, the file the Export window and `transitus-cli export` write, with the passphrase given as a secret handle. Needs the `export:write` scope. Credentials are never included; `import.apply` reads the file back. The path is absolute; a Lua or JavaScript script needs it inside its `filesystem` capability, and an existing file is replaced only with `force`. Categories left out or empty mean all of them; items an exported item uses come along.
    WriteExport = "export.write", ExportWriteRequest => ExportWritten;
    /// Reads an encrypted export file, with the passphrase given as a secret handle, and says what importing it would do; with `mode` `apply` it imports it. Needs the `import:write` scope, for a preview too. A preview (the default) writes nothing. An apply always asks the user to confirm in a Transitus dialog listing the counts, the conflicts and, with `apply_settings`, the settings and script settings it changes; holding the scope does not skip it, an unattended run is refused, and Cancel fails with `cancelled` and writes nothing. A headless `transitus-cli run-script` applies only when started with `--allow-import` and is refused (`permission_denied`) without it. Credentials, credential links and credential sources in the file are never imported; an item can still name a credential already saved here, which the dialog and `names_saved_credentials` count; settings an administrator manages never change and are listed in `locked`. The write is all or nothing. The path is absolute; a Lua or JavaScript script needs it inside its `filesystem` capability. Categories left out or empty mean all of them.
    ImportApply = "import.apply", ImportApplyRequest => ImportReport, serial;
    /// The port forwards running on a connected SSH tab, oldest first. Needs the `tabs:forward` scope. SSH tabs only; any other tab fails with `invalid_request`.
    Forwards = "tabs.forwards", TabRequest => Vec<ForwardInfo>;
    /// Starts a port forward on a connected SSH tab and returns it with the port it got. Needs the `tabs:forward` scope. The forward lasts for the tab's current connection only: it is not saved to the session and a reconnect starts the saved forwards again. The administrator policy applies as for a saved forward (forwarding switched off, binds beyond loopback forbidden), at most 32 forwards run per session, and a SOCKS forward with a login reads it from the vault password entry its `credential` names, which must be unlocked; a script or a scoped token needs that entry in its `vault` list or the `credentials:assign` scope, and the scripts the entry allows apply. A held tab refuses it with `tab_busy`.
    AddForward = "tabs.add_forward", AddForwardRequest => ForwardInfo;
    /// Stops a port forward of a connected SSH tab by the id `tabs.forwards` or `tabs.add_forward` returned. Needs the `tabs:forward` scope. A held tab refuses it with `tab_busy`.
    RemoveForward = "tabs.remove_forward", RemoveForwardRequest => ();
    /// Asks the user a yes/no question in a dialog; an unattended run gets `default` or fails.
    Confirm = "ui.confirm", ConfirmRequest => Confirmed, serial;
    /// Asks the user to pick one entry of a list; an unattended run gets `default` or fails.
    Select = "ui.select", SelectRequest => Picked, serial;
    /// Asks the user to press one of a few buttons; an unattended run gets `default` or fails.
    Choose = "ui.choose", ChooseRequest => Picked, serial;
    /// Asks the user to check entries of a list; an unattended run gets the `checked` entries or fails when none is.
    Checklist = "ui.checklist", ChecklistRequest => Checked, serial;
    /// Asks the user for text; an unattended run gets `default` or fails.
    Input = "ui.input", InputRequest => Picked, serial;
    /// Asks the user to fill in a form; an unattended run gets the field defaults or fails when a required field has none.
    Form = "ui.form", FormRequest => FormAnswer, serial;
    /// Asks the user for a password or other secret in a masked field and returns a handle that stands for it in this run; the script never gets the text. An unattended run fails.
    Secret = "ui.secret", SecretRequest => SecretAnswer, serial;
}

impl Request {
    /// The entry of [`Request::METHODS`] named `name`.
    pub fn method_info(name: &str) -> Option<&'static MethodInfo> {
        Self::METHODS.iter().find(|info| info.name == name)
    }

    /// Whether method `name` is [`MethodInfo::serial`]; false for names that are not API
    /// methods.
    pub fn is_serial(name: &str) -> bool {
        Self::method_info(name).is_some_and(|info| info.serial)
    }

    /// The tabs this request acts on, which a bound run's [`super::TabAccess`] is checked
    /// against. Exhaustive on purpose: a new method does not compile until it is classified
    /// here. Listing tabs and saved sessions is metadata; `sessions.connect` opens a tab but
    /// acts on none, and the tab it opens is not added to a run's binding.
    pub fn tab_targets(&self) -> TabTargets {
        use Request as R;
        match self {
            R::Version(_)
            | R::RunInfo(_)
            | R::SetProgress(_)
            | R::SetResult(_)
            | R::ListSessions(_)
            | R::GetSession(_)
            | R::GetEffectiveSession(_)
            | R::CreateSession(_)
            | R::UpdateSession(_)
            | R::MoveSession(_)
            | R::DeleteSession(_)
            | R::Connect(_)
            | R::ListFolders(_)
            | R::CreateFolder(_)
            | R::RenameFolder(_)
            | R::MoveFolder(_)
            | R::DeleteFolder(_)
            | R::ListProfiles(_)
            | R::GetDefaultProfile(_)
            | R::GetProfile(_)
            | R::CreateProfile(_)
            | R::UpdateProfile(_)
            | R::DeleteProfile(_)
            | R::SetDefaultProfile(_)
            | R::ListTabs(_)
            | R::ListButtonBars(_)
            | R::ListVault(_)
            | R::FindVault(_)
            | R::SetVaultTags(_)
            | R::ClearVaultTags(_)
            | R::GetScriptSecret(_)
            | R::SetScriptSecret(_)
            | R::WriteExport(_)
            | R::ImportApply(_) => TabTargets::None,
            R::Forwards(p) => TabTargets::One(p.tab),
            R::AddForward(p) => TabTargets::One(p.tab),
            R::RemoveForward(p) => TabTargets::One(p.tab),
            R::Disconnect(p) | R::ReadScreen(p) => TabTargets::One(p.tab),
            R::SendText(p) => TabTargets::One(p.tab),
            R::SendKeys(p) => TabTargets::One(p.tab),
            R::ReadScrollback(p) => TabTargets::One(p.tab),
            R::ReadText(p) => TabTargets::One(p.tab),
            R::WaitFor(p) => TabTargets::One(p.tab()),
            R::RunCommand(p) => TabTargets::One(p.spec().tab()),
            R::InvokeButton(p) => TabTargets::One(p.tab),
            R::Broadcast(p) => match &p.target {
                BroadcastTarget::Tabs { tabs } => TabTargets::Many(tabs.clone()),
                BroadcastTarget::CurrentTab
                | BroadcastTarget::AllTabsInWindow
                | BroadcastTarget::AllTilesInView
                | BroadcastTarget::Group { .. } => TabTargets::Dynamic,
            },
            R::Confirm(ConfirmRequest { tab, .. })
            | R::Select(SelectRequest { tab, .. })
            | R::Choose(ChooseRequest { tab, .. })
            | R::Checklist(ChecklistRequest { tab, .. })
            | R::Input(InputRequest { tab, .. })
            | R::Form(FormRequest { tab, .. })
            | R::Secret(SecretRequest { tab, .. }) => tab.map_or(TabTargets::None, TabTargets::One),
        }
    }

    /// The same request with `tab` filled in where a `ui.*` question names no tab, so a bound
    /// run's dialogs open in the window of its tab. Every other request is unchanged.
    #[must_use]
    pub fn with_default_tab(mut self, bound: TabId) -> Self {
        use Request as R;
        if let R::Confirm(ConfirmRequest { tab, .. })
        | R::Select(SelectRequest { tab, .. })
        | R::Choose(ChooseRequest { tab, .. })
        | R::Checklist(ChecklistRequest { tab, .. })
        | R::Input(InputRequest { tab, .. })
        | R::Form(FormRequest { tab, .. })
        | R::Secret(SecretRequest { tab, .. }) = &mut self
        {
            tab.get_or_insert(bound);
        }
        self
    }
}

/// The tabs one request acts on ([`Request::tab_targets`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TabTargets {
    /// No tab: metadata, the store, or a question shown in no particular tab's window.
    None,
    One(TabId),
    /// The tabs a request lists.
    Many(Vec<TabId>),
    /// Tabs resolved when the request runs (the current tab, a window, a group), so a bound
    /// run cannot know them in advance.
    Dynamic,
}

impl Request {
    /// Builds a request from a method name and its JSON params (`null` meaning none), the form
    /// JSON-RPC and the JavaScript bridge receive.
    pub fn from_json(method: &str, params: serde_json::Value) -> Result<Self, ApiError> {
        if !Self::METHODS.iter().any(|info| info.name == method) {
            return Err(ApiError::new(
                ErrorKind::UnknownMethod,
                format!("no method `{method}`"),
            ));
        }
        let params = if params.is_null() {
            serde_json::Value::Object(serde_json::Map::new())
        } else {
            params
        };
        serde_json::from_value(serde_json::json!({ "method": method, "params": params }))
            .map_err(|err| ApiError::invalid(format!("invalid params for `{method}`: {err}")))
    }
}

#[cfg(test)]
mod tests;
