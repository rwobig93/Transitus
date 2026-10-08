---@meta
-- Transitus automation API 1.0 - generated from schema/api.v1.json by transitus-script; do not edit, run scripts/regenerate-api.sh.

--- An error from one API operation, the same for every language and transport.
---@class ApiError
---@field kind ErrorKind
---@field message string

--- The version of the automation API. Adding a method, an optional parameter or an event bumps `minor`; removing or changing anything existing bumps `major`, which also renames the checked-in schema file (`api.v<major>.json`).
---@class ApiVersion
---@field major integer
---@field minor integer

--- Id of a saved broadcast group.
---@alias BroadcastGroupId string

---@class BroadcastRequest
---@field line_ending? LineEnding # Sent after `text` to complete a line; the text goes as typed when absent.
---@field target BroadcastTarget
---@field text string

--- The tabs a broadcast was written to.
---@class BroadcastResult
---@field tabs TabId[]

--- The active tab of the focused tile.
---@class BroadcastTargetCurrentTab
---@field kind "current_tab"

--- Every session tab of the focused window.
---@class BroadcastTargetAllTabsInWindow
---@field kind "all_tabs_in_window"

--- The tab showing in each tile.
---@class BroadcastTargetAllTilesInView
---@field kind "all_tiles_in_view"

--- These tabs.
---@class BroadcastTargetTabs
---@field kind "tabs"
---@field tabs TabId[]

--- The tabs of a saved broadcast group's sessions.
---@class BroadcastTargetGroup
---@field group BroadcastGroupId
---@field kind "group"

--- Which tabs a broadcast goes to.
---@alias BroadcastTarget BroadcastTargetCurrentTab|BroadcastTargetAllTabsInWindow|BroadcastTargetAllTilesInView|BroadcastTargetTabs|BroadcastTargetGroup

--- A single button: a label and what clicking it does (6-2). Strings are parsed when the bar is saved or loaded, see [`crate::button_bar`].
---@class Button
---@field action table<string, string> # One key naming what a click does: `SendString` with the text to send (escapes, `{key:..}`, `{delay:..}` and variables as in a button bar) or `RunScriptHook` with a script hook name.
---@field label string

--- A named, ordered set of buttons.
---@class ButtonBar
---@field buttons Button[]
---@field id string
---@field name string
---@field schema_version integer

--- Id of a button bar.
---@alias ButtonBarId string

--- A button bar and its button labels, in order; a button is invoked by its index.
---@class ButtonBarSummary
---@field buttons string[]
---@field id ButtonBarId
---@field name string

--- A terminal color scheme: the 16-color ANSI palette plus the standalone background/foreground/cursor colors.
---@class ColorProfile
---@field background Rgb
---@field cursor Rgb
---@field foreground Rgb
---@field id string
---@field name string
---@field palette Rgb[] # Exactly 16 colors: the ANSI palette, black first.
---@field schema_version integer

---@class CreateFolderRequest
---@field name string
---@field parent? FolderId # The parent folder; top level when absent.

---@class CreateProfileRequest
---@field kind ProfileKind
---@field profile Profile # The profile to store, of the same `kind`; it gets a new id, so the one sent is ignored.

---@class CreateSessionRequest
---@field folder FolderId
---@field name string
---@field protocol ProtocolConfig
---@field tags? string[]

--- Sends `payload` on `interval` once the connection has been idle for `idle_threshold`, consumed by 2-6's transport keepalive handling.
---@class CustomKeepalive
---@field idle_threshold Duration
---@field interval Duration
---@field payload table<string, string|string[]> # One key naming the kind: `Text` with the text to send, or `Keys` with a list of key names.

---@class DeleteProfileRequest
---@field id ProfileId
---@field kind ProfileKind
---@field replacement? ProfileId # While saved sessions use the profile: the profile of the same kind they use instead.
---@field use_default? boolean # While saved sessions use the profile: have them use the default instead.

---@class Duration
---@field nanos integer
---@field secs integer

--- The language a script ran in.
---@alias EngineId "lua"|"javascript"|"python"

--- What went wrong, shared by API errors and script errors so callers branch on one set.
---@alias ErrorKind "invalid_request"|"unknown_method"|"not_found"|"permission_denied"|"timeout"|"cancelled"|"resource_limit"|"unavailable"|"storage"|"script"

---@class EventSessionCreated
---@field event "session_created"
---@field session SessionId

---@class EventSessionUpdated
---@field event "session_updated"
---@field session SessionId

---@class EventSessionDeleted
---@field event "session_deleted"
---@field session SessionId

---@class EventFolderCreated
---@field event "folder_created"
---@field folder FolderId

---@class EventFolderUpdated
---@field event "folder_updated"
---@field folder FolderId

---@class EventFolderDeleted
---@field event "folder_deleted"
---@field folder FolderId

--- A profile was created, changed or deleted.
---@class EventProfileChanged
---@field event "profile_changed"
---@field id ProfileId
---@field kind ProfileKind

--- The default profile of a kind was set or cleared.
---@class EventProfileDefaultChanged
---@field event "profile_default_changed"
---@field kind ProfileKind

---@class EventTabOpened
---@field event "tab_opened"
---@field tab TabInfo

---@class EventTabStateChanged
---@field event "tab_state_changed"
---@field state TabState
---@field tab TabId

---@class EventTabClosed
---@field event "tab_closed"
---@field tab TabId

--- A runtime change, delivered to every subscriber (scripts, RPC clients, the GUI). Events carry ids, not contents: a subscriber reads what it needs.
---@alias Event EventSessionCreated|EventSessionUpdated|EventSessionDeleted|EventFolderCreated|EventFolderUpdated|EventFolderDeleted|EventProfileChanged|EventProfileDefaultChanged|EventTabOpened|EventTabStateChanged|EventTabClosed

--- A folder of the session tree; `parent` is null at the top level.
---@class Folder
---@field id FolderId
---@field name string
---@field parent? FolderId

--- Id of a session folder.
---@alias FolderId string

---@class FolderRequest
---@field id FolderId

--- One stack frame of a script error, as far as the engine reports it.
---@class Frame
---@field column? integer
---@field function? string
---@field line? integer
---@field source? string

--- A named, ordered set of highlight rules. Rules are a `Vec`, not a set: match precedence depends on order, so it must survive a round trip.
---@class HighlightProfile
---@field id string
---@field name string
---@field rules HighlightRule[]
---@field schema_version integer

--- A single highlight match rule.
---@class HighlightRule
---@field bg? Rgb
---@field enabled boolean
---@field fg? Rgb
---@field regex string
---@field style string # Flags joined with ` | `: BOLD, UNDERLINE, ITALIC, STRIKETHROUGH, BLINK; empty for none.

---@class InvokeButtonRequest
---@field bar ButtonBarId
---@field button integer # Index of the button within the bar, from 0.
---@field tab TabId # The tab the button acts on.

--- Keepalive behavior for a session's transport: protocol-level keepalive (for example SSH `SSH_MSG_IGNORE`), TCP-level keepalive, and/or a custom key/command sent on an idle interval.
---@class KeepaliveProfile
---@field custom? CustomKeepalive
---@field id string
---@field name string
---@field protocol_keepalive? Duration
---@field protocol_keepalive_count_max? integer
---@field schema_version integer
---@field tcp_keepalive? Duration

--- The line terminator a broadcast line ends with.
---@alias LineEnding "cr"|"lf"|"crlf"

---@class ListProfilesRequest
---@field kind ProfileKind

---@class ListSessionsRequest
---@field folder? FolderId # Only the sessions directly in this folder; all sessions when absent.

---@class MoveFolderRequest
---@field id FolderId
---@field parent? FolderId # The new parent folder; top level when absent.

---@class MoveSessionRequest
---@field folder FolderId
---@field id SessionId

--- Parameters of a method that takes none.
---@class NoParams

---@class ProfileColor
---@field kind "color"
---@field background Rgb
---@field cursor Rgb
---@field foreground Rgb
---@field id string
---@field name string
---@field palette Rgb[] # Exactly 16 colors: the ANSI palette, black first.
---@field schema_version integer

---@class ProfileHighlight
---@field kind "highlight"
---@field id string
---@field name string
---@field rules HighlightRule[]
---@field schema_version integer

---@class ProfileKeepalive
---@field kind "keepalive"
---@field custom? CustomKeepalive
---@field id string
---@field name string
---@field protocol_keepalive? Duration
---@field protocol_keepalive_count_max? integer
---@field schema_version integer
---@field tcp_keepalive? Duration

---@class ProfileSshConfig
---@field kind "ssh_config"
---@field allow_legacy boolean
---@field ciphers string[]
---@field compression string[] # Compression algorithm names in preference order; `none` is a valid entry. Profiles saved when this was an on/off flag load as the matching canonical list.
---@field host_key_algorithms string[]
---@field id string
---@field kex string[]
---@field macs string[]
---@field name string
---@field schema_version integer

---@class ProfileButtonBar
---@field kind "button_bar"
---@field buttons Button[]
---@field id string
---@field name string
---@field schema_version integer

--- A whole profile exactly as it is stored, tagged by `kind`. `id` and `schema_version` are set by the API when a profile is written: whatever a caller sends for them is ignored.
---@alias Profile ProfileColor|ProfileHighlight|ProfileKeepalive|ProfileSshConfig|ProfileButtonBar

--- What deleting a profile did to the sessions that used it.
---@class ProfileDeleted
---@field reassigned integer # How many sessions were pointed at the replacement (or at the default) first.

--- Id of a profile of any kind.
---@alias ProfileId string

--- The profile types: the ones a session can refer to, and button bars.
---@alias ProfileKind "color"|"highlight"|"keepalive"|"ssh_config"|"button_bar"

---@class ProfileRequest
---@field id ProfileId
---@field kind ProfileKind

--- A profile by id and name, enough to point a session at it.
---@class ProfileSummary
---@field id ProfileId
---@field name string

--- Protocol settings exactly as stored for the session, tagged by `protocol`; the other fields depend on the protocol.
---@class ProtocolConfig
---@field protocol "Ssh"|"Telnet"|"Serial"|"Rdp"|"Vnc"
---@field [string] any

---@class ReadScrollbackRequest
---@field lines integer # How many of the newest scrollback lines to return.
---@field tab TabId

---@class RenameFolderRequest
---@field id FolderId
---@field name string

--- A packed 24-bit RGB color.
---@class Rgb
---@field b integer
---@field g integer
---@field r integer

--- The visible screen of a terminal tab as text, one string per row.
---@class ScreenText
---@field cursor_column integer
---@field cursor_row integer
---@field lines string[]

--- The one error shape every engine adapter and the out-of-process runner return, so the GUI log panel and the CLI handle a failure the same way whichever language raised it.
---@class ScriptError
---@field engine EngineId
---@field frames Frame[] # Innermost frame first; empty when the engine has no stack to report.
---@field kind ErrorKind
---@field message string

---@class SendKeysRequest
---@field keys string[] # Key names as in a button bar's `{key:...}`: `enter`, `ctrl-c`, `f5`, `up`.
---@field tab TabId

---@class SendTextRequest
---@field tab TabId
---@field text string # Sent exactly as given, as if typed; add `\r` to press Enter.

--- A saved session.
---@class Session
---@field folder FolderId
---@field id SessionId
---@field name string
---@field protocol ProtocolConfig
---@field tags string[]

--- Id of a saved session.
---@alias SessionId string

---@class SessionRequest
---@field id SessionId

---@class SetDefaultProfileRequest
---@field id? ProfileId # The new default; there is none when absent.
---@field kind ProfileKind

--- Ordered SSH algorithm preferences (KEX, host key, cipher, MAC, compression). Order matters - it is the negotiation preference list. Enforcement lands in 5-1/5-3; this only models the data. `allow_legacy` is the per-profile legacy-algorithm opt-in from `security.md` section 3: legacy algorithms are never enabled silently, only via this explicit, persistently-warned flag.
---@class SshConfigProfile
---@field allow_legacy boolean
---@field ciphers string[]
---@field compression string[] # Compression algorithm names in preference order; `none` is a valid entry. Profiles saved when this was an on/off flag load as the matching canonical list.
---@field host_key_algorithms string[]
---@field id string
---@field kex string[]
---@field macs string[]
---@field name string
---@field schema_version integer

--- Identifies an open tab for its lifetime; not stable across restarts (use the session id).
---@alias TabId integer

--- An open tab.
---@class TabInfo
---@field id TabId
---@field kind TabKind
---@field session? SessionId # The saved session the tab was opened from; null for a quick connect.
---@field state TabState
---@field title string

--- What an open tab shows.
---@alias TabKind "terminal"|"remote_display"

---@class TabRequest
---@field tab TabId

---@class TabStateConnecting
---@field state "connecting"

---@class TabStateConnected
---@field state "connected"

---@class TabStateReconnecting
---@field state "reconnecting"

---@class TabStateDisconnected
---@field reason string
---@field state "disconnected"

--- The connection state of a tab, as the GUI shows it.
---@alias TabState TabStateConnecting|TabStateConnected|TabStateReconnecting|TabStateDisconnected

---@class UpdateProfileRequest
---@field id ProfileId
---@field kind ProfileKind
---@field profile Profile # The full profile as it should be stored, of the same `kind`; `id` above names the profile to replace, so the one inside is ignored.

---@class UpdateSessionRequest
---@field session Session # The full session as it should be stored; `id` names the session to replace.

--- Id of a vault entry; never the secret itself.
---@alias VaultId string

--- A vault entry by id only. It has no secret field: reading a secret is a separate, capability-gated call that no request reaches.
---@class VaultRef
---@field id VaultId

--- Waits until a terminal tab shows `pattern`, failing after `timeout_ms`, which is required.
---@class WaitForRequest
---@field pattern string # Text to wait for.
---@field regex? boolean # Treat `pattern` as a regular expression instead of literal text.
---@field tab TabId
---@field timeout_ms integer # Required: give up after this many milliseconds (at most one day).

--- The text a wait-for matched.
---@class WaitMatch
---@field text string

--- A TCP endpoint and what to send to it.
---@class ExchangeParams
---@field data? string # Sent after connecting, before the sending side is closed.
---@field host string # With `port`, an endpoint listed in the manifest's `network`.
---@field port integer
---@field timeout_ms integer # Bounded by the run's own time limit.

--- A program to run and its arguments.
---@class ExecParams
---@field args? string[]
---@field program string # Exactly as listed in the manifest's `exec`; it is started without a shell.

--- What a finished command returned; `status` is null when a signal ended it.
---@class ExecResult
---@field status? integer
---@field stderr string
---@field stdout string

--- The file or folder an operation works on.
---@class PathParams
---@field path string # Inside a folder of the manifest's `filesystem`; a relative path starts at the script's folder.

--- The vault entry to read.
---@class ResolveParams
---@field id VaultId # Must be listed in the manifest's `vault`.

--- A file and its new content.
---@class WriteParams
---@field path string # Inside a folder of the manifest's `filesystem`; a relative path starts at the script's folder.
---@field text string # The whole new content of the file.

--- A vault secret from `transitus.vault.resolve`: it prints as `<secret>`, cannot be turned into other text and is accepted only as the `text` of `tabs.send_text`.
---@class Secret

---@class TransitusApi
---@field version fun(): ApiVersion # The API version this build serves.

---@class TransitusSessions
---@field list fun(params?: ListSessionsRequest): Session[] # Saved sessions, optionally only those directly in one folder.
---@field get fun(params: SessionRequest): Session # One saved session.
---@field create fun(params: CreateSessionRequest): Session # Saves a new session in an existing folder.
---@field update fun(params: UpdateSessionRequest): Session # Replaces a saved session; fields an admin policy locks must stay unchanged.
---@field move fun(params: MoveSessionRequest): Session # Moves a session to another folder.
---@field delete fun(params: SessionRequest) # Deletes a saved session; its file keeps the usual backups.
---@field connect fun(params: SessionRequest): TabInfo # Opens a tab for a saved session and starts connecting, as a double click in the tree does.

---@class TransitusFolders
---@field list fun(): Folder[] # Every folder.
---@field create fun(params: CreateFolderRequest): Folder # Creates a folder.
---@field rename fun(params: RenameFolderRequest): Folder # Renames a folder.
---@field move fun(params: MoveFolderRequest): Folder # Moves a folder under another folder or to the top level; never into itself.
---@field delete fun(params: FolderRequest) # Deletes an empty folder.

---@class TransitusProfiles
---@field list fun(params: ListProfilesRequest): ProfileSummary[] # Profiles of one kind by id and name.
---@field get fun(params: ProfileRequest): Profile # One saved profile in full.
---@field create fun(params: CreateProfileRequest): Profile # Saves a new profile; its name must be unused among the kind and its settings valid, as in the profile editor.
---@field update fun(params: UpdateProfileRequest): Profile # Replaces a saved profile under the same checks as creating one.
---@field delete fun(params: DeleteProfileRequest): ProfileDeleted # Deletes a profile; while sessions use it a replacement or the default must be named, and they are pointed there first.
---@field set_default fun(params: SetDefaultProfileRequest) # Makes a profile the default of its kind, or leaves the kind without a default.

---@class TransitusTabs
---@field list fun(): TabInfo[] # Every open tab.
---@field disconnect fun(params: TabRequest) # Disconnects a tab and leaves it open.
---@field send_text fun(params: SendTextRequest) # Sends text to a terminal tab as if typed.
---@field send_keys fun(params: SendKeysRequest) # Sends named keys to a terminal tab.
---@field read_screen fun(params: TabRequest): ScreenText # The visible screen of a terminal tab.
---@field read_scrollback fun(params: ReadScrollbackRequest): string[] # The newest scrollback lines of a terminal tab, oldest first.
---@field wait_for fun(params: WaitForRequest): WaitMatch # Waits until a terminal tab shows a pattern, failing after the mandatory timeout.

---@class TransitusBroadcast
---@field send fun(params: BroadcastRequest): BroadcastResult # Sends text to several tabs at once (multi-session send).

---@class TransitusButtonBars
---@field list fun(): ButtonBarSummary[] # Every button bar with its button labels.
---@field invoke fun(params: InvokeButtonRequest) # Runs one button of a bar against a tab, as a click does.

---@class TransitusVault
---@field list fun(): VaultRef[] # Vault entries by id; secrets are never returned.
---@field resolve fun(params: ResolveParams): Secret # Reads the secret of a vault entry. The secret is opaque: it prints as `<secret>` and is accepted only as the `text` of `tabs.send_text`. Needs a matching `vault` entry in the script's manifest; fails with `permission_denied` without one.

---@class TransitusFs
---@field read fun(params: PathParams): string # Reads a UTF-8 text file of up to 4 MiB. Needs a matching `filesystem` entry in the script's manifest; fails with `permission_denied` without one.
---@field write fun(params: WriteParams) # Writes text to a file, replacing its content. Needs a matching `filesystem` entry in the script's manifest; fails with `permission_denied` without one.
---@field list fun(params: PathParams): string[] # The sorted names in a folder; a very large folder is cut off. Needs a matching `filesystem` entry in the script's manifest; fails with `permission_denied` without one.

---@class TransitusProcess
---@field exec fun(params: ExecParams): ExecResult # Runs a program without a shell and waits for it to end; stdout and stderr are each kept up to 4 MiB. The program is killed with every process it started when the run is cancelled or out of time; what it leaves running after it exits is killed too. Needs a matching `exec` entry in the script's manifest; fails with `permission_denied` without one.

---@class TransitusNet
---@field tcp_exchange fun(params: ExchangeParams): string # Connects over TCP, sends `data`, closes the sending side and returns everything the peer sends until it closes, up to 4 MiB. Needs a matching `network` entry in the script's manifest; fails with `permission_denied` without one.

--- The global `transitus` object scripts call.
---@class Transitus
---@field args table<string, string> # The run's arguments, the `KEY=VALUE` pairs of `transitus-cli run-script --arg`; empty when started from the Scripts panel.
---@field api TransitusApi
---@field sessions TransitusSessions
---@field folders TransitusFolders
---@field profiles TransitusProfiles
---@field tabs TransitusTabs
---@field broadcast TransitusBroadcast
---@field button_bars TransitusButtonBars
---@field vault TransitusVault
---@field fs TransitusFs
---@field process TransitusProcess
---@field net TransitusNet

---@type Transitus
transitus = {}

--- Writes the values, separated by tabs, as one line of the run's log.
---@param ... any
function print(...) end
