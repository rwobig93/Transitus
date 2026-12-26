---@meta
-- Transitus automation API 1.8 - generated from schema/api.v1.json by transitus-script; do not edit, run scripts/regenerate-api.sh.

--- Starts a port forward on a connected SSH tab.
---@class AddForwardRequest
---@field forward PortForwardSpec # The forward, as a saved session stores it. A SOCKS forward that asks for a login names the vault password entry it reads it from (`credential`); a login is never typed into the call.
---@field tab TabId

---@alias AlgorithmChoice string|InlineAlgorithms

--- An error from one API operation, the same for every language and transport.
---@class ApiError
---@field kind ErrorKind
---@field message string

--- The version of the automation API. Adding a method, an optional parameter or an event bumps `minor`, and so does a result that was empty (null) gaining fields, since no client could read anything from it; removing or changing anything else that exists bumps `major`, which also renames the checked-in schema file (`api.v<major>.json`). The number counts releases: any number of additions between two releases share one minor bump. A security fix is the exception: it may refuse a call that an earlier minor accepted, without a major bump.
---@class ApiVersion
---@field major integer
---@field minor integer

--- Id of a saved broadcast group.
---@alias BroadcastGroupId string

---@class BroadcastRequest
---@field keys? boolean # Reads `text` for `{key:NAME}` tokens as the Send to several sessions panel does, with `{{` and `}}` as literal braces; cannot be combined with `line_ending`. Off by default.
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

--- A single button: a label and what clicking it does. Strings are parsed when the bar is saved or loaded, see [`crate::button_bar`].
---@class Button
---@field action table<string, string> # One key naming what a click does: `SendString` with the text to send (escapes, `{key:..}`, `{delay:..}` and variables as in a button bar) or `RunScriptHook` with a script hook name.
---@field hook_args? string[] # Fixed `name=value` arguments a `RunScriptHook` button gives its script as `args`, as `["mode=quick"]`; at most 8, names unique, no credential-like names, values literal.
---@field hook_ask? boolean # A `RunScriptHook` button shows the script's parameter form when pressed, with `hook_args` filled in, instead of running at once. Refused on a `SendString` button.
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

--- One entry of a check/uncheck list.
---@class CheckOption
---@field checked? boolean # Starts checked.
---@field description? string
---@field disabled? boolean
---@field label? string # What the dialog shows; the value when absent.
---@field value string # What the script receives when this entry is checked.

--- The answer to `ui.checklist`; `values` (in option order) is present only when `submitted`.
---@class Checked
---@field submitted boolean # False when the user dismissed the dialog.
---@field values? string[]

--- Asks the user to check entries of a list; takes the common `ui.*` fields (see `ui.confirm`).
---@class ChecklistRequest
---@field max? integer # The most entries to check.
---@field message? string
---@field min? integer # The fewest entries to check.
---@field options CheckOption[] # 1 to 200 entries with unique values; those `checked` start checked and are the answer of an unattended run.
---@field tab? TabId
---@field timeout_ms? integer # Give up after this many milliseconds (at most one day).
---@field title? string

--- One entry of a single-selection list.
---@class ChoiceOption
---@field description? string
---@field disabled? boolean # Shown but not pickable.
---@field label? string # What the dialog shows; the value when absent.
---@field value string # What the script receives when this entry is picked.

--- One button of a choose dialog.
---@class ChooseButton
---@field danger? boolean # Styled as a destructive action.
---@field label? string # What the button shows; the value when absent.
---@field value string # What the script receives when this button is pressed.

--- Asks the user to press one of 2 to 6 buttons; takes the common `ui.*` fields (see `ui.confirm`).
---@class ChooseRequest
---@field buttons ChooseButton[] # 2 to 6 buttons with unique values.
---@field default? string # The answer of an unattended run.
---@field message? string
---@field tab? TabId
---@field timeout_ms? integer # Give up after this many milliseconds (at most one day).
---@field title? string

--- Whether a Telnet, FTP or VNC session may send a credential and user name it inherits from a profile over a connection that does not encrypt them. A credential the session sets itself is not governed by it.
---@class CleartextOverrides
---@field allow_cleartext_credential? boolean

--- The resolved values of [`CleartextOverrides`].
---@class CleartextSettings
---@field allow_cleartext_credential boolean

--- A terminal color scheme: the 16-color ANSI palette plus the standalone background/foreground/cursor colors.
---@class ColorProfile
---@field background Rgb
---@field cursor Rgb
---@field foreground Rgb
---@field id string
---@field name string
---@field palette Rgb[] # Exactly 16 colors: the ANSI palette, black first.
---@field schema_version integer

---@alias ColorProfileChoice "off"|string

--- How `tabs.run_command` ran a command.
---@alias CommandMode
---| "exec" # On its own SSH exec channel beside the tab's shell: separate output streams and an exit status, but not the shell's directory, environment or sudo state.
---| "shell" # Typed into the tab's terminal, as a user would; the one terminal stream is `stdout`.

--- What a command run by `tabs.run_command` printed. In shell mode `stdout` is the one terminal stream and `stderr` is empty.
---@class CommandOutput
---@field completed_by CompletedBy
---@field exit_status? integer # The exit status: set in exec mode when the command exited with one, and in shell mode only when the marker ended the command.
---@field mode CommandMode
---@field signal? string # Exec mode: the name of the signal that ended the command, such as `TERM`.
---@field stderr string
---@field stdout string
---@field truncated boolean # Output beyond `max_output_bytes` was dropped.

--- What told `tabs.run_command` that the command had finished.
---@alias CompletedBy
---| "exit" # Exec mode: the command exited.
---| "marker" # Shell mode: the status line printed after the command.
---| "prompt" # Shell mode: the prompt came back.
---| "idle" # Shell mode: the tab printed nothing for `idle_ms`.

--- Asks a yes/no question. Every `ui.*` request takes the optional `title` (at most 120 characters), `message` (at most 4000), `tab` (opens the dialog in the window showing that tab; the most recently used window when absent) and `timeout_ms` (1 to 86 400 000; without it only the run's own limit bounds the wait). All text is shown as plain text.
---@class ConfirmRequest
---@field danger? boolean # Yes is a destructive action: it is styled as one and No has the initial focus.
---@field default? boolean # The answer of an unattended run.
---@field message? string
---@field no_label? string # The No button's text.
---@field tab? TabId
---@field timeout_ms? integer # Give up after this many milliseconds (at most one day).
---@field title? string
---@field yes_label? string # The Yes button's text.

--- The answer to `ui.confirm`; No, Escape and closing the dialog are `false`.
---@class Confirmed
---@field confirmed boolean

--- How long one connect attempt may take and how many attempts are made (every protocol that dials out). For RDP and VNC the attempts also bound the reconnects after a lost connection.
---@class ConnectAttemptsOverrides
---@field attempts? integer # Total attempts, the first included; used clamped to [`ConnectAttemptsSettings::ATTEMPTS`].
---@field timeout_secs? integer # Seconds one attempt may take; used clamped to [`ConnectAttemptsSettings::TIMEOUT_SECS`].

--- The resolved values of [`ConnectAttemptsOverrides`].
---@class ConnectAttemptsSettings
---@field attempts integer # Total attempts, the first included; used clamped to [`ConnectAttemptsSettings::ATTEMPTS`].
---@field timeout_secs integer # Seconds one attempt may take; used clamped to [`ConnectAttemptsSettings::TIMEOUT_SECS`].

--- The hop a network session connects through (every protocol but serial).
---@class ConnectThroughOverrides
---@field proxy? ProxyChoice

--- The resolved values of [`ConnectThroughOverrides`].
---@class ConnectThroughSettings
---@field proxy ProxyChoice

---@class CreateFolderRequest
---@field name string
---@field parent? FolderId # The parent folder; top level when absent.

---@class CreateProfileRequest
---@field kind ProfileKind
---@field profile NewProfile # The profile to store, of the same `kind`; it gets a new id and the current schema version, so `id` and `schema_version` may be left out and are ignored when sent.

---@class CreateSessionRequest
---@field accent? SessionAccent # The color marking the session's tabs and row in the session tree: `red`, `orange`, `yellow`, `green`, `teal`, `blue`, `purple`, `pink`, `gray` or a custom `#rrggbb` color; none when absent.
---@field description? string # One line summarising the session; line breaks are replaced by spaces when saved.
---@field folder? FolderId # The folder to save the session in; top level when absent.
---@field name string
---@field notes? string # Free-form notes; may span several lines.
---@field protocol ProtocolConfig
---@field protocol_profile? ProfileId # The protocol profile of the session's protocol to inherit from; the default profile of that protocol when absent.
---@field scripts_read_blocked? boolean # True to keep scripts, the command line and the API from reading the text of the session's tabs; scripts may read when absent.
---@field tags? string[]

---@alias CredentialChoice "none"|VaultId

--- Sends `payload` on `interval` once the connection has been idle for `idle_threshold`, consumed by the transport keepalive handling.
---@class CustomKeepalive
---@field idle_threshold Duration
---@field interval Duration
---@field payload table<string, string|string[]> # One key naming the kind: `Text` with the text to send, or `Keys` with a list of key names.

---@alias DataBits "Five"|"Six"|"Seven"|"Eight"

---@class DeleteProfileRequest
---@field id ProfileId
---@field kind ProfileKind
---@field replacement? ProfileId # While saved sessions use the profile: the profile of the same kind they use instead.
---@field use_default? boolean # While saved sessions use the profile: have them use the default instead.

---@class Duration
---@field nanos integer
---@field secs integer

--- The profile the session names.
---@class EffectiveParentProfile
---@field id ProfileId
---@field kind "profile"
---@field name string

--- The profile of the session's protocol its tag `tag` applies, as the session names none.
---@class EffectiveParentTagProfile
---@field id ProfileId
---@field kind "tag_profile"
---@field name string
---@field tag string

--- The default profile of the session's protocol, as the session names none.
---@class EffectiveParentDefaultProfile
---@field id ProfileId
---@field kind "default_profile"
---@field name string

--- No profile: the built-in baseline only.
---@class EffectiveParentNone
---@field kind "none"

--- The profile a session inherits from.
---@alias EffectiveParent EffectiveParentProfile|EffectiveParentTagProfile|EffectiveParentDefaultProfile|EffectiveParentNone

--- A saved session's settings as a connect resolves them.
---@class EffectiveSession
---@field device? string # The device of a serial session; null for the others.
---@field host? string # The host of a network session; null for serial.
---@field id SessionId
---@field name string
---@field notices string[] # What the user should know about the resolution, such as a named profile that is gone.
---@field parent EffectiveParent # The profile the values not set by the session itself come from first.
---@field protocol ProfileProtocol
---@field settings EffectiveSettings # Every unit resolved, by group.
---@field sources table<string, ValueSource> # The source of every unit, flat: the key is `<group>.<unit>` where the group is a key of `settings` (`endpoint.port`, `login.credential`, `terminal.cursor_blink`).

--- The resolved value of every unit of the groups the session's protocol uses; a group the protocol does not use is left out. Credentials are vault ids, never secrets.
---@class EffectiveSettings
---@field cleartext? CleartextSettings # Whether an inherited credential may cross an unencrypted connection.
---@field connect? ConnectAttemptsSettings # How long one connect attempt may take (`timeout_secs`) and how many attempts are made (`attempts`); left out for serial and local shell sessions, which never dial out.
---@field connect_through? ConnectThroughSettings # Direct, or the jump host or proxy the session connects through.
---@field endpoint? EndpointSettings # The port.
---@field ftp? FtpSettings
---@field keepalive? KeepaliveSettings # The keepalive profile.
---@field login LoginSettings # The user name and the credential.
---@field rdp? RdpSettings
---@field remote_desktop? RemoteDesktopUiSettings # The remote desktop action bar.
---@field serial? SerialLineSettings # The line settings of a serial session.
---@field ssh? SshConnectionSettings # How an SSH, SFTP or SCP session negotiates the connection.
---@field ssh_extras? SshExtrasSettings # The file transfer mode and the forwards of an SSH session.
---@field tab_title TabTitleSettings # The tab title.
---@field telnet? TelnetSettings
---@field terminal? TerminalGroupSettings # The color and highlight profiles, logging and the terminal behaviour.
---@field transfer? TransferSettings # How many file transfers run at once (`transfer_limit`: a count from 1 to 64, or `"unlimited"`) for SSH, SFTP, SCP and FTP sessions.
---@field typography? TypographyGroupSettings # The terminal font, spacing and bold options.
---@field vnc? VncSettings

--- Where a network session connects (every protocol but serial).
---@class EndpointOverrides
---@field port? integer # Resolves to nothing only for FTP, whose port follows its resolved security.

--- The resolved values of [`EndpointOverrides`].
---@class EndpointSettings
---@field port? integer # Resolves to nothing only for FTP, whose port follows its resolved security.

--- The language a script ran in.
---@alias EngineId "lua"|"javascript"|"python"

--- What went wrong, shared by API errors and script errors so callers branch on one set.
---@alias ErrorKind
---| "invalid_request" # Parameters are missing, malformed or out of range.
---| "unknown_method" # No method has the requested name.
---| "not_found" # The session, folder, tab or other entity does not exist.
---| "permission_denied" # A capability, admin policy or token scope forbids the operation.
---| "timeout" # A wait or other bounded operation ran out of time.
---| "cancelled" # The caller's cancellation token fired.
---| "resource_limit" # A script exceeded its memory, instruction or wall-clock limit.
---| "unavailable" # The operation needs something that is not there right now (no GUI, tab not connected).
---| "storage" # Reading or writing the session store failed.
---| "script" # The script itself failed: syntax error, uncaught exception, non-zero exit.
---| "tab_not_bound" # The run is bound to no tab, so it may not act on one: start it from a tab, pass `--tab` to the CLI, or declare the `tabs:any` scope.
---| "tab_out_of_scope" # The run is bound to one tab and the call acts on another, or on tabs it cannot name in advance; acting on other tabs needs the `tabs:any` scope. Also a call that types into or runs a command in a local shell tab without the `tabs:local` scope.
---| "tab_gone" # The tab the run is bound to is closed, or is a restored tab that has not connected yet.
---| "tab_busy" # Another script run holds the tab until it ends: Transitus started that run from the tab, and only it may type into, run commands in, press buttons in or disconnect the tab.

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

--- A group of items an export file holds, which `export.write` and `import.apply` can be limited to. Items an exported item uses come along, so a file with only `folders_and_sessions` still holds the profiles those sessions name.
---@alias ExportCategory
---| "color_profiles"
---| "highlight_profiles"
---| "keepalive_profiles"
---| "key_mapping_profiles"
---| "ssh_config_profiles"
---| "protocol_profiles"
---| "button_bars"
---| "broadcast_groups"
---| "folders_and_sessions" # Folders and the sessions in them.
---| "bar_assignments" # Which button bars the sessions and protocols use.
---| "settings" # The settings that move between computers.

--- How many items of one kind a written export holds.
---@class ExportCount
---@field count integer
---@field kind string # The kind of item, such as `session` or `button bar`.

--- Writes an encrypted export file. Credentials are never included.
---@class ExportWriteRequest
---@field categories? ExportCategory[] # What to export; everything but credentials when empty or left out.
---@field force? boolean # Replace the file when it exists; without it an existing file is an error.
---@field passphrase SecretHandle # The passphrase that encrypts the file: a handle from `ui.secret`, a `secret` form field or a secret parameter of this run, never the text. It is checked when the file is written, so a malformed, unknown or another run's handle fails the same way.
---@field path string # The file to write: an absolute path to a file in an existing folder (conventionally ending in `.txexport`). A Lua or JavaScript script needs it inside its `filesystem` capability.

--- The answer to `export.write`.
---@class ExportWritten
---@field counts ExportCount[] # The items in it, a line per kind that has any.
---@field path string # The file written.

--- The vault entry labels to look up with `vault.find`.
---@class FindVaultRequest
---@field labels string[] # Labels to look up, each 1 to 128 characters without control characters; matched exactly and case-sensitively after trimming.

---@alias FlowControl "None"|"Software"|"Hardware"

--- A folder of the session tree; `parent` is null at the top level.
---@class Folder
---@field id FolderId
---@field name string
---@field parent? FolderId

--- Id of a session folder.
---@alias FolderId string

---@class FolderRequest
---@field id FolderId

--- A font family name. Empty means "not set here": a blank value read from a file or typed in an editor becomes empty, so it inherits and is never written.
---@alias FontFamily string

--- The answer to `ui.form`; `values` is present only when `submitted` and holds one entry per field that has a value, in the field's type. A `secret` field's value is a secret handle.
---@class FormAnswer
---@field submitted boolean # False when the user dismissed the dialog.
---@field values? table<string, FormValue|SecretHandle>

--- One entry of a `choice` or `multichoice` form field.
---@class FormChoice
---@field label? string # What the form shows; the value when absent.
---@field value string

--- One field of a form or one declared script parameter.
---@class FormField
---@field choices? FormChoice[] # The entries of a `choice` or `multichoice` field; refused on other types.
---@field default? FormValue # Must have the field's type and satisfy its other rules; not allowed on `secret`.
---@field description? string
---@field label? string # What the form shows; the name when absent.
---@field max? number # Upper bound of an `integer` or `number` field.
---@field max_length? integer # Longest `string` answer (1 to 4096) or `secret` answer (1 to 1024, default 256), in characters.
---@field min? number # Lower bound of an `integer` or `number` field.
---@field multiline? boolean # A `string` field takes several lines.
---@field name string # `[A-Za-z_][A-Za-z0-9_-]{0,63}`; the key of the answer.
---@field pattern? string # A regex a non-empty `string` answer must match somewhere (anchor it with `^` and `$`).
---@field required? boolean # An empty answer is refused; not allowed on `boolean`.
---@field type FormFieldType

---@alias FormFieldType "string"|"integer"|"number"|"boolean"|"choice"|"multichoice"|"secret"

--- Asks for several typed values in one dialog; takes the common `ui.*` fields (see `ui.confirm`).
---@class FormRequest
---@field fields FormField[] # 1 to 32 fields with unique names; their defaults are the answer of an unattended run.
---@field message? string
---@field submit_label? string # The submit button's text.
---@field tab? TabId
---@field timeout_ms? integer # Give up after this many milliseconds (at most one day).
---@field title? string

--- A form value, as a default or an answer. The variant order is the order JSON is tried in, so `3` is an integer and `3.5` a number.
---@alias FormValue boolean|integer|number|string|string[]

--- A port forward running on a tab's connection.
---@class ForwardInfo
---@field destination? string # Where connections go, as `host:port`; null for a SOCKS proxy.
---@field id integer # Names the forward for `tabs.remove_forward` for as long as the tab lives; a reconnect starts the saved forwards under new ids.
---@field kind ForwardType
---@field listen string # The address the forward listens on; for a remote forward, on the server.
---@field port integer # The port it listens on, as chosen by the system or the server when the forward asked for port 0.

--- Which kind of forward is running.
---@alias ForwardType
---| "local" # Listens on this computer and connects onward from the server (`-L`).
---| "remote" # Listens on the server and connects onward from this computer (`-R`).
---| "dynamic" # A SOCKS proxy on this computer (`-D`).

--- One stack frame of a script error, as far as the engine reports it.
---@class Frame
---@field column? integer
---@field function? string
---@field line? integer
---@field source? string

--- FTP and FTPS connection protection and data mode.
---@class FtpOverrides
---@field passive? boolean
---@field security? FtpSecurity

--- The defaults of FTP and FTPS sessions.
---@class FtpProtocolProfile
---@field cleartext? CleartextOverrides
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field ftp? FtpOverrides
---@field id string
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field transfer? TransferOverrides

--- How an FTP session protects its connections.
---@alias FtpSecurity
---| "Plain" # No encryption: the password and the files cross the network readable by anyone on the way.
---| "ExplicitTls" # FTPS: the connection switches to TLS (`AUTH TLS`) before signing in. The default.
---| "ImplicitTls" # FTPS: TLS from the first byte, usually on port 990.

--- FTP and FTPS session settings. A port left out of a file or an API call inherits: the default port of the security (21, or 990 for implicit TLS).
---@class FtpSessionConfig
---@field allow_cleartext_credential? boolean # Whether a credential inherited from a profile may be sent over plain FTP, which encrypts nothing; absent inherits (off).
---@field connect_attempts? integer # Total connect attempts, the first included; absent inherits (3).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (5).
---@field credential? CredentialChoice # The vault entry the session signs in with; absent inherits (none).
---@field host string
---@field passive? boolean # Passive mode (the client opens the data connections), which works through NAT and firewalls; absent inherits (on).
---@field port? integer # The port; absent inherits (the default port of the security).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).
---@field security? FtpSecurity # How the connections are protected; absent inherits (explicit TLS).
---@field transfer_limit? TransferLimit # Transfers that run at once, uploads and downloads together; absent inherits (5).
---@field username? string # The sign-in name; without one the user name of the credential is used. Absent inherits (none) and an empty name is "explicitly none".

--- The resolved values of [`FtpOverrides`].
---@class FtpSettings
---@field passive boolean
---@field security FtpSecurity

--- Whose credential signs in to the RD Gateway: "same_as_session" (the credential the session signs in with, the default), "ask" (asked for each time) or the id of a vault entry.
---@alias GatewayCredential "same_as_session"|"ask"|VaultId

---@class GetDefaultProfileRequest
---@field kind ProfileKind

--- The script secret `secrets.get` reads.
---@class GetScriptSecretRequest
---@field name ScriptSecretName # The script secret's name, exactly as the script's manifest lists it under `secrets`.

--- A highlight colour: a fixed RGB value, an ANSI palette colour or a theme role. Palette and role colours follow the tab's colour profile and the high-contrast themes.
---@alias HighlightColor HighlightPaletteColor|HighlightRoleColor|Rgb

--- One of the 16 ANSI palette colours.
---@class HighlightPaletteColor
---@field palette integer

--- A named, ordered set of highlight rules. Rules are a `Vec`, not a set: match precedence depends on order, so it must survive a round trip. `schema_version` is written as the oldest version that reads the profile: 1 unless a rule uses a palette or role colour or a capture group, so older builds keep reading the profiles they can. An older version reads as the current one (its shape is read as it is).
---@class HighlightProfile
---@field id string
---@field name string
---@field rules HighlightRule[]
---@field schema_version integer

---@alias HighlightProfileChoice "off"|string

--- A named terminal palette colour: an alias of one of the ANSI slots, so it follows the tab's colour profile and the high-contrast palettes like any palette colour.
---@alias HighlightRole "success"|"warning"|"danger"|"info"

--- The ANSI palette colour of a theme role.
---@class HighlightRoleColor
---@field role HighlightRole

--- A single highlight match rule.
---@class HighlightRule
---@field bg? HighlightColor
---@field enabled boolean
---@field fg? HighlightColor
---@field group? integer # The capture group (1-based) of each match that gets the colours and style; none colours the whole match.
---@field regex string
---@field style string # Flags joined with ` | `: BOLD, UNDERLINE, ITALIC, STRIKETHROUGH, BLINK; empty for none.

--- Previews or imports an encrypted export file. Credentials are never imported.
---@class ImportApplyRequest
---@field apply_settings? boolean # Also change the settings and the script settings the file holds, except the ones an administrator manages; without it they stay as they are.
---@field categories? ExportCategory[] # What to import; everything in the file but credentials when empty or left out.
---@field conflicts? ImportConflicts # What to do with an item that exists here with other content.
---@field mode? ImportMode # `preview` (the default) writes nothing; `apply` imports after the user confirms.
---@field passphrase SecretHandle # The passphrase of the file: a handle from `ui.secret`, a `secret` form field or a secret parameter of this run, never the text.
---@field path string # The file to read: an absolute path. A Lua or JavaScript script needs it inside its `filesystem` capability.

--- What an import does with an item that exists here with other content.
---@alias ImportConflicts
---| "skip" # Keeps the item here.
---| "overwrite" # Replaces the item here with the one in the file.

--- What an import does, or did, with the items of one kind.
---@class ImportCount
---@field created integer # Items that are not here yet.
---@field kind string # The kind of item, such as `session` or `button bar`.
---@field skipped integer # Items here already, the same or kept as they are.
---@field updated integer # Items here that the file's items replace (`conflicts` set to `overwrite`).

--- One item of the file.
---@class ImportItem
---@field kind string
---@field name string

--- What `import.apply` does with the file.
---@alias ImportMode
---| "preview" # Says what an import would do and writes nothing.
---| "apply" # Imports the file once the user confirms it in Transitus; a headless run needs `--allow-import` instead.

--- The answer to `import.apply`: what an import would do (`applied` false) or did.
---@class ImportReport
---@field applied boolean # Whether anything was written; false for a preview.
---@field conflicts ImportItem[] # The items that exist here with other content, which `conflicts` settles.
---@field counts ImportCount[] # A line per kind of item the import covers.
---@field credentials_not_imported integer # Credentials, credential links and credential sources in the file, which a script never imports; references to them are cleared.
---@field locked string[] # Settings in the file that differ but an administrator manages, by name: never changed.
---@field names_saved_credentials integer # The created or replaced sessions, profiles and button bars, and the proxy setting when `apply_settings` changes it, that can use a credential already saved in the vault here: by naming it, by the tags of a session, or by a protocol profile, the default one of the protocol included. Items that make a session already here use another credential, or send it elsewhere, count too. While the vault cannot be listed, every such item that names a credential counts, and while its tags cannot be read every session they may decide.
---@field script_changes ImportScriptChange[] # The scripts the file holds settings and triggers for; `apply_settings` changes them.
---@field settings_applied boolean # Whether the settings and script settings of the file were applied.
---@field settings_changes string[] # The settings in the file that differ from the ones here, by name; `apply_settings` changes them.

--- The settings the file holds for one script.
---@class ImportScriptChange
---@field script string # The script, as its settings name it.
---@field state ImportScriptState

--- What an import does with the settings of one script.
---@alias ImportScriptState
---| "changed" # The script is installed here and its choices or triggers differ.
---| "same" # The script is installed here and already has these choices.
---| "missing" # The script is not installed here, so its settings are skipped.

--- Algorithm preferences stored on a session, shaped like [`SshConfigProfile`](crate::model::SshConfigProfile) without the identity. Order is the negotiation preference.
---@class InlineAlgorithms
---@field allow_legacy? boolean # Explicit opt-in for legacy algorithms, as on a profile.
---@field ciphers? string[]
---@field compression? InlineCompression
---@field host_key_algorithms? string[]
---@field kex? string[]
---@field macs? string[]

--- `false` offers none, `true` offers `zlib@openssh.com` and `zlib`, `"zlib"` offers `zlib` only.
---@alias InlineCompression boolean|"zlib"

--- Asks for a line or more of text; takes the common `ui.*` fields (see `ui.confirm`). For a password use `ui.secret` or a `secret` form field, never this.
---@class InputRequest
---@field default? string # The text the field starts with and the answer of an unattended run.
---@field label? string # The text field's label.
---@field max_length? integer # Longest answer, in characters (1 to 4096).
---@field message? string
---@field multiline? boolean # The field takes several lines.
---@field pattern? string # A regex a non-empty answer must match somewhere (anchor it with `^` and `$`).
---@field placeholder? string # Shown in the empty field.
---@field tab? TabId
---@field timeout_ms? integer # Give up after this many milliseconds (at most one day).
---@field title? string

---@class InvokeButtonRequest
---@field answers? table<string, string> # Answers to the `{prompt:Label|default}` questions of the button's string, by label: at most 16, each label and value at most 256 bytes with no control characters. A label the button does not ask is refused, and so is any answer for a button without prompts.
---@field bar ButtonBarId
---@field button integer # Index of the button within the bar, from 0.
---@field tab TabId # The tab the button acts on.
---@field use_defaults? boolean # Answers every prompt that `answers` leaves out with its default; without it such a prompt fails the call, naming the labels. Off by default.

--- The keepalive of an SSH, SFTP, SCP or Telnet session.
---@class KeepaliveOverrides
---@field keepalive_profile? KeepaliveProfileChoice

--- Keepalive behavior for a session's transport: protocol-level keepalive (for example SSH `SSH_MSG_IGNORE`), TCP-level keepalive, and/or a custom key/command sent on an idle interval.
---@class KeepaliveProfile
---@field custom? CustomKeepalive
---@field id string
---@field name string
---@field protocol_keepalive? Duration
---@field protocol_keepalive_count_max? integer # Unanswered protocol probes in a row after which the session ends; `0` never ends it and none follows the Settings value.
---@field schema_version integer
---@field tcp_keepalive? Duration

---@alias KeepaliveProfileChoice "off"|string

--- The resolved values of [`KeepaliveOverrides`].
---@class KeepaliveSettings
---@field keepalive_profile KeepaliveProfileChoice

--- What a bound key does instead of its usual encoding.
---@alias KeyAction table<string, string>|"ignore"

--- One entry of a [`KeyMappingProfile`].
---@class KeyBinding
---@field action KeyAction
---@field chord KeyChord

--- A key plus modifiers, written `Ctrl+Alt+Shift+Key` (modifiers in that order, each at most once). Stored as that text.
---@alias KeyChord string

--- Replaces what some keys send to the terminal: a chord with no binding keeps its usual encoding, so an empty profile changes nothing.
---@class KeyMappingProfile
---@field bindings KeyBinding[]
---@field id string
---@field name string
---@field schema_version integer

---@alias KeyMappingProfileChoice "off"|string

--- How one knock reaches the server.
---@alias KnockProtocol
---| "tcp" # A connection attempt, abandoned after [`KNOCK_TCP_WAIT`].
---| "udp" # One empty datagram.

--- The ordered knocks of one connection; empty sends none.
---@alias KnockSequence KnockStep[]

--- One knock: a port, how to reach it and the pause before the next step.
---@class KnockStep
---@field delay_ms? integer # The pause after this step, in milliseconds.
---@field port integer
---@field protocol? KnockProtocol

--- The line terminator a broadcast line ends with.
---@alias LineEnding "cr"|"lf"|"crlf"

---@class ListProfilesRequest
---@field kind ProfileKind

---@class ListSessionsRequest
---@field folder? FolderId # Only the sessions directly in this folder; all sessions when absent.

--- The defaults of local shell sessions: no endpoint, login or connect-through, since a local shell runs on this computer as the signed-in user.
---@class LocalShellProtocolProfile
---@field id string
---@field name string
---@field schema_version integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field terminal? TerminalOverrides
---@field typography? TypographyOverrides

--- Who a session signs in as.
---@class LoginOverrides
---@field credential? CredentialChoice
---@field username? string # Empty is "explicitly no user name" (asked for at connect, or the credential's name); every user name check accepts it.

--- The resolved values of [`LoginOverrides`].
---@class LoginSettings
---@field credential CredentialChoice
---@field username string # Empty is "explicitly no user name" (asked for at connect, or the credential's name); every user name check accepts it.

---@class MoveFolderRequest
---@field id FolderId
---@field parent? FolderId # The new parent folder; top level when absent.

---@class MoveSessionRequest
---@field folder? FolderId # The folder to move the session to; top level when absent.
---@field id SessionId

---@class NewProfileColor
---@field background Rgb
---@field cursor Rgb
---@field foreground Rgb
---@field id? string
---@field kind "color"
---@field name string
---@field palette Rgb[] # Exactly 16 colors: the ANSI palette, black first.
---@field schema_version? integer

---@class NewProfileHighlight
---@field id? string
---@field kind "highlight"
---@field name string
---@field rules HighlightRule[]
---@field schema_version? integer

---@class NewProfileKeepalive
---@field custom? CustomKeepalive
---@field id? string
---@field kind "keepalive"
---@field name string
---@field protocol_keepalive? Duration
---@field protocol_keepalive_count_max? integer # Unanswered protocol probes in a row after which the session ends; `0` never ends it and none follows the Settings value.
---@field schema_version? integer
---@field tcp_keepalive? Duration

---@class NewProfileKeyMapping
---@field bindings KeyBinding[]
---@field id? string
---@field kind "key_mapping"
---@field name string
---@field schema_version? integer

---@class NewProfileSshConfig
---@field allow_legacy boolean
---@field ciphers string[]
---@field compression string[] # Compression algorithm names in preference order; `none` is a valid entry. Profiles saved when this was an on/off flag load as the matching canonical list.
---@field host_key_algorithms string[]
---@field id? string
---@field kex string[]
---@field kind "ssh_config"
---@field macs string[]
---@field name string
---@field schema_version? integer

---@class NewProfileButtonBar
---@field buttons Button[]
---@field id? string
---@field kind "button_bar"
---@field name string
---@field schema_version? integer

---@class NewProfileProtocolSsh
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id? string
---@field keepalive? KeepaliveOverrides
---@field kind "protocol_ssh"
---@field login? LoginOverrides
---@field name string
---@field schema_version? integer
---@field ssh? SshConnectionOverrides
---@field ssh_extras? SshExtrasOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field terminal? TerminalOverrides
---@field transfer? TransferOverrides
---@field typography? TypographyOverrides

---@class NewProfileProtocolSftp
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id? string
---@field keepalive? KeepaliveOverrides
---@field kind "protocol_sftp"
---@field login? LoginOverrides
---@field name string
---@field schema_version? integer
---@field ssh? SshConnectionOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field transfer? TransferOverrides

---@class NewProfileProtocolScp
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id? string
---@field keepalive? KeepaliveOverrides
---@field kind "protocol_scp"
---@field login? LoginOverrides
---@field name string
---@field schema_version? integer
---@field ssh? SshConnectionOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field transfer? TransferOverrides

---@class NewProfileProtocolTelnet
---@field cleartext? CleartextOverrides
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id? string
---@field keepalive? KeepaliveOverrides
---@field kind "protocol_telnet"
---@field login? LoginOverrides
---@field name string
---@field schema_version? integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field telnet? TelnetOverrides
---@field terminal? TerminalOverrides
---@field typography? TypographyOverrides

---@class NewProfileProtocolSerial
---@field id? string
---@field kind "protocol_serial"
---@field login? LoginOverrides
---@field name string
---@field schema_version? integer
---@field serial? SerialLineOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field terminal? TerminalOverrides
---@field typography? TypographyOverrides

---@class NewProfileProtocolRdp
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id? string
---@field kind "protocol_rdp"
---@field login? LoginOverrides
---@field name string
---@field rdp? RdpOverrides
---@field remote_desktop? RemoteDesktopUiOverrides
---@field schema_version? integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.

---@class NewProfileProtocolVnc
---@field cleartext? CleartextOverrides
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id? string
---@field kind "protocol_vnc"
---@field login? LoginOverrides
---@field name string
---@field remote_desktop? RemoteDesktopUiOverrides
---@field schema_version? integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field vnc? VncOverrides

---@class NewProfileProtocolFtp
---@field cleartext? CleartextOverrides
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field ftp? FtpOverrides
---@field id? string
---@field kind "protocol_ftp"
---@field login? LoginOverrides
---@field name string
---@field schema_version? integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field transfer? TransferOverrides

---@class NewProfileProtocolLocalShell
---@field id? string
---@field kind "protocol_local_shell"
---@field name string
---@field schema_version? integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field terminal? TerminalOverrides
---@field typography? TypographyOverrides

--- A profile to create, tagged by `kind`. `id` and `schema_version` may be left out; the API sets both, and whatever a caller sends for them is ignored.
---@alias NewProfile NewProfileColor|NewProfileHighlight|NewProfileKeepalive|NewProfileKeyMapping|NewProfileSshConfig|NewProfileButtonBar|NewProfileProtocolSsh|NewProfileProtocolSftp|NewProfileProtocolScp|NewProfileProtocolTelnet|NewProfileProtocolSerial|NewProfileProtocolRdp|NewProfileProtocolVnc|NewProfileProtocolFtp|NewProfileProtocolLocalShell

--- Parameters of a method that takes none.
---@class NoParams

---@alias Parity "None"|"Odd"|"Even"

--- The answer to `ui.select`, `ui.choose` and `ui.input`; `value` is present only when `submitted`.
---@class Picked
---@field submitted boolean # False when the user dismissed the dialog.
---@field value? string

--- `-L`: listen locally on `bind_addr:bind_port` (port 0 picks a free one) and tunnel each connection to `remote_host:remote_port` as seen from the server.
---@class PortForwardSpecLocal
---@field allow_non_loopback_bind? boolean
---@field bind_addr? string
---@field bind_port? integer
---@field kind "local"
---@field remote_host string
---@field remote_port integer

--- `-R`: ask the server to listen on `remote_bind_addr:remote_bind_port` (port 0 lets the server choose) and connect each incoming connection to `local_host:local_port`. An empty address means all interfaces, `localhost` loopback only.
---@class PortForwardSpecRemote
---@field allow_non_loopback_bind? boolean
---@field kind "remote"
---@field local_host string
---@field local_port integer
---@field remote_bind_addr? string
---@field remote_bind_port? integer

--- `-D`: a local SOCKS5 proxy on `bind_addr:bind_port` (port 0 picks a free one).
---@class PortForwardSpecDynamic
---@field allow_non_loopback_bind? boolean
---@field bind_addr? string
---@field bind_port? integer
---@field credential? VaultId # The vault password entry holding the login clients must present; only used while `socks_auth_required` is set, and without one the forward cannot start.
---@field kind "dynamic"
---@field socks_auth_required? boolean # Clients must present a SOCKS user name and password. They are never stored on the session: `credential` names the vault password entry they are read from when the forward starts.

--- A stored port forward, mirroring the engine's forward kinds with string addresses. A bind beyond loopback needs `allow_non_loopback_bind`; the engine still checks the admin policy before anything is bound.
---@alias PortForwardSpec PortForwardSpecLocal|PortForwardSpecRemote|PortForwardSpecDynamic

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
---@field protocol_keepalive_count_max? integer # Unanswered protocol probes in a row after which the session ends; `0` never ends it and none follows the Settings value.
---@field schema_version integer
---@field tcp_keepalive? Duration

---@class ProfileKeyMapping
---@field kind "key_mapping"
---@field bindings KeyBinding[]
---@field id string
---@field name string
---@field schema_version integer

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

---@class ProfileProtocolSsh
---@field kind "protocol_ssh"
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field keepalive? KeepaliveOverrides
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field ssh? SshConnectionOverrides
---@field ssh_extras? SshExtrasOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field terminal? TerminalOverrides
---@field transfer? TransferOverrides
---@field typography? TypographyOverrides

---@class ProfileProtocolSftp
---@field kind "protocol_sftp"
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field keepalive? KeepaliveOverrides
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field ssh? SshConnectionOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field transfer? TransferOverrides

---@class ProfileProtocolScp
---@field kind "protocol_scp"
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field keepalive? KeepaliveOverrides
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field ssh? SshConnectionOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field transfer? TransferOverrides

---@class ProfileProtocolTelnet
---@field kind "protocol_telnet"
---@field cleartext? CleartextOverrides
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field keepalive? KeepaliveOverrides
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field telnet? TelnetOverrides
---@field terminal? TerminalOverrides
---@field typography? TypographyOverrides

---@class ProfileProtocolSerial
---@field kind "protocol_serial"
---@field id string
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field serial? SerialLineOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field terminal? TerminalOverrides
---@field typography? TypographyOverrides

---@class ProfileProtocolRdp
---@field kind "protocol_rdp"
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field login? LoginOverrides
---@field name string
---@field rdp? RdpOverrides
---@field remote_desktop? RemoteDesktopUiOverrides
---@field schema_version integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.

---@class ProfileProtocolVnc
---@field kind "protocol_vnc"
---@field cleartext? CleartextOverrides
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field login? LoginOverrides
---@field name string
---@field remote_desktop? RemoteDesktopUiOverrides
---@field schema_version integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field vnc? VncOverrides

---@class ProfileProtocolFtp
---@field kind "protocol_ftp"
---@field cleartext? CleartextOverrides
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field ftp? FtpOverrides
---@field id string
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field transfer? TransferOverrides

---@class ProfileProtocolLocalShell
---@field kind "protocol_local_shell"
---@field id string
---@field name string
---@field schema_version integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field terminal? TerminalOverrides
---@field typography? TypographyOverrides

--- A whole profile exactly as it is stored, tagged by `kind`. `id` and `schema_version` are set by the API when a profile is written: whatever a caller sends for them is ignored.
---@alias Profile ProfileColor|ProfileHighlight|ProfileKeepalive|ProfileKeyMapping|ProfileSshConfig|ProfileButtonBar|ProfileProtocolSsh|ProfileProtocolSftp|ProfileProtocolScp|ProfileProtocolTelnet|ProfileProtocolSerial|ProfileProtocolRdp|ProfileProtocolVnc|ProfileProtocolFtp|ProfileProtocolLocalShell

--- What deleting a profile did to the sessions that used it.
---@class ProfileDeleted
---@field reassigned integer # How many sessions were pointed at the replacement (or at the default) first.

--- Id of a profile of any kind.
---@alias ProfileId string

--- The profile types: the ones a session can refer to, button bars and the protocol profiles.
---@alias ProfileKind
---| "color"
---| "highlight"
---| "keepalive"
---| "key_mapping"
---| "ssh_config"
---| "button_bar"
---| "protocol_ssh" # The settings of SSH terminal sessions.
---| "protocol_sftp" # The settings of SFTP file sessions.
---| "protocol_scp" # The settings of SCP file sessions.
---| "protocol_telnet" # The settings of Telnet sessions.
---| "protocol_serial" # The settings of serial sessions.
---| "protocol_rdp" # The settings of RDP sessions.
---| "protocol_vnc" # The settings of VNC sessions.
---| "protocol_ftp" # The settings of FTP and FTPS sessions.
---| "protocol_local_shell" # The settings of local shell sessions.

--- The protocol a profile kind serves.
---@alias ProfileProtocol
---| "ssh"
---| "sftp"
---| "scp"
---| "telnet"
---| "serial"
---| "rdp"
---| "vnc"
---| "ftp" # FTP and FTPS (the security is a unit of the profile).
---| "local-shell" # A shell on this computer.

---@class ProfileRequest
---@field id ProfileId
---@field kind ProfileKind

--- A profile by id and name, enough to point a session at it.
---@class ProfileSummary
---@field builtin? boolean # Ships with the app and is read-only; left out when false.
---@field id ProfileId
---@field managed? boolean # Provided by the administrator's policy and read-only; left out when false.
---@field name string

---@class ProtocolConfigSsh
---@field protocol "Ssh"
---@field algorithm_profile? string # Reference to the [`crate::model::SshConfigProfile`] governing KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out, resolved via [`crate::model::resolve`]). With `options.algorithm_override` one algorithms unit ([`Self::algorithms`]).
---@field auth_method? SshAuthMethod # How the session signs in; absent inherits (public key).
---@field connect_attempts? integer # Total connect attempts, the first included; absent inherits (3).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (5).
---@field credential? CredentialChoice # The vault entry the session signs in with; absent inherits (none).
---@field host string
---@field options? SshSessionOptions # Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card key; absent in sessions saved before they existed.
---@field port? integer # The port; absent inherits (22).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).
---@field transfer_limit? TransferLimit # Transfers that run at once, uploads and downloads together; absent inherits (5).
---@field transfer_mode? TransferMode # File transfer protocol; absent inherits (SFTP), as in sessions saved before it existed.
---@field username? string # The login name; used before the credential's name and the prompt, also when this session is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at connect) and an empty name is "explicitly none".

---@class ProtocolConfigTelnet
---@field protocol "Telnet"
---@field allow_cleartext_credential? boolean # Whether a credential inherited from a profile may be sent over Telnet, which encrypts nothing; absent inherits (off).
---@field connect_attempts? integer # Total connect attempts, the first included; absent inherits (3).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (5).
---@field credential? CredentialChoice # The vault entry of the device login; absent inherits (none).
---@field host string
---@field port? integer # The port; absent inherits (23).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).
---@field terminal_type? string # The terminal type sent to the server; absent inherits (`xterm-256color`).

---@class ProtocolConfigSerial
---@field protocol "Serial"
---@field baud_rate? integer # The line settings; absent ones inherit (115200 baud, 8 data bits, no parity, 1 stop bit, no flow control).
---@field credential? CredentialChoice # No proxy field: a serial port is a local device, not reachable via an HTTP/SOCKS/session proxy. Absent inherits (none).
---@field data_bits? DataBits
---@field flow_control? FlowControl
---@field parity? Parity
---@field port string
---@field stop_bits? StopBits

---@class ProtocolConfigRdp
---@field protocol "Rdp"
---@field action_bar? boolean # Show the action bar over the remote desktop; absent inherits (shown).
---@field action_bar_position? RdpBarPosition # The edge the action bar sits on; absent inherits (left).
---@field channels? RdpChannelOverrides # Virtual channels; units left out inherit (the clipboard both ways, nothing else).
---@field connect_attempts? integer # Total connect attempts, the first included, which also bound the reconnects of a lost connection; absent inherits (5). Sessions saved before this read the `reconnect_attempts` they stored (0, which turned reconnecting off, reads as one attempt).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (30).
---@field credential? CredentialChoice # The vault entry the session signs in with; absent inherits (none).
---@field display? RdpDisplayOverrides # Scale and monitors; a unit left out, or the whole table, inherits.
---@field gateway? RdpGatewayChoice # The RD Gateway the session reaches the server through; absent inherits (none).
---@field host string
---@field port? integer # The port; absent inherits (3389).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).
---@field security? RdpSecurity # How the session authenticates; absent inherits (NLA), as in sessions saved before RDP support.

---@class ProtocolConfigVnc
---@field protocol "Vnc"
---@field action_bar? boolean # Show the action bar over the remote desktop; absent inherits (shown).
---@field allow_cleartext_credential? boolean # Whether a credential inherited from a profile may be sent over a connection that does not authenticate and encrypt it; absent inherits (off).
---@field connect_attempts? integer # Total connect attempts, the first included, which also bound the reconnects of a lost connection; absent inherits (5).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (30).
---@field credential? CredentialChoice # The vault entry holding the password; absent inherits (none).
---@field display? VncDisplayOverrides # Security and display; a unit left out, or the whole table, inherits.
---@field host string
---@field port? integer # The port; absent inherits (5900).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).

--- A file session over SFTP. It connects like [`Self::Ssh`] (same settings, jump hosts and admin locks); the terminal-only settings and `transfer_mode` are not used.
---@class ProtocolConfigSftp
---@field protocol "Sftp"
---@field algorithm_profile? string # Reference to the [`crate::model::SshConfigProfile`] governing KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out, resolved via [`crate::model::resolve`]). With `options.algorithm_override` one algorithms unit ([`Self::algorithms`]).
---@field auth_method? SshAuthMethod # How the session signs in; absent inherits (public key).
---@field connect_attempts? integer # Total connect attempts, the first included; absent inherits (3).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (5).
---@field credential? CredentialChoice # The vault entry the session signs in with; absent inherits (none).
---@field host string
---@field options? SshSessionOptions # Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card key; absent in sessions saved before they existed.
---@field port? integer # The port; absent inherits (22).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).
---@field transfer_limit? TransferLimit # Transfers that run at once, uploads and downloads together; absent inherits (5).
---@field transfer_mode? TransferMode # File transfer protocol; absent inherits (SFTP), as in sessions saved before it existed.
---@field username? string # The login name; used before the credential's name and the prompt, also when this session is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at connect) and an empty name is "explicitly none".

--- A file session over legacy SCP, otherwise like [`Self::Sftp`].
---@class ProtocolConfigScp
---@field protocol "Scp"
---@field algorithm_profile? string # Reference to the [`crate::model::SshConfigProfile`] governing KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out, resolved via [`crate::model::resolve`]). With `options.algorithm_override` one algorithms unit ([`Self::algorithms`]).
---@field auth_method? SshAuthMethod # How the session signs in; absent inherits (public key).
---@field connect_attempts? integer # Total connect attempts, the first included; absent inherits (3).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (5).
---@field credential? CredentialChoice # The vault entry the session signs in with; absent inherits (none).
---@field host string
---@field options? SshSessionOptions # Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card key; absent in sessions saved before they existed.
---@field port? integer # The port; absent inherits (22).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).
---@field transfer_limit? TransferLimit # Transfers that run at once, uploads and downloads together; absent inherits (5).
---@field transfer_mode? TransferMode # File transfer protocol; absent inherits (SFTP), as in sessions saved before it existed.
---@field username? string # The login name; used before the credential's name and the prompt, also when this session is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at connect) and an empty name is "explicitly none".

--- A file session over FTP or FTPS.
---@class ProtocolConfigFtp
---@field protocol "Ftp"
---@field allow_cleartext_credential? boolean # Whether a credential inherited from a profile may be sent over plain FTP, which encrypts nothing; absent inherits (off).
---@field connect_attempts? integer # Total connect attempts, the first included; absent inherits (3).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (5).
---@field credential? CredentialChoice # The vault entry the session signs in with; absent inherits (none).
---@field host string
---@field passive? boolean # Passive mode (the client opens the data connections), which works through NAT and firewalls; absent inherits (on).
---@field port? integer # The port; absent inherits (the default port of the security).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).
---@field security? FtpSecurity # How the connections are protected; absent inherits (explicit TLS).
---@field transfer_limit? TransferLimit # Transfers that run at once, uploads and downloads together; absent inherits (5).
---@field username? string # The sign-in name; without one the user name of the credential is used. Absent inherits (none) and an empty name is "explicitly none".

--- A shell on this computer.
---@class ProtocolConfigLocalShell
---@field protocol "LocalShell"

--- Per-protocol session configuration. Every variant but [`Self::LocalShell`] carries a [`CredentialChoice`] unit; network protocols also carry a port and a [`ProxyChoice`] unit (not applicable to [`SerialSessionConfig`], a local port). Only the host and the serial device are per session; an absent unit inherits. [`Self::LocalShell`] has no port, proxy or credential, and its target is always [`Self::LOCAL_SHELL_TARGET`]. Nothing converts a session by its host: a network session to `localhost` stays the protocol it was saved, loaded or imported as.
---@alias ProtocolConfig ProtocolConfigSsh|ProtocolConfigTelnet|ProtocolConfigSerial|ProtocolConfigRdp|ProtocolConfigVnc|ProtocolConfigSftp|ProtocolConfigScp|ProtocolConfigFtp|ProtocolConfigLocalShell

---@alias ProxyChoice "direct"|ProxyRef

--- Chain through another session's connection (SSH ProxyJump-style).
---@class ProxyRefSession
---@field kind "Session"
---@field value string

---@class ProxyRefHttp
---@field kind "Http"
---@field value ProxyRefHttpValue

---@class ProxyRefSocks
---@field kind "Socks"
---@field value ProxyRefSocksValue

--- A proxy hop a session connects through: another session used as a jump host, or a standalone HTTP/SOCKS proxy.
---@alias ProxyRef ProxyRefSession|ProxyRefHttp|ProxyRefSocks

---@class ProxyRefHttpValue
---@field credential? VaultId
---@field host string
---@field port integer
---@field username? string # Proxy user name; the vault entry in `credential` holds the password.

---@class ProxyRefSocksValue
---@field credential? VaultId
---@field host string
---@field port integer
---@field username? string # Proxy user name (SOCKS5) or user id (SOCKS4/4a).
---@field version? SocksVersion

--- The edge of the remote desktop the remote action bar sits on.
---@alias RdpBarPosition
---| "Left" # A column on the left edge. The default.
---| "Top" # A row along the top edge.
---| "Right" # A column on the right edge.
---| "Bottom" # A row along the bottom edge.

--- The channels an RDP session stores; a unit left out inherits.
---@class RdpChannelOverrides
---@field audio_output? boolean # Play the server's sound on this computer's default output device; absent inherits (off). The admin policy can forbid it.
---@field clipboard? VncClipboard # Clipboard text directions; absent inherits (both).
---@field drive? RdpDriveShareChoice # The one local folder the server may use as a drive; absent inherits (none).
---@field graphics_pipeline? boolean # Draw through the graphics pipeline even without H.264; absent inherits (off).
---@field h264? boolean # Draw through the graphics pipeline with H.264; absent inherits (off). The admin policy can forbid it.
---@field smartcard? RdpSmartCardShareChoice # The one local smart card reader the server may use; absent inherits (none).
---@field webauthn? boolean # Redirect WebAuthn requests of the server to this computer's Windows Hello or security keys; absent inherits (off). The admin policy can forbid it.
---@field webauthn_prompt? boolean # Ask the user to allow or deny every redirected WebAuthn request; absent inherits (on). The admin policy can force it on.

--- RDP display negotiation as a session stores it; a unit left out inherits. The resolution always follows the window.
---@class RdpDisplayOverrides
---@field monitors? RdpMonitorChoice # Which local monitors the session uses; absent inherits (a window, the tab).
---@field scale_percent? RdpScale # Desktop scale factor to ask the server for, in percent (100-500), overriding the OS scale of the window (known-issues.md, HiDPI blur); absent inherits (follow the OS scale).

--- A local folder shared with an RDP server as a drive.
---@class RdpDriveShare
---@field path string
---@field read_only? boolean # The server may read the folder but not change it. Off for shares saved before this existed, which stay read and write.

---@alias RdpDriveShareChoice "off"|RdpDriveShare

--- An RD Gateway: the host and port dialed over HTTPS, whose credential signs in to it, when connections use it and the transport they speak to it.
---@class RdpGateway
---@field credential? GatewayCredential # Whose credential signs in to the gateway; absent means the session's own.
---@field host string # A host name, an IPv4 address or a bracketed IPv6 address, without scheme, path or port.
---@field port? integer # The port dialed; absent means 443.
---@field transport? RdpGatewayTransport # How the gateway is spoken to; absent means HTTP.
---@field usage? RdpGatewayUsage # When connections use the gateway; absent means always.

---@alias RdpGatewayChoice "none"|RdpGateway

--- How the client speaks to its RD Gateway. Chosen per gateway, never automatically: nothing falls back from one to the other.
---@alias RdpGatewayTransport
---| "http" # The HTTP transport: a WebSocket tunnel, else the two HTTP channels. The default.
---| "rpc_over_http" # RPC over HTTP (MS-RPCH), for gateways without the HTTP transport (Windows Server 2008 R2 and older). Experimental. The gateway account signs in with a password only.

--- When a session goes through its RD Gateway.
---@alias RdpGatewayUsage
---| "always" # Every connection goes through the gateway. The default.
---| "when_direct_fails" # One direct attempt first; the gateway only when that attempt fails.
---| "bypass_local" # Servers at a local address ([`LocalAddress`]) are dialed directly, all others through the gateway.

--- The local monitors an RDP session uses. Monitors are remembered by OS name and the ones left out are stored, so a monitor plugged in later starts selected.
---@class RdpMonitorChoice
---@field left_out? string[] # Names of the monitors not used for full screen.
---@field on_monitors? boolean # Full screen on the selected monitors instead of a tab.
---@field span? boolean # One desktop spanning the selected monitors instead of one per monitor.

--- RDP security, display and what the session shares with the server.
---@class RdpOverrides
---@field action_bar_position? RdpBarPosition # The edge of the desktop the remote action bar sits on.
---@field audio_output? boolean # Play the server's sound on this computer's default output device. Off by default; the admin policy can forbid it.
---@field clipboard? VncClipboard
---@field drive? RdpDriveShareChoice
---@field gateway? RdpGatewayChoice # The RD Gateway the session reaches the server through; none connects directly.
---@field graphics_pipeline? boolean # Draw through the graphics pipeline (progressive, ClearCodec, and H.264 when it is on and works) even without H.264. Off by default.
---@field h264? boolean # Draw through the graphics pipeline with H.264. Off by default; the admin policy can forbid it.
---@field monitors? RdpMonitorChoice
---@field scale? RdpScale
---@field security? RdpSecurity
---@field smartcard? RdpSmartCardShareChoice
---@field webauthn? boolean # Redirect the server's WebAuthn requests to this computer's Windows Hello or security keys. Off by default; the admin policy can forbid it.
---@field webauthn_prompt? boolean # Ask the user to allow or deny each redirected WebAuthn request. The prompt shows the site and the remote host; no answer in time denies. On by default; the admin policy can force it on.

--- The defaults of RDP sessions.
---@class RdpProtocolProfile
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field login? LoginOverrides
---@field name string
---@field rdp? RdpOverrides
---@field remote_desktop? RemoteDesktopUiOverrides
---@field schema_version integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.

---@alias RdpScale "follow_os"|integer

--- How an RDP session authenticates before the desktop is shown (security.md section 4).
---@alias RdpSecurity
---| "Nla" # Network Level Authentication (CredSSP over TLS, NTLM or Kerberos); the server must support it or the connection fails. The default.
---| "TlsOnly" # Legacy opt-out: TLS only, the server's own logon screen after connecting. A standing warning is shown for the life of the session.

---@class RdpSessionConfig
---@field action_bar? boolean # Show the action bar over the remote desktop; absent inherits (shown).
---@field action_bar_position? RdpBarPosition # The edge the action bar sits on; absent inherits (left).
---@field channels? RdpChannelOverrides # Virtual channels; units left out inherit (the clipboard both ways, nothing else).
---@field connect_attempts? integer # Total connect attempts, the first included, which also bound the reconnects of a lost connection; absent inherits (5). Sessions saved before this read the `reconnect_attempts` they stored (0, which turned reconnecting off, reads as one attempt).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (30).
---@field credential? CredentialChoice # The vault entry the session signs in with; absent inherits (none).
---@field display? RdpDisplayOverrides # Scale and monitors; a unit left out, or the whole table, inherits.
---@field gateway? RdpGatewayChoice # The RD Gateway the session reaches the server through; absent inherits (none).
---@field host string
---@field port? integer # The port; absent inherits (3389).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).
---@field security? RdpSecurity # How the session authenticates; absent inherits (NLA), as in sessions saved before RDP support.

--- The resolved values of [`RdpOverrides`].
---@class RdpSettings
---@field action_bar_position RdpBarPosition # The edge of the desktop the remote action bar sits on.
---@field audio_output boolean # Play the server's sound on this computer's default output device. Off by default; the admin policy can forbid it.
---@field clipboard VncClipboard
---@field drive RdpDriveShareChoice
---@field gateway RdpGatewayChoice # The RD Gateway the session reaches the server through; none connects directly.
---@field graphics_pipeline boolean # Draw through the graphics pipeline (progressive, ClearCodec, and H.264 when it is on and works) even without H.264. Off by default.
---@field h264 boolean # Draw through the graphics pipeline with H.264. Off by default; the admin policy can forbid it.
---@field monitors RdpMonitorChoice
---@field scale RdpScale
---@field security RdpSecurity
---@field smartcard RdpSmartCardShareChoice
---@field webauthn boolean # Redirect the server's WebAuthn requests to this computer's Windows Hello or security keys. Off by default; the admin policy can forbid it.
---@field webauthn_prompt boolean # Ask the user to allow or deny each redirected WebAuthn request. The prompt shows the site and the remote host; no answer in time denies. On by default; the admin policy can force it on.

--- A local smart card reader redirected to an RDP server, by its PC/SC name.
---@class RdpSmartCardShare
---@field reader string
---@field sign_in_without_nla? boolean # Fallback for smart card NLA (a no-go): turn NLA off for this session only so the card signs in at the server's own sign-in screen. Off by default and for sessions saved before smart card sign-in without NLA; the admin policy can forbid it ([`RdpChannelGate::smartcard_nla_fallback`]).

---@alias RdpSmartCardShareChoice "off"|RdpSmartCardShare

---@class ReadScrollbackRequest
---@field lines integer # How many of the newest scrollback lines to return.
---@field tab TabId

--- Reads a page of a terminal tab's text: the history, and the screen when asked.
---@class ReadTextRequest
---@field from_line? integer # The absolute index of the first row to read, normally the `next_line` of the last read. The newest `max_lines` rows when absent. Below `oldest_line` the read starts there and `lost_lines` counts the difference.
---@field include_screen? boolean # Append the visible screen after the last history row.
---@field join_wrapped? boolean # Return a line that the terminal wrapped over several rows as one string.
---@field max_bytes? integer # The most bytes of text returned, 1 to 4194304. A read that would pass it stops before the row and sets `truncated`; one row alone over the limit is cut at a character boundary.
---@field max_lines? integer # The most lines returned, 1 to 10000.
---@field tab TabId # A terminal tab; remote display and file manager tabs are refused.

--- The remote-desktop tab around an RDP or VNC session.
---@class RemoteDesktopUiOverrides
---@field action_bar? boolean

--- The resolved values of [`RemoteDesktopUiOverrides`].
---@class RemoteDesktopUiSettings
---@field action_bar boolean

--- Stops a port forward of a connected SSH tab.
---@class RemoveForwardRequest
---@field id integer # The `id` of a forward `tabs.forwards` or `tabs.add_forward` returned.
---@field tab TabId

---@class RenameFolderRequest
---@field id FolderId
---@field name string

--- One line of a result table.
---@class ResultRow
---@field label string # Up to 80 characters on one line.
---@field value string # Up to 1000 characters on one line.

--- A titled block of a result.
---@class ResultSection
---@field monospace? boolean # True to show the text in a fixed-width font, for command output.
---@field rows? ResultRow[] # Label and value pairs, up to 40.
---@field text? string # Free text, up to 65536 characters; line breaks and tabs are kept.
---@field title string # Up to 120 characters on one line.

--- How a run went, as the result shows it.
---@alias ResultStatus "success"|"warning"|"error"|"info"

--- A packed 24-bit RGB color.
---@class Rgb
---@field b integer
---@field g integer
---@field r integer

--- Runs `command` on a terminal tab and returns what it printed, failing after `timeout_ms`, which is required.
---@class RunCommandRequest
---@field command string # 1 to 16384 bytes without NUL; a single line in shell mode.
---@field max_output_bytes? integer # The most output kept per stream, 1 to 8388608 bytes; `truncated` tells when more came.
---@field mode? RunMode # `auto` (default): exec on SSH tabs, shell on the others. Giving `shell` picks shell mode.
---@field secret_input? SecretInput # A secret to type when the command asks for it.
---@field shell? ShellOptions # Shell mode settings; refused with `mode = "exec"`.
---@field strip_ansi? boolean # Remove terminal escape sequences from the output.
---@field tab TabId # A terminal tab; remote display and file manager tabs are refused.
---@field timeout_ms integer # Required: give up after this many milliseconds (at most one day). Output is not returned on timeout; read the scrollback instead.

--- What the API knows of the run making a call: the tab it is bound to and how it may act.
---@class RunInfo
---@field any_tab boolean # Whether the run may act on every tab.
---@field attended boolean # Whether a user can answer a dialog.
---@field label? string # The run's name, such as the script's file name; null when unknown.
---@field tab? TabId # The tab the run is bound to; null when it holds `tabs:any`, was started without a tab, or is not a script run.

--- The mode a `tabs.run_command` caller asks for.
---@alias RunMode
---| "auto" # Exec on SSH tabs, shell on the other terminal tabs.
---| "exec" # A separate SSH exec channel; SSH tabs only.
---| "shell" # Typed into the tab's terminal.

--- The defaults of SCP file sessions (independent of the SSH profiles).
---@class ScpProtocolProfile
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field keepalive? KeepaliveOverrides
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field ssh? SshConnectionOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field transfer? TransferOverrides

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

--- The result of `secrets.get`.
---@class ScriptSecretAnswer
---@field value ScriptSecretValue

--- Name of a script secret: lowercase letters, digits, `.`, `_` and `-`, starting with a letter or digit.
---@alias ScriptSecretName string

--- The result of `secrets.set`.
---@class ScriptSecretSaved
---@field created boolean # True when the call created the secret, false when it replaced its value.

--- Value of a script secret: 1 to 4096 bytes of UTF-8 without NUL, taken as given.
---@alias ScriptSecretValue string

--- The answer to `ui.secret`; `handle` is present only when `submitted`.
---@class SecretAnswer
---@field handle? SecretHandle # Stands for the typed secret in this run; pass it as `secret_input.handle` of `tabs.run_command`.
---@field submitted boolean # False when the user dismissed the dialog.

--- A secret the user typed, held by Transitus for this run only, from `ui.secret` or a `secret` form field: it prints as `<secret>`, has no property that reveals it, cannot be turned into other text and is accepted only as the `secret_input.handle` of `tabs.run_command` and the `passphrase` of `export.write` and `import.apply`.
---@class SecretHandle

--- A secret `tabs.run_command` types when the command asks for it.
---@class SecretInput
---@field handle SecretHandle|string # A handle from `ui.secret`, a `secret` form field or a secret parameter of this run. It is checked when the command runs, so a malformed, unknown or another run's handle fails the same way.
---@field prompt string # A regex for the question the secret answers, matched against the last output line.

--- Asks for a secret such as a password in a masked field; takes the common `ui.*` fields (see `ui.confirm`). The script gets a handle, never the text: Transitus keeps the secret in memory for this run only and types it only as the `secret_input` of `tabs.run_command`. There is no default, so an unattended run fails `unavailable`.
---@class SecretRequest
---@field confirm? boolean # Ask twice and accept only the same text both times.
---@field label? string # The field's label.
---@field max_length? integer # Longest answer in characters, 1 to 1024 (default 256).
---@field message? string
---@field min_length? integer # Shortest answer in characters, 0 to `max_length` (default 1).
---@field tab? TabId
---@field timeout_ms? integer # Give up after this many milliseconds (at most one day).
---@field title? string

--- Asks for one entry of a list; takes the common `ui.*` fields (see `ui.confirm`).
---@class SelectRequest
---@field default? string # The value selected first and the answer of an unattended run.
---@field filter? boolean # Show a filter box (always shown for long lists).
---@field message? string
---@field options ChoiceOption[] # 1 to 200 entries with unique values.
---@field tab? TabId
---@field timeout_ms? integer # Give up after this many milliseconds (at most one day).
---@field title? string

---@class SendKeysRequest
---@field keys string[] # Key names as in a button bar's `{key:...}`: `enter`, `ctrl-c`, `f5`, `up`.
---@field tab TabId

--- What sending text or keys to one tab left out.
---@class SendResult
---@field skipped integer # How many characters were not typed because the VNC desktop has no key for them; always 0 for a terminal tab, which takes every byte.

---@class SendTextRequest
---@field tab TabId
---@field text string|Secret # Sent exactly as given, as if typed; add `\r` to press Enter.

--- The line settings of a serial port.
---@class SerialLineOverrides
---@field baud_rate? integer
---@field data_bits? DataBits
---@field flow_control? FlowControl
---@field parity? Parity
---@field stop_bits? StopBits

--- The resolved values of [`SerialLineOverrides`].
---@class SerialLineSettings
---@field baud_rate integer
---@field data_bits DataBits
---@field flow_control FlowControl
---@field parity Parity
---@field stop_bits StopBits

--- The defaults of serial sessions.
---@class SerialProtocolProfile
---@field id string
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field serial? SerialLineOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field terminal? TerminalOverrides
---@field typography? TypographyOverrides

---@class SerialSessionConfig
---@field baud_rate? integer # The line settings; absent ones inherit (115200 baud, 8 data bits, no parity, 1 stop bit, no flow control).
---@field credential? CredentialChoice # No proxy field: a serial port is a local device, not reachable via an HTTP/SOCKS/session proxy. Absent inherits (none).
---@field data_bits? DataBits
---@field flow_control? FlowControl
---@field parity? Parity
---@field port string
---@field stop_bits? StopBits

--- A saved session.
---@class Session
---@field accent? SessionAccent # The color marking the session's tabs and row in the session tree: `red`, `orange`, `yellow`, `green`, `teal`, `blue`, `purple`, `pink` or `gray`, or a custom `#rrggbb` color. Left out while the session has none. On `sessions.update`, absent clears it like every other field.
---@field description? string # One line summarising the session; line breaks are replaced by spaces when saved.
---@field folder? FolderId # The folder holding the session; null at the top level.
---@field id SessionId
---@field name string
---@field notes? string # Free-form notes; may span several lines.
---@field protocol ProtocolConfig # The settings of the session's protocol, tagged by `protocol`; stored exactly as the GUI reads them.
---@field protocol_profile? ProfileId # The protocol profile the session inherits from, of the session's protocol (a `protocol_<name>` profile, built-in or stored); null inherits from the default profile of that protocol.
---@field scripts_read_blocked? boolean # True when the session does not let scripts, the command line or the API read its tabs' text: `tabs.read_screen`, `read_scrollback`, `read_text`, `wait_for` and `run_command` fail with `permission_denied`. Left out while scripts may read. On `sessions.update`, absent keeps what is stored; `false` lifts the block and needs an attended run.
---@field tags string[]

--- The color a session is marked with on its tabs and in the session tree: a named color of a fixed palette or a custom `#rrggbb` color, which the app adjusts so it stays readable on each theme. Stored and exchanged as one string: the lower-case palette name or the lower-case `#rrggbb` hex form.
---@alias SessionAccent string

--- Id of a saved session.
---@alias SessionId string

--- Whether a session writes its transcript to a log file. File format: the variants serialize as lowercase names.
---@alias SessionLogging
---| "inherit" # Inherit: the protocol profile decides, then the administrator policy default when one is set, then off.
---| "off" # Never log this session.
---| "on" # Always log this session.

---@class SessionRequest
---@field id SessionId

---@class SetDefaultProfileRequest
---@field id? ProfileId # The new default; there is none when absent.
---@field kind ProfileKind

--- How far the calling run is. Needs no scope. Each call replaces the previous one; a caller that is not a Transitus run is accepted and nothing is shown.
---@class SetProgressRequest
---@field fraction? number # How much of the work is done, from 0.0 to 1.0; absent when the run cannot tell, which shows it as working.
---@field message? string # What the run is doing now, on one line of at most 200 characters; line breaks and control characters are removed.

--- What the calling run found. Needs no scope. Each call replaces the previous one; a caller that is not a Transitus run is accepted and nothing is shown.
---@class SetResultRequest
---@field rows? ResultRow[] # Label and value pairs shown as a table, up to 40.
---@field sections? ResultSection[] # Titled blocks of text or rows shown below the table, up to 16.
---@field status? ResultStatus # How the run went; absent leaves it to the outcome of the run.
---@field summary? string # A short account of the result, up to 4000 characters; line breaks are kept.

--- The script secret `secrets.set` creates or replaces, and its new value.
---@class SetScriptSecretRequest
---@field name ScriptSecretName # The script secret's name, exactly as the script's manifest lists it under `secrets`.
---@field value ScriptSecretValue

--- The vault entry `vault.set_tags` tags and its new tags.
---@class SetVaultTagsRequest
---@field id VaultId # The entry, by the id `vault.list` or `vault.find` returned.
---@field tags string[] # The entry's tags, replacing the ones it has: 1 to 32 distinct tags, each trimmed, 1 to 256 characters without commas or control characters, the rules of the session editor. Case matters; an exact repeat is dropped. `vault.clear_tags` removes them all.

--- The defaults of SFTP file sessions (independent of the SSH profiles).
---@class SftpProtocolProfile
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field keepalive? KeepaliveOverrides
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field ssh? SshConnectionOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field transfer? TransferOverrides

--- How shell mode tells that the command has finished.
---@alias ShellCompletion
---| "prompt" # The prompt comes back: the prompt shown when the command is typed, or `prompt`.
---| "marker" # A status line printed after the command (`; printf ...` is appended), which also gives the exit status. Needs a POSIX shell; a command with a `#` comment or an open quote, or one ending in `&`, `|`, `;` or `\`, is refused because the status line would not run.
---| "idle" # The tab prints nothing for `idle_ms`.

--- Shell mode settings of `tabs.run_command`.
---@class ShellOptions
---@field completion? ShellCompletion
---@field idle_ms? integer # With `completion = "idle"` only: the quiet time that ends the command, 200 to 60000 ms (default 1000).
---@field prompt? string # With `completion = "prompt"` only: a regex matched against the last output line, used instead of the prompt shown when the command is typed.

---@alias SmartCardKey "auto"|SmartCardKeyChoice

--- Filters picking one smart card key. A filter left unset matches any value; all unset means any key. A choice with a `key_id` or `key_label` but no `fingerprint` (typed, not picked from a listing) also names a key on a token that shows its keys only after PIN login: when no key listed without the PIN matches, the token is logged in to and searched for exactly one private key with that id and label.
---@class SmartCardKeyChoice
---@field fingerprint? string # OpenSSH SHA-256 fingerprint (`SHA256:...`).
---@field key_id? string # PKCS#11 key id (`CKA_ID`) as hex digits in either case, two per byte (`01`, `A1B2`).
---@field key_label? string
---@field token_label? string

--- The SOCKS protocol version a [`ProxyRef::Socks`] hop speaks.
---@alias SocksVersion
---| "v5"
---| "v4" # IPv4 targets only, a user id but no password.
---| "v4a" # SOCKS4 plus host names resolved by the proxy.

--- SSH authentication method. Concrete auth modules (FIDO, Kerberos, PKCS#11, agent forwarding) are implemented in their own crates; this only selects which one a session uses.
---@alias SshAuthMethod "Password"|"PublicKey"|"Agent"|"KeyboardInteractive"

--- Ordered SSH algorithm preferences (KEX, host key, cipher, MAC, compression). Order matters - it is the negotiation preference list. Enforcement lands in the SSH client and the algorithm profile; this only models the data. `allow_legacy` is the per-profile legacy-algorithm opt-in from `security.md` section 3: legacy algorithms are never enabled silently, only via this explicit, persistently-warned flag.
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

--- How an SSH, SFTP or SCP session authenticates and negotiates.
---@class SshConnectionOverrides
---@field algorithms? AlgorithmChoice # Resolves to nothing when no layer chooses, so the engine applies its default profile.
---@field auth_method? SshAuthMethod
---@field delegate_credentials? boolean # Delegate the Kerberos credential to the server (GSSAPI delegation).
---@field knock? KnockSequence # Sent before the server is dialled; an empty sequence is "explicitly no knock".
---@field smartcard_key? SmartCardKey

--- The resolved values of [`SshConnectionOverrides`].
---@class SshConnectionSettings
---@field algorithms? AlgorithmChoice # Resolves to nothing when no layer chooses, so the engine applies its default profile.
---@field auth_method SshAuthMethod
---@field delegate_credentials boolean # Delegate the Kerberos credential to the server (GSSAPI delegation).
---@field knock KnockSequence # Sent before the server is dialled; an empty sequence is "explicitly no knock".
---@field smartcard_key SmartCardKey

--- What an SSH terminal session asks of the server beyond connecting (file sessions never forward).
---@class SshExtrasOverrides
---@field agent_forwarding? boolean
---@field forwards? PortForwardSpec[] # One unit, the whole list: a list set on a layer (an empty one is "explicitly no forwards") replaces the lists below it entirely; an unset unit takes the next layer's whole list. Lists are never merged and single forwards never inherit.
---@field transfer_mode? TransferMode
---@field x11? X11Settings

--- The resolved values of [`SshExtrasOverrides`].
---@class SshExtrasSettings
---@field agent_forwarding boolean
---@field forwards PortForwardSpec[] # One unit, the whole list: a list set on a layer (an empty one is "explicitly no forwards") replaces the lists below it entirely; an unset unit takes the next layer's whole list. Lists are never merged and single forwards never inherit.
---@field transfer_mode TransferMode
---@field x11 X11Settings

--- The defaults of SSH terminal sessions.
---@class SshProtocolProfile
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field keepalive? KeepaliveOverrides
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field ssh? SshConnectionOverrides
---@field ssh_extras? SshExtrasOverrides
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field terminal? TerminalOverrides
---@field transfer? TransferOverrides
---@field typography? TypographyOverrides

---@class SshSessionConfig
---@field algorithm_profile? string # Reference to the [`crate::model::SshConfigProfile`] governing KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out, resolved via [`crate::model::resolve`]). With `options.algorithm_override` one algorithms unit ([`Self::algorithms`]).
---@field auth_method? SshAuthMethod # How the session signs in; absent inherits (public key).
---@field connect_attempts? integer # Total connect attempts, the first included; absent inherits (3).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (5).
---@field credential? CredentialChoice # The vault entry the session signs in with; absent inherits (none).
---@field host string
---@field options? SshSessionOptions # Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card key; absent in sessions saved before they existed.
---@field port? integer # The port; absent inherits (22).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).
---@field transfer_limit? TransferLimit # Transfers that run at once, uploads and downloads together; absent inherits (5).
---@field transfer_mode? TransferMode # File transfer protocol; absent inherits (SFTP), as in sessions saved before it existed.
---@field username? string # The login name; used before the credential's name and the prompt, also when this session is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at connect) and an empty name is "explicitly none".

--- Everything an SSH session can ask of the engine beyond connecting: port forwards, agent and X11 forwarding, an inline algorithm override, Kerberos delegation and a smart card key choice. Every unit inherits while absent (forwards: none; agent and X11 forwarding and delegation: off; smart card key: the signer chooses); a session that sets none of the options does not write the table at all.
---@class SshSessionOptions
---@field agent_forwarding? boolean # Forward the local SSH agent to the server.
---@field algorithm_override? InlineAlgorithms # Algorithm lists stored on the session itself. When set it wins over `SshSessionConfig::algorithm_profile`, which is then ignored.
---@field delegate_credentials? boolean # Delegate the Kerberos credential to the server (GSSAPI delegation).
---@field forwards? PortForwardSpec[] # The port forwards, one unit: a list set here (an empty one is "explicitly no forwards") replaces the inherited list entirely, an absent one takes the inherited whole list. There is no merge and no per-forward inheritance.
---@field knock? KnockSequence # The port knock sent before the server is dialled; an empty one is "explicitly no knock".
---@field smartcard_key? SmartCardKey # Which smart card key to sign with.
---@field x11? X11Settings

---@alias StopBits "One"|"Two"

--- Identifies an open tab for its lifetime; not stable across restarts (use the session id).
---@alias TabId integer

--- An open tab.
---@class TabInfo
---@field id TabId
---@field kind TabKind
---@field local_shell? boolean # Whether the tab is a local shell on this computer; left out when false. Typing into it or running a command in it needs the `tabs:local` scope.
---@field session? SessionId # The saved session the tab was opened from; null for a quick connect.
---@field state TabState
---@field title string

--- What an open tab shows.
---@alias TabKind
---| "terminal" # SSH, Telnet, serial or local shell terminal.
---| "remote_display" # RDP or VNC desktop; read, wait-for and run-command do not apply, and text send works on VNC tabs only.
---| "files" # SFTP, SCP or FTP file manager; text send, read, wait-for and run-command do not apply.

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

--- A tab title choice: the mode and the template kept for [`TabTitleMode::Template`] (it is kept when the mode changes, so switching back finds it again).
---@class TabTitle
---@field mode? TabTitleMode
---@field template? string

--- How a tab is titled.
---@alias TabTitleMode
---| "inherit" # Inherit: the protocol profile decides, then the built-in title (the session name).
---| "name" # The session name.
---| "name_and_host" # The session name followed by the title the host set.
---| "host" # The title the host set; the session name until the host sets one.
---| "template" # A template over the session's properties.

--- What a session's tab shows (every protocol).
---@class TabTitleOverrides
---@field tab_title? TabTitle

--- The resolved values of [`TabTitleOverrides`].
---@class TabTitleSettings
---@field tab_title TabTitle

--- Telnet negotiation.
---@class TelnetOverrides
---@field terminal_type? string

--- The defaults of Telnet sessions.
---@class TelnetProtocolProfile
---@field cleartext? CleartextOverrides
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field keepalive? KeepaliveOverrides
---@field login? LoginOverrides
---@field name string
---@field schema_version integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field telnet? TelnetOverrides
---@field terminal? TerminalOverrides
---@field typography? TypographyOverrides

---@class TelnetSessionConfig
---@field allow_cleartext_credential? boolean # Whether a credential inherited from a profile may be sent over Telnet, which encrypts nothing; absent inherits (off).
---@field connect_attempts? integer # Total connect attempts, the first included; absent inherits (3).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (5).
---@field credential? CredentialChoice # The vault entry of the device login; absent inherits (none).
---@field host string
---@field port? integer # The port; absent inherits (23).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).
---@field terminal_type? string # The terminal type sent to the server; absent inherits (`xterm-256color`).

--- The resolved values of [`TelnetOverrides`].
---@class TelnetSettings
---@field terminal_type string

--- The resolved values of [`TerminalOverrides`].
---@class TerminalGroupSettings
---@field alternate_scroll boolean
---@field color_profile ColorProfileChoice
---@field confirm_multiline_paste boolean
---@field copy_on_select boolean
---@field cursor_blink boolean # The cursor blinks while it is a blinking shape.
---@field highlight_profile HighlightProfileChoice
---@field key_mapping_profile KeyMappingProfileChoice # The key mapping that replaces what some keys send; a key it does not bind keeps its usual encoding.
---@field logging SessionLogging
---@field scrollback_lines integer # Lines of history kept above the screen; 0 keeps none. Used clamped to [`SCROLLBACK_MAX_LINES`] ([`TerminalGroupSettings::scrollback_limit`]).
---@field text_blink boolean # Text a program marks as blinking (SGR 5) is drawn blinking; unrelated to `cursor_blink`.
---@field word_delimiters WordDelimiters # The characters that end a word on a double-click (SSH and Telnet only).

--- How an SSH, Telnet or serial terminal looks, logs and takes input.
---@class TerminalOverrides
---@field alternate_scroll? boolean
---@field color_profile? ColorProfileChoice
---@field confirm_multiline_paste? boolean
---@field copy_on_select? boolean
---@field cursor_blink? boolean # The cursor blinks while it is a blinking shape.
---@field highlight_profile? HighlightProfileChoice
---@field key_mapping_profile? KeyMappingProfileChoice # The key mapping that replaces what some keys send; a key it does not bind keeps its usual encoding.
---@field logging? SessionLogging
---@field scrollback_lines? integer # Lines of history kept above the screen; 0 keeps none. Used clamped to [`SCROLLBACK_MAX_LINES`] ([`TerminalGroupSettings::scrollback_limit`]).
---@field text_blink? boolean # Text a program marks as blinking (SGR 5) is drawn blinking; unrelated to `cursor_blink`.
---@field word_delimiters? WordDelimiters # The characters that end a word on a double-click (SSH and Telnet only).

--- One page of a tab's text. Indices are absolute row numbers, counted in physical rows even when joined lines make `lines` shorter.
---@class TextPage
---@field first_line integer # The index of the first row returned.
---@field lines string[]
---@field lost_lines integer # Rows between `from_line` and `oldest_line` that were evicted before they were read.
---@field next_line integer # The index of the first row not returned: pass it as `from_line` to continue.
---@field oldest_line integer # The index of the oldest row the terminal still holds.
---@field truncated boolean # A limit stopped the page before the last row.

---@alias TransferLimit "unlimited"|integer

--- Which protocol carries file transfers for an SSH session. An explicit per-session choice: the client never negotiates between the two on its own, so a server that has no SFTP is never quietly switched to legacy SCP.
---@alias TransferMode
---| "Sftp" # SFTP only. A server without the `sftp` subsystem fails instead of falling back.
---| "Scp" # Legacy SCP over an exec channel only, for devices that have no SFTP subsystem.
---| "SftpWithScpFallback" # SFTP, and legacy SCP when (and only when) the server refuses the `sftp` subsystem.

--- How many transfers an SFTP, SCP or FTP session runs at once, uploads and downloads together.
---@class TransferOverrides
---@field transfer_limit? TransferLimit

--- The resolved values of [`TransferOverrides`].
---@class TransferSettings
---@field transfer_limit TransferLimit

--- The resolved values of [`TypographyOverrides`].
---@class TypographyGroupSettings
---@field bold_is_bright boolean # Bold text takes the bright variant of its ANSI colour.
---@field bold_uses_bold_weight boolean # Bold text is drawn with the font's bold weight.
---@field font_family FontFamily # The terminal font family; empty is "not set here" (the bundled font when no layer sets one).
---@field font_size number
---@field letter_spacing number # Extra pixels after each cell's glyph.
---@field line_height number # A multiple of the font's natural line height.

--- How a terminal draws its text: the font and the spacing and weight of the glyphs.
---@class TypographyOverrides
---@field bold_is_bright? boolean # Bold text takes the bright variant of its ANSI colour.
---@field bold_uses_bold_weight? boolean # Bold text is drawn with the font's bold weight.
---@field font_family? FontFamily # The terminal font family; empty is "not set here" (the bundled font when no layer sets one).
---@field font_size? number
---@field letter_spacing? number # Extra pixels after each cell's glyph.
---@field line_height? number # A multiple of the font's natural line height.

---@class UpdateProfileRequest
---@field id ProfileId
---@field kind ProfileKind
---@field profile Profile # The full profile as it should be stored, of the same `kind`; `id` above names the profile to replace, so the one inside is ignored.

---@class UpdateSessionRequest
---@field session Session # The full session as it should be stored; `id` names the session to replace. A missing `scripts_read_blocked` keeps what is stored.

--- The session itself.
---@class ValueSourceSession
---@field source "session"

--- The protocol profile the session names.
---@class ValueSourceProfile
---@field id ProfileId
---@field name string
---@field source "profile"

--- The protocol profile the session's tag `tag` applies, as the session names none.
---@class ValueSourceTagProfile
---@field id ProfileId
---@field name string
---@field source "tag_profile"
---@field tag string

--- The default profile of the session's protocol.
---@class ValueSourceDefaultProfile
---@field id ProfileId
---@field name string
---@field source "default_profile"

--- The vault entry the session's tag `tag` applies to its unset credential, by id only.
---@class ValueSourceTagCredential
---@field id VaultId
---@field source "tag_credential"
---@field tag string

--- A value the administrator policy supplies.
---@class ValueSourcePolicy
---@field source "policy"

--- A value of the application settings (Settings > Appearance).
---@class ValueSourceAppSettings
---@field source "app_settings"

--- The built-in baseline.
---@class ValueSourceBuiltIn
---@field source "built_in"

--- Where one resolved value came from, naming the profile for the two profile layers.
---@alias ValueSource ValueSourceSession|ValueSourceProfile|ValueSourceTagProfile|ValueSourceDefaultProfile|ValueSourceTagCredential|ValueSourcePolicy|ValueSourceAppSettings|ValueSourceBuiltIn

--- One vault entry by id.
---@class VaultEntryRequest
---@field id VaultId # The entry, by the id `vault.list` or `vault.find` returned.

--- Id of a vault entry; never the secret itself.
---@alias VaultId string

--- The answer to one label of `vault.find`: the id of the one entry with that label, or why there is none. Never a username, a secret or a label that was not asked for.
---@class VaultMatch
---@field id? VaultId # The entry with the label; null unless exactly one entry has it.
---@field label string # The label as asked, trimmed.
---@field reason? VaultMatchReason # Why `id` is null; left out when it is set.

--- Why a label of `vault.find` has no id.
---@alias VaultMatchReason
---| "missing" # No vault entry has the label.
---| "ambiguous" # Several vault entries have the label, so none is picked.
---| "unavailable" # The vault has not been unlocked since the app started (or there is none), so no label is known.

--- The result of `vault.find`: one match per asked label, in the order asked.
---@class VaultMatches
---@field matches VaultMatch[]

--- A vault entry by id, with the stored user name for the entries a script's manifest lists. It has no secret field: reading a secret is a separate, capability-gated call that no request reaches.
---@class VaultRef
---@field id VaultId
---@field username? string # Set only for ids in the run's manifest `vault` list while the vault is unlocked.

--- The result of `vault.set_tags` and `vault.clear_tags`: the entry and the tags it has now. Never a secret, a label or a user name.
---@class VaultTags
---@field id VaultId
---@field tags string[] # As stored: trimmed, without repeats and sorted; empty after `vault.clear_tags`.

--- Clipboard directions a VNC session allows (deny by default, like OSC 52).
---@alias VncClipboard "Off"|"ToRemote"|"FromRemote"|"Both"

--- VNC session settings as a session stores them; a unit left out inherits. The username is the session's own. Multi-monitor layout is VNC multi-monitor's.
---@class VncDisplayOverrides
---@field allow_plaintext_credentials? boolean # VeNCrypt Plain (no TLS) sends the password in cleartext; absent inherits (off).
---@field clipboard? VncClipboard # Which clipboard directions are enabled; absent inherits (none).
---@field scale? VncScaleMode # How the remote desktop is scaled into the tab; absent inherits (fit to tab).
---@field security? VncSecurityPreference # Which RFB security type to negotiate; absent inherits (the strongest both sides offer).
---@field username? string # Username for the types that take one (VeNCrypt Plain, Apple ARD, RA2) and for SSH jump hosts on the way; the password comes from the session's vault credential.
---@field view_only? boolean # Open the session in view-only mode; absent inherits (off).

--- VNC security and display.
---@class VncOverrides
---@field allow_plaintext_credentials? boolean # VeNCrypt Plain (no TLS) may send the password in cleartext.
---@field clipboard? VncClipboard
---@field scale? VncScaleMode
---@field security? VncSecurityPreference
---@field view_only? boolean

--- The defaults of VNC sessions.
---@class VncProtocolProfile
---@field cleartext? CleartextOverrides
---@field connect? ConnectAttemptsOverrides
---@field connect_through? ConnectThroughOverrides
---@field endpoint? EndpointOverrides
---@field id string
---@field login? LoginOverrides
---@field name string
---@field remote_desktop? RemoteDesktopUiOverrides
---@field schema_version integer
---@field tab_title? TabTitleOverrides
---@field tags? string[] # A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default.
---@field vnc? VncOverrides

--- How the remote desktop is scaled into the tab.
---@alias VncScaleMode
---| "Fit"
---| "Smart" # Blur-free whole factors, falling back to fit.
---| "Actual" # One remote pixel per screen pixel.

--- How a VNC session picks its security type: the strongest both sides support, or one pinned type (the connection fails if the server does not offer it).
---@alias VncSecurityPreference
---| "Auto"
---| "None"
---| "VncAuth"
---| "VeNCrypt"
---| "Tight"
---| "Ra2" # RealVNC RA2/RA2ne (128 and 256 bit).
---| "Ard" # Apple Remote Desktop.
---| "MsLogonIi" # UltraVNC MS-Logon II.

---@class VncSessionConfig
---@field action_bar? boolean # Show the action bar over the remote desktop; absent inherits (shown).
---@field allow_cleartext_credential? boolean # Whether a credential inherited from a profile may be sent over a connection that does not authenticate and encrypt it; absent inherits (off).
---@field connect_attempts? integer # Total connect attempts, the first included, which also bound the reconnects of a lost connection; absent inherits (5).
---@field connect_timeout_secs? integer # Seconds one connect attempt may take; absent inherits (30).
---@field credential? CredentialChoice # The vault entry holding the password; absent inherits (none).
---@field display? VncDisplayOverrides # Security and display; a unit left out, or the whole table, inherits.
---@field host string
---@field port? integer # The port; absent inherits (5900).
---@field proxy? ProxyChoice # The jump host or proxy the session connects through; absent inherits (direct).

--- The resolved values of [`VncOverrides`].
---@class VncSettings
---@field allow_plaintext_credentials boolean # VeNCrypt Plain (no TLS) may send the password in cleartext.
---@field clipboard VncClipboard
---@field scale VncScaleMode
---@field security VncSecurityPreference
---@field view_only boolean

--- Waits until a terminal tab shows `pattern`, failing after `timeout_ms`, which is required.
---@class WaitForRequest
---@field pattern string # Text to wait for.
---@field regex? boolean # Treat `pattern` as a regular expression instead of literal text.
---@field tab TabId
---@field timeout_ms integer # Required: give up after this many milliseconds (at most one day).

--- The text a wait-for matched.
---@class WaitMatch
---@field text string

--- The characters besides whitespace that end a word on a double-click. Whitespace always ends a word. Empty means "not set here": a blank value read from a file or typed in an editor becomes empty, so it inherits and is never written.
---@alias WordDelimiters string

--- How X11 is forwarded.
---@alias X11Mode
---| "off"
---| "untrusted" # Restricted access through an untrusted cookie (`ssh -X`).
---| "trusted" # Full access to the local X server (`ssh -Y`). Each connection still needs the user to confirm the warning; storing the choice confirms nothing.

--- X11 forwarding choice for a session.
---@class X11Settings
---@field display_override? string # Local X server in `DISPLAY` syntax, overriding discovery.
---@field mode? X11Mode
---@field screen? integer # Screen number sent in the request (the remote `DISPLAY`'s `.N`).

--- A TCP endpoint and what to send to it.
---@class ExchangeParams
---@field data? string # Sent after connecting, before the sending side is closed.
---@field host string # With `port`, an endpoint listed in the manifest's `network`.
---@field port integer
---@field timeout_ms integer # For the name lookup, the connect, the send and the reply together; bounded by the run's own time limit.

--- A program to run and its arguments.
---@class ExecParams
---@field args? string[]
---@field program string # Exactly as listed in the manifest's `exec`; it is started without a shell.

--- What a finished command returned; `status` is null when a signal ended it.
---@class ExecResult
---@field status integer|nil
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

---@class TransitusRun
---@field info fun(): RunInfo # The calling run's own binding: its tab, whether it may act on every tab, whether a user is attending and its label. Needs no scope, as it reveals only the caller's own origin.
---@field set_progress fun(params?: SetProgressRequest) # Tells Transitus how far the calling run is and what it is doing, shown with the run. Needs no scope. Each call replaces the previous one. A caller that is not a Transitus run is accepted and nothing is shown. Text that holds a secret handle, a secret typed in this run or a script secret it read or wrote shows `<secret>` instead.
---@field set_result fun(params?: SetResultRequest) # Tells Transitus what the calling run found, shown with the run. Needs no scope. Each call replaces the previous one. A caller that is not a Transitus run is accepted and nothing is shown. Text that holds a secret handle, a secret typed in this run or a script secret it read or wrote shows `<secret>` instead.

---@class TransitusSessions
---@field list fun(params?: ListSessionsRequest): Session[] # Saved sessions, optionally only those directly in one folder.
---@field get fun(params: SessionRequest): Session # One saved session, as stored: a setting the session leaves out inherits from its protocol profile and is absent here, and an explicit `"direct"`, `"none"` or `[]` is overridden to nothing.
---@field get_effective fun(params: SessionRequest): EffectiveSession # A saved session's settings as a connect resolves them: every unit taken from the session itself, its protocol profile or the default profile of its protocol, or the built-in baseline, with the layer each value came from. Credentials are vault ids, never secrets.
---@field create fun(params: CreateSessionRequest): Session # Saves a new session in an existing folder or at the top level; a setting left out inherits from the session's protocol profile, and a setting an admin policy locks cannot be turned on, directly or through the profile.
---@field update fun(params: UpdateSessionRequest): Session # Replaces a saved session; fields an admin policy locks must stay unchanged, directly or through the protocol profile, and `allow_cleartext_credential` cannot be turned on from a script.
---@field move fun(params: MoveSessionRequest): Session # Moves a session to another folder or to the top level.
---@field delete fun(params: SessionRequest) # Deletes a saved session; its file keeps the usual backups.
---@field connect fun(params: SessionRequest): TabInfo # Opens a tab for a saved session and starts connecting, as a double click in the tree does.

---@class TransitusFolders
---@field list fun(): Folder[] # Every folder.
---@field create fun(params: CreateFolderRequest): Folder # Creates a folder.
---@field rename fun(params: RenameFolderRequest): Folder # Renames a folder.
---@field move fun(params: MoveFolderRequest): Folder # Moves a folder under another folder or to the top level; never into itself.
---@field delete fun(params: FolderRequest) # Deletes an empty folder.

---@class TransitusProfiles
---@field list fun(params: ListProfilesRequest): ProfileSummary[] # Profiles of one kind by id and name; the built-in profile of a protocol kind is listed too.
---@field get_default fun(params: GetDefaultProfileRequest): ProfileSummary|nil # The default profile of a kind by id and name, or null while the kind has none. Only the button bar and the `protocol_*` kinds keep a default of their own; for a `protocol_*` kind it is the profile that sessions of that protocol inherit from when they name none. Color, highlight, keepalive and ssh_config profiles have no default of their own: it is a unit of the protocol default profiles, and asking for it fails with an error saying so.
---@field get fun(params: ProfileRequest): Profile # One saved profile in full; the built-in profile of a protocol kind is readable.
---@field create fun(params: CreateProfileRequest): Profile # Saves a new profile; its name must be unused among the kind and its settings valid, as in the profile editor. A `protocol_*` profile may not turn on what an admin policy locks, make a session connect through itself or turn `allow_cleartext_credential` on.
---@field update fun(params: UpdateProfileRequest): Profile # Replaces a saved profile under the same checks as creating one; a built-in profile is refused.
---@field delete fun(params: DeleteProfileRequest): ProfileDeleted # Deletes a profile; while sessions use it a replacement or the default must be named, and they are pointed there first (to the default profile of the protocol for a `protocol_*` kind). A built-in profile is refused.
---@field set_default fun(params: SetDefaultProfileRequest) # Makes a profile the default of its kind, or leaves the kind without a default. Only the button bar and the `protocol_*` kinds have one; color, highlight, keepalive and ssh_config profiles fail with an error: their default is a unit of the protocol default profiles, which `profiles.update` of a `protocol_*` profile sets.

---@class TransitusTabs
---@field list fun(): TabInfo[] # Every open tab.
---@field disconnect fun(params: TabRequest) # Disconnects a tab and leaves it open.
---@field send_text fun(params: SendTextRequest): SendResult # Sends text to a terminal tab as if typed, or to a VNC tab as key presses (text that is not UTF-8 is refused). Characters with no VNC key are left out and counted in `skipped`; a terminal tab skips nothing.
---@field send_keys fun(params: SendKeysRequest): SendResult # Sends named keys to a terminal tab, or to a VNC tab as key presses; what a VNC desktop has no key for is left out and counted in `skipped`.
---@field read_screen fun(params: TabRequest): ScreenText # The visible screen of a terminal tab. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
---@field read_scrollback fun(params: ReadScrollbackRequest): string[] # The newest scrollback lines of a terminal tab, oldest first. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
---@field read_text fun(params: ReadTextRequest): TextPage # A page of a terminal tab's text (the history, and the screen when asked) from an absolute row index, so a script continues where its last read ended and learns when rows were evicted in between. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
---@field wait_for fun(params: WaitForRequest): WaitMatch # Waits until a terminal tab shows a pattern, failing after the mandatory timeout. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
---@field run_command fun(params: RunCommandRequest): CommandOutput # Runs a command on a terminal tab and returns what it printed, failing after the mandatory timeout: in exec mode on its own SSH channel, in shell mode typed into the tab. Remote display and file manager tabs are refused. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`.
---@field forwards fun(params: TabRequest): ForwardInfo[] # The port forwards running on a connected SSH tab, oldest first. Needs the `tabs:forward` scope. SSH tabs only; any other tab fails with `invalid_request`.
---@field add_forward fun(params: AddForwardRequest): ForwardInfo # Starts a port forward on a connected SSH tab and returns it with the port it got. Needs the `tabs:forward` scope. The forward lasts for the tab's current connection only: it is not saved to the session and a reconnect starts the saved forwards again. The administrator policy applies as for a saved forward (forwarding switched off, binds beyond loopback forbidden), at most 32 forwards run per session, and a SOCKS forward with a login reads it from the vault password entry its `credential` names, which must be unlocked; a script or a scoped token needs that entry in its `vault` list or the `credentials:assign` scope, and the scripts the entry allows apply. A held tab refuses it with `tab_busy`.
---@field remove_forward fun(params: RemoveForwardRequest) # Stops a port forward of a connected SSH tab by the id `tabs.forwards` or `tabs.add_forward` returned. Needs the `tabs:forward` scope. A held tab refuses it with `tab_busy`.

---@class TransitusBroadcast
---@field send fun(params: BroadcastRequest): BroadcastResult # Sends text to several tabs at once (multi-session send); a VNC tab is typed as key presses, and one that cannot take the text is left out of the result.

---@class TransitusButtonBars
---@field list fun(): ButtonBarSummary[] # Every button bar with its button labels.
---@field invoke fun(params: InvokeButtonRequest) # Runs one button of a bar against a tab, as a click does. The first chunk is written at once, also while a dialog is open; delayed sends after it wait for the dialog to close.

---@class TransitusVault
---@field list fun(): VaultRef[] # Vault entries by id; an in-app script also gets the user name of the entries its manifest `vault` list names while the vault is unlocked. No password is ever returned.
---@field find fun(params: FindVaultRequest): VaultMatches # Looks up vault entries by label without unlocking the vault: for each label (exact, case-sensitive after trimming) the id of the one entry that has it, or `id` null with a `reason` of `missing`, `ambiguous` (several entries share the label) or `unavailable` (the vault was not unlocked since the app started, or there is none). Labels are read when the vault is unlocked, so a rename made by another process shows after the next unlock. Only the labels asked for are answered; no list of labels, user name or secret is returned.
---@field set_tags fun(params: SetVaultTagsRequest): VaultTags # Replaces the tags of a vault entry, the tags that pick the credential of a session that names none. Needs the `credentials:write` scope, which no other scope includes: a tag can make such a session sign in with this entry. The tags follow the rules of the session editor; an empty list is refused, `vault.clear_tags` removes them. A script or a scoped token also needs the entry in its `vault` list or the `credentials:assign` scope to add a tag, and the same for every other entry the change makes a session sign in with; the scripts those entries allow apply too. Only the tags change: the secret, label and user name stay as they are and never come back. The vault must be unlocked: a locked vault is `unavailable` (an attended run in the app asks to unlock it first, a headless run unlocks with the unattended key), an id no entry has is `not_found`.
---@field clear_tags fun(params: VaultEntryRequest): VaultTags # Removes every tag of a vault entry, under the checks of `vault.set_tags` with the `credentials:write` scope: an entry that sessions sign in with once the tags are gone has to be allowed.
---@field resolve fun(params: ResolveParams): Secret # Reads the secret of a vault entry. The secret is opaque: it prints as `<secret>` and is accepted only as the `text` of `tabs.send_text`. Needs a matching `vault` entry in the script's manifest; fails with `permission_denied` without one.

---@class TransitusSecrets
---@field get fun(params: GetScriptSecretRequest): ScriptSecretAnswer # The value of a script secret, a value the user stored in the vault for scripts (such as an API token). Needs the `secrets:read` scope, the name listed under the `secrets` key of the script's manifest, and the script on the secret's allowed scripts (Credentials > Script secrets), checked in that order; a script without the scope learns nothing about which secrets exist. A caller that is not a script run is refused, and so is every call while an admin policy forbids script secrets. A locked vault is `unavailable` (an attended run in the app asks to unlock it first), a name no secret has is `not_found`. The run's progress and result show `<secret>` instead of the value, and so does output the app or a headless `transitus-cli` run captures; a run forwarded by `transitus-cli` to the running app cannot hide it in its own output, so never print it.
---@field set fun(params: SetScriptSecretRequest): ScriptSecretSaved # Creates or replaces the value of a script secret, under the checks of `secrets.get` with the `secrets:write` scope. A new secret allows only the writing script; an existing one is replaced only when its allowed scripts name the writing script, and its allowed scripts never change. Scripts cannot list, rename or delete script secrets.

---@class TransitusExport
---@field write fun(params: ExportWriteRequest): ExportWritten # Writes an encrypted export file of the saved configuration, the file the Export window and `transitus-cli export` write, with the passphrase given as a secret handle. Needs the `export:write` scope. Credentials are never included; `import.apply` reads the file back. The path is absolute; a Lua or JavaScript script needs it inside its `filesystem` capability, and an existing file is replaced only with `force`. Categories left out or empty mean all of them; items an exported item uses come along.

---@class TransitusImport
---@field apply fun(params: ImportApplyRequest): ImportReport # Reads an encrypted export file, with the passphrase given as a secret handle, and says what importing it would do; with `mode` `apply` it imports it. Needs the `import:write` scope, for a preview too. A preview (the default) writes nothing. An apply always asks the user to confirm in a Transitus dialog listing the counts, the conflicts and, with `apply_settings`, the settings and script settings it changes; holding the scope does not skip it, an unattended run is refused, and Cancel fails with `cancelled` and writes nothing. A headless `transitus-cli run-script` applies only when started with `--allow-import` and is refused (`permission_denied`) without it. Credentials, credential links and credential sources in the file are never imported; an item can still name a credential already saved here, which the dialog and `names_saved_credentials` count; settings an administrator manages never change and are listed in `locked`. The write is all or nothing. The path is absolute; a Lua or JavaScript script needs it inside its `filesystem` capability. Categories left out or empty mean all of them.

---@class TransitusUi
---@field confirm fun(params?: ConfirmRequest): Confirmed # Asks the user a yes/no question in a dialog; an unattended run gets `default` or fails.
---@field select fun(params: SelectRequest): Picked # Asks the user to pick one entry of a list; an unattended run gets `default` or fails.
---@field choose fun(params: ChooseRequest): Picked # Asks the user to press one of a few buttons; an unattended run gets `default` or fails.
---@field checklist fun(params: ChecklistRequest): Checked # Asks the user to check entries of a list; an unattended run gets the `checked` entries or fails when none is.
---@field input fun(params?: InputRequest): Picked # Asks the user for text; an unattended run gets `default` or fails.
---@field form fun(params: FormRequest): FormAnswer # Asks the user to fill in a form; an unattended run gets the field defaults or fails when a required field has none.
---@field secret fun(params?: SecretRequest): SecretAnswer # Asks the user for a password or other secret in a masked field and returns a handle that stands for it in this run; the script never gets the text. An unattended run fails.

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
---@field run TransitusRun
---@field sessions TransitusSessions
---@field folders TransitusFolders
---@field profiles TransitusProfiles
---@field tabs TransitusTabs
---@field broadcast TransitusBroadcast
---@field button_bars TransitusButtonBars
---@field vault TransitusVault
---@field secrets TransitusSecrets
---@field export TransitusExport
---@field import TransitusImport
---@field ui TransitusUi
---@field fs TransitusFs
---@field process TransitusProcess
---@field net TransitusNet

---@type Transitus
transitus = {}

--- Writes the values, separated by tabs, as one line of the run's log.
---@param ... any
function print(...) end
