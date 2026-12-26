# Transitus automation API 1.8 - generated from schema/api.v1.json by transitus-script; do not edit, run scripts/regenerate-api.sh.

import builtins
from typing import Any, Literal, NotRequired, TypeAlias, TypedDict

# A secret the user typed, held by Transitus for this run only: a string that prints as `<secret>`; pass it as the `secret_input` handle of `tabs.run_command` or the `passphrase` of `export.write` and `import.apply`.
from .handles import SecretHandle

class AddForwardRequest(TypedDict):
	"""Starts a port forward on a connected SSH tab."""

	forward: PortForwardSpec
	"""The forward, as a saved session stores it. A SOCKS forward that asks for a login names the vault password entry it reads it from (`credential`); a login is never typed into the call."""
	tab: TabId

AlgorithmChoice: TypeAlias = str | InlineAlgorithms

class ApiError(TypedDict):
	"""An error from one API operation, the same for every language and transport."""

	kind: ErrorKind
	message: str

class ApiVersion(TypedDict):
	"""The version of the automation API. Adding a method, an optional parameter or an event bumps `minor`, and so does a result that was empty (null) gaining fields, since no client could read anything from it; removing or changing anything else that exists bumps `major`, which also renames the checked-in schema file (`api.v<major>.json`). The number counts releases: any number of additions between two releases share one minor bump. A security fix is the exception: it may refuse a call that an earlier minor accepted, without a major bump."""

	major: int
	minor: int

# Id of a saved broadcast group.
BroadcastGroupId: TypeAlias = str

class BroadcastRequest(TypedDict):
	keys: NotRequired[bool]
	"""Reads `text` for `{key:NAME}` tokens as the Send to several sessions panel does, with `{{` and `}}` as literal braces; cannot be combined with `line_ending`. Off by default."""
	line_ending: NotRequired[LineEnding | None]
	"""Sent after `text` to complete a line; the text goes as typed when absent."""
	target: BroadcastTarget
	text: str

class BroadcastResult(TypedDict):
	"""The tabs a broadcast was written to."""

	tabs: list[TabId]

class BroadcastTargetCurrentTab(TypedDict):
	"""The active tab of the focused tile."""

	kind: Literal["current_tab"]

class BroadcastTargetAllTabsInWindow(TypedDict):
	"""Every session tab of the focused window."""

	kind: Literal["all_tabs_in_window"]

class BroadcastTargetAllTilesInView(TypedDict):
	"""The tab showing in each tile."""

	kind: Literal["all_tiles_in_view"]

class BroadcastTargetTabs(TypedDict):
	"""These tabs."""

	kind: Literal["tabs"]
	tabs: list[TabId]

class BroadcastTargetGroup(TypedDict):
	"""The tabs of a saved broadcast group's sessions."""

	group: BroadcastGroupId
	kind: Literal["group"]

# Which tabs a broadcast goes to.
BroadcastTarget: TypeAlias = BroadcastTargetCurrentTab | BroadcastTargetAllTabsInWindow | BroadcastTargetAllTilesInView | BroadcastTargetTabs | BroadcastTargetGroup

class Button(TypedDict):
	"""A single button: a label and what clicking it does. Strings are parsed when the bar is saved or loaded, see [`crate::button_bar`]."""

	action: dict[str, str]
	"""One key naming what a click does: `SendString` with the text to send (escapes, `{key:..}`, `{delay:..}` and variables as in a button bar) or `RunScriptHook` with a script hook name."""
	hook_args: NotRequired[list[str]]
	"""Fixed `name=value` arguments a `RunScriptHook` button gives its script as `args`, as `["mode=quick"]`; at most 8, names unique, no credential-like names, values literal."""
	hook_ask: NotRequired[bool]
	"""A `RunScriptHook` button shows the script's parameter form when pressed, with `hook_args` filled in, instead of running at once. Refused on a `SendString` button."""
	label: str

class ButtonBar(TypedDict):
	"""A named, ordered set of buttons."""

	buttons: list[Button]
	id: str
	name: str
	schema_version: int

# Id of a button bar.
ButtonBarId: TypeAlias = str

class ButtonBarSummary(TypedDict):
	"""A button bar and its button labels, in order; a button is invoked by its index."""

	buttons: list[str]
	id: ButtonBarId
	name: str

class CheckOption(TypedDict):
	"""One entry of a check/uncheck list."""

	checked: NotRequired[bool | None]
	"""Starts checked."""
	description: NotRequired[str | None]
	disabled: NotRequired[bool | None]
	label: NotRequired[str | None]
	"""What the dialog shows; the value when absent."""
	value: str
	"""What the script receives when this entry is checked."""

class Checked(TypedDict):
	"""The answer to `ui.checklist`; `values` (in option order) is present only when `submitted`."""

	submitted: bool
	"""False when the user dismissed the dialog."""
	values: NotRequired[list[str] | None]

class ChecklistRequest(TypedDict):
	"""Asks the user to check entries of a list; takes the common `ui.*` fields (see `ui.confirm`)."""

	max: NotRequired[int | None]
	"""The most entries to check."""
	message: NotRequired[str | None]
	min: NotRequired[int | None]
	"""The fewest entries to check."""
	options: list[CheckOption]
	"""1 to 200 entries with unique values; those `checked` start checked and are the answer of an unattended run."""
	tab: NotRequired[TabId | None]
	timeout_ms: NotRequired[int | None]
	"""Give up after this many milliseconds (at most one day)."""
	title: NotRequired[str | None]

class ChoiceOption(TypedDict):
	"""One entry of a single-selection list."""

	description: NotRequired[str | None]
	disabled: NotRequired[bool | None]
	"""Shown but not pickable."""
	label: NotRequired[str | None]
	"""What the dialog shows; the value when absent."""
	value: str
	"""What the script receives when this entry is picked."""

class ChooseButton(TypedDict):
	"""One button of a choose dialog."""

	danger: NotRequired[bool | None]
	"""Styled as a destructive action."""
	label: NotRequired[str | None]
	"""What the button shows; the value when absent."""
	value: str
	"""What the script receives when this button is pressed."""

class ChooseRequest(TypedDict):
	"""Asks the user to press one of 2 to 6 buttons; takes the common `ui.*` fields (see `ui.confirm`)."""

	buttons: list[ChooseButton]
	"""2 to 6 buttons with unique values."""
	default: NotRequired[str | None]
	"""The answer of an unattended run."""
	message: NotRequired[str | None]
	tab: NotRequired[TabId | None]
	timeout_ms: NotRequired[int | None]
	"""Give up after this many milliseconds (at most one day)."""
	title: NotRequired[str | None]

class CleartextOverrides(TypedDict):
	"""Whether a Telnet, FTP or VNC session may send a credential and user name it inherits from a profile over a connection that does not encrypt them. A credential the session sets itself is not governed by it."""

	allow_cleartext_credential: NotRequired[bool | None]

class CleartextSettings(TypedDict):
	"""The resolved values of [`CleartextOverrides`]."""

	allow_cleartext_credential: bool

class ColorProfile(TypedDict):
	"""A terminal color scheme: the 16-color ANSI palette plus the standalone background/foreground/cursor colors."""

	background: Rgb
	cursor: Rgb
	foreground: Rgb
	id: str
	name: str
	palette: list[Rgb]
	"""Exactly 16 colors: the ANSI palette, black first."""
	schema_version: int

ColorProfileChoice: TypeAlias = Literal["off"] | str

# How `tabs.run_command` ran a command.
CommandMode: TypeAlias = Literal["exec", "shell"]

class CommandOutput(TypedDict):
	"""What a command run by `tabs.run_command` printed. In shell mode `stdout` is the one terminal stream and `stderr` is empty."""

	completed_by: CompletedBy
	exit_status: NotRequired[int | None]
	"""The exit status: set in exec mode when the command exited with one, and in shell mode only when the marker ended the command."""
	mode: CommandMode
	signal: NotRequired[str | None]
	"""Exec mode: the name of the signal that ended the command, such as `TERM`."""
	stderr: str
	stdout: str
	truncated: bool
	"""Output beyond `max_output_bytes` was dropped."""

# What told `tabs.run_command` that the command had finished.
CompletedBy: TypeAlias = Literal["exit", "marker", "prompt", "idle"]

class ConfirmRequest(TypedDict):
	"""Asks a yes/no question. Every `ui.*` request takes the optional `title` (at most 120 characters), `message` (at most 4000), `tab` (opens the dialog in the window showing that tab; the most recently used window when absent) and `timeout_ms` (1 to 86 400 000; without it only the run's own limit bounds the wait). All text is shown as plain text."""

	danger: NotRequired[bool]
	"""Yes is a destructive action: it is styled as one and No has the initial focus."""
	default: NotRequired[bool | None]
	"""The answer of an unattended run."""
	message: NotRequired[str | None]
	no_label: NotRequired[str | None]
	"""The No button's text."""
	tab: NotRequired[TabId | None]
	timeout_ms: NotRequired[int | None]
	"""Give up after this many milliseconds (at most one day)."""
	title: NotRequired[str | None]
	yes_label: NotRequired[str | None]
	"""The Yes button's text."""

class Confirmed(TypedDict):
	"""The answer to `ui.confirm`; No, Escape and closing the dialog are `false`."""

	confirmed: bool

class ConnectAttemptsOverrides(TypedDict):
	"""How long one connect attempt may take and how many attempts are made (every protocol that dials out). For RDP and VNC the attempts also bound the reconnects after a lost connection."""

	attempts: NotRequired[int | None]
	"""Total attempts, the first included; used clamped to [`ConnectAttemptsSettings::ATTEMPTS`]."""
	timeout_secs: NotRequired[int | None]
	"""Seconds one attempt may take; used clamped to [`ConnectAttemptsSettings::TIMEOUT_SECS`]."""

class ConnectAttemptsSettings(TypedDict):
	"""The resolved values of [`ConnectAttemptsOverrides`]."""

	attempts: int
	"""Total attempts, the first included; used clamped to [`ConnectAttemptsSettings::ATTEMPTS`]."""
	timeout_secs: int
	"""Seconds one attempt may take; used clamped to [`ConnectAttemptsSettings::TIMEOUT_SECS`]."""

class ConnectThroughOverrides(TypedDict):
	"""The hop a network session connects through (every protocol but serial)."""

	proxy: NotRequired[ProxyChoice | None]

class ConnectThroughSettings(TypedDict):
	"""The resolved values of [`ConnectThroughOverrides`]."""

	proxy: ProxyChoice

class CreateFolderRequest(TypedDict):
	name: str
	parent: NotRequired[FolderId | None]
	"""The parent folder; top level when absent."""

class CreateProfileRequest(TypedDict):
	kind: ProfileKind
	profile: NewProfile
	"""The profile to store, of the same `kind`; it gets a new id and the current schema version, so `id` and `schema_version` may be left out and are ignored when sent."""

class CreateSessionRequest(TypedDict):
	accent: NotRequired[SessionAccent | None]
	"""The color marking the session's tabs and row in the session tree: `red`, `orange`, `yellow`, `green`, `teal`, `blue`, `purple`, `pink`, `gray` or a custom `#rrggbb` color; none when absent."""
	description: NotRequired[str]
	"""One line summarising the session; line breaks are replaced by spaces when saved."""
	folder: NotRequired[FolderId | None]
	"""The folder to save the session in; top level when absent."""
	name: str
	notes: NotRequired[str]
	"""Free-form notes; may span several lines."""
	protocol: ProtocolConfig
	protocol_profile: NotRequired[ProfileId | None]
	"""The protocol profile of the session's protocol to inherit from; the default profile of that protocol when absent."""
	scripts_read_blocked: NotRequired[bool]
	"""True to keep scripts, the command line and the API from reading the text of the session's tabs; scripts may read when absent."""
	tags: NotRequired[list[str]]

CredentialChoice: TypeAlias = Literal["none"] | VaultId

class CustomKeepalive(TypedDict):
	"""Sends `payload` on `interval` once the connection has been idle for `idle_threshold`, consumed by the transport keepalive handling."""

	idle_threshold: Duration
	interval: Duration
	payload: dict[str, str | list[str]]
	"""One key naming the kind: `Text` with the text to send, or `Keys` with a list of key names."""

DataBits: TypeAlias = Literal["Five", "Six", "Seven", "Eight"]

class DeleteProfileRequest(TypedDict):
	id: ProfileId
	kind: ProfileKind
	replacement: NotRequired[ProfileId | None]
	"""While saved sessions use the profile: the profile of the same kind they use instead."""
	use_default: NotRequired[bool]
	"""While saved sessions use the profile: have them use the default instead."""

class Duration(TypedDict):
	nanos: int
	secs: int

class EffectiveParentProfile(TypedDict):
	"""The profile the session names."""

	id: ProfileId
	kind: Literal["profile"]
	name: str

class EffectiveParentTagProfile(TypedDict):
	"""The profile of the session's protocol its tag `tag` applies, as the session names none."""

	id: ProfileId
	kind: Literal["tag_profile"]
	name: str
	tag: str

class EffectiveParentDefaultProfile(TypedDict):
	"""The default profile of the session's protocol, as the session names none."""

	id: ProfileId
	kind: Literal["default_profile"]
	name: str

class EffectiveParentNone(TypedDict):
	"""No profile: the built-in baseline only."""

	kind: Literal["none"]

# The profile a session inherits from.
EffectiveParent: TypeAlias = EffectiveParentProfile | EffectiveParentTagProfile | EffectiveParentDefaultProfile | EffectiveParentNone

class EffectiveSession(TypedDict):
	"""A saved session's settings as a connect resolves them."""

	device: NotRequired[str | None]
	"""The device of a serial session; null for the others."""
	host: NotRequired[str | None]
	"""The host of a network session; null for serial."""
	id: SessionId
	name: str
	notices: list[str]
	"""What the user should know about the resolution, such as a named profile that is gone."""
	parent: EffectiveParent
	"""The profile the values not set by the session itself come from first."""
	protocol: ProfileProtocol
	settings: EffectiveSettings
	"""Every unit resolved, by group."""
	sources: dict[str, ValueSource]
	"""The source of every unit, flat: the key is `<group>.<unit>` where the group is a key of `settings` (`endpoint.port`, `login.credential`, `terminal.cursor_blink`)."""

class EffectiveSettings(TypedDict):
	"""The resolved value of every unit of the groups the session's protocol uses; a group the protocol does not use is left out. Credentials are vault ids, never secrets."""

	cleartext: NotRequired[CleartextSettings | None]
	"""Whether an inherited credential may cross an unencrypted connection."""
	connect: NotRequired[ConnectAttemptsSettings | None]
	"""How long one connect attempt may take (`timeout_secs`) and how many attempts are made (`attempts`); left out for serial and local shell sessions, which never dial out."""
	connect_through: NotRequired[ConnectThroughSettings | None]
	"""Direct, or the jump host or proxy the session connects through."""
	endpoint: NotRequired[EndpointSettings | None]
	"""The port."""
	ftp: NotRequired[FtpSettings | None]
	keepalive: NotRequired[KeepaliveSettings | None]
	"""The keepalive profile."""
	login: LoginSettings
	"""The user name and the credential."""
	rdp: NotRequired[RdpSettings | None]
	remote_desktop: NotRequired[RemoteDesktopUiSettings | None]
	"""The remote desktop action bar."""
	serial: NotRequired[SerialLineSettings | None]
	"""The line settings of a serial session."""
	ssh: NotRequired[SshConnectionSettings | None]
	"""How an SSH, SFTP or SCP session negotiates the connection."""
	ssh_extras: NotRequired[SshExtrasSettings | None]
	"""The file transfer mode and the forwards of an SSH session."""
	tab_title: TabTitleSettings
	"""The tab title."""
	telnet: NotRequired[TelnetSettings | None]
	terminal: NotRequired[TerminalGroupSettings | None]
	"""The color and highlight profiles, logging and the terminal behaviour."""
	transfer: NotRequired[TransferSettings | None]
	"""How many file transfers run at once (`transfer_limit`: a count from 1 to 64, or `"unlimited"`) for SSH, SFTP, SCP and FTP sessions."""
	typography: NotRequired[TypographyGroupSettings | None]
	"""The terminal font, spacing and bold options."""
	vnc: NotRequired[VncSettings | None]

class EndpointOverrides(TypedDict):
	"""Where a network session connects (every protocol but serial)."""

	port: NotRequired[int | None]
	"""Resolves to nothing only for FTP, whose port follows its resolved security."""

class EndpointSettings(TypedDict):
	"""The resolved values of [`EndpointOverrides`]."""

	port: NotRequired[int | None]
	"""Resolves to nothing only for FTP, whose port follows its resolved security."""

# The language a script ran in.
EngineId: TypeAlias = Literal["lua", "javascript", "python"]

# What went wrong, shared by API errors and script errors so callers branch on one set.
ErrorKind: TypeAlias = Literal["invalid_request", "unknown_method", "not_found", "permission_denied", "timeout", "cancelled", "resource_limit", "unavailable", "storage", "script", "tab_not_bound", "tab_out_of_scope", "tab_gone", "tab_busy"]

class EventSessionCreated(TypedDict):
	event: Literal["session_created"]
	session: SessionId

class EventSessionUpdated(TypedDict):
	event: Literal["session_updated"]
	session: SessionId

class EventSessionDeleted(TypedDict):
	event: Literal["session_deleted"]
	session: SessionId

class EventFolderCreated(TypedDict):
	event: Literal["folder_created"]
	folder: FolderId

class EventFolderUpdated(TypedDict):
	event: Literal["folder_updated"]
	folder: FolderId

class EventFolderDeleted(TypedDict):
	event: Literal["folder_deleted"]
	folder: FolderId

class EventProfileChanged(TypedDict):
	"""A profile was created, changed or deleted."""

	event: Literal["profile_changed"]
	id: ProfileId
	kind: ProfileKind

class EventProfileDefaultChanged(TypedDict):
	"""The default profile of a kind was set or cleared."""

	event: Literal["profile_default_changed"]
	kind: ProfileKind

class EventTabOpened(TypedDict):
	event: Literal["tab_opened"]
	tab: TabInfo

class EventTabStateChanged(TypedDict):
	event: Literal["tab_state_changed"]
	state: TabState
	tab: TabId

class EventTabClosed(TypedDict):
	event: Literal["tab_closed"]
	tab: TabId

# A runtime change, delivered to every subscriber (scripts, RPC clients, the GUI). Events carry ids, not contents: a subscriber reads what it needs.
Event: TypeAlias = EventSessionCreated | EventSessionUpdated | EventSessionDeleted | EventFolderCreated | EventFolderUpdated | EventFolderDeleted | EventProfileChanged | EventProfileDefaultChanged | EventTabOpened | EventTabStateChanged | EventTabClosed

# A group of items an export file holds, which `export.write` and `import.apply` can be limited to. Items an exported item uses come along, so a file with only `folders_and_sessions` still holds the profiles those sessions name.
ExportCategory: TypeAlias = Literal["color_profiles", "highlight_profiles", "keepalive_profiles", "key_mapping_profiles", "ssh_config_profiles", "protocol_profiles", "button_bars", "broadcast_groups"] | Literal["folders_and_sessions"] | Literal["bar_assignments"] | Literal["settings"]

class ExportCount(TypedDict):
	"""How many items of one kind a written export holds."""

	count: int
	kind: str
	"""The kind of item, such as `session` or `button bar`."""

class ExportWriteRequest(TypedDict):
	"""Writes an encrypted export file. Credentials are never included."""

	categories: NotRequired[list[ExportCategory]]
	"""What to export; everything but credentials when empty or left out."""
	force: NotRequired[bool]
	"""Replace the file when it exists; without it an existing file is an error."""
	passphrase: SecretHandle
	"""The passphrase that encrypts the file: a handle from `ui.secret`, a `secret` form field or a secret parameter of this run, never the text. It is checked when the file is written, so a malformed, unknown or another run's handle fails the same way."""
	path: str
	"""The file to write: an absolute path to a file in an existing folder (conventionally ending in `.txexport`). A Lua or JavaScript script needs it inside its `filesystem` capability."""

class ExportWritten(TypedDict):
	"""The answer to `export.write`."""

	counts: list[ExportCount]
	"""The items in it, a line per kind that has any."""
	path: str
	"""The file written."""

class FindVaultRequest(TypedDict):
	"""The vault entry labels to look up with `vault.find`."""

	labels: list[str]
	"""Labels to look up, each 1 to 128 characters without control characters; matched exactly and case-sensitively after trimming."""

FlowControl: TypeAlias = Literal["None", "Software", "Hardware"]

class Folder(TypedDict):
	"""A folder of the session tree; `parent` is null at the top level."""

	id: FolderId
	name: str
	parent: NotRequired[FolderId | None]

# Id of a session folder.
FolderId: TypeAlias = str

class FolderRequest(TypedDict):
	id: FolderId

# A font family name. Empty means "not set here": a blank value read from a file or typed in an editor becomes empty, so it inherits and is never written.
FontFamily: TypeAlias = str

class FormAnswer(TypedDict):
	"""The answer to `ui.form`; `values` is present only when `submitted` and holds one entry per field that has a value, in the field's type. A `secret` field's value is a secret handle."""

	submitted: bool
	"""False when the user dismissed the dialog."""
	values: NotRequired[dict[str, FormValue | SecretHandle] | None]

class FormChoice(TypedDict):
	"""One entry of a `choice` or `multichoice` form field."""

	label: NotRequired[str | None]
	"""What the form shows; the value when absent."""
	value: str

class FormField(TypedDict):
	"""One field of a form or one declared script parameter."""

	choices: NotRequired[list[FormChoice] | None]
	"""The entries of a `choice` or `multichoice` field; refused on other types."""
	default: NotRequired[FormValue | None]
	"""Must have the field's type and satisfy its other rules; not allowed on `secret`."""
	description: NotRequired[str | None]
	label: NotRequired[str | None]
	"""What the form shows; the name when absent."""
	max: NotRequired[float | None]
	"""Upper bound of an `integer` or `number` field."""
	max_length: NotRequired[int | None]
	"""Longest `string` answer (1 to 4096) or `secret` answer (1 to 1024, default 256), in characters."""
	min: NotRequired[float | None]
	"""Lower bound of an `integer` or `number` field."""
	multiline: NotRequired[bool | None]
	"""A `string` field takes several lines."""
	name: str
	"""`[A-Za-z_][A-Za-z0-9_-]{0,63}`; the key of the answer."""
	pattern: NotRequired[str | None]
	"""A regex a non-empty `string` answer must match somewhere (anchor it with `^` and `$`)."""
	required: NotRequired[bool | None]
	"""An empty answer is refused; not allowed on `boolean`."""
	type: FormFieldType

FormFieldType: TypeAlias = Literal["string", "integer", "number", "boolean", "choice", "multichoice", "secret"]

class FormRequest(TypedDict):
	"""Asks for several typed values in one dialog; takes the common `ui.*` fields (see `ui.confirm`)."""

	fields: list[FormField]
	"""1 to 32 fields with unique names; their defaults are the answer of an unattended run."""
	message: NotRequired[str | None]
	submit_label: NotRequired[str | None]
	"""The submit button's text."""
	tab: NotRequired[TabId | None]
	timeout_ms: NotRequired[int | None]
	"""Give up after this many milliseconds (at most one day)."""
	title: NotRequired[str | None]

# A form value, as a default or an answer. The variant order is the order JSON is tried in, so `3` is an integer and `3.5` a number.
FormValue: TypeAlias = bool | int | float | str | list[str]

class ForwardInfo(TypedDict):
	"""A port forward running on a tab's connection."""

	destination: NotRequired[str | None]
	"""Where connections go, as `host:port`; null for a SOCKS proxy."""
	id: int
	"""Names the forward for `tabs.remove_forward` for as long as the tab lives; a reconnect starts the saved forwards under new ids."""
	kind: ForwardType
	listen: str
	"""The address the forward listens on; for a remote forward, on the server."""
	port: int
	"""The port it listens on, as chosen by the system or the server when the forward asked for port 0."""

# Which kind of forward is running.
ForwardType: TypeAlias = Literal["local", "remote", "dynamic"]

class Frame(TypedDict):
	"""One stack frame of a script error, as far as the engine reports it."""

	column: NotRequired[int | None]
	function: NotRequired[str | None]
	line: NotRequired[int | None]
	source: NotRequired[str | None]

class FtpOverrides(TypedDict):
	"""FTP and FTPS connection protection and data mode."""

	passive: NotRequired[bool | None]
	security: NotRequired[FtpSecurity | None]

class FtpProtocolProfile(TypedDict):
	"""The defaults of FTP and FTPS sessions."""

	cleartext: NotRequired[CleartextOverrides]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	ftp: NotRequired[FtpOverrides]
	id: str
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	transfer: NotRequired[TransferOverrides]

# How an FTP session protects its connections.
FtpSecurity: TypeAlias = Literal["Plain", "ExplicitTls", "ImplicitTls"]

class FtpSessionConfig(TypedDict):
	"""FTP and FTPS session settings. A port left out of a file or an API call inherits: the default port of the security (21, or 990 for implicit TLS)."""

	allow_cleartext_credential: NotRequired[bool | None]
	"""Whether a credential inherited from a profile may be sent over plain FTP, which encrypts nothing; absent inherits (off)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included; absent inherits (3)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (5)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry the session signs in with; absent inherits (none)."""
	host: str
	passive: NotRequired[bool | None]
	"""Passive mode (the client opens the data connections), which works through NAT and firewalls; absent inherits (on)."""
	port: NotRequired[int | None]
	"""The port; absent inherits (the default port of the security)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""
	security: NotRequired[FtpSecurity | None]
	"""How the connections are protected; absent inherits (explicit TLS)."""
	transfer_limit: NotRequired[TransferLimit | None]
	"""Transfers that run at once, uploads and downloads together; absent inherits (5)."""
	username: NotRequired[str | None]
	"""The sign-in name; without one the user name of the credential is used. Absent inherits (none) and an empty name is "explicitly none"."""

class FtpSettings(TypedDict):
	"""The resolved values of [`FtpOverrides`]."""

	passive: bool
	security: FtpSecurity

# Whose credential signs in to the RD Gateway: "same_as_session" (the credential the session signs in with, the default), "ask" (asked for each time) or the id of a vault entry.
GatewayCredential: TypeAlias = Literal["same_as_session"] | Literal["ask"] | VaultId

class GetDefaultProfileRequest(TypedDict):
	kind: ProfileKind

class GetScriptSecretRequest(TypedDict):
	"""The script secret `secrets.get` reads."""

	name: ScriptSecretName
	"""The script secret's name, exactly as the script's manifest lists it under `secrets`."""

# A highlight colour: a fixed RGB value, an ANSI palette colour or a theme role. Palette and role colours follow the tab's colour profile and the high-contrast themes.
HighlightColor: TypeAlias = HighlightPaletteColor | HighlightRoleColor | Rgb

class HighlightPaletteColor(TypedDict):
	"""One of the 16 ANSI palette colours."""

	palette: int

class HighlightProfile(TypedDict):
	"""A named, ordered set of highlight rules. Rules are a `Vec`, not a set: match precedence depends on order, so it must survive a round trip. `schema_version` is written as the oldest version that reads the profile: 1 unless a rule uses a palette or role colour or a capture group, so older builds keep reading the profiles they can. An older version reads as the current one (its shape is read as it is)."""

	id: str
	name: str
	rules: list[HighlightRule]
	schema_version: int

HighlightProfileChoice: TypeAlias = Literal["off"] | str

# A named terminal palette colour: an alias of one of the ANSI slots, so it follows the tab's colour profile and the high-contrast palettes like any palette colour.
HighlightRole: TypeAlias = Literal["success", "warning", "danger", "info"]

class HighlightRoleColor(TypedDict):
	"""The ANSI palette colour of a theme role."""

	role: HighlightRole

class HighlightRule(TypedDict):
	"""A single highlight match rule."""

	bg: NotRequired[HighlightColor | None]
	enabled: bool
	fg: NotRequired[HighlightColor | None]
	group: NotRequired[int | None]
	"""The capture group (1-based) of each match that gets the colours and style; none colours the whole match."""
	regex: str
	style: str
	"""Flags joined with ` | `: BOLD, UNDERLINE, ITALIC, STRIKETHROUGH, BLINK; empty for none."""

class ImportApplyRequest(TypedDict):
	"""Previews or imports an encrypted export file. Credentials are never imported."""

	apply_settings: NotRequired[bool]
	"""Also change the settings and the script settings the file holds, except the ones an administrator manages; without it they stay as they are."""
	categories: NotRequired[list[ExportCategory]]
	"""What to import; everything in the file but credentials when empty or left out."""
	conflicts: NotRequired[ImportConflicts]
	"""What to do with an item that exists here with other content."""
	mode: NotRequired[ImportMode]
	"""`preview` (the default) writes nothing; `apply` imports after the user confirms."""
	passphrase: SecretHandle
	"""The passphrase of the file: a handle from `ui.secret`, a `secret` form field or a secret parameter of this run, never the text."""
	path: str
	"""The file to read: an absolute path. A Lua or JavaScript script needs it inside its `filesystem` capability."""

# What an import does with an item that exists here with other content.
ImportConflicts: TypeAlias = Literal["skip", "overwrite"]

class ImportCount(TypedDict):
	"""What an import does, or did, with the items of one kind."""

	created: int
	"""Items that are not here yet."""
	kind: str
	"""The kind of item, such as `session` or `button bar`."""
	skipped: int
	"""Items here already, the same or kept as they are."""
	updated: int
	"""Items here that the file's items replace (`conflicts` set to `overwrite`)."""

class ImportItem(TypedDict):
	"""One item of the file."""

	kind: str
	name: str

# What `import.apply` does with the file.
ImportMode: TypeAlias = Literal["preview", "apply"]

class ImportReport(TypedDict):
	"""The answer to `import.apply`: what an import would do (`applied` false) or did."""

	applied: bool
	"""Whether anything was written; false for a preview."""
	conflicts: list[ImportItem]
	"""The items that exist here with other content, which `conflicts` settles."""
	counts: list[ImportCount]
	"""A line per kind of item the import covers."""
	credentials_not_imported: int
	"""Credentials, credential links and credential sources in the file, which a script never imports; references to them are cleared."""
	locked: list[str]
	"""Settings in the file that differ but an administrator manages, by name: never changed."""
	names_saved_credentials: int
	"""The created or replaced sessions, profiles and button bars, and the proxy setting when `apply_settings` changes it, that can use a credential already saved in the vault here: by naming it, by the tags of a session, or by a protocol profile, the default one of the protocol included. Items that make a session already here use another credential, or send it elsewhere, count too. While the vault cannot be listed, every such item that names a credential counts, and while its tags cannot be read every session they may decide."""
	script_changes: list[ImportScriptChange]
	"""The scripts the file holds settings and triggers for; `apply_settings` changes them."""
	settings_applied: bool
	"""Whether the settings and script settings of the file were applied."""
	settings_changes: list[str]
	"""The settings in the file that differ from the ones here, by name; `apply_settings` changes them."""

class ImportScriptChange(TypedDict):
	"""The settings the file holds for one script."""

	script: str
	"""The script, as its settings name it."""
	state: ImportScriptState

# What an import does with the settings of one script.
ImportScriptState: TypeAlias = Literal["changed", "same", "missing"]

class InlineAlgorithms(TypedDict):
	"""Algorithm preferences stored on a session, shaped like [`SshConfigProfile`](crate::model::SshConfigProfile) without the identity. Order is the negotiation preference."""

	allow_legacy: NotRequired[bool]
	"""Explicit opt-in for legacy algorithms, as on a profile."""
	ciphers: NotRequired[list[str]]
	compression: NotRequired[InlineCompression]
	host_key_algorithms: NotRequired[list[str]]
	kex: NotRequired[list[str]]
	macs: NotRequired[list[str]]

# `false` offers none, `true` offers `zlib@openssh.com` and `zlib`, `"zlib"` offers `zlib` only.
InlineCompression: TypeAlias = bool | Literal["zlib"]

class InputRequest(TypedDict):
	"""Asks for a line or more of text; takes the common `ui.*` fields (see `ui.confirm`). For a password use `ui.secret` or a `secret` form field, never this."""

	default: NotRequired[str | None]
	"""The text the field starts with and the answer of an unattended run."""
	label: NotRequired[str | None]
	"""The text field's label."""
	max_length: NotRequired[int | None]
	"""Longest answer, in characters (1 to 4096)."""
	message: NotRequired[str | None]
	multiline: NotRequired[bool]
	"""The field takes several lines."""
	pattern: NotRequired[str | None]
	"""A regex a non-empty answer must match somewhere (anchor it with `^` and `$`)."""
	placeholder: NotRequired[str | None]
	"""Shown in the empty field."""
	tab: NotRequired[TabId | None]
	timeout_ms: NotRequired[int | None]
	"""Give up after this many milliseconds (at most one day)."""
	title: NotRequired[str | None]

class InvokeButtonRequest(TypedDict):
	answers: NotRequired[dict[str, str] | None]
	"""Answers to the `{prompt:Label|default}` questions of the button's string, by label: at most 16, each label and value at most 256 bytes with no control characters. A label the button does not ask is refused, and so is any answer for a button without prompts."""
	bar: ButtonBarId
	button: int
	"""Index of the button within the bar, from 0."""
	tab: TabId
	"""The tab the button acts on."""
	use_defaults: NotRequired[bool]
	"""Answers every prompt that `answers` leaves out with its default; without it such a prompt fails the call, naming the labels. Off by default."""

class KeepaliveOverrides(TypedDict):
	"""The keepalive of an SSH, SFTP, SCP or Telnet session."""

	keepalive_profile: NotRequired[KeepaliveProfileChoice | None]

class KeepaliveProfile(TypedDict):
	"""Keepalive behavior for a session's transport: protocol-level keepalive (for example SSH `SSH_MSG_IGNORE`), TCP-level keepalive, and/or a custom key/command sent on an idle interval."""

	custom: NotRequired[CustomKeepalive | None]
	id: str
	name: str
	protocol_keepalive: NotRequired[Duration | None]
	protocol_keepalive_count_max: NotRequired[int | None]
	"""Unanswered protocol probes in a row after which the session ends; `0` never ends it and none follows the Settings value."""
	schema_version: int
	tcp_keepalive: NotRequired[Duration | None]

KeepaliveProfileChoice: TypeAlias = Literal["off"] | str

class KeepaliveSettings(TypedDict):
	"""The resolved values of [`KeepaliveOverrides`]."""

	keepalive_profile: KeepaliveProfileChoice

# What a bound key does instead of its usual encoding.
KeyAction: TypeAlias = dict[str, str] | Literal["ignore"]

class KeyBinding(TypedDict):
	"""One entry of a [`KeyMappingProfile`]."""

	action: KeyAction
	chord: KeyChord

# A key plus modifiers, written `Ctrl+Alt+Shift+Key` (modifiers in that order, each at most once). Stored as that text.
KeyChord: TypeAlias = str

class KeyMappingProfile(TypedDict):
	"""Replaces what some keys send to the terminal: a chord with no binding keeps its usual encoding, so an empty profile changes nothing."""

	bindings: list[KeyBinding]
	id: str
	name: str
	schema_version: int

KeyMappingProfileChoice: TypeAlias = Literal["off"] | str

# How one knock reaches the server.
KnockProtocol: TypeAlias = Literal["tcp", "udp"]

# The ordered knocks of one connection; empty sends none.
KnockSequence: TypeAlias = list[KnockStep]

class KnockStep(TypedDict):
	"""One knock: a port, how to reach it and the pause before the next step."""

	delay_ms: NotRequired[int]
	"""The pause after this step, in milliseconds."""
	port: int
	protocol: NotRequired[KnockProtocol]

# The line terminator a broadcast line ends with.
LineEnding: TypeAlias = Literal["cr", "lf", "crlf"]

class ListProfilesRequest(TypedDict):
	kind: ProfileKind

class ListSessionsRequest(TypedDict):
	folder: NotRequired[FolderId | None]
	"""Only the sessions directly in this folder; all sessions when absent."""

class LocalShellProtocolProfile(TypedDict):
	"""The defaults of local shell sessions: no endpoint, login or connect-through, since a local shell runs on this computer as the signed-in user."""

	id: str
	name: str
	schema_version: int
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	terminal: NotRequired[TerminalOverrides]
	typography: NotRequired[TypographyOverrides]

class LoginOverrides(TypedDict):
	"""Who a session signs in as."""

	credential: NotRequired[CredentialChoice | None]
	username: NotRequired[str | None]
	"""Empty is "explicitly no user name" (asked for at connect, or the credential's name); every user name check accepts it."""

class LoginSettings(TypedDict):
	"""The resolved values of [`LoginOverrides`]."""

	credential: CredentialChoice
	username: str
	"""Empty is "explicitly no user name" (asked for at connect, or the credential's name); every user name check accepts it."""

class MoveFolderRequest(TypedDict):
	id: FolderId
	parent: NotRequired[FolderId | None]
	"""The new parent folder; top level when absent."""

class MoveSessionRequest(TypedDict):
	folder: NotRequired[FolderId | None]
	"""The folder to move the session to; top level when absent."""
	id: SessionId

class NewProfileColor(TypedDict):
	background: Rgb
	cursor: Rgb
	foreground: Rgb
	id: NotRequired[str]
	kind: Literal["color"]
	name: str
	palette: list[Rgb]
	"""Exactly 16 colors: the ANSI palette, black first."""
	schema_version: NotRequired[int]

class NewProfileHighlight(TypedDict):
	id: NotRequired[str]
	kind: Literal["highlight"]
	name: str
	rules: list[HighlightRule]
	schema_version: NotRequired[int]

class NewProfileKeepalive(TypedDict):
	custom: NotRequired[CustomKeepalive | None]
	id: NotRequired[str]
	kind: Literal["keepalive"]
	name: str
	protocol_keepalive: NotRequired[Duration | None]
	protocol_keepalive_count_max: NotRequired[int | None]
	"""Unanswered protocol probes in a row after which the session ends; `0` never ends it and none follows the Settings value."""
	schema_version: NotRequired[int]
	tcp_keepalive: NotRequired[Duration | None]

class NewProfileKeyMapping(TypedDict):
	bindings: list[KeyBinding]
	id: NotRequired[str]
	kind: Literal["key_mapping"]
	name: str
	schema_version: NotRequired[int]

class NewProfileSshConfig(TypedDict):
	allow_legacy: bool
	ciphers: list[str]
	compression: list[str]
	"""Compression algorithm names in preference order; `none` is a valid entry. Profiles saved when this was an on/off flag load as the matching canonical list."""
	host_key_algorithms: list[str]
	id: NotRequired[str]
	kex: list[str]
	kind: Literal["ssh_config"]
	macs: list[str]
	name: str
	schema_version: NotRequired[int]

class NewProfileButtonBar(TypedDict):
	buttons: list[Button]
	id: NotRequired[str]
	kind: Literal["button_bar"]
	name: str
	schema_version: NotRequired[int]

class NewProfileProtocolSsh(TypedDict):
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: NotRequired[str]
	keepalive: NotRequired[KeepaliveOverrides]
	kind: Literal["protocol_ssh"]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: NotRequired[int]
	ssh: NotRequired[SshConnectionOverrides]
	ssh_extras: NotRequired[SshExtrasOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	terminal: NotRequired[TerminalOverrides]
	transfer: NotRequired[TransferOverrides]
	typography: NotRequired[TypographyOverrides]

class NewProfileProtocolSftp(TypedDict):
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: NotRequired[str]
	keepalive: NotRequired[KeepaliveOverrides]
	kind: Literal["protocol_sftp"]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: NotRequired[int]
	ssh: NotRequired[SshConnectionOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	transfer: NotRequired[TransferOverrides]

class NewProfileProtocolScp(TypedDict):
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: NotRequired[str]
	keepalive: NotRequired[KeepaliveOverrides]
	kind: Literal["protocol_scp"]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: NotRequired[int]
	ssh: NotRequired[SshConnectionOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	transfer: NotRequired[TransferOverrides]

class NewProfileProtocolTelnet(TypedDict):
	cleartext: NotRequired[CleartextOverrides]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: NotRequired[str]
	keepalive: NotRequired[KeepaliveOverrides]
	kind: Literal["protocol_telnet"]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: NotRequired[int]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	telnet: NotRequired[TelnetOverrides]
	terminal: NotRequired[TerminalOverrides]
	typography: NotRequired[TypographyOverrides]

class NewProfileProtocolSerial(TypedDict):
	id: NotRequired[str]
	kind: Literal["protocol_serial"]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: NotRequired[int]
	serial: NotRequired[SerialLineOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	terminal: NotRequired[TerminalOverrides]
	typography: NotRequired[TypographyOverrides]

class NewProfileProtocolRdp(TypedDict):
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: NotRequired[str]
	kind: Literal["protocol_rdp"]
	login: NotRequired[LoginOverrides]
	name: str
	rdp: NotRequired[RdpOverrides]
	remote_desktop: NotRequired[RemoteDesktopUiOverrides]
	schema_version: NotRequired[int]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""

class NewProfileProtocolVnc(TypedDict):
	cleartext: NotRequired[CleartextOverrides]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: NotRequired[str]
	kind: Literal["protocol_vnc"]
	login: NotRequired[LoginOverrides]
	name: str
	remote_desktop: NotRequired[RemoteDesktopUiOverrides]
	schema_version: NotRequired[int]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	vnc: NotRequired[VncOverrides]

class NewProfileProtocolFtp(TypedDict):
	cleartext: NotRequired[CleartextOverrides]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	ftp: NotRequired[FtpOverrides]
	id: NotRequired[str]
	kind: Literal["protocol_ftp"]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: NotRequired[int]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	transfer: NotRequired[TransferOverrides]

class NewProfileProtocolLocalShell(TypedDict):
	id: NotRequired[str]
	kind: Literal["protocol_local_shell"]
	name: str
	schema_version: NotRequired[int]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	terminal: NotRequired[TerminalOverrides]
	typography: NotRequired[TypographyOverrides]

# A profile to create, tagged by `kind`. `id` and `schema_version` may be left out; the API sets both, and whatever a caller sends for them is ignored.
NewProfile: TypeAlias = NewProfileColor | NewProfileHighlight | NewProfileKeepalive | NewProfileKeyMapping | NewProfileSshConfig | NewProfileButtonBar | NewProfileProtocolSsh | NewProfileProtocolSftp | NewProfileProtocolScp | NewProfileProtocolTelnet | NewProfileProtocolSerial | NewProfileProtocolRdp | NewProfileProtocolVnc | NewProfileProtocolFtp | NewProfileProtocolLocalShell

class NoParams(TypedDict):
	"""Parameters of a method that takes none."""

Parity: TypeAlias = Literal["None", "Odd", "Even"]

class Picked(TypedDict):
	"""The answer to `ui.select`, `ui.choose` and `ui.input`; `value` is present only when `submitted`."""

	submitted: bool
	"""False when the user dismissed the dialog."""
	value: NotRequired[str | None]

class PortForwardSpecLocal(TypedDict):
	"""`-L`: listen locally on `bind_addr:bind_port` (port 0 picks a free one) and tunnel each connection to `remote_host:remote_port` as seen from the server."""

	allow_non_loopback_bind: NotRequired[bool]
	bind_addr: NotRequired[str]
	bind_port: NotRequired[int]
	kind: Literal["local"]
	remote_host: str
	remote_port: int

class PortForwardSpecRemote(TypedDict):
	"""`-R`: ask the server to listen on `remote_bind_addr:remote_bind_port` (port 0 lets the server choose) and connect each incoming connection to `local_host:local_port`. An empty address means all interfaces, `localhost` loopback only."""

	allow_non_loopback_bind: NotRequired[bool]
	kind: Literal["remote"]
	local_host: str
	local_port: int
	remote_bind_addr: NotRequired[str]
	remote_bind_port: NotRequired[int]

class PortForwardSpecDynamic(TypedDict):
	"""`-D`: a local SOCKS5 proxy on `bind_addr:bind_port` (port 0 picks a free one)."""

	allow_non_loopback_bind: NotRequired[bool]
	bind_addr: NotRequired[str]
	bind_port: NotRequired[int]
	credential: NotRequired[VaultId | None]
	"""The vault password entry holding the login clients must present; only used while `socks_auth_required` is set, and without one the forward cannot start."""
	kind: Literal["dynamic"]
	socks_auth_required: NotRequired[bool]
	"""Clients must present a SOCKS user name and password. They are never stored on the session: `credential` names the vault password entry they are read from when the forward starts."""

# A stored port forward, mirroring the engine's forward kinds with string addresses. A bind beyond loopback needs `allow_non_loopback_bind`; the engine still checks the admin policy before anything is bound.
PortForwardSpec: TypeAlias = PortForwardSpecLocal | PortForwardSpecRemote | PortForwardSpecDynamic

class ProfileColor(TypedDict):
	kind: Literal["color"]
	background: Rgb
	cursor: Rgb
	foreground: Rgb
	id: str
	name: str
	palette: list[Rgb]
	"""Exactly 16 colors: the ANSI palette, black first."""
	schema_version: int

class ProfileHighlight(TypedDict):
	kind: Literal["highlight"]
	id: str
	name: str
	rules: list[HighlightRule]
	schema_version: int

class ProfileKeepalive(TypedDict):
	kind: Literal["keepalive"]
	custom: NotRequired[CustomKeepalive | None]
	id: str
	name: str
	protocol_keepalive: NotRequired[Duration | None]
	protocol_keepalive_count_max: NotRequired[int | None]
	"""Unanswered protocol probes in a row after which the session ends; `0` never ends it and none follows the Settings value."""
	schema_version: int
	tcp_keepalive: NotRequired[Duration | None]

class ProfileKeyMapping(TypedDict):
	kind: Literal["key_mapping"]
	bindings: list[KeyBinding]
	id: str
	name: str
	schema_version: int

class ProfileSshConfig(TypedDict):
	kind: Literal["ssh_config"]
	allow_legacy: bool
	ciphers: list[str]
	compression: list[str]
	"""Compression algorithm names in preference order; `none` is a valid entry. Profiles saved when this was an on/off flag load as the matching canonical list."""
	host_key_algorithms: list[str]
	id: str
	kex: list[str]
	macs: list[str]
	name: str
	schema_version: int

class ProfileButtonBar(TypedDict):
	kind: Literal["button_bar"]
	buttons: list[Button]
	id: str
	name: str
	schema_version: int

class ProfileProtocolSsh(TypedDict):
	kind: Literal["protocol_ssh"]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	keepalive: NotRequired[KeepaliveOverrides]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	ssh: NotRequired[SshConnectionOverrides]
	ssh_extras: NotRequired[SshExtrasOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	terminal: NotRequired[TerminalOverrides]
	transfer: NotRequired[TransferOverrides]
	typography: NotRequired[TypographyOverrides]

class ProfileProtocolSftp(TypedDict):
	kind: Literal["protocol_sftp"]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	keepalive: NotRequired[KeepaliveOverrides]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	ssh: NotRequired[SshConnectionOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	transfer: NotRequired[TransferOverrides]

class ProfileProtocolScp(TypedDict):
	kind: Literal["protocol_scp"]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	keepalive: NotRequired[KeepaliveOverrides]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	ssh: NotRequired[SshConnectionOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	transfer: NotRequired[TransferOverrides]

class ProfileProtocolTelnet(TypedDict):
	kind: Literal["protocol_telnet"]
	cleartext: NotRequired[CleartextOverrides]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	keepalive: NotRequired[KeepaliveOverrides]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	telnet: NotRequired[TelnetOverrides]
	terminal: NotRequired[TerminalOverrides]
	typography: NotRequired[TypographyOverrides]

class ProfileProtocolSerial(TypedDict):
	kind: Literal["protocol_serial"]
	id: str
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	serial: NotRequired[SerialLineOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	terminal: NotRequired[TerminalOverrides]
	typography: NotRequired[TypographyOverrides]

class ProfileProtocolRdp(TypedDict):
	kind: Literal["protocol_rdp"]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	login: NotRequired[LoginOverrides]
	name: str
	rdp: NotRequired[RdpOverrides]
	remote_desktop: NotRequired[RemoteDesktopUiOverrides]
	schema_version: int
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""

class ProfileProtocolVnc(TypedDict):
	kind: Literal["protocol_vnc"]
	cleartext: NotRequired[CleartextOverrides]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	login: NotRequired[LoginOverrides]
	name: str
	remote_desktop: NotRequired[RemoteDesktopUiOverrides]
	schema_version: int
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	vnc: NotRequired[VncOverrides]

class ProfileProtocolFtp(TypedDict):
	kind: Literal["protocol_ftp"]
	cleartext: NotRequired[CleartextOverrides]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	ftp: NotRequired[FtpOverrides]
	id: str
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	transfer: NotRequired[TransferOverrides]

class ProfileProtocolLocalShell(TypedDict):
	kind: Literal["protocol_local_shell"]
	id: str
	name: str
	schema_version: int
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	terminal: NotRequired[TerminalOverrides]
	typography: NotRequired[TypographyOverrides]

# A whole profile exactly as it is stored, tagged by `kind`. `id` and `schema_version` are set by the API when a profile is written: whatever a caller sends for them is ignored.
Profile: TypeAlias = ProfileColor | ProfileHighlight | ProfileKeepalive | ProfileKeyMapping | ProfileSshConfig | ProfileButtonBar | ProfileProtocolSsh | ProfileProtocolSftp | ProfileProtocolScp | ProfileProtocolTelnet | ProfileProtocolSerial | ProfileProtocolRdp | ProfileProtocolVnc | ProfileProtocolFtp | ProfileProtocolLocalShell

class ProfileDeleted(TypedDict):
	"""What deleting a profile did to the sessions that used it."""

	reassigned: int
	"""How many sessions were pointed at the replacement (or at the default) first."""

# Id of a profile of any kind.
ProfileId: TypeAlias = str

# The profile types: the ones a session can refer to, button bars and the protocol profiles.
ProfileKind: TypeAlias = Literal["color", "highlight", "keepalive", "key_mapping", "ssh_config", "button_bar"] | Literal["protocol_ssh"] | Literal["protocol_sftp"] | Literal["protocol_scp"] | Literal["protocol_telnet"] | Literal["protocol_serial"] | Literal["protocol_rdp"] | Literal["protocol_vnc"] | Literal["protocol_ftp"] | Literal["protocol_local_shell"]

# The protocol a profile kind serves.
ProfileProtocol: TypeAlias = Literal["ssh", "sftp", "scp", "telnet", "serial", "rdp", "vnc"] | Literal["ftp"] | Literal["local-shell"]

class ProfileRequest(TypedDict):
	id: ProfileId
	kind: ProfileKind

class ProfileSummary(TypedDict):
	"""A profile by id and name, enough to point a session at it."""

	builtin: NotRequired[bool]
	"""Ships with the app and is read-only; left out when false."""
	id: ProfileId
	managed: NotRequired[bool]
	"""Provided by the administrator's policy and read-only; left out when false."""
	name: str

class ProtocolConfigSsh(TypedDict):
	protocol: Literal["Ssh"]
	algorithm_profile: NotRequired[str | None]
	"""Reference to the [`crate::model::SshConfigProfile`] governing KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out, resolved via [`crate::model::resolve`]). With `options.algorithm_override` one algorithms unit ([`Self::algorithms`])."""
	auth_method: NotRequired[SshAuthMethod | None]
	"""How the session signs in; absent inherits (public key)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included; absent inherits (3)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (5)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry the session signs in with; absent inherits (none)."""
	host: str
	options: NotRequired[SshSessionOptions]
	"""Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card key; absent in sessions saved before they existed."""
	port: NotRequired[int | None]
	"""The port; absent inherits (22)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""
	transfer_limit: NotRequired[TransferLimit | None]
	"""Transfers that run at once, uploads and downloads together; absent inherits (5)."""
	transfer_mode: NotRequired[TransferMode | None]
	"""File transfer protocol; absent inherits (SFTP), as in sessions saved before it existed."""
	username: NotRequired[str | None]
	"""The login name; used before the credential's name and the prompt, also when this session is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at connect) and an empty name is "explicitly none"."""

class ProtocolConfigTelnet(TypedDict):
	protocol: Literal["Telnet"]
	allow_cleartext_credential: NotRequired[bool | None]
	"""Whether a credential inherited from a profile may be sent over Telnet, which encrypts nothing; absent inherits (off)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included; absent inherits (3)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (5)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry of the device login; absent inherits (none)."""
	host: str
	port: NotRequired[int | None]
	"""The port; absent inherits (23)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""
	terminal_type: NotRequired[str | None]
	"""The terminal type sent to the server; absent inherits (`xterm-256color`)."""

class ProtocolConfigSerial(TypedDict):
	protocol: Literal["Serial"]
	baud_rate: NotRequired[int | None]
	"""The line settings; absent ones inherit (115200 baud, 8 data bits, no parity, 1 stop bit, no flow control)."""
	credential: NotRequired[CredentialChoice | None]
	"""No proxy field: a serial port is a local device, not reachable via an HTTP/SOCKS/session proxy. Absent inherits (none)."""
	data_bits: NotRequired[DataBits | None]
	flow_control: NotRequired[FlowControl | None]
	parity: NotRequired[Parity | None]
	port: str
	stop_bits: NotRequired[StopBits | None]

class ProtocolConfigRdp(TypedDict):
	protocol: Literal["Rdp"]
	action_bar: NotRequired[bool | None]
	"""Show the action bar over the remote desktop; absent inherits (shown)."""
	action_bar_position: NotRequired[RdpBarPosition | None]
	"""The edge the action bar sits on; absent inherits (left)."""
	channels: NotRequired[RdpChannelOverrides]
	"""Virtual channels; units left out inherit (the clipboard both ways, nothing else)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included, which also bound the reconnects of a lost connection; absent inherits (5). Sessions saved before this read the `reconnect_attempts` they stored (0, which turned reconnecting off, reads as one attempt)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (30)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry the session signs in with; absent inherits (none)."""
	display: NotRequired[RdpDisplayOverrides]
	"""Scale and monitors; a unit left out, or the whole table, inherits."""
	gateway: NotRequired[RdpGatewayChoice | None]
	"""The RD Gateway the session reaches the server through; absent inherits (none)."""
	host: str
	port: NotRequired[int | None]
	"""The port; absent inherits (3389)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""
	security: NotRequired[RdpSecurity | None]
	"""How the session authenticates; absent inherits (NLA), as in sessions saved before RDP support."""

class ProtocolConfigVnc(TypedDict):
	protocol: Literal["Vnc"]
	action_bar: NotRequired[bool | None]
	"""Show the action bar over the remote desktop; absent inherits (shown)."""
	allow_cleartext_credential: NotRequired[bool | None]
	"""Whether a credential inherited from a profile may be sent over a connection that does not authenticate and encrypt it; absent inherits (off)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included, which also bound the reconnects of a lost connection; absent inherits (5)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (30)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry holding the password; absent inherits (none)."""
	display: NotRequired[VncDisplayOverrides]
	"""Security and display; a unit left out, or the whole table, inherits."""
	host: str
	port: NotRequired[int | None]
	"""The port; absent inherits (5900)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""

class ProtocolConfigSftp(TypedDict):
	"""A file session over SFTP. It connects like [`Self::Ssh`] (same settings, jump hosts and admin locks); the terminal-only settings and `transfer_mode` are not used."""

	protocol: Literal["Sftp"]
	algorithm_profile: NotRequired[str | None]
	"""Reference to the [`crate::model::SshConfigProfile`] governing KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out, resolved via [`crate::model::resolve`]). With `options.algorithm_override` one algorithms unit ([`Self::algorithms`])."""
	auth_method: NotRequired[SshAuthMethod | None]
	"""How the session signs in; absent inherits (public key)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included; absent inherits (3)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (5)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry the session signs in with; absent inherits (none)."""
	host: str
	options: NotRequired[SshSessionOptions]
	"""Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card key; absent in sessions saved before they existed."""
	port: NotRequired[int | None]
	"""The port; absent inherits (22)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""
	transfer_limit: NotRequired[TransferLimit | None]
	"""Transfers that run at once, uploads and downloads together; absent inherits (5)."""
	transfer_mode: NotRequired[TransferMode | None]
	"""File transfer protocol; absent inherits (SFTP), as in sessions saved before it existed."""
	username: NotRequired[str | None]
	"""The login name; used before the credential's name and the prompt, also when this session is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at connect) and an empty name is "explicitly none"."""

class ProtocolConfigScp(TypedDict):
	"""A file session over legacy SCP, otherwise like [`Self::Sftp`]."""

	protocol: Literal["Scp"]
	algorithm_profile: NotRequired[str | None]
	"""Reference to the [`crate::model::SshConfigProfile`] governing KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out, resolved via [`crate::model::resolve`]). With `options.algorithm_override` one algorithms unit ([`Self::algorithms`])."""
	auth_method: NotRequired[SshAuthMethod | None]
	"""How the session signs in; absent inherits (public key)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included; absent inherits (3)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (5)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry the session signs in with; absent inherits (none)."""
	host: str
	options: NotRequired[SshSessionOptions]
	"""Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card key; absent in sessions saved before they existed."""
	port: NotRequired[int | None]
	"""The port; absent inherits (22)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""
	transfer_limit: NotRequired[TransferLimit | None]
	"""Transfers that run at once, uploads and downloads together; absent inherits (5)."""
	transfer_mode: NotRequired[TransferMode | None]
	"""File transfer protocol; absent inherits (SFTP), as in sessions saved before it existed."""
	username: NotRequired[str | None]
	"""The login name; used before the credential's name and the prompt, also when this session is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at connect) and an empty name is "explicitly none"."""

class ProtocolConfigFtp(TypedDict):
	"""A file session over FTP or FTPS."""

	protocol: Literal["Ftp"]
	allow_cleartext_credential: NotRequired[bool | None]
	"""Whether a credential inherited from a profile may be sent over plain FTP, which encrypts nothing; absent inherits (off)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included; absent inherits (3)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (5)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry the session signs in with; absent inherits (none)."""
	host: str
	passive: NotRequired[bool | None]
	"""Passive mode (the client opens the data connections), which works through NAT and firewalls; absent inherits (on)."""
	port: NotRequired[int | None]
	"""The port; absent inherits (the default port of the security)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""
	security: NotRequired[FtpSecurity | None]
	"""How the connections are protected; absent inherits (explicit TLS)."""
	transfer_limit: NotRequired[TransferLimit | None]
	"""Transfers that run at once, uploads and downloads together; absent inherits (5)."""
	username: NotRequired[str | None]
	"""The sign-in name; without one the user name of the credential is used. Absent inherits (none) and an empty name is "explicitly none"."""

class ProtocolConfigLocalShell(TypedDict):
	"""A shell on this computer."""

	protocol: Literal["LocalShell"]

# Per-protocol session configuration. Every variant but [`Self::LocalShell`] carries a [`CredentialChoice`] unit; network protocols also carry a port and a [`ProxyChoice`] unit (not applicable to [`SerialSessionConfig`], a local port). Only the host and the serial device are per session; an absent unit inherits. [`Self::LocalShell`] has no port, proxy or credential, and its target is always [`Self::LOCAL_SHELL_TARGET`]. Nothing converts a session by its host: a network session to `localhost` stays the protocol it was saved, loaded or imported as.
ProtocolConfig: TypeAlias = ProtocolConfigSsh | ProtocolConfigTelnet | ProtocolConfigSerial | ProtocolConfigRdp | ProtocolConfigVnc | ProtocolConfigSftp | ProtocolConfigScp | ProtocolConfigFtp | ProtocolConfigLocalShell

ProxyChoice: TypeAlias = Literal["direct"] | ProxyRef

class ProxyRefSession(TypedDict):
	"""Chain through another session's connection (SSH ProxyJump-style)."""

	kind: Literal["Session"]
	value: str

class ProxyRefHttp(TypedDict):
	kind: Literal["Http"]
	value: ProxyRefHttpValue

class ProxyRefSocks(TypedDict):
	kind: Literal["Socks"]
	value: ProxyRefSocksValue

# A proxy hop a session connects through: another session used as a jump host, or a standalone HTTP/SOCKS proxy.
ProxyRef: TypeAlias = ProxyRefSession | ProxyRefHttp | ProxyRefSocks

class ProxyRefHttpValue(TypedDict):
	credential: NotRequired[VaultId | None]
	host: str
	port: int
	username: NotRequired[str | None]
	"""Proxy user name; the vault entry in `credential` holds the password."""

class ProxyRefSocksValue(TypedDict):
	credential: NotRequired[VaultId | None]
	host: str
	port: int
	username: NotRequired[str | None]
	"""Proxy user name (SOCKS5) or user id (SOCKS4/4a)."""
	version: NotRequired[SocksVersion]

# The edge of the remote desktop the remote action bar sits on.
RdpBarPosition: TypeAlias = Literal["Left", "Top", "Right", "Bottom"]

class RdpChannelOverrides(TypedDict):
	"""The channels an RDP session stores; a unit left out inherits."""

	audio_output: NotRequired[bool | None]
	"""Play the server's sound on this computer's default output device; absent inherits (off). The admin policy can forbid it."""
	clipboard: NotRequired[VncClipboard | None]
	"""Clipboard text directions; absent inherits (both)."""
	drive: NotRequired[RdpDriveShareChoice | None]
	"""The one local folder the server may use as a drive; absent inherits (none)."""
	graphics_pipeline: NotRequired[bool | None]
	"""Draw through the graphics pipeline even without H.264; absent inherits (off)."""
	h264: NotRequired[bool | None]
	"""Draw through the graphics pipeline with H.264; absent inherits (off). The admin policy can forbid it."""
	smartcard: NotRequired[RdpSmartCardShareChoice | None]
	"""The one local smart card reader the server may use; absent inherits (none)."""
	webauthn: NotRequired[bool | None]
	"""Redirect WebAuthn requests of the server to this computer's Windows Hello or security keys; absent inherits (off). The admin policy can forbid it."""
	webauthn_prompt: NotRequired[bool | None]
	"""Ask the user to allow or deny every redirected WebAuthn request; absent inherits (on). The admin policy can force it on."""

class RdpDisplayOverrides(TypedDict):
	"""RDP display negotiation as a session stores it; a unit left out inherits. The resolution always follows the window."""

	monitors: NotRequired[RdpMonitorChoice | None]
	"""Which local monitors the session uses; absent inherits (a window, the tab)."""
	scale_percent: NotRequired[RdpScale | None]
	"""Desktop scale factor to ask the server for, in percent (100-500), overriding the OS scale of the window (known-issues.md, HiDPI blur); absent inherits (follow the OS scale)."""

class RdpDriveShare(TypedDict):
	"""A local folder shared with an RDP server as a drive."""

	path: str
	read_only: NotRequired[bool]
	"""The server may read the folder but not change it. Off for shares saved before this existed, which stay read and write."""

RdpDriveShareChoice: TypeAlias = Literal["off"] | RdpDriveShare

class RdpGateway(TypedDict):
	"""An RD Gateway: the host and port dialed over HTTPS, whose credential signs in to it, when connections use it and the transport they speak to it."""

	credential: NotRequired[GatewayCredential]
	"""Whose credential signs in to the gateway; absent means the session's own."""
	host: str
	"""A host name, an IPv4 address or a bracketed IPv6 address, without scheme, path or port."""
	port: NotRequired[int | None]
	"""The port dialed; absent means 443."""
	transport: NotRequired[RdpGatewayTransport]
	"""How the gateway is spoken to; absent means HTTP."""
	usage: NotRequired[RdpGatewayUsage]
	"""When connections use the gateway; absent means always."""

RdpGatewayChoice: TypeAlias = Literal["none"] | RdpGateway

# How the client speaks to its RD Gateway. Chosen per gateway, never automatically: nothing falls back from one to the other.
RdpGatewayTransport: TypeAlias = Literal["http", "rpc_over_http"]

# When a session goes through its RD Gateway.
RdpGatewayUsage: TypeAlias = Literal["always", "when_direct_fails", "bypass_local"]

class RdpMonitorChoice(TypedDict):
	"""The local monitors an RDP session uses. Monitors are remembered by OS name and the ones left out are stored, so a monitor plugged in later starts selected."""

	left_out: NotRequired[list[str]]
	"""Names of the monitors not used for full screen."""
	on_monitors: NotRequired[bool]
	"""Full screen on the selected monitors instead of a tab."""
	span: NotRequired[bool]
	"""One desktop spanning the selected monitors instead of one per monitor."""

class RdpOverrides(TypedDict):
	"""RDP security, display and what the session shares with the server."""

	action_bar_position: NotRequired[RdpBarPosition | None]
	"""The edge of the desktop the remote action bar sits on."""
	audio_output: NotRequired[bool | None]
	"""Play the server's sound on this computer's default output device. Off by default; the admin policy can forbid it."""
	clipboard: NotRequired[VncClipboard | None]
	drive: NotRequired[RdpDriveShareChoice | None]
	gateway: NotRequired[RdpGatewayChoice | None]
	"""The RD Gateway the session reaches the server through; none connects directly."""
	graphics_pipeline: NotRequired[bool | None]
	"""Draw through the graphics pipeline (progressive, ClearCodec, and H.264 when it is on and works) even without H.264. Off by default."""
	h264: NotRequired[bool | None]
	"""Draw through the graphics pipeline with H.264. Off by default; the admin policy can forbid it."""
	monitors: NotRequired[RdpMonitorChoice | None]
	scale: NotRequired[RdpScale | None]
	security: NotRequired[RdpSecurity | None]
	smartcard: NotRequired[RdpSmartCardShareChoice | None]
	webauthn: NotRequired[bool | None]
	"""Redirect the server's WebAuthn requests to this computer's Windows Hello or security keys. Off by default; the admin policy can forbid it."""
	webauthn_prompt: NotRequired[bool | None]
	"""Ask the user to allow or deny each redirected WebAuthn request. The prompt shows the site and the remote host; no answer in time denies. On by default; the admin policy can force it on."""

class RdpProtocolProfile(TypedDict):
	"""The defaults of RDP sessions."""

	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	login: NotRequired[LoginOverrides]
	name: str
	rdp: NotRequired[RdpOverrides]
	remote_desktop: NotRequired[RemoteDesktopUiOverrides]
	schema_version: int
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""

RdpScale: TypeAlias = Literal["follow_os"] | int

# How an RDP session authenticates before the desktop is shown (security.md section 4).
RdpSecurity: TypeAlias = Literal["Nla", "TlsOnly"]

class RdpSessionConfig(TypedDict):
	action_bar: NotRequired[bool | None]
	"""Show the action bar over the remote desktop; absent inherits (shown)."""
	action_bar_position: NotRequired[RdpBarPosition | None]
	"""The edge the action bar sits on; absent inherits (left)."""
	channels: NotRequired[RdpChannelOverrides]
	"""Virtual channels; units left out inherit (the clipboard both ways, nothing else)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included, which also bound the reconnects of a lost connection; absent inherits (5). Sessions saved before this read the `reconnect_attempts` they stored (0, which turned reconnecting off, reads as one attempt)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (30)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry the session signs in with; absent inherits (none)."""
	display: NotRequired[RdpDisplayOverrides]
	"""Scale and monitors; a unit left out, or the whole table, inherits."""
	gateway: NotRequired[RdpGatewayChoice | None]
	"""The RD Gateway the session reaches the server through; absent inherits (none)."""
	host: str
	port: NotRequired[int | None]
	"""The port; absent inherits (3389)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""
	security: NotRequired[RdpSecurity | None]
	"""How the session authenticates; absent inherits (NLA), as in sessions saved before RDP support."""

class RdpSettings(TypedDict):
	"""The resolved values of [`RdpOverrides`]."""

	action_bar_position: RdpBarPosition
	"""The edge of the desktop the remote action bar sits on."""
	audio_output: bool
	"""Play the server's sound on this computer's default output device. Off by default; the admin policy can forbid it."""
	clipboard: VncClipboard
	drive: RdpDriveShareChoice
	gateway: RdpGatewayChoice
	"""The RD Gateway the session reaches the server through; none connects directly."""
	graphics_pipeline: bool
	"""Draw through the graphics pipeline (progressive, ClearCodec, and H.264 when it is on and works) even without H.264. Off by default."""
	h264: bool
	"""Draw through the graphics pipeline with H.264. Off by default; the admin policy can forbid it."""
	monitors: RdpMonitorChoice
	scale: RdpScale
	security: RdpSecurity
	smartcard: RdpSmartCardShareChoice
	webauthn: bool
	"""Redirect the server's WebAuthn requests to this computer's Windows Hello or security keys. Off by default; the admin policy can forbid it."""
	webauthn_prompt: bool
	"""Ask the user to allow or deny each redirected WebAuthn request. The prompt shows the site and the remote host; no answer in time denies. On by default; the admin policy can force it on."""

class RdpSmartCardShare(TypedDict):
	"""A local smart card reader redirected to an RDP server, by its PC/SC name."""

	reader: str
	sign_in_without_nla: NotRequired[bool]
	"""Fallback for smart card NLA (a no-go): turn NLA off for this session only so the card signs in at the server's own sign-in screen. Off by default and for sessions saved before smart card sign-in without NLA; the admin policy can forbid it ([`RdpChannelGate::smartcard_nla_fallback`])."""

RdpSmartCardShareChoice: TypeAlias = Literal["off"] | RdpSmartCardShare

class ReadScrollbackRequest(TypedDict):
	lines: int
	"""How many of the newest scrollback lines to return."""
	tab: TabId

class ReadTextRequest(TypedDict):
	"""Reads a page of a terminal tab's text: the history, and the screen when asked."""

	from_line: NotRequired[int | None]
	"""The absolute index of the first row to read, normally the `next_line` of the last read. The newest `max_lines` rows when absent. Below `oldest_line` the read starts there and `lost_lines` counts the difference."""
	include_screen: NotRequired[bool]
	"""Append the visible screen after the last history row."""
	join_wrapped: NotRequired[bool]
	"""Return a line that the terminal wrapped over several rows as one string."""
	max_bytes: NotRequired[int]
	"""The most bytes of text returned, 1 to 4194304. A read that would pass it stops before the row and sets `truncated`; one row alone over the limit is cut at a character boundary."""
	max_lines: NotRequired[int]
	"""The most lines returned, 1 to 10000."""
	tab: TabId
	"""A terminal tab; remote display and file manager tabs are refused."""

class RemoteDesktopUiOverrides(TypedDict):
	"""The remote-desktop tab around an RDP or VNC session."""

	action_bar: NotRequired[bool | None]

class RemoteDesktopUiSettings(TypedDict):
	"""The resolved values of [`RemoteDesktopUiOverrides`]."""

	action_bar: bool

class RemoveForwardRequest(TypedDict):
	"""Stops a port forward of a connected SSH tab."""

	id: int
	"""The `id` of a forward `tabs.forwards` or `tabs.add_forward` returned."""
	tab: TabId

class RenameFolderRequest(TypedDict):
	id: FolderId
	name: str

class ResultRow(TypedDict):
	"""One line of a result table."""

	label: str
	"""Up to 80 characters on one line."""
	value: str
	"""Up to 1000 characters on one line."""

class ResultSection(TypedDict):
	"""A titled block of a result."""

	monospace: NotRequired[bool]
	"""True to show the text in a fixed-width font, for command output."""
	rows: NotRequired[list[ResultRow]]
	"""Label and value pairs, up to 40."""
	text: NotRequired[str | None]
	"""Free text, up to 65536 characters; line breaks and tabs are kept."""
	title: str
	"""Up to 120 characters on one line."""

# How a run went, as the result shows it.
ResultStatus: TypeAlias = Literal["success", "warning", "error", "info"]

class Rgb(TypedDict):
	"""A packed 24-bit RGB color."""

	b: int
	g: int
	r: int

class RunCommandRequest(TypedDict):
	"""Runs `command` on a terminal tab and returns what it printed, failing after `timeout_ms`, which is required."""

	command: str
	"""1 to 16384 bytes without NUL; a single line in shell mode."""
	max_output_bytes: NotRequired[int]
	"""The most output kept per stream, 1 to 8388608 bytes; `truncated` tells when more came."""
	mode: NotRequired[RunMode]
	"""`auto` (default): exec on SSH tabs, shell on the others. Giving `shell` picks shell mode."""
	secret_input: NotRequired[SecretInput | None]
	"""A secret to type when the command asks for it."""
	shell: NotRequired[ShellOptions | None]
	"""Shell mode settings; refused with `mode = "exec"`."""
	strip_ansi: NotRequired[bool]
	"""Remove terminal escape sequences from the output."""
	tab: TabId
	"""A terminal tab; remote display and file manager tabs are refused."""
	timeout_ms: int
	"""Required: give up after this many milliseconds (at most one day). Output is not returned on timeout; read the scrollback instead."""

class RunInfo(TypedDict):
	"""What the API knows of the run making a call: the tab it is bound to and how it may act."""

	any_tab: bool
	"""Whether the run may act on every tab."""
	attended: bool
	"""Whether a user can answer a dialog."""
	label: NotRequired[str | None]
	"""The run's name, such as the script's file name; null when unknown."""
	tab: NotRequired[TabId | None]
	"""The tab the run is bound to; null when it holds `tabs:any`, was started without a tab, or is not a script run."""

# The mode a `tabs.run_command` caller asks for.
RunMode: TypeAlias = Literal["auto", "exec", "shell"]

class ScpProtocolProfile(TypedDict):
	"""The defaults of SCP file sessions (independent of the SSH profiles)."""

	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	keepalive: NotRequired[KeepaliveOverrides]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	ssh: NotRequired[SshConnectionOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	transfer: NotRequired[TransferOverrides]

class ScreenText(TypedDict):
	"""The visible screen of a terminal tab as text, one string per row."""

	cursor_column: int
	cursor_row: int
	lines: list[str]

class ScriptError(TypedDict):
	"""The one error shape every engine adapter and the out-of-process runner return, so the GUI log panel and the CLI handle a failure the same way whichever language raised it."""

	engine: EngineId
	frames: list[Frame]
	"""Innermost frame first; empty when the engine has no stack to report."""
	kind: ErrorKind
	message: str

class ScriptSecretAnswer(TypedDict):
	"""The result of `secrets.get`."""

	value: ScriptSecretValue

# Name of a script secret: lowercase letters, digits, `.`, `_` and `-`, starting with a letter or digit.
ScriptSecretName: TypeAlias = str

class ScriptSecretSaved(TypedDict):
	"""The result of `secrets.set`."""

	created: bool
	"""True when the call created the secret, false when it replaced its value."""

# Value of a script secret: 1 to 4096 bytes of UTF-8 without NUL, taken as given.
ScriptSecretValue: TypeAlias = str

class SecretAnswer(TypedDict):
	"""The answer to `ui.secret`; `handle` is present only when `submitted`."""

	handle: NotRequired[SecretHandle | None]
	"""Stands for the typed secret in this run; pass it as `secret_input.handle` of `tabs.run_command`."""
	submitted: bool
	"""False when the user dismissed the dialog."""

class SecretInput(TypedDict):
	"""A secret `tabs.run_command` types when the command asks for it."""

	handle: SecretHandle | str
	"""A handle from `ui.secret`, a `secret` form field or a secret parameter of this run. It is checked when the command runs, so a malformed, unknown or another run's handle fails the same way."""
	prompt: str
	"""A regex for the question the secret answers, matched against the last output line."""

class SecretRequest(TypedDict):
	"""Asks for a secret such as a password in a masked field; takes the common `ui.*` fields (see `ui.confirm`). The script gets a handle, never the text: Transitus keeps the secret in memory for this run only and types it only as the `secret_input` of `tabs.run_command`. There is no default, so an unattended run fails `unavailable`."""

	confirm: NotRequired[bool]
	"""Ask twice and accept only the same text both times."""
	label: NotRequired[str | None]
	"""The field's label."""
	max_length: NotRequired[int | None]
	"""Longest answer in characters, 1 to 1024 (default 256)."""
	message: NotRequired[str | None]
	min_length: NotRequired[int | None]
	"""Shortest answer in characters, 0 to `max_length` (default 1)."""
	tab: NotRequired[TabId | None]
	timeout_ms: NotRequired[int | None]
	"""Give up after this many milliseconds (at most one day)."""
	title: NotRequired[str | None]

class SelectRequest(TypedDict):
	"""Asks for one entry of a list; takes the common `ui.*` fields (see `ui.confirm`)."""

	default: NotRequired[str | None]
	"""The value selected first and the answer of an unattended run."""
	filter: NotRequired[bool]
	"""Show a filter box (always shown for long lists)."""
	message: NotRequired[str | None]
	options: list[ChoiceOption]
	"""1 to 200 entries with unique values."""
	tab: NotRequired[TabId | None]
	timeout_ms: NotRequired[int | None]
	"""Give up after this many milliseconds (at most one day)."""
	title: NotRequired[str | None]

class SendKeysRequest(TypedDict):
	keys: list[str]
	"""Key names as in a button bar's `{key:...}`: `enter`, `ctrl-c`, `f5`, `up`."""
	tab: TabId

class SendResult(TypedDict):
	"""What sending text or keys to one tab left out."""

	skipped: int
	"""How many characters were not typed because the VNC desktop has no key for them; always 0 for a terminal tab, which takes every byte."""

class SendTextRequest(TypedDict):
	tab: TabId
	text: str
	"""Sent exactly as given, as if typed; add `\\r` to press Enter."""

class SerialLineOverrides(TypedDict):
	"""The line settings of a serial port."""

	baud_rate: NotRequired[int | None]
	data_bits: NotRequired[DataBits | None]
	flow_control: NotRequired[FlowControl | None]
	parity: NotRequired[Parity | None]
	stop_bits: NotRequired[StopBits | None]

class SerialLineSettings(TypedDict):
	"""The resolved values of [`SerialLineOverrides`]."""

	baud_rate: int
	data_bits: DataBits
	flow_control: FlowControl
	parity: Parity
	stop_bits: StopBits

class SerialProtocolProfile(TypedDict):
	"""The defaults of serial sessions."""

	id: str
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	serial: NotRequired[SerialLineOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	terminal: NotRequired[TerminalOverrides]
	typography: NotRequired[TypographyOverrides]

class SerialSessionConfig(TypedDict):
	baud_rate: NotRequired[int | None]
	"""The line settings; absent ones inherit (115200 baud, 8 data bits, no parity, 1 stop bit, no flow control)."""
	credential: NotRequired[CredentialChoice | None]
	"""No proxy field: a serial port is a local device, not reachable via an HTTP/SOCKS/session proxy. Absent inherits (none)."""
	data_bits: NotRequired[DataBits | None]
	flow_control: NotRequired[FlowControl | None]
	parity: NotRequired[Parity | None]
	port: str
	stop_bits: NotRequired[StopBits | None]

class Session(TypedDict):
	"""A saved session."""

	accent: NotRequired[SessionAccent | None]
	"""The color marking the session's tabs and row in the session tree: `red`, `orange`, `yellow`, `green`, `teal`, `blue`, `purple`, `pink` or `gray`, or a custom `#rrggbb` color. Left out while the session has none. On `sessions.update`, absent clears it like every other field."""
	description: NotRequired[str]
	"""One line summarising the session; line breaks are replaced by spaces when saved."""
	folder: NotRequired[FolderId | None]
	"""The folder holding the session; null at the top level."""
	id: SessionId
	name: str
	notes: NotRequired[str]
	"""Free-form notes; may span several lines."""
	protocol: ProtocolConfig
	"""The settings of the session's protocol, tagged by `protocol`; stored exactly as the GUI reads them."""
	protocol_profile: NotRequired[ProfileId | None]
	"""The protocol profile the session inherits from, of the session's protocol (a `protocol_<name>` profile, built-in or stored); null inherits from the default profile of that protocol."""
	scripts_read_blocked: NotRequired[bool | None]
	"""True when the session does not let scripts, the command line or the API read its tabs' text: `tabs.read_screen`, `read_scrollback`, `read_text`, `wait_for` and `run_command` fail with `permission_denied`. Left out while scripts may read. On `sessions.update`, absent keeps what is stored; `false` lifts the block and needs an attended run."""
	tags: list[str]

# The color a session is marked with on its tabs and in the session tree: a named color of a fixed palette or a custom `#rrggbb` color, which the app adjusts so it stays readable on each theme. Stored and exchanged as one string: the lower-case palette name or the lower-case `#rrggbb` hex form.
SessionAccent: TypeAlias = str

# Id of a saved session.
SessionId: TypeAlias = str

# Whether a session writes its transcript to a log file. File format: the variants serialize as lowercase names.
SessionLogging: TypeAlias = Literal["inherit", "off", "on"]

class SessionRequest(TypedDict):
	id: SessionId

class SetDefaultProfileRequest(TypedDict):
	id: NotRequired[ProfileId | None]
	"""The new default; there is none when absent."""
	kind: ProfileKind

class SetProgressRequest(TypedDict):
	"""How far the calling run is. Needs no scope. Each call replaces the previous one; a caller that is not a Transitus run is accepted and nothing is shown."""

	fraction: NotRequired[float | None]
	"""How much of the work is done, from 0.0 to 1.0; absent when the run cannot tell, which shows it as working."""
	message: NotRequired[str | None]
	"""What the run is doing now, on one line of at most 200 characters; line breaks and control characters are removed."""

class SetResultRequest(TypedDict):
	"""What the calling run found. Needs no scope. Each call replaces the previous one; a caller that is not a Transitus run is accepted and nothing is shown."""

	rows: NotRequired[list[ResultRow]]
	"""Label and value pairs shown as a table, up to 40."""
	sections: NotRequired[list[ResultSection]]
	"""Titled blocks of text or rows shown below the table, up to 16."""
	status: NotRequired[ResultStatus | None]
	"""How the run went; absent leaves it to the outcome of the run."""
	summary: NotRequired[str | None]
	"""A short account of the result, up to 4000 characters; line breaks are kept."""

class SetScriptSecretRequest(TypedDict):
	"""The script secret `secrets.set` creates or replaces, and its new value."""

	name: ScriptSecretName
	"""The script secret's name, exactly as the script's manifest lists it under `secrets`."""
	value: ScriptSecretValue

class SetVaultTagsRequest(TypedDict):
	"""The vault entry `vault.set_tags` tags and its new tags."""

	id: VaultId
	"""The entry, by the id `vault.list` or `vault.find` returned."""
	tags: list[str]
	"""The entry's tags, replacing the ones it has: 1 to 32 distinct tags, each trimmed, 1 to 256 characters without commas or control characters, the rules of the session editor. Case matters; an exact repeat is dropped. `vault.clear_tags` removes them all."""

class SftpProtocolProfile(TypedDict):
	"""The defaults of SFTP file sessions (independent of the SSH profiles)."""

	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	keepalive: NotRequired[KeepaliveOverrides]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	ssh: NotRequired[SshConnectionOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	transfer: NotRequired[TransferOverrides]

# How shell mode tells that the command has finished.
ShellCompletion: TypeAlias = Literal["prompt", "marker", "idle"]

class ShellOptions(TypedDict):
	"""Shell mode settings of `tabs.run_command`."""

	completion: NotRequired[ShellCompletion]
	idle_ms: NotRequired[int | None]
	"""With `completion = "idle"` only: the quiet time that ends the command, 200 to 60000 ms (default 1000)."""
	prompt: NotRequired[str | None]
	"""With `completion = "prompt"` only: a regex matched against the last output line, used instead of the prompt shown when the command is typed."""

SmartCardKey: TypeAlias = Literal["auto"] | SmartCardKeyChoice

class SmartCardKeyChoice(TypedDict):
	"""Filters picking one smart card key. A filter left unset matches any value; all unset means any key. A choice with a `key_id` or `key_label` but no `fingerprint` (typed, not picked from a listing) also names a key on a token that shows its keys only after PIN login: when no key listed without the PIN matches, the token is logged in to and searched for exactly one private key with that id and label."""

	fingerprint: NotRequired[str | None]
	"""OpenSSH SHA-256 fingerprint (`SHA256:...`)."""
	key_id: NotRequired[str | None]
	"""PKCS#11 key id (`CKA_ID`) as hex digits in either case, two per byte (`01`, `A1B2`)."""
	key_label: NotRequired[str | None]
	token_label: NotRequired[str | None]

# The SOCKS protocol version a [`ProxyRef::Socks`] hop speaks.
SocksVersion: TypeAlias = Literal["v5", "v4", "v4a"]

# SSH authentication method. Concrete auth modules (FIDO, Kerberos, PKCS#11, agent forwarding) are implemented in their own crates; this only selects which one a session uses.
SshAuthMethod: TypeAlias = Literal["Password", "PublicKey", "Agent", "KeyboardInteractive"]

class SshConfigProfile(TypedDict):
	"""Ordered SSH algorithm preferences (KEX, host key, cipher, MAC, compression). Order matters - it is the negotiation preference list. Enforcement lands in the SSH client and the algorithm profile; this only models the data. `allow_legacy` is the per-profile legacy-algorithm opt-in from `security.md` section 3: legacy algorithms are never enabled silently, only via this explicit, persistently-warned flag."""

	allow_legacy: bool
	ciphers: list[str]
	compression: list[str]
	"""Compression algorithm names in preference order; `none` is a valid entry. Profiles saved when this was an on/off flag load as the matching canonical list."""
	host_key_algorithms: list[str]
	id: str
	kex: list[str]
	macs: list[str]
	name: str
	schema_version: int

class SshConnectionOverrides(TypedDict):
	"""How an SSH, SFTP or SCP session authenticates and negotiates."""

	algorithms: NotRequired[AlgorithmChoice | None]
	"""Resolves to nothing when no layer chooses, so the engine applies its default profile."""
	auth_method: NotRequired[SshAuthMethod | None]
	delegate_credentials: NotRequired[bool | None]
	"""Delegate the Kerberos credential to the server (GSSAPI delegation)."""
	knock: NotRequired[KnockSequence | None]
	"""Sent before the server is dialled; an empty sequence is "explicitly no knock"."""
	smartcard_key: NotRequired[SmartCardKey | None]

class SshConnectionSettings(TypedDict):
	"""The resolved values of [`SshConnectionOverrides`]."""

	algorithms: NotRequired[AlgorithmChoice | None]
	"""Resolves to nothing when no layer chooses, so the engine applies its default profile."""
	auth_method: SshAuthMethod
	delegate_credentials: bool
	"""Delegate the Kerberos credential to the server (GSSAPI delegation)."""
	knock: KnockSequence
	"""Sent before the server is dialled; an empty sequence is "explicitly no knock"."""
	smartcard_key: SmartCardKey

class SshExtrasOverrides(TypedDict):
	"""What an SSH terminal session asks of the server beyond connecting (file sessions never forward)."""

	agent_forwarding: NotRequired[bool | None]
	forwards: NotRequired[list[PortForwardSpec] | None]
	"""One unit, the whole list: a list set on a layer (an empty one is "explicitly no forwards") replaces the lists below it entirely; an unset unit takes the next layer's whole list. Lists are never merged and single forwards never inherit."""
	transfer_mode: NotRequired[TransferMode | None]
	x11: NotRequired[X11Settings | None]

class SshExtrasSettings(TypedDict):
	"""The resolved values of [`SshExtrasOverrides`]."""

	agent_forwarding: bool
	forwards: list[PortForwardSpec]
	"""One unit, the whole list: a list set on a layer (an empty one is "explicitly no forwards") replaces the lists below it entirely; an unset unit takes the next layer's whole list. Lists are never merged and single forwards never inherit."""
	transfer_mode: TransferMode
	x11: X11Settings

class SshProtocolProfile(TypedDict):
	"""The defaults of SSH terminal sessions."""

	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	keepalive: NotRequired[KeepaliveOverrides]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	ssh: NotRequired[SshConnectionOverrides]
	ssh_extras: NotRequired[SshExtrasOverrides]
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	terminal: NotRequired[TerminalOverrides]
	transfer: NotRequired[TransferOverrides]
	typography: NotRequired[TypographyOverrides]

class SshSessionConfig(TypedDict):
	algorithm_profile: NotRequired[str | None]
	"""Reference to the [`crate::model::SshConfigProfile`] governing KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out, resolved via [`crate::model::resolve`]). With `options.algorithm_override` one algorithms unit ([`Self::algorithms`])."""
	auth_method: NotRequired[SshAuthMethod | None]
	"""How the session signs in; absent inherits (public key)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included; absent inherits (3)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (5)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry the session signs in with; absent inherits (none)."""
	host: str
	options: NotRequired[SshSessionOptions]
	"""Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card key; absent in sessions saved before they existed."""
	port: NotRequired[int | None]
	"""The port; absent inherits (22)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""
	transfer_limit: NotRequired[TransferLimit | None]
	"""Transfers that run at once, uploads and downloads together; absent inherits (5)."""
	transfer_mode: NotRequired[TransferMode | None]
	"""File transfer protocol; absent inherits (SFTP), as in sessions saved before it existed."""
	username: NotRequired[str | None]
	"""The login name; used before the credential's name and the prompt, also when this session is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at connect) and an empty name is "explicitly none"."""

class SshSessionOptions(TypedDict):
	"""Everything an SSH session can ask of the engine beyond connecting: port forwards, agent and X11 forwarding, an inline algorithm override, Kerberos delegation and a smart card key choice. Every unit inherits while absent (forwards: none; agent and X11 forwarding and delegation: off; smart card key: the signer chooses); a session that sets none of the options does not write the table at all."""

	agent_forwarding: NotRequired[bool | None]
	"""Forward the local SSH agent to the server."""
	algorithm_override: NotRequired[InlineAlgorithms | None]
	"""Algorithm lists stored on the session itself. When set it wins over `SshSessionConfig::algorithm_profile`, which is then ignored."""
	delegate_credentials: NotRequired[bool | None]
	"""Delegate the Kerberos credential to the server (GSSAPI delegation)."""
	forwards: NotRequired[list[PortForwardSpec] | None]
	"""The port forwards, one unit: a list set here (an empty one is "explicitly no forwards") replaces the inherited list entirely, an absent one takes the inherited whole list. There is no merge and no per-forward inheritance."""
	knock: NotRequired[KnockSequence | None]
	"""The port knock sent before the server is dialled; an empty one is "explicitly no knock"."""
	smartcard_key: NotRequired[SmartCardKey | None]
	"""Which smart card key to sign with."""
	x11: NotRequired[X11Settings | None]

StopBits: TypeAlias = Literal["One", "Two"]

# Identifies an open tab for its lifetime; not stable across restarts (use the session id).
TabId: TypeAlias = int

class TabInfo(TypedDict):
	"""An open tab."""

	id: TabId
	kind: TabKind
	local_shell: NotRequired[bool]
	"""Whether the tab is a local shell on this computer; left out when false. Typing into it or running a command in it needs the `tabs:local` scope."""
	session: NotRequired[SessionId | None]
	"""The saved session the tab was opened from; null for a quick connect."""
	state: TabState
	title: str

# What an open tab shows.
TabKind: TypeAlias = Literal["terminal", "remote_display", "files"]

class TabRequest(TypedDict):
	tab: TabId

class TabStateConnecting(TypedDict):
	state: Literal["connecting"]

class TabStateConnected(TypedDict):
	state: Literal["connected"]

class TabStateReconnecting(TypedDict):
	state: Literal["reconnecting"]

class TabStateDisconnected(TypedDict):
	reason: str
	state: Literal["disconnected"]

# The connection state of a tab, as the GUI shows it.
TabState: TypeAlias = TabStateConnecting | TabStateConnected | TabStateReconnecting | TabStateDisconnected

class TabTitle(TypedDict):
	"""A tab title choice: the mode and the template kept for [`TabTitleMode::Template`] (it is kept when the mode changes, so switching back finds it again)."""

	mode: NotRequired[TabTitleMode]
	template: NotRequired[str]

# How a tab is titled.
TabTitleMode: TypeAlias = Literal["inherit", "name", "name_and_host", "host", "template"]

class TabTitleOverrides(TypedDict):
	"""What a session's tab shows (every protocol)."""

	tab_title: NotRequired[TabTitle]

class TabTitleSettings(TypedDict):
	"""The resolved values of [`TabTitleOverrides`]."""

	tab_title: TabTitle

class TelnetOverrides(TypedDict):
	"""Telnet negotiation."""

	terminal_type: NotRequired[str | None]

class TelnetProtocolProfile(TypedDict):
	"""The defaults of Telnet sessions."""

	cleartext: NotRequired[CleartextOverrides]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	keepalive: NotRequired[KeepaliveOverrides]
	login: NotRequired[LoginOverrides]
	name: str
	schema_version: int
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	telnet: NotRequired[TelnetOverrides]
	terminal: NotRequired[TerminalOverrides]
	typography: NotRequired[TypographyOverrides]

class TelnetSessionConfig(TypedDict):
	allow_cleartext_credential: NotRequired[bool | None]
	"""Whether a credential inherited from a profile may be sent over Telnet, which encrypts nothing; absent inherits (off)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included; absent inherits (3)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (5)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry of the device login; absent inherits (none)."""
	host: str
	port: NotRequired[int | None]
	"""The port; absent inherits (23)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""
	terminal_type: NotRequired[str | None]
	"""The terminal type sent to the server; absent inherits (`xterm-256color`)."""

class TelnetSettings(TypedDict):
	"""The resolved values of [`TelnetOverrides`]."""

	terminal_type: str

class TerminalGroupSettings(TypedDict):
	"""The resolved values of [`TerminalOverrides`]."""

	alternate_scroll: bool
	color_profile: ColorProfileChoice
	confirm_multiline_paste: bool
	copy_on_select: bool
	cursor_blink: bool
	"""The cursor blinks while it is a blinking shape."""
	highlight_profile: HighlightProfileChoice
	key_mapping_profile: KeyMappingProfileChoice
	"""The key mapping that replaces what some keys send; a key it does not bind keeps its usual encoding."""
	logging: SessionLogging
	scrollback_lines: int
	"""Lines of history kept above the screen; 0 keeps none. Used clamped to [`SCROLLBACK_MAX_LINES`] ([`TerminalGroupSettings::scrollback_limit`])."""
	text_blink: bool
	"""Text a program marks as blinking (SGR 5) is drawn blinking; unrelated to `cursor_blink`."""
	word_delimiters: WordDelimiters
	"""The characters that end a word on a double-click (SSH and Telnet only)."""

class TerminalOverrides(TypedDict):
	"""How an SSH, Telnet or serial terminal looks, logs and takes input."""

	alternate_scroll: NotRequired[bool | None]
	color_profile: NotRequired[ColorProfileChoice | None]
	confirm_multiline_paste: NotRequired[bool | None]
	copy_on_select: NotRequired[bool | None]
	cursor_blink: NotRequired[bool | None]
	"""The cursor blinks while it is a blinking shape."""
	highlight_profile: NotRequired[HighlightProfileChoice | None]
	key_mapping_profile: NotRequired[KeyMappingProfileChoice | None]
	"""The key mapping that replaces what some keys send; a key it does not bind keeps its usual encoding."""
	logging: NotRequired[SessionLogging]
	scrollback_lines: NotRequired[int | None]
	"""Lines of history kept above the screen; 0 keeps none. Used clamped to [`SCROLLBACK_MAX_LINES`] ([`TerminalGroupSettings::scrollback_limit`])."""
	text_blink: NotRequired[bool | None]
	"""Text a program marks as blinking (SGR 5) is drawn blinking; unrelated to `cursor_blink`."""
	word_delimiters: NotRequired[WordDelimiters]
	"""The characters that end a word on a double-click (SSH and Telnet only)."""

class TextPage(TypedDict):
	"""One page of a tab's text. Indices are absolute row numbers, counted in physical rows even when joined lines make `lines` shorter."""

	first_line: int
	"""The index of the first row returned."""
	lines: list[str]
	lost_lines: int
	"""Rows between `from_line` and `oldest_line` that were evicted before they were read."""
	next_line: int
	"""The index of the first row not returned: pass it as `from_line` to continue."""
	oldest_line: int
	"""The index of the oldest row the terminal still holds."""
	truncated: bool
	"""A limit stopped the page before the last row."""

TransferLimit: TypeAlias = Literal["unlimited"] | int

# Which protocol carries file transfers for an SSH session. An explicit per-session choice: the client never negotiates between the two on its own, so a server that has no SFTP is never quietly switched to legacy SCP.
TransferMode: TypeAlias = Literal["Sftp", "Scp", "SftpWithScpFallback"]

class TransferOverrides(TypedDict):
	"""How many transfers an SFTP, SCP or FTP session runs at once, uploads and downloads together."""

	transfer_limit: NotRequired[TransferLimit | None]

class TransferSettings(TypedDict):
	"""The resolved values of [`TransferOverrides`]."""

	transfer_limit: TransferLimit

class TypographyGroupSettings(TypedDict):
	"""The resolved values of [`TypographyOverrides`]."""

	bold_is_bright: bool
	"""Bold text takes the bright variant of its ANSI colour."""
	bold_uses_bold_weight: bool
	"""Bold text is drawn with the font's bold weight."""
	font_family: FontFamily
	"""The terminal font family; empty is "not set here" (the bundled font when no layer sets one)."""
	font_size: float
	letter_spacing: float
	"""Extra pixels after each cell's glyph."""
	line_height: float
	"""A multiple of the font's natural line height."""

class TypographyOverrides(TypedDict):
	"""How a terminal draws its text: the font and the spacing and weight of the glyphs."""

	bold_is_bright: NotRequired[bool | None]
	"""Bold text takes the bright variant of its ANSI colour."""
	bold_uses_bold_weight: NotRequired[bool | None]
	"""Bold text is drawn with the font's bold weight."""
	font_family: NotRequired[FontFamily]
	"""The terminal font family; empty is "not set here" (the bundled font when no layer sets one)."""
	font_size: NotRequired[float | None]
	letter_spacing: NotRequired[float | None]
	"""Extra pixels after each cell's glyph."""
	line_height: NotRequired[float | None]
	"""A multiple of the font's natural line height."""

class UpdateProfileRequest(TypedDict):
	id: ProfileId
	kind: ProfileKind
	profile: Profile
	"""The full profile as it should be stored, of the same `kind`; `id` above names the profile to replace, so the one inside is ignored."""

class UpdateSessionRequest(TypedDict):
	session: Session
	"""The full session as it should be stored; `id` names the session to replace. A missing `scripts_read_blocked` keeps what is stored."""

class ValueSourceSession(TypedDict):
	"""The session itself."""

	source: Literal["session"]

class ValueSourceProfile(TypedDict):
	"""The protocol profile the session names."""

	id: ProfileId
	name: str
	source: Literal["profile"]

class ValueSourceTagProfile(TypedDict):
	"""The protocol profile the session's tag `tag` applies, as the session names none."""

	id: ProfileId
	name: str
	source: Literal["tag_profile"]
	tag: str

class ValueSourceDefaultProfile(TypedDict):
	"""The default profile of the session's protocol."""

	id: ProfileId
	name: str
	source: Literal["default_profile"]

class ValueSourceTagCredential(TypedDict):
	"""The vault entry the session's tag `tag` applies to its unset credential, by id only."""

	id: VaultId
	source: Literal["tag_credential"]
	tag: str

class ValueSourcePolicy(TypedDict):
	"""A value the administrator policy supplies."""

	source: Literal["policy"]

class ValueSourceAppSettings(TypedDict):
	"""A value of the application settings (Settings > Appearance)."""

	source: Literal["app_settings"]

class ValueSourceBuiltIn(TypedDict):
	"""The built-in baseline."""

	source: Literal["built_in"]

# Where one resolved value came from, naming the profile for the two profile layers.
ValueSource: TypeAlias = ValueSourceSession | ValueSourceProfile | ValueSourceTagProfile | ValueSourceDefaultProfile | ValueSourceTagCredential | ValueSourcePolicy | ValueSourceAppSettings | ValueSourceBuiltIn

class VaultEntryRequest(TypedDict):
	"""One vault entry by id."""

	id: VaultId
	"""The entry, by the id `vault.list` or `vault.find` returned."""

# Id of a vault entry; never the secret itself.
VaultId: TypeAlias = str

class VaultMatch(TypedDict):
	"""The answer to one label of `vault.find`: the id of the one entry with that label, or why there is none. Never a username, a secret or a label that was not asked for."""

	id: NotRequired[VaultId | None]
	"""The entry with the label; null unless exactly one entry has it."""
	label: str
	"""The label as asked, trimmed."""
	reason: NotRequired[VaultMatchReason | None]
	"""Why `id` is null; left out when it is set."""

# Why a label of `vault.find` has no id.
VaultMatchReason: TypeAlias = Literal["missing", "ambiguous", "unavailable"]

class VaultMatches(TypedDict):
	"""The result of `vault.find`: one match per asked label, in the order asked."""

	matches: list[VaultMatch]

class VaultRef(TypedDict):
	"""A vault entry by id, with the stored user name for the entries a script's manifest lists. It has no secret field: reading a secret is a separate, capability-gated call that no request reaches."""

	id: VaultId
	username: NotRequired[str | None]
	"""Set only for ids in the run's manifest `vault` list while the vault is unlocked."""

class VaultTags(TypedDict):
	"""The result of `vault.set_tags` and `vault.clear_tags`: the entry and the tags it has now. Never a secret, a label or a user name."""

	id: VaultId
	tags: list[str]
	"""As stored: trimmed, without repeats and sorted; empty after `vault.clear_tags`."""

# Clipboard directions a VNC session allows (deny by default, like OSC 52).
VncClipboard: TypeAlias = Literal["Off", "ToRemote", "FromRemote", "Both"]

class VncDisplayOverrides(TypedDict):
	"""VNC session settings as a session stores them; a unit left out inherits. The username is the session's own. Multi-monitor layout is VNC multi-monitor's."""

	allow_plaintext_credentials: NotRequired[bool | None]
	"""VeNCrypt Plain (no TLS) sends the password in cleartext; absent inherits (off)."""
	clipboard: NotRequired[VncClipboard | None]
	"""Which clipboard directions are enabled; absent inherits (none)."""
	scale: NotRequired[VncScaleMode | None]
	"""How the remote desktop is scaled into the tab; absent inherits (fit to tab)."""
	security: NotRequired[VncSecurityPreference | None]
	"""Which RFB security type to negotiate; absent inherits (the strongest both sides offer)."""
	username: NotRequired[str | None]
	"""Username for the types that take one (VeNCrypt Plain, Apple ARD, RA2) and for SSH jump hosts on the way; the password comes from the session's vault credential."""
	view_only: NotRequired[bool | None]
	"""Open the session in view-only mode; absent inherits (off)."""

class VncOverrides(TypedDict):
	"""VNC security and display."""

	allow_plaintext_credentials: NotRequired[bool | None]
	"""VeNCrypt Plain (no TLS) may send the password in cleartext."""
	clipboard: NotRequired[VncClipboard | None]
	scale: NotRequired[VncScaleMode | None]
	security: NotRequired[VncSecurityPreference | None]
	view_only: NotRequired[bool | None]

class VncProtocolProfile(TypedDict):
	"""The defaults of VNC sessions."""

	cleartext: NotRequired[CleartextOverrides]
	connect: NotRequired[ConnectAttemptsOverrides]
	connect_through: NotRequired[ConnectThroughOverrides]
	endpoint: NotRequired[EndpointOverrides]
	id: str
	login: NotRequired[LoginOverrides]
	name: str
	remote_desktop: NotRequired[RemoteDesktopUiOverrides]
	schema_version: int
	tab_title: NotRequired[TabTitleOverrides]
	tags: NotRequired[list[str]]
	"""A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default."""
	vnc: NotRequired[VncOverrides]

# How the remote desktop is scaled into the tab.
VncScaleMode: TypeAlias = Literal["Fit", "Smart", "Actual"]

# How a VNC session picks its security type: the strongest both sides support, or one pinned type (the connection fails if the server does not offer it).
VncSecurityPreference: TypeAlias = Literal["Auto", "None", "VncAuth", "VeNCrypt", "Tight"] | Literal["Ra2"] | Literal["Ard"] | Literal["MsLogonIi"]

class VncSessionConfig(TypedDict):
	action_bar: NotRequired[bool | None]
	"""Show the action bar over the remote desktop; absent inherits (shown)."""
	allow_cleartext_credential: NotRequired[bool | None]
	"""Whether a credential inherited from a profile may be sent over a connection that does not authenticate and encrypt it; absent inherits (off)."""
	connect_attempts: NotRequired[int | None]
	"""Total connect attempts, the first included, which also bound the reconnects of a lost connection; absent inherits (5)."""
	connect_timeout_secs: NotRequired[int | None]
	"""Seconds one connect attempt may take; absent inherits (30)."""
	credential: NotRequired[CredentialChoice | None]
	"""The vault entry holding the password; absent inherits (none)."""
	display: NotRequired[VncDisplayOverrides]
	"""Security and display; a unit left out, or the whole table, inherits."""
	host: str
	port: NotRequired[int | None]
	"""The port; absent inherits (5900)."""
	proxy: NotRequired[ProxyChoice | None]
	"""The jump host or proxy the session connects through; absent inherits (direct)."""

class VncSettings(TypedDict):
	"""The resolved values of [`VncOverrides`]."""

	allow_plaintext_credentials: bool
	"""VeNCrypt Plain (no TLS) may send the password in cleartext."""
	clipboard: VncClipboard
	scale: VncScaleMode
	security: VncSecurityPreference
	view_only: bool

class WaitForRequest(TypedDict):
	"""Waits until a terminal tab shows `pattern`, failing after `timeout_ms`, which is required."""

	pattern: str
	"""Text to wait for."""
	regex: NotRequired[bool]
	"""Treat `pattern` as a regular expression instead of literal text."""
	tab: TabId
	timeout_ms: int
	"""Required: give up after this many milliseconds (at most one day)."""

class WaitMatch(TypedDict):
	"""The text a wait-for matched."""

	text: str

# The characters besides whitespace that end a word on a double-click. Whitespace always ends a word. Empty means "not set here": a blank value read from a file or typed in an editor becomes empty, so it inherits and is never written.
WordDelimiters: TypeAlias = str

# How X11 is forwarded.
X11Mode: TypeAlias = Literal["off", "untrusted", "trusted"]

class X11Settings(TypedDict):
	"""X11 forwarding choice for a session."""

	display_override: NotRequired[str | None]
	"""Local X server in `DISPLAY` syntax, overriding discovery."""
	mode: NotRequired[X11Mode]
	screen: NotRequired[int]
	"""Screen number sent in the request (the remote `DISPLAY`'s `.N`)."""

class TransitusApi:
	def version(self) -> ApiVersion:
		"""The API version this build serves."""

class TransitusRun:
	def info(self) -> RunInfo:
		"""The calling run's own binding: its tab, whether it may act on every tab, whether a user is attending and its label. Needs no scope, as it reveals only the caller's own origin."""
	def set_progress(self, *, fraction: float | None = ..., message: str | None = ...) -> None:
		"""Tells Transitus how far the calling run is and what it is doing, shown with the run. Needs no scope. Each call replaces the previous one. A caller that is not a Transitus run is accepted and nothing is shown. Text that holds a secret handle, a secret typed in this run or a script secret it read or wrote shows `<secret>` instead."""
	def set_result(self, *, rows: builtins.list[ResultRow] = ..., sections: builtins.list[ResultSection] = ..., status: ResultStatus | None = ..., summary: str | None = ...) -> None:
		"""Tells Transitus what the calling run found, shown with the run. Needs no scope. Each call replaces the previous one. A caller that is not a Transitus run is accepted and nothing is shown. Text that holds a secret handle, a secret typed in this run or a script secret it read or wrote shows `<secret>` instead."""

class TransitusSessions:
	def list(self, *, folder: FolderId | None = ...) -> builtins.list[Session]:
		"""Saved sessions, optionally only those directly in one folder."""
	def get(self, *, id: SessionId) -> Session:
		"""One saved session, as stored: a setting the session leaves out inherits from its protocol profile and is absent here, and an explicit `"direct"`, `"none"` or `[]` is overridden to nothing."""
	def get_effective(self, *, id: SessionId) -> EffectiveSession:
		"""A saved session's settings as a connect resolves them: every unit taken from the session itself, its protocol profile or the default profile of its protocol, or the built-in baseline, with the layer each value came from. Credentials are vault ids, never secrets."""
	def create(self, *, accent: SessionAccent | None = ..., description: str = ..., folder: FolderId | None = ..., name: str, notes: str = ..., protocol: ProtocolConfig, protocol_profile: ProfileId | None = ..., scripts_read_blocked: bool = ..., tags: builtins.list[str] = ...) -> Session:
		"""Saves a new session in an existing folder or at the top level; a setting left out inherits from the session's protocol profile, and a setting an admin policy locks cannot be turned on, directly or through the profile."""
	def update(self, *, session: Session) -> Session:
		"""Replaces a saved session; fields an admin policy locks must stay unchanged, directly or through the protocol profile, and `allow_cleartext_credential` cannot be turned on from a script."""
	def move(self, *, folder: FolderId | None = ..., id: SessionId) -> Session:
		"""Moves a session to another folder or to the top level."""
	def delete(self, *, id: SessionId) -> None:
		"""Deletes a saved session; its file keeps the usual backups."""
	def connect(self, *, id: SessionId) -> TabInfo:
		"""Opens a tab for a saved session and starts connecting, as a double click in the tree does."""

class TransitusFolders:
	def list(self) -> builtins.list[Folder]:
		"""Every folder."""
	def create(self, *, name: str, parent: FolderId | None = ...) -> Folder:
		"""Creates a folder."""
	def rename(self, *, id: FolderId, name: str) -> Folder:
		"""Renames a folder."""
	def move(self, *, id: FolderId, parent: FolderId | None = ...) -> Folder:
		"""Moves a folder under another folder or to the top level; never into itself."""
	def delete(self, *, id: FolderId) -> None:
		"""Deletes an empty folder."""

class TransitusProfiles:
	def list(self, *, kind: ProfileKind) -> builtins.list[ProfileSummary]:
		"""Profiles of one kind by id and name; the built-in profile of a protocol kind is listed too."""
	def get_default(self, *, kind: ProfileKind) -> ProfileSummary | None:
		"""The default profile of a kind by id and name, or null while the kind has none. Only the button bar and the `protocol_*` kinds keep a default of their own; for a `protocol_*` kind it is the profile that sessions of that protocol inherit from when they name none. Color, highlight, keepalive and ssh_config profiles have no default of their own: it is a unit of the protocol default profiles, and asking for it fails with an error saying so."""
	def get(self, *, id: ProfileId, kind: ProfileKind) -> Profile:
		"""One saved profile in full; the built-in profile of a protocol kind is readable."""
	def create(self, *, kind: ProfileKind, profile: NewProfile) -> Profile:
		"""Saves a new profile; its name must be unused among the kind and its settings valid, as in the profile editor. A `protocol_*` profile may not turn on what an admin policy locks, make a session connect through itself or turn `allow_cleartext_credential` on."""
	def update(self, *, id: ProfileId, kind: ProfileKind, profile: Profile) -> Profile:
		"""Replaces a saved profile under the same checks as creating one; a built-in profile is refused."""
	def delete(self, *, id: ProfileId, kind: ProfileKind, replacement: ProfileId | None = ..., use_default: bool = ...) -> ProfileDeleted:
		"""Deletes a profile; while sessions use it a replacement or the default must be named, and they are pointed there first (to the default profile of the protocol for a `protocol_*` kind). A built-in profile is refused."""
	def set_default(self, *, id: ProfileId | None = ..., kind: ProfileKind) -> None:
		"""Makes a profile the default of its kind, or leaves the kind without a default. Only the button bar and the `protocol_*` kinds have one; color, highlight, keepalive and ssh_config profiles fail with an error: their default is a unit of the protocol default profiles, which `profiles.update` of a `protocol_*` profile sets."""

class TransitusTabs:
	def list(self) -> builtins.list[TabInfo]:
		"""Every open tab."""
	def disconnect(self, *, tab: TabId) -> None:
		"""Disconnects a tab and leaves it open."""
	def send_text(self, *, tab: TabId, text: str) -> SendResult:
		"""Sends text to a terminal tab as if typed, or to a VNC tab as key presses (text that is not UTF-8 is refused). Characters with no VNC key are left out and counted in `skipped`; a terminal tab skips nothing."""
	def send_keys(self, *, keys: builtins.list[str], tab: TabId) -> SendResult:
		"""Sends named keys to a terminal tab, or to a VNC tab as key presses; what a VNC desktop has no key for is left out and counted in `skipped`."""
	def read_screen(self, *, tab: TabId) -> ScreenText:
		"""The visible screen of a terminal tab. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`."""
	def read_scrollback(self, *, lines: int, tab: TabId) -> builtins.list[str]:
		"""The newest scrollback lines of a terminal tab, oldest first. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`."""
	def read_text(self, *, from_line: int | None = ..., include_screen: bool = ..., join_wrapped: bool = ..., max_bytes: int = ..., max_lines: int = ..., tab: TabId) -> TextPage:
		"""A page of a terminal tab's text (the history, and the screen when asked) from an absolute row index, so a script continues where its last read ended and learns when rows were evicted in between. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`."""
	def wait_for(self, *, pattern: str, regex: bool = ..., tab: TabId, timeout_ms: int) -> WaitMatch:
		"""Waits until a terminal tab shows a pattern, failing after the mandatory timeout. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`."""
	def run_command(self, *, command: str, max_output_bytes: int = ..., mode: RunMode = ..., secret_input: SecretInput | None = ..., shell: ShellOptions | None = ..., strip_ansi: bool = ..., tab: TabId, timeout_ms: int) -> CommandOutput:
		"""Runs a command on a terminal tab and returns what it printed, failing after the mandatory timeout: in exec mode on its own SSH channel, in shell mode typed into the tab. Remote display and file manager tabs are refused. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`."""
	def forwards(self, *, tab: TabId) -> builtins.list[ForwardInfo]:
		"""The port forwards running on a connected SSH tab, oldest first. Needs the `tabs:forward` scope. SSH tabs only; any other tab fails with `invalid_request`."""
	def add_forward(self, *, forward: PortForwardSpec, tab: TabId) -> ForwardInfo:
		"""Starts a port forward on a connected SSH tab and returns it with the port it got. Needs the `tabs:forward` scope. The forward lasts for the tab's current connection only: it is not saved to the session and a reconnect starts the saved forwards again. The administrator policy applies as for a saved forward (forwarding switched off, binds beyond loopback forbidden), at most 32 forwards run per session, and a SOCKS forward with a login reads it from the vault password entry its `credential` names, which must be unlocked; a script or a scoped token needs that entry in its `vault` list or the `credentials:assign` scope, and the scripts the entry allows apply. A held tab refuses it with `tab_busy`."""
	def remove_forward(self, *, id: int, tab: TabId) -> None:
		"""Stops a port forward of a connected SSH tab by the id `tabs.forwards` or `tabs.add_forward` returned. Needs the `tabs:forward` scope. A held tab refuses it with `tab_busy`."""

class TransitusBroadcast:
	def send(self, *, keys: bool = ..., line_ending: LineEnding | None = ..., target: BroadcastTarget, text: str) -> BroadcastResult:
		"""Sends text to several tabs at once (multi-session send); a VNC tab is typed as key presses, and one that cannot take the text is left out of the result."""

class TransitusButtonBars:
	def list(self) -> builtins.list[ButtonBarSummary]:
		"""Every button bar with its button labels."""
	def invoke(self, *, answers: dict[str, str] | None = ..., bar: ButtonBarId, button: int, tab: TabId, use_defaults: bool = ...) -> None:
		"""Runs one button of a bar against a tab, as a click does. The first chunk is written at once, also while a dialog is open; delayed sends after it wait for the dialog to close."""

class TransitusVault:
	def list(self) -> builtins.list[VaultRef]:
		"""Vault entries by id; an in-app script also gets the user name of the entries its manifest `vault` list names while the vault is unlocked. No password is ever returned."""
	def find(self, *, labels: builtins.list[str]) -> VaultMatches:
		"""Looks up vault entries by label without unlocking the vault: for each label (exact, case-sensitive after trimming) the id of the one entry that has it, or `id` null with a `reason` of `missing`, `ambiguous` (several entries share the label) or `unavailable` (the vault was not unlocked since the app started, or there is none). Labels are read when the vault is unlocked, so a rename made by another process shows after the next unlock. Only the labels asked for are answered; no list of labels, user name or secret is returned."""
	def set_tags(self, *, id: VaultId, tags: builtins.list[str]) -> VaultTags:
		"""Replaces the tags of a vault entry, the tags that pick the credential of a session that names none. Needs the `credentials:write` scope, which no other scope includes: a tag can make such a session sign in with this entry. The tags follow the rules of the session editor; an empty list is refused, `vault.clear_tags` removes them. A script or a scoped token also needs the entry in its `vault` list or the `credentials:assign` scope to add a tag, and the same for every other entry the change makes a session sign in with; the scripts those entries allow apply too. Only the tags change: the secret, label and user name stay as they are and never come back. The vault must be unlocked: a locked vault is `unavailable` (an attended run in the app asks to unlock it first, a headless run unlocks with the unattended key), an id no entry has is `not_found`."""
	def clear_tags(self, *, id: VaultId) -> VaultTags:
		"""Removes every tag of a vault entry, under the checks of `vault.set_tags` with the `credentials:write` scope: an entry that sessions sign in with once the tags are gone has to be allowed."""

class TransitusSecrets:
	def get(self, *, name: ScriptSecretName) -> ScriptSecretAnswer:
		"""The value of a script secret, a value the user stored in the vault for scripts (such as an API token). Needs the `secrets:read` scope, the name listed under the `secrets` key of the script's manifest, and the script on the secret's allowed scripts (Credentials > Script secrets), checked in that order; a script without the scope learns nothing about which secrets exist. A caller that is not a script run is refused, and so is every call while an admin policy forbids script secrets. A locked vault is `unavailable` (an attended run in the app asks to unlock it first), a name no secret has is `not_found`. The run's progress and result show `<secret>` instead of the value, and so does output the app or a headless `transitus-cli` run captures; a run forwarded by `transitus-cli` to the running app cannot hide it in its own output, so never print it."""
	def set(self, *, name: ScriptSecretName, value: ScriptSecretValue) -> ScriptSecretSaved:
		"""Creates or replaces the value of a script secret, under the checks of `secrets.get` with the `secrets:write` scope. A new secret allows only the writing script; an existing one is replaced only when its allowed scripts name the writing script, and its allowed scripts never change. Scripts cannot list, rename or delete script secrets."""

class TransitusExport:
	def write(self, *, categories: builtins.list[ExportCategory] = ..., force: bool = ..., passphrase: SecretHandle, path: str) -> ExportWritten:
		"""Writes an encrypted export file of the saved configuration, the file the Export window and `transitus-cli export` write, with the passphrase given as a secret handle. Needs the `export:write` scope. Credentials are never included; `import.apply` reads the file back. The path is absolute; a Lua or JavaScript script needs it inside its `filesystem` capability, and an existing file is replaced only with `force`. Categories left out or empty mean all of them; items an exported item uses come along."""

class TransitusImport:
	def apply(self, *, apply_settings: bool = ..., categories: builtins.list[ExportCategory] = ..., conflicts: ImportConflicts = ..., mode: ImportMode = ..., passphrase: SecretHandle, path: str) -> ImportReport:
		"""Reads an encrypted export file, with the passphrase given as a secret handle, and says what importing it would do; with `mode` `apply` it imports it. Needs the `import:write` scope, for a preview too. A preview (the default) writes nothing. An apply always asks the user to confirm in a Transitus dialog listing the counts, the conflicts and, with `apply_settings`, the settings and script settings it changes; holding the scope does not skip it, an unattended run is refused, and Cancel fails with `cancelled` and writes nothing. A headless `transitus-cli run-script` applies only when started with `--allow-import` and is refused (`permission_denied`) without it. Credentials, credential links and credential sources in the file are never imported; an item can still name a credential already saved here, which the dialog and `names_saved_credentials` count; settings an administrator manages never change and are listed in `locked`. The write is all or nothing. The path is absolute; a Lua or JavaScript script needs it inside its `filesystem` capability. Categories left out or empty mean all of them."""

class TransitusUi:
	def confirm(self, *, danger: bool = ..., default: bool | None = ..., message: str | None = ..., no_label: str | None = ..., tab: TabId | None = ..., timeout_ms: int | None = ..., title: str | None = ..., yes_label: str | None = ...) -> Confirmed:
		"""Asks the user a yes/no question in a dialog; an unattended run gets `default` or fails."""
	def select(self, *, default: str | None = ..., filter: bool = ..., message: str | None = ..., options: builtins.list[ChoiceOption], tab: TabId | None = ..., timeout_ms: int | None = ..., title: str | None = ...) -> Picked:
		"""Asks the user to pick one entry of a list; an unattended run gets `default` or fails."""
	def choose(self, *, buttons: builtins.list[ChooseButton], default: str | None = ..., message: str | None = ..., tab: TabId | None = ..., timeout_ms: int | None = ..., title: str | None = ...) -> Picked:
		"""Asks the user to press one of a few buttons; an unattended run gets `default` or fails."""
	def checklist(self, *, max: int | None = ..., message: str | None = ..., min: int | None = ..., options: builtins.list[CheckOption], tab: TabId | None = ..., timeout_ms: int | None = ..., title: str | None = ...) -> Checked:
		"""Asks the user to check entries of a list; an unattended run gets the `checked` entries or fails when none is."""
	def input(self, *, default: str | None = ..., label: str | None = ..., max_length: int | None = ..., message: str | None = ..., multiline: bool = ..., pattern: str | None = ..., placeholder: str | None = ..., tab: TabId | None = ..., timeout_ms: int | None = ..., title: str | None = ...) -> Picked:
		"""Asks the user for text; an unattended run gets `default` or fails."""
	def form(self, *, fields: builtins.list[FormField], message: str | None = ..., submit_label: str | None = ..., tab: TabId | None = ..., timeout_ms: int | None = ..., title: str | None = ...) -> FormAnswer:
		"""Asks the user to fill in a form; an unattended run gets the field defaults or fails when a required field has none."""
	def secret(self, *, confirm: bool = ..., label: str | None = ..., max_length: int | None = ..., message: str | None = ..., min_length: int | None = ..., tab: TabId | None = ..., timeout_ms: int | None = ..., title: str | None = ...) -> SecretAnswer:
		"""Asks the user for a password or other secret in a masked field and returns a handle that stands for it in this run; the script never gets the text. An unattended run fails."""

class Transitus:
	"""The client object scripts call; one attribute per namespace."""

	api: TransitusApi
	run: TransitusRun
	sessions: TransitusSessions
	folders: TransitusFolders
	profiles: TransitusProfiles
	tabs: TransitusTabs
	broadcast: TransitusBroadcast
	button_bars: TransitusButtonBars
	vault: TransitusVault
	secrets: TransitusSecrets
	export: TransitusExport
	import_: TransitusImport
	ui: TransitusUi
