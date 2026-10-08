# Transitus automation API 1.0 - generated from schema/api.v1.json by transitus-script; do not edit, run scripts/regenerate-api.sh.

import builtins
from typing import Any, Literal, NotRequired, TypeAlias, TypedDict

class ApiError(TypedDict):
	"""An error from one API operation, the same for every language and transport."""

	kind: ErrorKind
	message: str

class ApiVersion(TypedDict):
	"""The version of the automation API. Adding a method, an optional parameter or an event bumps `minor`; removing or changing anything existing bumps `major`, which also renames the checked-in schema file (`api.v<major>.json`)."""

	major: int
	minor: int

# Id of a saved broadcast group.
BroadcastGroupId: TypeAlias = str

class BroadcastRequest(TypedDict):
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
	"""A single button: a label and what clicking it does (6-2). Strings are parsed when the bar is saved or loaded, see [`crate::button_bar`]."""

	action: dict[str, str]
	"""One key naming what a click does: `SendString` with the text to send (escapes, `{key:..}`, `{delay:..}` and variables as in a button bar) or `RunScriptHook` with a script hook name."""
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

class CreateFolderRequest(TypedDict):
	name: str
	parent: NotRequired[FolderId | None]
	"""The parent folder; top level when absent."""

class CreateProfileRequest(TypedDict):
	kind: ProfileKind
	profile: Profile
	"""The profile to store, of the same `kind`; it gets a new id, so the one sent is ignored."""

class CreateSessionRequest(TypedDict):
	folder: FolderId
	name: str
	protocol: ProtocolConfig
	tags: NotRequired[list[str]]

class CustomKeepalive(TypedDict):
	"""Sends `payload` on `interval` once the connection has been idle for `idle_threshold`, consumed by 2-6's transport keepalive handling."""

	idle_threshold: Duration
	interval: Duration
	payload: dict[str, str | list[str]]
	"""One key naming the kind: `Text` with the text to send, or `Keys` with a list of key names."""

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

# The language a script ran in.
EngineId: TypeAlias = Literal["lua", "javascript", "python"]

# What went wrong, shared by API errors and script errors so callers branch on one set.
ErrorKind: TypeAlias = Literal["invalid_request", "unknown_method", "not_found", "permission_denied", "timeout", "cancelled", "resource_limit", "unavailable", "storage", "script"]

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

class Folder(TypedDict):
	"""A folder of the session tree; `parent` is null at the top level."""

	id: FolderId
	name: str
	parent: NotRequired[FolderId | None]

# Id of a session folder.
FolderId: TypeAlias = str

class FolderRequest(TypedDict):
	id: FolderId

class Frame(TypedDict):
	"""One stack frame of a script error, as far as the engine reports it."""

	column: NotRequired[int | None]
	function: NotRequired[str | None]
	line: NotRequired[int | None]
	source: NotRequired[str | None]

class HighlightProfile(TypedDict):
	"""A named, ordered set of highlight rules. Rules are a `Vec`, not a set: match precedence depends on order, so it must survive a round trip."""

	id: str
	name: str
	rules: list[HighlightRule]
	schema_version: int

class HighlightRule(TypedDict):
	"""A single highlight match rule."""

	bg: NotRequired[Rgb | None]
	enabled: bool
	fg: NotRequired[Rgb | None]
	regex: str
	style: str
	"""Flags joined with ` | `: BOLD, UNDERLINE, ITALIC, STRIKETHROUGH, BLINK; empty for none."""

class InvokeButtonRequest(TypedDict):
	bar: ButtonBarId
	button: int
	"""Index of the button within the bar, from 0."""
	tab: TabId
	"""The tab the button acts on."""

class KeepaliveProfile(TypedDict):
	"""Keepalive behavior for a session's transport: protocol-level keepalive (for example SSH `SSH_MSG_IGNORE`), TCP-level keepalive, and/or a custom key/command sent on an idle interval."""

	custom: NotRequired[CustomKeepalive | None]
	id: str
	name: str
	protocol_keepalive: NotRequired[Duration | None]
	protocol_keepalive_count_max: NotRequired[int | None]
	schema_version: int
	tcp_keepalive: NotRequired[Duration | None]

# The line terminator a broadcast line ends with.
LineEnding: TypeAlias = Literal["cr", "lf", "crlf"]

class ListProfilesRequest(TypedDict):
	kind: ProfileKind

class ListSessionsRequest(TypedDict):
	folder: NotRequired[FolderId | None]
	"""Only the sessions directly in this folder; all sessions when absent."""

class MoveFolderRequest(TypedDict):
	id: FolderId
	parent: NotRequired[FolderId | None]
	"""The new parent folder; top level when absent."""

class MoveSessionRequest(TypedDict):
	folder: FolderId
	id: SessionId

class NoParams(TypedDict):
	"""Parameters of a method that takes none."""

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
	schema_version: int
	tcp_keepalive: NotRequired[Duration | None]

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

# A whole profile exactly as it is stored, tagged by `kind`. `id` and `schema_version` are set by the API when a profile is written: whatever a caller sends for them is ignored.
Profile: TypeAlias = ProfileColor | ProfileHighlight | ProfileKeepalive | ProfileSshConfig | ProfileButtonBar

class ProfileDeleted(TypedDict):
	"""What deleting a profile did to the sessions that used it."""

	reassigned: int
	"""How many sessions were pointed at the replacement (or at the default) first."""

# Id of a profile of any kind.
ProfileId: TypeAlias = str

# The profile types: the ones a session can refer to, and button bars.
ProfileKind: TypeAlias = Literal["color", "highlight", "keepalive", "ssh_config", "button_bar"]

class ProfileRequest(TypedDict):
	id: ProfileId
	kind: ProfileKind

class ProfileSummary(TypedDict):
	"""A profile by id and name, enough to point a session at it."""

	id: ProfileId
	name: str

# Protocol settings exactly as stored for the session, tagged by `protocol`; the other fields depend on the protocol.
ProtocolConfig: TypeAlias = dict[str, Any]

class ReadScrollbackRequest(TypedDict):
	lines: int
	"""How many of the newest scrollback lines to return."""
	tab: TabId

class RenameFolderRequest(TypedDict):
	id: FolderId
	name: str

class Rgb(TypedDict):
	"""A packed 24-bit RGB color."""

	b: int
	g: int
	r: int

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

class SendKeysRequest(TypedDict):
	keys: list[str]
	"""Key names as in a button bar's `{key:...}`: `enter`, `ctrl-c`, `f5`, `up`."""
	tab: TabId

class SendTextRequest(TypedDict):
	tab: TabId
	text: str
	"""Sent exactly as given, as if typed; add `\\r` to press Enter."""

class Session(TypedDict):
	"""A saved session."""

	folder: FolderId
	id: SessionId
	name: str
	protocol: ProtocolConfig
	tags: list[str]

# Id of a saved session.
SessionId: TypeAlias = str

class SessionRequest(TypedDict):
	id: SessionId

class SetDefaultProfileRequest(TypedDict):
	id: NotRequired[ProfileId | None]
	"""The new default; there is none when absent."""
	kind: ProfileKind

class SshConfigProfile(TypedDict):
	"""Ordered SSH algorithm preferences (KEX, host key, cipher, MAC, compression). Order matters - it is the negotiation preference list. Enforcement lands in 5-1/5-3; this only models the data. `allow_legacy` is the per-profile legacy-algorithm opt-in from `security.md` section 3: legacy algorithms are never enabled silently, only via this explicit, persistently-warned flag."""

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

# Identifies an open tab for its lifetime; not stable across restarts (use the session id).
TabId: TypeAlias = int

class TabInfo(TypedDict):
	"""An open tab."""

	id: TabId
	kind: TabKind
	session: NotRequired[SessionId | None]
	"""The saved session the tab was opened from; null for a quick connect."""
	state: TabState
	title: str

# What an open tab shows.
TabKind: TypeAlias = Literal["terminal", "remote_display"]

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

class UpdateProfileRequest(TypedDict):
	id: ProfileId
	kind: ProfileKind
	profile: Profile
	"""The full profile as it should be stored, of the same `kind`; `id` above names the profile to replace, so the one inside is ignored."""

class UpdateSessionRequest(TypedDict):
	session: Session
	"""The full session as it should be stored; `id` names the session to replace."""

# Id of a vault entry; never the secret itself.
VaultId: TypeAlias = str

class VaultRef(TypedDict):
	"""A vault entry by id only. It has no secret field: reading a secret is a separate, capability-gated call that no request reaches."""

	id: VaultId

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

class TransitusApi:
	def version(self) -> ApiVersion:
		"""The API version this build serves."""

class TransitusSessions:
	def list(self, *, folder: FolderId | None = ...) -> builtins.list[Session]:
		"""Saved sessions, optionally only those directly in one folder."""
	def get(self, *, id: SessionId) -> Session:
		"""One saved session."""
	def create(self, *, folder: FolderId, name: str, protocol: ProtocolConfig, tags: builtins.list[str] = ...) -> Session:
		"""Saves a new session in an existing folder."""
	def update(self, *, session: Session) -> Session:
		"""Replaces a saved session; fields an admin policy locks must stay unchanged."""
	def move(self, *, folder: FolderId, id: SessionId) -> Session:
		"""Moves a session to another folder."""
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
		"""Profiles of one kind by id and name."""
	def get(self, *, id: ProfileId, kind: ProfileKind) -> Profile:
		"""One saved profile in full."""
	def create(self, *, kind: ProfileKind, profile: Profile) -> Profile:
		"""Saves a new profile; its name must be unused among the kind and its settings valid, as in the profile editor."""
	def update(self, *, id: ProfileId, kind: ProfileKind, profile: Profile) -> Profile:
		"""Replaces a saved profile under the same checks as creating one."""
	def delete(self, *, id: ProfileId, kind: ProfileKind, replacement: ProfileId | None = ..., use_default: bool = ...) -> ProfileDeleted:
		"""Deletes a profile; while sessions use it a replacement or the default must be named, and they are pointed there first."""
	def set_default(self, *, id: ProfileId | None = ..., kind: ProfileKind) -> None:
		"""Makes a profile the default of its kind, or leaves the kind without a default."""

class TransitusTabs:
	def list(self) -> builtins.list[TabInfo]:
		"""Every open tab."""
	def disconnect(self, *, tab: TabId) -> None:
		"""Disconnects a tab and leaves it open."""
	def send_text(self, *, tab: TabId, text: str) -> None:
		"""Sends text to a terminal tab as if typed."""
	def send_keys(self, *, keys: builtins.list[str], tab: TabId) -> None:
		"""Sends named keys to a terminal tab."""
	def read_screen(self, *, tab: TabId) -> ScreenText:
		"""The visible screen of a terminal tab."""
	def read_scrollback(self, *, lines: int, tab: TabId) -> builtins.list[str]:
		"""The newest scrollback lines of a terminal tab, oldest first."""
	def wait_for(self, *, pattern: str, regex: bool = ..., tab: TabId, timeout_ms: int) -> WaitMatch:
		"""Waits until a terminal tab shows a pattern, failing after the mandatory timeout."""

class TransitusBroadcast:
	def send(self, *, line_ending: LineEnding | None = ..., target: BroadcastTarget, text: str) -> BroadcastResult:
		"""Sends text to several tabs at once (multi-session send)."""

class TransitusButtonBars:
	def list(self) -> builtins.list[ButtonBarSummary]:
		"""Every button bar with its button labels."""
	def invoke(self, *, bar: ButtonBarId, button: int, tab: TabId) -> None:
		"""Runs one button of a bar against a tab, as a click does."""

class TransitusVault:
	def list(self) -> builtins.list[VaultRef]:
		"""Vault entries by id; secrets are never returned."""

class Transitus:
	"""The client object scripts call; one attribute per namespace."""

	api: TransitusApi
	sessions: TransitusSessions
	folders: TransitusFolders
	profiles: TransitusProfiles
	tabs: TransitusTabs
	broadcast: TransitusBroadcast
	button_bars: TransitusButtonBars
	vault: TransitusVault
