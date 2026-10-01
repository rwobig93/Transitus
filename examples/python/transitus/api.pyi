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

# Id of a button bar.
ButtonBarId: TypeAlias = str

class ButtonBarSummary(TypedDict):
	"""A button bar and its button labels, in order; a button is invoked by its index."""

	buttons: list[str]
	id: ButtonBarId
	name: str

class CreateFolderRequest(TypedDict):
	name: str
	parent: NotRequired[FolderId | None]
	"""The parent folder; top level when absent."""

class CreateSessionRequest(TypedDict):
	folder: FolderId
	name: str
	protocol: ProtocolConfig
	tags: NotRequired[list[str]]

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
Event: TypeAlias = EventSessionCreated | EventSessionUpdated | EventSessionDeleted | EventFolderCreated | EventFolderUpdated | EventFolderDeleted | EventTabOpened | EventTabStateChanged | EventTabClosed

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

class InvokeButtonRequest(TypedDict):
	bar: ButtonBarId
	button: int
	"""Index of the button within the bar, from 0."""
	tab: TabId
	"""The tab the button acts on."""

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

# Id of a profile of any kind.
ProfileId: TypeAlias = str

# The profile types a session can refer to.
ProfileKind: TypeAlias = Literal["color", "highlight", "keepalive", "ssh_config"]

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
