// Transitus automation API 1.0 - generated from schema/api.v1.json by transitus-script; do not edit, run scripts/regenerate-api.sh.

/** An error from one API operation, the same for every language and transport. */
export interface ApiError {
	kind: ErrorKind;
	message: string;
}

/** The version of the automation API. Adding a method, an optional parameter or an event bumps `minor`; removing or changing anything existing bumps `major`, which also renames the checked-in schema file (`api.v<major>.json`). */
export interface ApiVersion {
	major: number;
	minor: number;
}

/** Id of a saved broadcast group. */
export type BroadcastGroupId = string;

export interface BroadcastRequest {
	/** Sent after `text` to complete a line; the text goes as typed when absent. */
	line_ending?: LineEnding | null;
	target: BroadcastTarget;
	text: string;
}

/** The tabs a broadcast was written to. */
export interface BroadcastResult {
	tabs: TabId[];
}

/** Which tabs a broadcast goes to. */
export type BroadcastTarget =
	| { kind: "current_tab" }
	| { kind: "all_tabs_in_window" }
	| { kind: "all_tiles_in_view" }
	| { kind: "tabs"; tabs: TabId[] }
	| { group: BroadcastGroupId; kind: "group" };

/** A single button: a label and what clicking it does (6-2). Strings are parsed when the bar is saved or loaded, see [`crate::button_bar`]. */
export interface Button {
	/** One key naming what a click does: `SendString` with the text to send (escapes, `{key:..}`, `{delay:..}` and variables as in a button bar) or `RunScriptHook` with a script hook name. */
	action: Record<string, string>;
	label: string;
}

/** A named, ordered set of buttons. */
export interface ButtonBar {
	buttons: Button[];
	id: string;
	name: string;
	schema_version: number;
}

/** Id of a button bar. */
export type ButtonBarId = string;

/** A button bar and its button labels, in order; a button is invoked by its index. */
export interface ButtonBarSummary {
	buttons: string[];
	id: ButtonBarId;
	name: string;
}

/** A terminal color scheme: the 16-color ANSI palette plus the standalone background/foreground/cursor colors. */
export interface ColorProfile {
	background: Rgb;
	cursor: Rgb;
	foreground: Rgb;
	id: string;
	name: string;
	/** Exactly 16 colors: the ANSI palette, black first. */
	palette: Rgb[];
	schema_version: number;
}

export interface CreateFolderRequest {
	name: string;
	/** The parent folder; top level when absent. */
	parent?: FolderId | null;
}

export interface CreateProfileRequest {
	kind: ProfileKind;
	/** The profile to store, of the same `kind`; it gets a new id, so the one sent is ignored. */
	profile: Profile;
}

export interface CreateSessionRequest {
	folder: FolderId;
	name: string;
	protocol: ProtocolConfig;
	tags?: string[];
}

/** Sends `payload` on `interval` once the connection has been idle for `idle_threshold`, consumed by 2-6's transport keepalive handling. */
export interface CustomKeepalive {
	idle_threshold: Duration;
	interval: Duration;
	/** One key naming the kind: `Text` with the text to send, or `Keys` with a list of key names. */
	payload: Record<string, string | string[]>;
}

export interface DeleteProfileRequest {
	id: ProfileId;
	kind: ProfileKind;
	/** While saved sessions use the profile: the profile of the same kind they use instead. */
	replacement?: ProfileId | null;
	/** While saved sessions use the profile: have them use the default instead. */
	use_default?: boolean;
}

export interface Duration {
	nanos: number;
	secs: number;
}

/** The language a script ran in. */
export type EngineId = "lua" | "javascript" | "python";

/** What went wrong, shared by API errors and script errors so callers branch on one set. */
export type ErrorKind =
	| "invalid_request"
	| "unknown_method"
	| "not_found"
	| "permission_denied"
	| "timeout"
	| "cancelled"
	| "resource_limit"
	| "unavailable"
	| "storage"
	| "script";

/** A runtime change, delivered to every subscriber (scripts, RPC clients, the GUI). Events carry ids, not contents: a subscriber reads what it needs. */
export type Event =
	| { event: "session_created"; session: SessionId }
	| { event: "session_updated"; session: SessionId }
	| { event: "session_deleted"; session: SessionId }
	| { event: "folder_created"; folder: FolderId }
	| { event: "folder_updated"; folder: FolderId }
	| { event: "folder_deleted"; folder: FolderId }
	| { event: "profile_changed"; id: ProfileId; kind: ProfileKind }
	| { event: "profile_default_changed"; kind: ProfileKind }
	| { event: "tab_opened"; tab: TabInfo }
	| { event: "tab_state_changed"; state: TabState; tab: TabId }
	| { event: "tab_closed"; tab: TabId };

/** A folder of the session tree; `parent` is null at the top level. */
export interface Folder {
	id: FolderId;
	name: string;
	parent?: FolderId | null;
}

/** Id of a session folder. */
export type FolderId = string;

export interface FolderRequest {
	id: FolderId;
}

/** One stack frame of a script error, as far as the engine reports it. */
export interface Frame {
	column?: number | null;
	function?: string | null;
	line?: number | null;
	source?: string | null;
}

/** A named, ordered set of highlight rules. Rules are a `Vec`, not a set: match precedence depends on order, so it must survive a round trip. */
export interface HighlightProfile {
	id: string;
	name: string;
	rules: HighlightRule[];
	schema_version: number;
}

/** A single highlight match rule. */
export interface HighlightRule {
	bg?: Rgb | null;
	enabled: boolean;
	fg?: Rgb | null;
	regex: string;
	/** Flags joined with ` | `: BOLD, UNDERLINE, ITALIC, STRIKETHROUGH, BLINK; empty for none. */
	style: string;
}

export interface InvokeButtonRequest {
	bar: ButtonBarId;
	/** Index of the button within the bar, from 0. */
	button: number;
	/** The tab the button acts on. */
	tab: TabId;
}

/** Keepalive behavior for a session's transport: protocol-level keepalive (for example SSH `SSH_MSG_IGNORE`), TCP-level keepalive, and/or a custom key/command sent on an idle interval. */
export interface KeepaliveProfile {
	custom?: CustomKeepalive | null;
	id: string;
	name: string;
	protocol_keepalive?: Duration | null;
	protocol_keepalive_count_max?: number | null;
	schema_version: number;
	tcp_keepalive?: Duration | null;
}

/** The line terminator a broadcast line ends with. */
export type LineEnding = "cr" | "lf" | "crlf";

export interface ListProfilesRequest {
	kind: ProfileKind;
}

export interface ListSessionsRequest {
	/** Only the sessions directly in this folder; all sessions when absent. */
	folder?: FolderId | null;
}

export interface MoveFolderRequest {
	id: FolderId;
	/** The new parent folder; top level when absent. */
	parent?: FolderId | null;
}

export interface MoveSessionRequest {
	folder: FolderId;
	id: SessionId;
}

/** Parameters of a method that takes none. */
export interface NoParams {
}

/** A whole profile exactly as it is stored, tagged by `kind`. `id` and `schema_version` are set by the API when a profile is written: whatever a caller sends for them is ignored. */
export type Profile =
	| { kind: "color"; background: Rgb; cursor: Rgb; foreground: Rgb; id: string; name: string; palette: Rgb[]; schema_version: number }
	| { kind: "highlight"; id: string; name: string; rules: HighlightRule[]; schema_version: number }
	| { kind: "keepalive"; custom?: CustomKeepalive | null; id: string; name: string; protocol_keepalive?: Duration | null; protocol_keepalive_count_max?: number | null; schema_version: number; tcp_keepalive?: Duration | null }
	| { kind: "ssh_config"; allow_legacy: boolean; ciphers: string[]; compression: string[]; host_key_algorithms: string[]; id: string; kex: string[]; macs: string[]; name: string; schema_version: number }
	| { kind: "button_bar"; buttons: Button[]; id: string; name: string; schema_version: number };

/** What deleting a profile did to the sessions that used it. */
export interface ProfileDeleted {
	/** How many sessions were pointed at the replacement (or at the default) first. */
	reassigned: number;
}

/** Id of a profile of any kind. */
export type ProfileId = string;

/** The profile types: the ones a session can refer to, and button bars. */
export type ProfileKind =
	| "color"
	| "highlight"
	| "keepalive"
	| "ssh_config"
	| "button_bar";

export interface ProfileRequest {
	id: ProfileId;
	kind: ProfileKind;
}

/** A profile by id and name, enough to point a session at it. */
export interface ProfileSummary {
	id: ProfileId;
	name: string;
}

/** Protocol settings exactly as stored for the session, tagged by `protocol`; the other fields depend on the protocol. */
export interface ProtocolConfig {
	protocol: "Ssh" | "Telnet" | "Serial" | "Rdp" | "Vnc";
	[key: string]: unknown;
}

export interface ReadScrollbackRequest {
	/** How many of the newest scrollback lines to return. */
	lines: number;
	tab: TabId;
}

export interface RenameFolderRequest {
	id: FolderId;
	name: string;
}

/** A packed 24-bit RGB color. */
export interface Rgb {
	b: number;
	g: number;
	r: number;
}

/** The visible screen of a terminal tab as text, one string per row. */
export interface ScreenText {
	cursor_column: number;
	cursor_row: number;
	lines: string[];
}

/** The one error shape every engine adapter and the out-of-process runner return, so the GUI log panel and the CLI handle a failure the same way whichever language raised it. */
export interface ScriptError {
	engine: EngineId;
	/** Innermost frame first; empty when the engine has no stack to report. */
	frames: Frame[];
	kind: ErrorKind;
	message: string;
}

export interface SendKeysRequest {
	/** Key names as in a button bar's `{key:...}`: `enter`, `ctrl-c`, `f5`, `up`. */
	keys: string[];
	tab: TabId;
}

export interface SendTextRequest {
	tab: TabId;
	/** Sent exactly as given, as if typed; add `\r` to press Enter. */
	text: string;
}

/** A saved session. */
export interface Session {
	folder: FolderId;
	id: SessionId;
	name: string;
	protocol: ProtocolConfig;
	tags: string[];
}

/** Id of a saved session. */
export type SessionId = string;

export interface SessionRequest {
	id: SessionId;
}

export interface SetDefaultProfileRequest {
	/** The new default; there is none when absent. */
	id?: ProfileId | null;
	kind: ProfileKind;
}

/** Ordered SSH algorithm preferences (KEX, host key, cipher, MAC, compression). Order matters - it is the negotiation preference list. Enforcement lands in 5-1/5-3; this only models the data. `allow_legacy` is the per-profile legacy-algorithm opt-in from `security.md` section 3: legacy algorithms are never enabled silently, only via this explicit, persistently-warned flag. */
export interface SshConfigProfile {
	allow_legacy: boolean;
	ciphers: string[];
	/** Compression algorithm names in preference order; `none` is a valid entry. Profiles saved when this was an on/off flag load as the matching canonical list. */
	compression: string[];
	host_key_algorithms: string[];
	id: string;
	kex: string[];
	macs: string[];
	name: string;
	schema_version: number;
}

/** Identifies an open tab for its lifetime; not stable across restarts (use the session id). */
export type TabId = number;

/** An open tab. */
export interface TabInfo {
	id: TabId;
	kind: TabKind;
	/** The saved session the tab was opened from; null for a quick connect. */
	session?: SessionId | null;
	state: TabState;
	title: string;
}

/** What an open tab shows. */
export type TabKind = "terminal" | "remote_display";

export interface TabRequest {
	tab: TabId;
}

/** The connection state of a tab, as the GUI shows it. */
export type TabState =
	| { state: "connecting" }
	| { state: "connected" }
	| { state: "reconnecting" }
	| { reason: string; state: "disconnected" };

export interface UpdateProfileRequest {
	id: ProfileId;
	kind: ProfileKind;
	/** The full profile as it should be stored, of the same `kind`; `id` above names the profile to replace, so the one inside is ignored. */
	profile: Profile;
}

export interface UpdateSessionRequest {
	/** The full session as it should be stored; `id` names the session to replace. */
	session: Session;
}

/** Id of a vault entry; never the secret itself. */
export type VaultId = string;

/** A vault entry by id only. It has no secret field: reading a secret is a separate, capability-gated call that no request reaches. */
export interface VaultRef {
	id: VaultId;
}

/** Waits until a terminal tab shows `pattern`, failing after `timeout_ms`, which is required. */
export interface WaitForRequest {
	/** Text to wait for. */
	pattern: string;
	/** Treat `pattern` as a regular expression instead of literal text. */
	regex?: boolean;
	tab: TabId;
	/** Required: give up after this many milliseconds (at most one day). */
	timeout_ms: number;
}

/** The text a wait-for matched. */
export interface WaitMatch {
	text: string;
}

/** A TCP endpoint and what to send to it. */
export interface ExchangeParams {
	/** Sent after connecting, before the sending side is closed. */
	data?: string;
	/** With `port`, an endpoint listed in the manifest's `network`. */
	host: string;
	port: number;
	/** Bounded by the run's own time limit. */
	timeout_ms: number;
}

/** A program to run and its arguments. */
export interface ExecParams {
	args?: string[];
	/** Exactly as listed in the manifest's `exec`; it is started without a shell. */
	program: string;
}

/** What a finished command returned; `status` is null when a signal ended it. */
export interface ExecResult {
	status?: number | null;
	stderr: string;
	stdout: string;
}

/** The file or folder an operation works on. */
export interface PathParams {
	/** Inside a folder of the manifest's `filesystem`; a relative path starts at the script's folder. */
	path: string;
}

/** The vault entry to read. */
export interface ResolveParams {
	/** Must be listed in the manifest's `vault`. */
	id: VaultId;
}

/** A file and its new content. */
export interface WriteParams {
	/** Inside a folder of the manifest's `filesystem`; a relative path starts at the script's folder. */
	path: string;
	/** The whole new content of the file. */
	text: string;
}

/** A vault secret from `transitus.vault.resolve`: it prints as `<secret>`, cannot be turned into other text and is accepted only as the `text` of `tabs.send_text`. */
export interface Secret {
	toString(): "<secret>";
}

/** The global `transitus` object scripts call; every method returns a Promise. */
export interface Transitus {
	/** The run's arguments, the `KEY=VALUE` pairs of `transitus-cli run-script --arg`; empty when started from the Scripts panel. */
	args: Record<string, string>;
	api: {
		/** The API version this build serves. */
		version(): Promise<ApiVersion>;
	};
	sessions: {
		/** Saved sessions, optionally only those directly in one folder. */
		list(params?: ListSessionsRequest): Promise<Session[]>;
		/** One saved session. */
		get(params: SessionRequest): Promise<Session>;
		/** Saves a new session in an existing folder. */
		create(params: CreateSessionRequest): Promise<Session>;
		/** Replaces a saved session; fields an admin policy locks must stay unchanged. */
		update(params: UpdateSessionRequest): Promise<Session>;
		/** Moves a session to another folder. */
		move(params: MoveSessionRequest): Promise<Session>;
		/** Deletes a saved session; its file keeps the usual backups. */
		delete(params: SessionRequest): Promise<void>;
		/** Opens a tab for a saved session and starts connecting, as a double click in the tree does. */
		connect(params: SessionRequest): Promise<TabInfo>;
	};
	folders: {
		/** Every folder. */
		list(): Promise<Folder[]>;
		/** Creates a folder. */
		create(params: CreateFolderRequest): Promise<Folder>;
		/** Renames a folder. */
		rename(params: RenameFolderRequest): Promise<Folder>;
		/** Moves a folder under another folder or to the top level; never into itself. */
		move(params: MoveFolderRequest): Promise<Folder>;
		/** Deletes an empty folder. */
		delete(params: FolderRequest): Promise<void>;
	};
	profiles: {
		/** Profiles of one kind by id and name. */
		list(params: ListProfilesRequest): Promise<ProfileSummary[]>;
		/** One saved profile in full. */
		get(params: ProfileRequest): Promise<Profile>;
		/** Saves a new profile; its name must be unused among the kind and its settings valid, as in the profile editor. */
		create(params: CreateProfileRequest): Promise<Profile>;
		/** Replaces a saved profile under the same checks as creating one. */
		update(params: UpdateProfileRequest): Promise<Profile>;
		/** Deletes a profile; while sessions use it a replacement or the default must be named, and they are pointed there first. */
		delete(params: DeleteProfileRequest): Promise<ProfileDeleted>;
		/** Makes a profile the default of its kind, or leaves the kind without a default. */
		set_default(params: SetDefaultProfileRequest): Promise<void>;
	};
	tabs: {
		/** Every open tab. */
		list(): Promise<TabInfo[]>;
		/** Disconnects a tab and leaves it open. */
		disconnect(params: TabRequest): Promise<void>;
		/** Sends text to a terminal tab as if typed. */
		send_text(params: SendTextRequest): Promise<void>;
		/** Sends named keys to a terminal tab. */
		send_keys(params: SendKeysRequest): Promise<void>;
		/** The visible screen of a terminal tab. */
		read_screen(params: TabRequest): Promise<ScreenText>;
		/** The newest scrollback lines of a terminal tab, oldest first. */
		read_scrollback(params: ReadScrollbackRequest): Promise<string[]>;
		/** Waits until a terminal tab shows a pattern, failing after the mandatory timeout. */
		wait_for(params: WaitForRequest): Promise<WaitMatch>;
	};
	broadcast: {
		/** Sends text to several tabs at once (multi-session send). */
		send(params: BroadcastRequest): Promise<BroadcastResult>;
	};
	button_bars: {
		/** Every button bar with its button labels. */
		list(): Promise<ButtonBarSummary[]>;
		/** Runs one button of a bar against a tab, as a click does. */
		invoke(params: InvokeButtonRequest): Promise<void>;
	};
	vault: {
		/** Vault entries by id; secrets are never returned. */
		list(): Promise<VaultRef[]>;
		/** Reads the secret of a vault entry. The secret is opaque: it prints as `<secret>` and is accepted only as the `text` of `tabs.send_text`. Needs a matching `vault` entry in the script's manifest; fails with `permission_denied` without one. */
		resolve(params: ResolveParams): Promise<Secret>;
	};
	fs: {
		/** Reads a UTF-8 text file of up to 4 MiB. Needs a matching `filesystem` entry in the script's manifest; fails with `permission_denied` without one. */
		read(params: PathParams): Promise<string>;
		/** Writes text to a file, replacing its content. Needs a matching `filesystem` entry in the script's manifest; fails with `permission_denied` without one. */
		write(params: WriteParams): Promise<void>;
		/** The sorted names in a folder; a very large folder is cut off. Needs a matching `filesystem` entry in the script's manifest; fails with `permission_denied` without one. */
		list(params: PathParams): Promise<string[]>;
	};
	process: {
		/** Runs a program without a shell and waits for it to end; stdout and stderr are each kept up to 4 MiB. The program is killed with every process it started when the run is cancelled or out of time; what it leaves running after it exits is killed too. Needs a matching `exec` entry in the script's manifest; fails with `permission_denied` without one. */
		exec(params: ExecParams): Promise<ExecResult>;
	};
	net: {
		/** Connects over TCP, sends `data`, closes the sending side and returns everything the peer sends until it closes, up to 4 MiB. Needs a matching `network` entry in the script's manifest; fails with `permission_denied` without one. */
		tcp_exchange(params: ExchangeParams): Promise<string>;
	};
}

declare global {
	const transitus: Transitus;

	// Merges with the Console type of the DOM or Node libraries when a project has one.
	interface Console {
		/** Writes the values as one line of the run's log. */
		log(...values: unknown[]): void;
		/** Writes the values as one line of the run's log. */
		info(...values: unknown[]): void;
		/** Writes the values as one line of the run's log. */
		warn(...values: unknown[]): void;
		/** Writes the values as one line of the run's log. */
		error(...values: unknown[]): void;
		/** Writes the values as one line of the run's log. */
		debug(...values: unknown[]): void;
	}
	var console: Console;
}
