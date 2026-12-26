// Transitus automation API 1.8 - generated from schema/api.v1.json by transitus-script; do not edit, run scripts/regenerate-api.sh.

/** Starts a port forward on a connected SSH tab. */
export interface AddForwardRequest {
	/** The forward, as a saved session stores it. A SOCKS forward that asks for a login names the vault password entry it reads it from (`credential`); a login is never typed into the call. */
	forward: PortForwardSpec;
	tab: TabId;
}

export type AlgorithmChoice = string | InlineAlgorithms;

/** An error from one API operation, the same for every language and transport. */
export interface ApiError {
	kind: ErrorKind;
	message: string;
}

/** The version of the automation API. Adding a method, an optional parameter or an event bumps `minor`, and so does a result that was empty (null) gaining fields, since no client could read anything from it; removing or changing anything else that exists bumps `major`, which also renames the checked-in schema file (`api.v<major>.json`). The number counts releases: any number of additions between two releases share one minor bump. A security fix is the exception: it may refuse a call that an earlier minor accepted, without a major bump. */
export interface ApiVersion {
	major: number;
	minor: number;
}

/** Id of a saved broadcast group. */
export type BroadcastGroupId = string;

export interface BroadcastRequest {
	/** Reads `text` for `{key:NAME}` tokens as the Send to several sessions panel does, with `{{` and `}}` as literal braces; cannot be combined with `line_ending`. Off by default. */
	keys?: boolean;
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
	/** The active tab of the focused tile. */
	| { kind: "current_tab" }
	/** Every session tab of the focused window. */
	| { kind: "all_tabs_in_window" }
	/** The tab showing in each tile. */
	| { kind: "all_tiles_in_view" }
	/** These tabs. */
	| { kind: "tabs"; tabs: TabId[] }
	/** The tabs of a saved broadcast group's sessions. */
	| { group: BroadcastGroupId; kind: "group" };

/** A single button: a label and what clicking it does. Strings are parsed when the bar is saved or loaded, see [`crate::button_bar`]. */
export interface Button {
	/** One key naming what a click does: `SendString` with the text to send (escapes, `{key:..}`, `{delay:..}` and variables as in a button bar) or `RunScriptHook` with a script hook name. */
	action: Record<string, string>;
	/** Fixed `name=value` arguments a `RunScriptHook` button gives its script as `args`, as `["mode=quick"]`; at most 8, names unique, no credential-like names, values literal. */
	hook_args?: string[];
	/** A `RunScriptHook` button shows the script's parameter form when pressed, with `hook_args` filled in, instead of running at once. Refused on a `SendString` button. */
	hook_ask?: boolean;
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

/** One entry of a check/uncheck list. */
export interface CheckOption {
	/** Starts checked. */
	checked?: boolean | null;
	description?: string | null;
	disabled?: boolean | null;
	/** What the dialog shows; the value when absent. */
	label?: string | null;
	/** What the script receives when this entry is checked. */
	value: string;
}

/** The answer to `ui.checklist`; `values` (in option order) is present only when `submitted`. */
export interface Checked {
	/** False when the user dismissed the dialog. */
	submitted: boolean;
	values?: string[] | null;
}

/** Asks the user to check entries of a list; takes the common `ui.*` fields (see `ui.confirm`). */
export interface ChecklistRequest {
	/** The most entries to check. */
	max?: number | null;
	message?: string | null;
	/** The fewest entries to check. */
	min?: number | null;
	/** 1 to 200 entries with unique values; those `checked` start checked and are the answer of an unattended run. */
	options: CheckOption[];
	tab?: TabId | null;
	/** Give up after this many milliseconds (at most one day). */
	timeout_ms?: number | null;
	title?: string | null;
}

/** One entry of a single-selection list. */
export interface ChoiceOption {
	description?: string | null;
	/** Shown but not pickable. */
	disabled?: boolean | null;
	/** What the dialog shows; the value when absent. */
	label?: string | null;
	/** What the script receives when this entry is picked. */
	value: string;
}

/** One button of a choose dialog. */
export interface ChooseButton {
	/** Styled as a destructive action. */
	danger?: boolean | null;
	/** What the button shows; the value when absent. */
	label?: string | null;
	/** What the script receives when this button is pressed. */
	value: string;
}

/** Asks the user to press one of 2 to 6 buttons; takes the common `ui.*` fields (see `ui.confirm`). */
export interface ChooseRequest {
	/** 2 to 6 buttons with unique values. */
	buttons: ChooseButton[];
	/** The answer of an unattended run. */
	default?: string | null;
	message?: string | null;
	tab?: TabId | null;
	/** Give up after this many milliseconds (at most one day). */
	timeout_ms?: number | null;
	title?: string | null;
}

/** Whether a Telnet, FTP or VNC session may send a credential and user name it inherits from a profile over a connection that does not encrypt them. A credential the session sets itself is not governed by it. */
export interface CleartextOverrides {
	allow_cleartext_credential?: boolean | null;
}

/** The resolved values of [`CleartextOverrides`]. */
export interface CleartextSettings {
	allow_cleartext_credential: boolean;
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

export type ColorProfileChoice = "off" | string;

/** How `tabs.run_command` ran a command. */
export type CommandMode =
	/** On its own SSH exec channel beside the tab's shell: separate output streams and an exit status, but not the shell's directory, environment or sudo state. */
	| "exec"
	/** Typed into the tab's terminal, as a user would; the one terminal stream is `stdout`. */
	| "shell";

/** What a command run by `tabs.run_command` printed. In shell mode `stdout` is the one terminal stream and `stderr` is empty. */
export interface CommandOutput {
	completed_by: CompletedBy;
	/** The exit status: set in exec mode when the command exited with one, and in shell mode only when the marker ended the command. */
	exit_status?: number | null;
	mode: CommandMode;
	/** Exec mode: the name of the signal that ended the command, such as `TERM`. */
	signal?: string | null;
	stderr: string;
	stdout: string;
	/** Output beyond `max_output_bytes` was dropped. */
	truncated: boolean;
}

/** What told `tabs.run_command` that the command had finished. */
export type CompletedBy =
	/** Exec mode: the command exited. */
	| "exit"
	/** Shell mode: the status line printed after the command. */
	| "marker"
	/** Shell mode: the prompt came back. */
	| "prompt"
	/** Shell mode: the tab printed nothing for `idle_ms`. */
	| "idle";

/** Asks a yes/no question. Every `ui.*` request takes the optional `title` (at most 120 characters), `message` (at most 4000), `tab` (opens the dialog in the window showing that tab; the most recently used window when absent) and `timeout_ms` (1 to 86 400 000; without it only the run's own limit bounds the wait). All text is shown as plain text. */
export interface ConfirmRequest {
	/** Yes is a destructive action: it is styled as one and No has the initial focus. */
	danger?: boolean;
	/** The answer of an unattended run. */
	default?: boolean | null;
	message?: string | null;
	/** The No button's text. */
	no_label?: string | null;
	tab?: TabId | null;
	/** Give up after this many milliseconds (at most one day). */
	timeout_ms?: number | null;
	title?: string | null;
	/** The Yes button's text. */
	yes_label?: string | null;
}

/** The answer to `ui.confirm`; No, Escape and closing the dialog are `false`. */
export interface Confirmed {
	confirmed: boolean;
}

/** How long one connect attempt may take and how many attempts are made (every protocol that dials out). For RDP and VNC the attempts also bound the reconnects after a lost connection. */
export interface ConnectAttemptsOverrides {
	/** Total attempts, the first included; used clamped to [`ConnectAttemptsSettings::ATTEMPTS`]. */
	attempts?: number | null;
	/** Seconds one attempt may take; used clamped to [`ConnectAttemptsSettings::TIMEOUT_SECS`]. */
	timeout_secs?: number | null;
}

/** The resolved values of [`ConnectAttemptsOverrides`]. */
export interface ConnectAttemptsSettings {
	/** Total attempts, the first included; used clamped to [`ConnectAttemptsSettings::ATTEMPTS`]. */
	attempts: number;
	/** Seconds one attempt may take; used clamped to [`ConnectAttemptsSettings::TIMEOUT_SECS`]. */
	timeout_secs: number;
}

/** The hop a network session connects through (every protocol but serial). */
export interface ConnectThroughOverrides {
	proxy?: ProxyChoice | null;
}

/** The resolved values of [`ConnectThroughOverrides`]. */
export interface ConnectThroughSettings {
	proxy: ProxyChoice;
}

export interface CreateFolderRequest {
	name: string;
	/** The parent folder; top level when absent. */
	parent?: FolderId | null;
}

export interface CreateProfileRequest {
	kind: ProfileKind;
	/** The profile to store, of the same `kind`; it gets a new id and the current schema version, so `id` and `schema_version` may be left out and are ignored when sent. */
	profile: NewProfile;
}

export interface CreateSessionRequest {
	/** The color marking the session's tabs and row in the session tree: `red`, `orange`, `yellow`, `green`, `teal`, `blue`, `purple`, `pink`, `gray` or a custom `#rrggbb` color; none when absent. */
	accent?: SessionAccent | null;
	/** One line summarising the session; line breaks are replaced by spaces when saved. */
	description?: string;
	/** The folder to save the session in; top level when absent. */
	folder?: FolderId | null;
	name: string;
	/** Free-form notes; may span several lines. */
	notes?: string;
	protocol: ProtocolConfig;
	/** The protocol profile of the session's protocol to inherit from; the default profile of that protocol when absent. */
	protocol_profile?: ProfileId | null;
	/** True to keep scripts, the command line and the API from reading the text of the session's tabs; scripts may read when absent. */
	scripts_read_blocked?: boolean;
	tags?: string[];
}

export type CredentialChoice = "none" | VaultId;

/** Sends `payload` on `interval` once the connection has been idle for `idle_threshold`, consumed by the transport keepalive handling. */
export interface CustomKeepalive {
	idle_threshold: Duration;
	interval: Duration;
	/** One key naming the kind: `Text` with the text to send, or `Keys` with a list of key names. */
	payload: Record<string, string | string[]>;
}

export type DataBits = "Five" | "Six" | "Seven" | "Eight";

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

/** The profile a session inherits from. */
export type EffectiveParent =
	/** The profile the session names. */
	| { id: ProfileId; kind: "profile"; name: string }
	/** The profile of the session's protocol its tag `tag` applies, as the session names none. */
	| { id: ProfileId; kind: "tag_profile"; name: string; tag: string }
	/** The default profile of the session's protocol, as the session names none. */
	| { id: ProfileId; kind: "default_profile"; name: string }
	/** No profile: the built-in baseline only. */
	| { kind: "none" };

/** A saved session's settings as a connect resolves them. */
export interface EffectiveSession {
	/** The device of a serial session; null for the others. */
	device?: string | null;
	/** The host of a network session; null for serial. */
	host?: string | null;
	id: SessionId;
	name: string;
	/** What the user should know about the resolution, such as a named profile that is gone. */
	notices: string[];
	/** The profile the values not set by the session itself come from first. */
	parent: EffectiveParent;
	protocol: ProfileProtocol;
	/** Every unit resolved, by group. */
	settings: EffectiveSettings;
	/** The source of every unit, flat: the key is `<group>.<unit>` where the group is a key of `settings` (`endpoint.port`, `login.credential`, `terminal.cursor_blink`). */
	sources: Record<string, ValueSource>;
}

/** The resolved value of every unit of the groups the session's protocol uses; a group the protocol does not use is left out. Credentials are vault ids, never secrets. */
export interface EffectiveSettings {
	/** Whether an inherited credential may cross an unencrypted connection. */
	cleartext?: CleartextSettings | null;
	/** How long one connect attempt may take (`timeout_secs`) and how many attempts are made (`attempts`); left out for serial and local shell sessions, which never dial out. */
	connect?: ConnectAttemptsSettings | null;
	/** Direct, or the jump host or proxy the session connects through. */
	connect_through?: ConnectThroughSettings | null;
	/** The port. */
	endpoint?: EndpointSettings | null;
	ftp?: FtpSettings | null;
	/** The keepalive profile. */
	keepalive?: KeepaliveSettings | null;
	/** The user name and the credential. */
	login: LoginSettings;
	rdp?: RdpSettings | null;
	/** The remote desktop action bar. */
	remote_desktop?: RemoteDesktopUiSettings | null;
	/** The line settings of a serial session. */
	serial?: SerialLineSettings | null;
	/** How an SSH, SFTP or SCP session negotiates the connection. */
	ssh?: SshConnectionSettings | null;
	/** The file transfer mode and the forwards of an SSH session. */
	ssh_extras?: SshExtrasSettings | null;
	/** The tab title. */
	tab_title: TabTitleSettings;
	telnet?: TelnetSettings | null;
	/** The color and highlight profiles, logging and the terminal behaviour. */
	terminal?: TerminalGroupSettings | null;
	/** How many file transfers run at once (`transfer_limit`: a count from 1 to 64, or `"unlimited"`) for SSH, SFTP, SCP and FTP sessions. */
	transfer?: TransferSettings | null;
	/** The terminal font, spacing and bold options. */
	typography?: TypographyGroupSettings | null;
	vnc?: VncSettings | null;
}

/** Where a network session connects (every protocol but serial). */
export interface EndpointOverrides {
	/** Resolves to nothing only for FTP, whose port follows its resolved security. */
	port?: number | null;
}

/** The resolved values of [`EndpointOverrides`]. */
export interface EndpointSettings {
	/** Resolves to nothing only for FTP, whose port follows its resolved security. */
	port?: number | null;
}

/** The language a script ran in. */
export type EngineId = "lua" | "javascript" | "python";

/** What went wrong, shared by API errors and script errors so callers branch on one set. */
export type ErrorKind =
	/** Parameters are missing, malformed or out of range. */
	| "invalid_request"
	/** No method has the requested name. */
	| "unknown_method"
	/** The session, folder, tab or other entity does not exist. */
	| "not_found"
	/** A capability, admin policy or token scope forbids the operation. */
	| "permission_denied"
	/** A wait or other bounded operation ran out of time. */
	| "timeout"
	/** The caller's cancellation token fired. */
	| "cancelled"
	/** A script exceeded its memory, instruction or wall-clock limit. */
	| "resource_limit"
	/** The operation needs something that is not there right now (no GUI, tab not connected). */
	| "unavailable"
	/** Reading or writing the session store failed. */
	| "storage"
	/** The script itself failed: syntax error, uncaught exception, non-zero exit. */
	| "script"
	/** The run is bound to no tab, so it may not act on one: start it from a tab, pass `--tab` to the CLI, or declare the `tabs:any` scope. */
	| "tab_not_bound"
	/** The run is bound to one tab and the call acts on another, or on tabs it cannot name in advance; acting on other tabs needs the `tabs:any` scope. Also a call that types into or runs a command in a local shell tab without the `tabs:local` scope. */
	| "tab_out_of_scope"
	/** The tab the run is bound to is closed, or is a restored tab that has not connected yet. */
	| "tab_gone"
	/** Another script run holds the tab until it ends: Transitus started that run from the tab, and only it may type into, run commands in, press buttons in or disconnect the tab. */
	| "tab_busy";

/** A runtime change, delivered to every subscriber (scripts, RPC clients, the GUI). Events carry ids, not contents: a subscriber reads what it needs. */
export type Event =
	| { event: "session_created"; session: SessionId }
	| { event: "session_updated"; session: SessionId }
	| { event: "session_deleted"; session: SessionId }
	| { event: "folder_created"; folder: FolderId }
	| { event: "folder_updated"; folder: FolderId }
	| { event: "folder_deleted"; folder: FolderId }
	/** A profile was created, changed or deleted. */
	| { event: "profile_changed"; id: ProfileId; kind: ProfileKind }
	/** The default profile of a kind was set or cleared. */
	| { event: "profile_default_changed"; kind: ProfileKind }
	| { event: "tab_opened"; tab: TabInfo }
	| { event: "tab_state_changed"; state: TabState; tab: TabId }
	| { event: "tab_closed"; tab: TabId };

/** A group of items an export file holds, which `export.write` and `import.apply` can be limited to. Items an exported item uses come along, so a file with only `folders_and_sessions` still holds the profiles those sessions name. */
export type ExportCategory =
	| "color_profiles"
	| "highlight_profiles"
	| "keepalive_profiles"
	| "key_mapping_profiles"
	| "ssh_config_profiles"
	| "protocol_profiles"
	| "button_bars"
	| "broadcast_groups"
	/** Folders and the sessions in them. */
	| "folders_and_sessions"
	/** Which button bars the sessions and protocols use. */
	| "bar_assignments"
	/** The settings that move between computers. */
	| "settings";

/** How many items of one kind a written export holds. */
export interface ExportCount {
	count: number;
	/** The kind of item, such as `session` or `button bar`. */
	kind: string;
}

/** Writes an encrypted export file. Credentials are never included. */
export interface ExportWriteRequest {
	/** What to export; everything but credentials when empty or left out. */
	categories?: ExportCategory[];
	/** Replace the file when it exists; without it an existing file is an error. */
	force?: boolean;
	/** The passphrase that encrypts the file: a handle from `ui.secret`, a `secret` form field or a secret parameter of this run, never the text. It is checked when the file is written, so a malformed, unknown or another run's handle fails the same way. */
	passphrase: SecretHandle;
	/** The file to write: an absolute path to a file in an existing folder (conventionally ending in `.txexport`). A Lua or JavaScript script needs it inside its `filesystem` capability. */
	path: string;
}

/** The answer to `export.write`. */
export interface ExportWritten {
	/** The items in it, a line per kind that has any. */
	counts: ExportCount[];
	/** The file written. */
	path: string;
}

/** The vault entry labels to look up with `vault.find`. */
export interface FindVaultRequest {
	/** Labels to look up, each 1 to 128 characters without control characters; matched exactly and case-sensitively after trimming. */
	labels: string[];
}

export type FlowControl = "None" | "Software" | "Hardware";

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

/** A font family name. Empty means "not set here": a blank value read from a file or typed in an editor becomes empty, so it inherits and is never written. */
export type FontFamily = string;

/** The answer to `ui.form`; `values` is present only when `submitted` and holds one entry per field that has a value, in the field's type. A `secret` field's value is a secret handle. */
export interface FormAnswer {
	/** False when the user dismissed the dialog. */
	submitted: boolean;
	values?: Record<string, FormValue | SecretHandle> | null;
}

/** One entry of a `choice` or `multichoice` form field. */
export interface FormChoice {
	/** What the form shows; the value when absent. */
	label?: string | null;
	value: string;
}

/** One field of a form or one declared script parameter. */
export interface FormField {
	/** The entries of a `choice` or `multichoice` field; refused on other types. */
	choices?: FormChoice[] | null;
	/** Must have the field's type and satisfy its other rules; not allowed on `secret`. */
	default?: FormValue | null;
	description?: string | null;
	/** What the form shows; the name when absent. */
	label?: string | null;
	/** Upper bound of an `integer` or `number` field. */
	max?: number | null;
	/** Longest `string` answer (1 to 4096) or `secret` answer (1 to 1024, default 256), in characters. */
	max_length?: number | null;
	/** Lower bound of an `integer` or `number` field. */
	min?: number | null;
	/** A `string` field takes several lines. */
	multiline?: boolean | null;
	/** `[A-Za-z_][A-Za-z0-9_-]{0,63}`; the key of the answer. */
	name: string;
	/** A regex a non-empty `string` answer must match somewhere (anchor it with `^` and `$`). */
	pattern?: string | null;
	/** An empty answer is refused; not allowed on `boolean`. */
	required?: boolean | null;
	type: FormFieldType;
}

export type FormFieldType =
	| "string"
	| "integer"
	| "number"
	| "boolean"
	| "choice"
	| "multichoice"
	| "secret";

/** Asks for several typed values in one dialog; takes the common `ui.*` fields (see `ui.confirm`). */
export interface FormRequest {
	/** 1 to 32 fields with unique names; their defaults are the answer of an unattended run. */
	fields: FormField[];
	message?: string | null;
	/** The submit button's text. */
	submit_label?: string | null;
	tab?: TabId | null;
	/** Give up after this many milliseconds (at most one day). */
	timeout_ms?: number | null;
	title?: string | null;
}

/** A form value, as a default or an answer. The variant order is the order JSON is tried in, so `3` is an integer and `3.5` a number. */
export type FormValue = boolean | number | string | string[];

/** A port forward running on a tab's connection. */
export interface ForwardInfo {
	/** Where connections go, as `host:port`; null for a SOCKS proxy. */
	destination?: string | null;
	/** Names the forward for `tabs.remove_forward` for as long as the tab lives; a reconnect starts the saved forwards under new ids. */
	id: number;
	kind: ForwardType;
	/** The address the forward listens on; for a remote forward, on the server. */
	listen: string;
	/** The port it listens on, as chosen by the system or the server when the forward asked for port 0. */
	port: number;
}

/** Which kind of forward is running. */
export type ForwardType =
	/** Listens on this computer and connects onward from the server (`-L`). */
	| "local"
	/** Listens on the server and connects onward from this computer (`-R`). */
	| "remote"
	/** A SOCKS proxy on this computer (`-D`). */
	| "dynamic";

/** One stack frame of a script error, as far as the engine reports it. */
export interface Frame {
	column?: number | null;
	function?: string | null;
	line?: number | null;
	source?: string | null;
}

/** FTP and FTPS connection protection and data mode. */
export interface FtpOverrides {
	passive?: boolean | null;
	security?: FtpSecurity | null;
}

/** The defaults of FTP and FTPS sessions. */
export interface FtpProtocolProfile {
	cleartext?: CleartextOverrides;
	connect?: ConnectAttemptsOverrides;
	connect_through?: ConnectThroughOverrides;
	endpoint?: EndpointOverrides;
	ftp?: FtpOverrides;
	id: string;
	login?: LoginOverrides;
	name: string;
	schema_version: number;
	tab_title?: TabTitleOverrides;
	/** A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default. */
	tags?: string[];
	transfer?: TransferOverrides;
}

/** How an FTP session protects its connections. */
export type FtpSecurity =
	/** No encryption: the password and the files cross the network readable by anyone on the way. */
	| "Plain"
	/** FTPS: the connection switches to TLS (`AUTH TLS`) before signing in. The default. */
	| "ExplicitTls"
	/** FTPS: TLS from the first byte, usually on port 990. */
	| "ImplicitTls";

/** FTP and FTPS session settings. A port left out of a file or an API call inherits: the default port of the security (21, or 990 for implicit TLS). */
export interface FtpSessionConfig {
	/** Whether a credential inherited from a profile may be sent over plain FTP, which encrypts nothing; absent inherits (off). */
	allow_cleartext_credential?: boolean | null;
	/** Total connect attempts, the first included; absent inherits (3). */
	connect_attempts?: number | null;
	/** Seconds one connect attempt may take; absent inherits (5). */
	connect_timeout_secs?: number | null;
	/** The vault entry the session signs in with; absent inherits (none). */
	credential?: CredentialChoice | null;
	host: string;
	/** Passive mode (the client opens the data connections), which works through NAT and firewalls; absent inherits (on). */
	passive?: boolean | null;
	/** The port; absent inherits (the default port of the security). */
	port?: number | null;
	/** The jump host or proxy the session connects through; absent inherits (direct). */
	proxy?: ProxyChoice | null;
	/** How the connections are protected; absent inherits (explicit TLS). */
	security?: FtpSecurity | null;
	/** Transfers that run at once, uploads and downloads together; absent inherits (5). */
	transfer_limit?: TransferLimit | null;
	/** The sign-in name; without one the user name of the credential is used. Absent inherits (none) and an empty name is "explicitly none". */
	username?: string | null;
}

/** The resolved values of [`FtpOverrides`]. */
export interface FtpSettings {
	passive: boolean;
	security: FtpSecurity;
}

/** Whose credential signs in to the RD Gateway: "same_as_session" (the credential the session signs in with, the default), "ask" (asked for each time) or the id of a vault entry. */
export type GatewayCredential = "same_as_session" | "ask" | VaultId;

export interface GetDefaultProfileRequest {
	kind: ProfileKind;
}

/** The script secret `secrets.get` reads. */
export interface GetScriptSecretRequest {
	/** The script secret's name, exactly as the script's manifest lists it under `secrets`. */
	name: ScriptSecretName;
}

/** A highlight colour: a fixed RGB value, an ANSI palette colour or a theme role. Palette and role colours follow the tab's colour profile and the high-contrast themes. */
export type HighlightColor = HighlightPaletteColor | HighlightRoleColor | Rgb;

/** One of the 16 ANSI palette colours. */
export interface HighlightPaletteColor {
	palette: number;
}

/** A named, ordered set of highlight rules. Rules are a `Vec`, not a set: match precedence depends on order, so it must survive a round trip. `schema_version` is written as the oldest version that reads the profile: 1 unless a rule uses a palette or role colour or a capture group, so older builds keep reading the profiles they can. An older version reads as the current one (its shape is read as it is). */
export interface HighlightProfile {
	id: string;
	name: string;
	rules: HighlightRule[];
	schema_version: number;
}

export type HighlightProfileChoice = "off" | string;

/** A named terminal palette colour: an alias of one of the ANSI slots, so it follows the tab's colour profile and the high-contrast palettes like any palette colour. */
export type HighlightRole = "success" | "warning" | "danger" | "info";

/** The ANSI palette colour of a theme role. */
export interface HighlightRoleColor {
	role: HighlightRole;
}

/** A single highlight match rule. */
export interface HighlightRule {
	bg?: HighlightColor | null;
	enabled: boolean;
	fg?: HighlightColor | null;
	/** The capture group (1-based) of each match that gets the colours and style; none colours the whole match. */
	group?: number | null;
	regex: string;
	/** Flags joined with ` | `: BOLD, UNDERLINE, ITALIC, STRIKETHROUGH, BLINK; empty for none. */
	style: string;
}

/** Previews or imports an encrypted export file. Credentials are never imported. */
export interface ImportApplyRequest {
	/** Also change the settings and the script settings the file holds, except the ones an administrator manages; without it they stay as they are. */
	apply_settings?: boolean;
	/** What to import; everything in the file but credentials when empty or left out. */
	categories?: ExportCategory[];
	/** What to do with an item that exists here with other content. */
	conflicts?: ImportConflicts;
	/** `preview` (the default) writes nothing; `apply` imports after the user confirms. */
	mode?: ImportMode;
	/** The passphrase of the file: a handle from `ui.secret`, a `secret` form field or a secret parameter of this run, never the text. */
	passphrase: SecretHandle;
	/** The file to read: an absolute path. A Lua or JavaScript script needs it inside its `filesystem` capability. */
	path: string;
}

/** What an import does with an item that exists here with other content. */
export type ImportConflicts =
	/** Keeps the item here. */
	| "skip"
	/** Replaces the item here with the one in the file. */
	| "overwrite";

/** What an import does, or did, with the items of one kind. */
export interface ImportCount {
	/** Items that are not here yet. */
	created: number;
	/** The kind of item, such as `session` or `button bar`. */
	kind: string;
	/** Items here already, the same or kept as they are. */
	skipped: number;
	/** Items here that the file's items replace (`conflicts` set to `overwrite`). */
	updated: number;
}

/** One item of the file. */
export interface ImportItem {
	kind: string;
	name: string;
}

/** What `import.apply` does with the file. */
export type ImportMode =
	/** Says what an import would do and writes nothing. */
	| "preview"
	/** Imports the file once the user confirms it in Transitus; a headless run needs `--allow-import` instead. */
	| "apply";

/** The answer to `import.apply`: what an import would do (`applied` false) or did. */
export interface ImportReport {
	/** Whether anything was written; false for a preview. */
	applied: boolean;
	/** The items that exist here with other content, which `conflicts` settles. */
	conflicts: ImportItem[];
	/** A line per kind of item the import covers. */
	counts: ImportCount[];
	/** Credentials, credential links and credential sources in the file, which a script never imports; references to them are cleared. */
	credentials_not_imported: number;
	/** Settings in the file that differ but an administrator manages, by name: never changed. */
	locked: string[];
	/** The created or replaced sessions, profiles and button bars, and the proxy setting when `apply_settings` changes it, that can use a credential already saved in the vault here: by naming it, by the tags of a session, or by a protocol profile, the default one of the protocol included. Items that make a session already here use another credential, or send it elsewhere, count too. While the vault cannot be listed, every such item that names a credential counts, and while its tags cannot be read every session they may decide. */
	names_saved_credentials: number;
	/** The scripts the file holds settings and triggers for; `apply_settings` changes them. */
	script_changes: ImportScriptChange[];
	/** Whether the settings and script settings of the file were applied. */
	settings_applied: boolean;
	/** The settings in the file that differ from the ones here, by name; `apply_settings` changes them. */
	settings_changes: string[];
}

/** The settings the file holds for one script. */
export interface ImportScriptChange {
	/** The script, as its settings name it. */
	script: string;
	state: ImportScriptState;
}

/** What an import does with the settings of one script. */
export type ImportScriptState =
	/** The script is installed here and its choices or triggers differ. */
	| "changed"
	/** The script is installed here and already has these choices. */
	| "same"
	/** The script is not installed here, so its settings are skipped. */
	| "missing";

/** Algorithm preferences stored on a session, shaped like [`SshConfigProfile`](crate::model::SshConfigProfile) without the identity. Order is the negotiation preference. */
export interface InlineAlgorithms {
	/** Explicit opt-in for legacy algorithms, as on a profile. */
	allow_legacy?: boolean;
	ciphers?: string[];
	compression?: InlineCompression;
	host_key_algorithms?: string[];
	kex?: string[];
	macs?: string[];
}

/** `false` offers none, `true` offers `zlib@openssh.com` and `zlib`, `"zlib"` offers `zlib` only. */
export type InlineCompression = boolean | "zlib";

/** Asks for a line or more of text; takes the common `ui.*` fields (see `ui.confirm`). For a password use `ui.secret` or a `secret` form field, never this. */
export interface InputRequest {
	/** The text the field starts with and the answer of an unattended run. */
	default?: string | null;
	/** The text field's label. */
	label?: string | null;
	/** Longest answer, in characters (1 to 4096). */
	max_length?: number | null;
	message?: string | null;
	/** The field takes several lines. */
	multiline?: boolean;
	/** A regex a non-empty answer must match somewhere (anchor it with `^` and `$`). */
	pattern?: string | null;
	/** Shown in the empty field. */
	placeholder?: string | null;
	tab?: TabId | null;
	/** Give up after this many milliseconds (at most one day). */
	timeout_ms?: number | null;
	title?: string | null;
}

export interface InvokeButtonRequest {
	/** Answers to the `{prompt:Label|default}` questions of the button's string, by label: at most 16, each label and value at most 256 bytes with no control characters. A label the button does not ask is refused, and so is any answer for a button without prompts. */
	answers?: Record<string, string> | null;
	bar: ButtonBarId;
	/** Index of the button within the bar, from 0. */
	button: number;
	/** The tab the button acts on. */
	tab: TabId;
	/** Answers every prompt that `answers` leaves out with its default; without it such a prompt fails the call, naming the labels. Off by default. */
	use_defaults?: boolean;
}

/** The keepalive of an SSH, SFTP, SCP or Telnet session. */
export interface KeepaliveOverrides {
	keepalive_profile?: KeepaliveProfileChoice | null;
}

/** Keepalive behavior for a session's transport: protocol-level keepalive (for example SSH `SSH_MSG_IGNORE`), TCP-level keepalive, and/or a custom key/command sent on an idle interval. */
export interface KeepaliveProfile {
	custom?: CustomKeepalive | null;
	id: string;
	name: string;
	protocol_keepalive?: Duration | null;
	/** Unanswered protocol probes in a row after which the session ends; `0` never ends it and none follows the Settings value. */
	protocol_keepalive_count_max?: number | null;
	schema_version: number;
	tcp_keepalive?: Duration | null;
}

export type KeepaliveProfileChoice = "off" | string;

/** The resolved values of [`KeepaliveOverrides`]. */
export interface KeepaliveSettings {
	keepalive_profile: KeepaliveProfileChoice;
}

/** What a bound key does instead of its usual encoding. */
export type KeyAction = Record<string, string> | "ignore";

/** One entry of a [`KeyMappingProfile`]. */
export interface KeyBinding {
	action: KeyAction;
	chord: KeyChord;
}

/** A key plus modifiers, written `Ctrl+Alt+Shift+Key` (modifiers in that order, each at most once). Stored as that text. */
export type KeyChord = string;

/** Replaces what some keys send to the terminal: a chord with no binding keeps its usual encoding, so an empty profile changes nothing. */
export interface KeyMappingProfile {
	bindings: KeyBinding[];
	id: string;
	name: string;
	schema_version: number;
}

export type KeyMappingProfileChoice = "off" | string;

/** How one knock reaches the server. */
export type KnockProtocol =
	/** A connection attempt, abandoned after [`KNOCK_TCP_WAIT`]. */
	| "tcp"
	/** One empty datagram. */
	| "udp";

/** The ordered knocks of one connection; empty sends none. */
export type KnockSequence = KnockStep[];

/** One knock: a port, how to reach it and the pause before the next step. */
export interface KnockStep {
	/** The pause after this step, in milliseconds. */
	delay_ms?: number;
	port: number;
	protocol?: KnockProtocol;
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

/** The defaults of local shell sessions: no endpoint, login or connect-through, since a local shell runs on this computer as the signed-in user. */
export interface LocalShellProtocolProfile {
	id: string;
	name: string;
	schema_version: number;
	tab_title?: TabTitleOverrides;
	/** A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default. */
	tags?: string[];
	terminal?: TerminalOverrides;
	typography?: TypographyOverrides;
}

/** Who a session signs in as. */
export interface LoginOverrides {
	credential?: CredentialChoice | null;
	/** Empty is "explicitly no user name" (asked for at connect, or the credential's name); every user name check accepts it. */
	username?: string | null;
}

/** The resolved values of [`LoginOverrides`]. */
export interface LoginSettings {
	credential: CredentialChoice;
	/** Empty is "explicitly no user name" (asked for at connect, or the credential's name); every user name check accepts it. */
	username: string;
}

export interface MoveFolderRequest {
	id: FolderId;
	/** The new parent folder; top level when absent. */
	parent?: FolderId | null;
}

export interface MoveSessionRequest {
	/** The folder to move the session to; top level when absent. */
	folder?: FolderId | null;
	id: SessionId;
}

/** A profile to create, tagged by `kind`. `id` and `schema_version` may be left out; the API sets both, and whatever a caller sends for them is ignored. */
export type NewProfile =
	| { background: Rgb; cursor: Rgb; foreground: Rgb; id?: string; kind: "color"; name: string; palette: Rgb[]; schema_version?: number }
	| { id?: string; kind: "highlight"; name: string; rules: HighlightRule[]; schema_version?: number }
	| { custom?: CustomKeepalive | null; id?: string; kind: "keepalive"; name: string; protocol_keepalive?: Duration | null; protocol_keepalive_count_max?: number | null; schema_version?: number; tcp_keepalive?: Duration | null }
	| { bindings: KeyBinding[]; id?: string; kind: "key_mapping"; name: string; schema_version?: number }
	| { allow_legacy: boolean; ciphers: string[]; compression: string[]; host_key_algorithms: string[]; id?: string; kex: string[]; kind: "ssh_config"; macs: string[]; name: string; schema_version?: number }
	| { buttons: Button[]; id?: string; kind: "button_bar"; name: string; schema_version?: number }
	| { connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id?: string; keepalive?: KeepaliveOverrides; kind: "protocol_ssh"; login?: LoginOverrides; name: string; schema_version?: number; ssh?: SshConnectionOverrides; ssh_extras?: SshExtrasOverrides; tab_title?: TabTitleOverrides; tags?: string[]; terminal?: TerminalOverrides; transfer?: TransferOverrides; typography?: TypographyOverrides }
	| { connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id?: string; keepalive?: KeepaliveOverrides; kind: "protocol_sftp"; login?: LoginOverrides; name: string; schema_version?: number; ssh?: SshConnectionOverrides; tab_title?: TabTitleOverrides; tags?: string[]; transfer?: TransferOverrides }
	| { connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id?: string; keepalive?: KeepaliveOverrides; kind: "protocol_scp"; login?: LoginOverrides; name: string; schema_version?: number; ssh?: SshConnectionOverrides; tab_title?: TabTitleOverrides; tags?: string[]; transfer?: TransferOverrides }
	| { cleartext?: CleartextOverrides; connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id?: string; keepalive?: KeepaliveOverrides; kind: "protocol_telnet"; login?: LoginOverrides; name: string; schema_version?: number; tab_title?: TabTitleOverrides; tags?: string[]; telnet?: TelnetOverrides; terminal?: TerminalOverrides; typography?: TypographyOverrides }
	| { id?: string; kind: "protocol_serial"; login?: LoginOverrides; name: string; schema_version?: number; serial?: SerialLineOverrides; tab_title?: TabTitleOverrides; tags?: string[]; terminal?: TerminalOverrides; typography?: TypographyOverrides }
	| { connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id?: string; kind: "protocol_rdp"; login?: LoginOverrides; name: string; rdp?: RdpOverrides; remote_desktop?: RemoteDesktopUiOverrides; schema_version?: number; tab_title?: TabTitleOverrides; tags?: string[] }
	| { cleartext?: CleartextOverrides; connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id?: string; kind: "protocol_vnc"; login?: LoginOverrides; name: string; remote_desktop?: RemoteDesktopUiOverrides; schema_version?: number; tab_title?: TabTitleOverrides; tags?: string[]; vnc?: VncOverrides }
	| { cleartext?: CleartextOverrides; connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; ftp?: FtpOverrides; id?: string; kind: "protocol_ftp"; login?: LoginOverrides; name: string; schema_version?: number; tab_title?: TabTitleOverrides; tags?: string[]; transfer?: TransferOverrides }
	| { id?: string; kind: "protocol_local_shell"; name: string; schema_version?: number; tab_title?: TabTitleOverrides; tags?: string[]; terminal?: TerminalOverrides; typography?: TypographyOverrides };

/** Parameters of a method that takes none. */
export interface NoParams {
}

export type Parity = "None" | "Odd" | "Even";

/** The answer to `ui.select`, `ui.choose` and `ui.input`; `value` is present only when `submitted`. */
export interface Picked {
	/** False when the user dismissed the dialog. */
	submitted: boolean;
	value?: string | null;
}

/** A stored port forward, mirroring the engine's forward kinds with string addresses. A bind beyond loopback needs `allow_non_loopback_bind`; the engine still checks the admin policy before anything is bound. */
export type PortForwardSpec =
	/** `-L`: listen locally on `bind_addr:bind_port` (port 0 picks a free one) and tunnel each connection to `remote_host:remote_port` as seen from the server. */
	| { allow_non_loopback_bind?: boolean; bind_addr?: string; bind_port?: number; kind: "local"; remote_host: string; remote_port: number }
	/** `-R`: ask the server to listen on `remote_bind_addr:remote_bind_port` (port 0 lets the server choose) and connect each incoming connection to `local_host:local_port`. An empty address means all interfaces, `localhost` loopback only. */
	| { allow_non_loopback_bind?: boolean; kind: "remote"; local_host: string; local_port: number; remote_bind_addr?: string; remote_bind_port?: number }
	/** `-D`: a local SOCKS5 proxy on `bind_addr:bind_port` (port 0 picks a free one). */
	| { allow_non_loopback_bind?: boolean; bind_addr?: string; bind_port?: number; credential?: VaultId | null; kind: "dynamic"; socks_auth_required?: boolean };

/** A whole profile exactly as it is stored, tagged by `kind`. `id` and `schema_version` are set by the API when a profile is written: whatever a caller sends for them is ignored. */
export type Profile =
	| { kind: "color"; background: Rgb; cursor: Rgb; foreground: Rgb; id: string; name: string; palette: Rgb[]; schema_version: number }
	| { kind: "highlight"; id: string; name: string; rules: HighlightRule[]; schema_version: number }
	| { kind: "keepalive"; custom?: CustomKeepalive | null; id: string; name: string; protocol_keepalive?: Duration | null; protocol_keepalive_count_max?: number | null; schema_version: number; tcp_keepalive?: Duration | null }
	| { kind: "key_mapping"; bindings: KeyBinding[]; id: string; name: string; schema_version: number }
	| { kind: "ssh_config"; allow_legacy: boolean; ciphers: string[]; compression: string[]; host_key_algorithms: string[]; id: string; kex: string[]; macs: string[]; name: string; schema_version: number }
	| { kind: "button_bar"; buttons: Button[]; id: string; name: string; schema_version: number }
	| { kind: "protocol_ssh"; connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id: string; keepalive?: KeepaliveOverrides; login?: LoginOverrides; name: string; schema_version: number; ssh?: SshConnectionOverrides; ssh_extras?: SshExtrasOverrides; tab_title?: TabTitleOverrides; tags?: string[]; terminal?: TerminalOverrides; transfer?: TransferOverrides; typography?: TypographyOverrides }
	| { kind: "protocol_sftp"; connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id: string; keepalive?: KeepaliveOverrides; login?: LoginOverrides; name: string; schema_version: number; ssh?: SshConnectionOverrides; tab_title?: TabTitleOverrides; tags?: string[]; transfer?: TransferOverrides }
	| { kind: "protocol_scp"; connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id: string; keepalive?: KeepaliveOverrides; login?: LoginOverrides; name: string; schema_version: number; ssh?: SshConnectionOverrides; tab_title?: TabTitleOverrides; tags?: string[]; transfer?: TransferOverrides }
	| { kind: "protocol_telnet"; cleartext?: CleartextOverrides; connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id: string; keepalive?: KeepaliveOverrides; login?: LoginOverrides; name: string; schema_version: number; tab_title?: TabTitleOverrides; tags?: string[]; telnet?: TelnetOverrides; terminal?: TerminalOverrides; typography?: TypographyOverrides }
	| { kind: "protocol_serial"; id: string; login?: LoginOverrides; name: string; schema_version: number; serial?: SerialLineOverrides; tab_title?: TabTitleOverrides; tags?: string[]; terminal?: TerminalOverrides; typography?: TypographyOverrides }
	| { kind: "protocol_rdp"; connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id: string; login?: LoginOverrides; name: string; rdp?: RdpOverrides; remote_desktop?: RemoteDesktopUiOverrides; schema_version: number; tab_title?: TabTitleOverrides; tags?: string[] }
	| { kind: "protocol_vnc"; cleartext?: CleartextOverrides; connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; id: string; login?: LoginOverrides; name: string; remote_desktop?: RemoteDesktopUiOverrides; schema_version: number; tab_title?: TabTitleOverrides; tags?: string[]; vnc?: VncOverrides }
	| { kind: "protocol_ftp"; cleartext?: CleartextOverrides; connect?: ConnectAttemptsOverrides; connect_through?: ConnectThroughOverrides; endpoint?: EndpointOverrides; ftp?: FtpOverrides; id: string; login?: LoginOverrides; name: string; schema_version: number; tab_title?: TabTitleOverrides; tags?: string[]; transfer?: TransferOverrides }
	| { kind: "protocol_local_shell"; id: string; name: string; schema_version: number; tab_title?: TabTitleOverrides; tags?: string[]; terminal?: TerminalOverrides; typography?: TypographyOverrides };

/** What deleting a profile did to the sessions that used it. */
export interface ProfileDeleted {
	/** How many sessions were pointed at the replacement (or at the default) first. */
	reassigned: number;
}

/** Id of a profile of any kind. */
export type ProfileId = string;

/** The profile types: the ones a session can refer to, button bars and the protocol profiles. */
export type ProfileKind =
	| "color"
	| "highlight"
	| "keepalive"
	| "key_mapping"
	| "ssh_config"
	| "button_bar"
	/** The settings of SSH terminal sessions. */
	| "protocol_ssh"
	/** The settings of SFTP file sessions. */
	| "protocol_sftp"
	/** The settings of SCP file sessions. */
	| "protocol_scp"
	/** The settings of Telnet sessions. */
	| "protocol_telnet"
	/** The settings of serial sessions. */
	| "protocol_serial"
	/** The settings of RDP sessions. */
	| "protocol_rdp"
	/** The settings of VNC sessions. */
	| "protocol_vnc"
	/** The settings of FTP and FTPS sessions. */
	| "protocol_ftp"
	/** The settings of local shell sessions. */
	| "protocol_local_shell";

/** The protocol a profile kind serves. */
export type ProfileProtocol =
	| "ssh"
	| "sftp"
	| "scp"
	| "telnet"
	| "serial"
	| "rdp"
	| "vnc"
	/** FTP and FTPS (the security is a unit of the profile). */
	| "ftp"
	/** A shell on this computer. */
	| "local-shell";

export interface ProfileRequest {
	id: ProfileId;
	kind: ProfileKind;
}

/** A profile by id and name, enough to point a session at it. */
export interface ProfileSummary {
	/** Ships with the app and is read-only; left out when false. */
	builtin?: boolean;
	id: ProfileId;
	/** Provided by the administrator's policy and read-only; left out when false. */
	managed?: boolean;
	name: string;
}

/** Per-protocol session configuration. Every variant but [`Self::LocalShell`] carries a [`CredentialChoice`] unit; network protocols also carry a port and a [`ProxyChoice`] unit (not applicable to [`SerialSessionConfig`], a local port). Only the host and the serial device are per session; an absent unit inherits. [`Self::LocalShell`] has no port, proxy or credential, and its target is always [`Self::LOCAL_SHELL_TARGET`]. Nothing converts a session by its host: a network session to `localhost` stays the protocol it was saved, loaded or imported as. */
export type ProtocolConfig =
	| { protocol: "Ssh"; algorithm_profile?: string | null; auth_method?: SshAuthMethod | null; connect_attempts?: number | null; connect_timeout_secs?: number | null; credential?: CredentialChoice | null; host: string; options?: SshSessionOptions; port?: number | null; proxy?: ProxyChoice | null; transfer_limit?: TransferLimit | null; transfer_mode?: TransferMode | null; username?: string | null }
	| { protocol: "Telnet"; allow_cleartext_credential?: boolean | null; connect_attempts?: number | null; connect_timeout_secs?: number | null; credential?: CredentialChoice | null; host: string; port?: number | null; proxy?: ProxyChoice | null; terminal_type?: string | null }
	| { protocol: "Serial"; baud_rate?: number | null; credential?: CredentialChoice | null; data_bits?: DataBits | null; flow_control?: FlowControl | null; parity?: Parity | null; port: string; stop_bits?: StopBits | null }
	| { protocol: "Rdp"; action_bar?: boolean | null; action_bar_position?: RdpBarPosition | null; channels?: RdpChannelOverrides; connect_attempts?: number | null; connect_timeout_secs?: number | null; credential?: CredentialChoice | null; display?: RdpDisplayOverrides; gateway?: RdpGatewayChoice | null; host: string; port?: number | null; proxy?: ProxyChoice | null; security?: RdpSecurity | null }
	| { protocol: "Vnc"; action_bar?: boolean | null; allow_cleartext_credential?: boolean | null; connect_attempts?: number | null; connect_timeout_secs?: number | null; credential?: CredentialChoice | null; display?: VncDisplayOverrides; host: string; port?: number | null; proxy?: ProxyChoice | null }
	/** A file session over SFTP. It connects like [`Self::Ssh`] (same settings, jump hosts and admin locks); the terminal-only settings and `transfer_mode` are not used. */
	| { protocol: "Sftp"; algorithm_profile?: string | null; auth_method?: SshAuthMethod | null; connect_attempts?: number | null; connect_timeout_secs?: number | null; credential?: CredentialChoice | null; host: string; options?: SshSessionOptions; port?: number | null; proxy?: ProxyChoice | null; transfer_limit?: TransferLimit | null; transfer_mode?: TransferMode | null; username?: string | null }
	/** A file session over legacy SCP, otherwise like [`Self::Sftp`]. */
	| { protocol: "Scp"; algorithm_profile?: string | null; auth_method?: SshAuthMethod | null; connect_attempts?: number | null; connect_timeout_secs?: number | null; credential?: CredentialChoice | null; host: string; options?: SshSessionOptions; port?: number | null; proxy?: ProxyChoice | null; transfer_limit?: TransferLimit | null; transfer_mode?: TransferMode | null; username?: string | null }
	/** A file session over FTP or FTPS. */
	| { protocol: "Ftp"; allow_cleartext_credential?: boolean | null; connect_attempts?: number | null; connect_timeout_secs?: number | null; credential?: CredentialChoice | null; host: string; passive?: boolean | null; port?: number | null; proxy?: ProxyChoice | null; security?: FtpSecurity | null; transfer_limit?: TransferLimit | null; username?: string | null }
	/** A shell on this computer. */
	| { protocol: "LocalShell" };

export type ProxyChoice = "direct" | ProxyRef;

/** A proxy hop a session connects through: another session used as a jump host, or a standalone HTTP/SOCKS proxy. */
export type ProxyRef =
	/** Chain through another session's connection (SSH ProxyJump-style). */
	| { kind: "Session"; value: string }
	| { kind: "Http"; value: ProxyRefHttpValue }
	| { kind: "Socks"; value: ProxyRefSocksValue };

export interface ProxyRefHttpValue {
	credential?: VaultId | null;
	host: string;
	port: number;
	/** Proxy user name; the vault entry in `credential` holds the password. */
	username?: string | null;
}

export interface ProxyRefSocksValue {
	credential?: VaultId | null;
	host: string;
	port: number;
	/** Proxy user name (SOCKS5) or user id (SOCKS4/4a). */
	username?: string | null;
	version?: SocksVersion;
}

/** The edge of the remote desktop the remote action bar sits on. */
export type RdpBarPosition =
	/** A column on the left edge. The default. */
	| "Left"
	/** A row along the top edge. */
	| "Top"
	/** A column on the right edge. */
	| "Right"
	/** A row along the bottom edge. */
	| "Bottom";

/** The channels an RDP session stores; a unit left out inherits. */
export interface RdpChannelOverrides {
	/** Play the server's sound on this computer's default output device; absent inherits (off). The admin policy can forbid it. */
	audio_output?: boolean | null;
	/** Clipboard text directions; absent inherits (both). */
	clipboard?: VncClipboard | null;
	/** The one local folder the server may use as a drive; absent inherits (none). */
	drive?: RdpDriveShareChoice | null;
	/** Draw through the graphics pipeline even without H.264; absent inherits (off). */
	graphics_pipeline?: boolean | null;
	/** Draw through the graphics pipeline with H.264; absent inherits (off). The admin policy can forbid it. */
	h264?: boolean | null;
	/** The one local smart card reader the server may use; absent inherits (none). */
	smartcard?: RdpSmartCardShareChoice | null;
	/** Redirect WebAuthn requests of the server to this computer's Windows Hello or security keys; absent inherits (off). The admin policy can forbid it. */
	webauthn?: boolean | null;
	/** Ask the user to allow or deny every redirected WebAuthn request; absent inherits (on). The admin policy can force it on. */
	webauthn_prompt?: boolean | null;
}

/** RDP display negotiation as a session stores it; a unit left out inherits. The resolution always follows the window. */
export interface RdpDisplayOverrides {
	/** Which local monitors the session uses; absent inherits (a window, the tab). */
	monitors?: RdpMonitorChoice | null;
	/** Desktop scale factor to ask the server for, in percent (100-500), overriding the OS scale of the window (known-issues.md, HiDPI blur); absent inherits (follow the OS scale). */
	scale_percent?: RdpScale | null;
}

/** A local folder shared with an RDP server as a drive. */
export interface RdpDriveShare {
	path: string;
	/** The server may read the folder but not change it. Off for shares saved before this existed, which stay read and write. */
	read_only?: boolean;
}

export type RdpDriveShareChoice = "off" | RdpDriveShare;

/** An RD Gateway: the host and port dialed over HTTPS, whose credential signs in to it, when connections use it and the transport they speak to it. */
export interface RdpGateway {
	/** Whose credential signs in to the gateway; absent means the session's own. */
	credential?: GatewayCredential;
	/** A host name, an IPv4 address or a bracketed IPv6 address, without scheme, path or port. */
	host: string;
	/** The port dialed; absent means 443. */
	port?: number | null;
	/** How the gateway is spoken to; absent means HTTP. */
	transport?: RdpGatewayTransport;
	/** When connections use the gateway; absent means always. */
	usage?: RdpGatewayUsage;
}

export type RdpGatewayChoice = "none" | RdpGateway;

/** How the client speaks to its RD Gateway. Chosen per gateway, never automatically: nothing falls back from one to the other. */
export type RdpGatewayTransport =
	/** The HTTP transport: a WebSocket tunnel, else the two HTTP channels. The default. */
	| "http"
	/** RPC over HTTP (MS-RPCH), for gateways without the HTTP transport (Windows Server 2008 R2 and older). Experimental. The gateway account signs in with a password only. */
	| "rpc_over_http";

/** When a session goes through its RD Gateway. */
export type RdpGatewayUsage =
	/** Every connection goes through the gateway. The default. */
	| "always"
	/** One direct attempt first; the gateway only when that attempt fails. */
	| "when_direct_fails"
	/** Servers at a local address ([`LocalAddress`]) are dialed directly, all others through the gateway. */
	| "bypass_local";

/** The local monitors an RDP session uses. Monitors are remembered by OS name and the ones left out are stored, so a monitor plugged in later starts selected. */
export interface RdpMonitorChoice {
	/** Names of the monitors not used for full screen. */
	left_out?: string[];
	/** Full screen on the selected monitors instead of a tab. */
	on_monitors?: boolean;
	/** One desktop spanning the selected monitors instead of one per monitor. */
	span?: boolean;
}

/** RDP security, display and what the session shares with the server. */
export interface RdpOverrides {
	/** The edge of the desktop the remote action bar sits on. */
	action_bar_position?: RdpBarPosition | null;
	/** Play the server's sound on this computer's default output device. Off by default; the admin policy can forbid it. */
	audio_output?: boolean | null;
	clipboard?: VncClipboard | null;
	drive?: RdpDriveShareChoice | null;
	/** The RD Gateway the session reaches the server through; none connects directly. */
	gateway?: RdpGatewayChoice | null;
	/** Draw through the graphics pipeline (progressive, ClearCodec, and H.264 when it is on and works) even without H.264. Off by default. */
	graphics_pipeline?: boolean | null;
	/** Draw through the graphics pipeline with H.264. Off by default; the admin policy can forbid it. */
	h264?: boolean | null;
	monitors?: RdpMonitorChoice | null;
	scale?: RdpScale | null;
	security?: RdpSecurity | null;
	smartcard?: RdpSmartCardShareChoice | null;
	/** Redirect the server's WebAuthn requests to this computer's Windows Hello or security keys. Off by default; the admin policy can forbid it. */
	webauthn?: boolean | null;
	/** Ask the user to allow or deny each redirected WebAuthn request. The prompt shows the site and the remote host; no answer in time denies. On by default; the admin policy can force it on. */
	webauthn_prompt?: boolean | null;
}

/** The defaults of RDP sessions. */
export interface RdpProtocolProfile {
	connect?: ConnectAttemptsOverrides;
	connect_through?: ConnectThroughOverrides;
	endpoint?: EndpointOverrides;
	id: string;
	login?: LoginOverrides;
	name: string;
	rdp?: RdpOverrides;
	remote_desktop?: RemoteDesktopUiOverrides;
	schema_version: number;
	tab_title?: TabTitleOverrides;
	/** A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default. */
	tags?: string[];
}

export type RdpScale = "follow_os" | number;

/** How an RDP session authenticates before the desktop is shown (security.md section 4). */
export type RdpSecurity =
	/** Network Level Authentication (CredSSP over TLS, NTLM or Kerberos); the server must support it or the connection fails. The default. */
	| "Nla"
	/** Legacy opt-out: TLS only, the server's own logon screen after connecting. A standing warning is shown for the life of the session. */
	| "TlsOnly";

export interface RdpSessionConfig {
	/** Show the action bar over the remote desktop; absent inherits (shown). */
	action_bar?: boolean | null;
	/** The edge the action bar sits on; absent inherits (left). */
	action_bar_position?: RdpBarPosition | null;
	/** Virtual channels; units left out inherit (the clipboard both ways, nothing else). */
	channels?: RdpChannelOverrides;
	/** Total connect attempts, the first included, which also bound the reconnects of a lost connection; absent inherits (5). Sessions saved before this read the `reconnect_attempts` they stored (0, which turned reconnecting off, reads as one attempt). */
	connect_attempts?: number | null;
	/** Seconds one connect attempt may take; absent inherits (30). */
	connect_timeout_secs?: number | null;
	/** The vault entry the session signs in with; absent inherits (none). */
	credential?: CredentialChoice | null;
	/** Scale and monitors; a unit left out, or the whole table, inherits. */
	display?: RdpDisplayOverrides;
	/** The RD Gateway the session reaches the server through; absent inherits (none). */
	gateway?: RdpGatewayChoice | null;
	host: string;
	/** The port; absent inherits (3389). */
	port?: number | null;
	/** The jump host or proxy the session connects through; absent inherits (direct). */
	proxy?: ProxyChoice | null;
	/** How the session authenticates; absent inherits (NLA), as in sessions saved before RDP support. */
	security?: RdpSecurity | null;
}

/** The resolved values of [`RdpOverrides`]. */
export interface RdpSettings {
	/** The edge of the desktop the remote action bar sits on. */
	action_bar_position: RdpBarPosition;
	/** Play the server's sound on this computer's default output device. Off by default; the admin policy can forbid it. */
	audio_output: boolean;
	clipboard: VncClipboard;
	drive: RdpDriveShareChoice;
	/** The RD Gateway the session reaches the server through; none connects directly. */
	gateway: RdpGatewayChoice;
	/** Draw through the graphics pipeline (progressive, ClearCodec, and H.264 when it is on and works) even without H.264. Off by default. */
	graphics_pipeline: boolean;
	/** Draw through the graphics pipeline with H.264. Off by default; the admin policy can forbid it. */
	h264: boolean;
	monitors: RdpMonitorChoice;
	scale: RdpScale;
	security: RdpSecurity;
	smartcard: RdpSmartCardShareChoice;
	/** Redirect the server's WebAuthn requests to this computer's Windows Hello or security keys. Off by default; the admin policy can forbid it. */
	webauthn: boolean;
	/** Ask the user to allow or deny each redirected WebAuthn request. The prompt shows the site and the remote host; no answer in time denies. On by default; the admin policy can force it on. */
	webauthn_prompt: boolean;
}

/** A local smart card reader redirected to an RDP server, by its PC/SC name. */
export interface RdpSmartCardShare {
	reader: string;
	/** Fallback for smart card NLA (a no-go): turn NLA off for this session only so the card signs in at the server's own sign-in screen. Off by default and for sessions saved before smart card sign-in without NLA; the admin policy can forbid it ([`RdpChannelGate::smartcard_nla_fallback`]). */
	sign_in_without_nla?: boolean;
}

export type RdpSmartCardShareChoice = "off" | RdpSmartCardShare;

export interface ReadScrollbackRequest {
	/** How many of the newest scrollback lines to return. */
	lines: number;
	tab: TabId;
}

/** Reads a page of a terminal tab's text: the history, and the screen when asked. */
export interface ReadTextRequest {
	/** The absolute index of the first row to read, normally the `next_line` of the last read. The newest `max_lines` rows when absent. Below `oldest_line` the read starts there and `lost_lines` counts the difference. */
	from_line?: number | null;
	/** Append the visible screen after the last history row. */
	include_screen?: boolean;
	/** Return a line that the terminal wrapped over several rows as one string. */
	join_wrapped?: boolean;
	/** The most bytes of text returned, 1 to 4194304. A read that would pass it stops before the row and sets `truncated`; one row alone over the limit is cut at a character boundary. */
	max_bytes?: number;
	/** The most lines returned, 1 to 10000. */
	max_lines?: number;
	/** A terminal tab; remote display and file manager tabs are refused. */
	tab: TabId;
}

/** The remote-desktop tab around an RDP or VNC session. */
export interface RemoteDesktopUiOverrides {
	action_bar?: boolean | null;
}

/** The resolved values of [`RemoteDesktopUiOverrides`]. */
export interface RemoteDesktopUiSettings {
	action_bar: boolean;
}

/** Stops a port forward of a connected SSH tab. */
export interface RemoveForwardRequest {
	/** The `id` of a forward `tabs.forwards` or `tabs.add_forward` returned. */
	id: number;
	tab: TabId;
}

export interface RenameFolderRequest {
	id: FolderId;
	name: string;
}

/** One line of a result table. */
export interface ResultRow {
	/** Up to 80 characters on one line. */
	label: string;
	/** Up to 1000 characters on one line. */
	value: string;
}

/** A titled block of a result. */
export interface ResultSection {
	/** True to show the text in a fixed-width font, for command output. */
	monospace?: boolean;
	/** Label and value pairs, up to 40. */
	rows?: ResultRow[];
	/** Free text, up to 65536 characters; line breaks and tabs are kept. */
	text?: string | null;
	/** Up to 120 characters on one line. */
	title: string;
}

/** How a run went, as the result shows it. */
export type ResultStatus = "success" | "warning" | "error" | "info";

/** A packed 24-bit RGB color. */
export interface Rgb {
	b: number;
	g: number;
	r: number;
}

/** Runs `command` on a terminal tab and returns what it printed, failing after `timeout_ms`, which is required. */
export interface RunCommandRequest {
	/** 1 to 16384 bytes without NUL; a single line in shell mode. */
	command: string;
	/** The most output kept per stream, 1 to 8388608 bytes; `truncated` tells when more came. */
	max_output_bytes?: number;
	/** `auto` (default): exec on SSH tabs, shell on the others. Giving `shell` picks shell mode. */
	mode?: RunMode;
	/** A secret to type when the command asks for it. */
	secret_input?: SecretInput | null;
	/** Shell mode settings; refused with `mode = "exec"`. */
	shell?: ShellOptions | null;
	/** Remove terminal escape sequences from the output. */
	strip_ansi?: boolean;
	/** A terminal tab; remote display and file manager tabs are refused. */
	tab: TabId;
	/** Required: give up after this many milliseconds (at most one day). Output is not returned on timeout; read the scrollback instead. */
	timeout_ms: number;
}

/** What the API knows of the run making a call: the tab it is bound to and how it may act. */
export interface RunInfo {
	/** Whether the run may act on every tab. */
	any_tab: boolean;
	/** Whether a user can answer a dialog. */
	attended: boolean;
	/** The run's name, such as the script's file name; null when unknown. */
	label?: string | null;
	/** The tab the run is bound to; null when it holds `tabs:any`, was started without a tab, or is not a script run. */
	tab?: TabId | null;
}

/** The mode a `tabs.run_command` caller asks for. */
export type RunMode =
	/** Exec on SSH tabs, shell on the other terminal tabs. */
	| "auto"
	/** A separate SSH exec channel; SSH tabs only. */
	| "exec"
	/** Typed into the tab's terminal. */
	| "shell";

/** The defaults of SCP file sessions (independent of the SSH profiles). */
export interface ScpProtocolProfile {
	connect?: ConnectAttemptsOverrides;
	connect_through?: ConnectThroughOverrides;
	endpoint?: EndpointOverrides;
	id: string;
	keepalive?: KeepaliveOverrides;
	login?: LoginOverrides;
	name: string;
	schema_version: number;
	ssh?: SshConnectionOverrides;
	tab_title?: TabTitleOverrides;
	/** A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default. */
	tags?: string[];
	transfer?: TransferOverrides;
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

/** The result of `secrets.get`. */
export interface ScriptSecretAnswer {
	value: ScriptSecretValue;
}

/** Name of a script secret: lowercase letters, digits, `.`, `_` and `-`, starting with a letter or digit. */
export type ScriptSecretName = string;

/** The result of `secrets.set`. */
export interface ScriptSecretSaved {
	/** True when the call created the secret, false when it replaced its value. */
	created: boolean;
}

/** Value of a script secret: 1 to 4096 bytes of UTF-8 without NUL, taken as given. */
export type ScriptSecretValue = string;

/** The answer to `ui.secret`; `handle` is present only when `submitted`. */
export interface SecretAnswer {
	/** Stands for the typed secret in this run; pass it as `secret_input.handle` of `tabs.run_command`. */
	handle?: SecretHandle | null;
	/** False when the user dismissed the dialog. */
	submitted: boolean;
}

/** A secret the user typed, held by Transitus for this run only, from `ui.secret` or a `secret` form field: it prints as `<secret>`, has no property that reveals it, cannot be turned into other text and is accepted only as the `secret_input.handle` of `tabs.run_command` and the `passphrase` of `export.write` and `import.apply`. */
export interface SecretHandle {
	toString(): "<secret>";
	toJSON(): "<secret>";
}

/** A secret `tabs.run_command` types when the command asks for it. */
export interface SecretInput {
	/** A handle from `ui.secret`, a `secret` form field or a secret parameter of this run. It is checked when the command runs, so a malformed, unknown or another run's handle fails the same way. */
	handle: SecretHandle | string;
	/** A regex for the question the secret answers, matched against the last output line. */
	prompt: string;
}

/** Asks for a secret such as a password in a masked field; takes the common `ui.*` fields (see `ui.confirm`). The script gets a handle, never the text: Transitus keeps the secret in memory for this run only and types it only as the `secret_input` of `tabs.run_command`. There is no default, so an unattended run fails `unavailable`. */
export interface SecretRequest {
	/** Ask twice and accept only the same text both times. */
	confirm?: boolean;
	/** The field's label. */
	label?: string | null;
	/** Longest answer in characters, 1 to 1024 (default 256). */
	max_length?: number | null;
	message?: string | null;
	/** Shortest answer in characters, 0 to `max_length` (default 1). */
	min_length?: number | null;
	tab?: TabId | null;
	/** Give up after this many milliseconds (at most one day). */
	timeout_ms?: number | null;
	title?: string | null;
}

/** Asks for one entry of a list; takes the common `ui.*` fields (see `ui.confirm`). */
export interface SelectRequest {
	/** The value selected first and the answer of an unattended run. */
	default?: string | null;
	/** Show a filter box (always shown for long lists). */
	filter?: boolean;
	message?: string | null;
	/** 1 to 200 entries with unique values. */
	options: ChoiceOption[];
	tab?: TabId | null;
	/** Give up after this many milliseconds (at most one day). */
	timeout_ms?: number | null;
	title?: string | null;
}

export interface SendKeysRequest {
	/** Key names as in a button bar's `{key:...}`: `enter`, `ctrl-c`, `f5`, `up`. */
	keys: string[];
	tab: TabId;
}

/** What sending text or keys to one tab left out. */
export interface SendResult {
	/** How many characters were not typed because the VNC desktop has no key for them; always 0 for a terminal tab, which takes every byte. */
	skipped: number;
}

export interface SendTextRequest {
	tab: TabId;
	/** Sent exactly as given, as if typed; add `\r` to press Enter. */
	text: string | Secret;
}

/** The line settings of a serial port. */
export interface SerialLineOverrides {
	baud_rate?: number | null;
	data_bits?: DataBits | null;
	flow_control?: FlowControl | null;
	parity?: Parity | null;
	stop_bits?: StopBits | null;
}

/** The resolved values of [`SerialLineOverrides`]. */
export interface SerialLineSettings {
	baud_rate: number;
	data_bits: DataBits;
	flow_control: FlowControl;
	parity: Parity;
	stop_bits: StopBits;
}

/** The defaults of serial sessions. */
export interface SerialProtocolProfile {
	id: string;
	login?: LoginOverrides;
	name: string;
	schema_version: number;
	serial?: SerialLineOverrides;
	tab_title?: TabTitleOverrides;
	/** A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default. */
	tags?: string[];
	terminal?: TerminalOverrides;
	typography?: TypographyOverrides;
}

export interface SerialSessionConfig {
	/** The line settings; absent ones inherit (115200 baud, 8 data bits, no parity, 1 stop bit, no flow control). */
	baud_rate?: number | null;
	/** No proxy field: a serial port is a local device, not reachable via an HTTP/SOCKS/session proxy. Absent inherits (none). */
	credential?: CredentialChoice | null;
	data_bits?: DataBits | null;
	flow_control?: FlowControl | null;
	parity?: Parity | null;
	port: string;
	stop_bits?: StopBits | null;
}

/** A saved session. */
export interface Session {
	/** The color marking the session's tabs and row in the session tree: `red`, `orange`, `yellow`, `green`, `teal`, `blue`, `purple`, `pink` or `gray`, or a custom `#rrggbb` color. Left out while the session has none. On `sessions.update`, absent clears it like every other field. */
	accent?: SessionAccent | null;
	/** One line summarising the session; line breaks are replaced by spaces when saved. */
	description?: string;
	/** The folder holding the session; null at the top level. */
	folder?: FolderId | null;
	id: SessionId;
	name: string;
	/** Free-form notes; may span several lines. */
	notes?: string;
	/** The settings of the session's protocol, tagged by `protocol`; stored exactly as the GUI reads them. */
	protocol: ProtocolConfig;
	/** The protocol profile the session inherits from, of the session's protocol (a `protocol_<name>` profile, built-in or stored); null inherits from the default profile of that protocol. */
	protocol_profile?: ProfileId | null;
	/** True when the session does not let scripts, the command line or the API read its tabs' text: `tabs.read_screen`, `read_scrollback`, `read_text`, `wait_for` and `run_command` fail with `permission_denied`. Left out while scripts may read. On `sessions.update`, absent keeps what is stored; `false` lifts the block and needs an attended run. */
	scripts_read_blocked?: boolean | null;
	tags: string[];
}

/** The color a session is marked with on its tabs and in the session tree: a named color of a fixed palette or a custom `#rrggbb` color, which the app adjusts so it stays readable on each theme. Stored and exchanged as one string: the lower-case palette name or the lower-case `#rrggbb` hex form. */
export type SessionAccent = string;

/** Id of a saved session. */
export type SessionId = string;

/** Whether a session writes its transcript to a log file. File format: the variants serialize as lowercase names. */
export type SessionLogging =
	/** Inherit: the protocol profile decides, then the administrator policy default when one is set, then off. */
	| "inherit"
	/** Never log this session. */
	| "off"
	/** Always log this session. */
	| "on";

export interface SessionRequest {
	id: SessionId;
}

export interface SetDefaultProfileRequest {
	/** The new default; there is none when absent. */
	id?: ProfileId | null;
	kind: ProfileKind;
}

/** How far the calling run is. Needs no scope. Each call replaces the previous one; a caller that is not a Transitus run is accepted and nothing is shown. */
export interface SetProgressRequest {
	/** How much of the work is done, from 0.0 to 1.0; absent when the run cannot tell, which shows it as working. */
	fraction?: number | null;
	/** What the run is doing now, on one line of at most 200 characters; line breaks and control characters are removed. */
	message?: string | null;
}

/** What the calling run found. Needs no scope. Each call replaces the previous one; a caller that is not a Transitus run is accepted and nothing is shown. */
export interface SetResultRequest {
	/** Label and value pairs shown as a table, up to 40. */
	rows?: ResultRow[];
	/** Titled blocks of text or rows shown below the table, up to 16. */
	sections?: ResultSection[];
	/** How the run went; absent leaves it to the outcome of the run. */
	status?: ResultStatus | null;
	/** A short account of the result, up to 4000 characters; line breaks are kept. */
	summary?: string | null;
}

/** The script secret `secrets.set` creates or replaces, and its new value. */
export interface SetScriptSecretRequest {
	/** The script secret's name, exactly as the script's manifest lists it under `secrets`. */
	name: ScriptSecretName;
	value: ScriptSecretValue;
}

/** The vault entry `vault.set_tags` tags and its new tags. */
export interface SetVaultTagsRequest {
	/** The entry, by the id `vault.list` or `vault.find` returned. */
	id: VaultId;
	/** The entry's tags, replacing the ones it has: 1 to 32 distinct tags, each trimmed, 1 to 256 characters without commas or control characters, the rules of the session editor. Case matters; an exact repeat is dropped. `vault.clear_tags` removes them all. */
	tags: string[];
}

/** The defaults of SFTP file sessions (independent of the SSH profiles). */
export interface SftpProtocolProfile {
	connect?: ConnectAttemptsOverrides;
	connect_through?: ConnectThroughOverrides;
	endpoint?: EndpointOverrides;
	id: string;
	keepalive?: KeepaliveOverrides;
	login?: LoginOverrides;
	name: string;
	schema_version: number;
	ssh?: SshConnectionOverrides;
	tab_title?: TabTitleOverrides;
	/** A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default. */
	tags?: string[];
	transfer?: TransferOverrides;
}

/** How shell mode tells that the command has finished. */
export type ShellCompletion =
	/** The prompt comes back: the prompt shown when the command is typed, or `prompt`. */
	| "prompt"
	/** A status line printed after the command (`; printf ...` is appended), which also gives the exit status. Needs a POSIX shell; a command with a `#` comment or an open quote, or one ending in `&`, `|`, `;` or `\`, is refused because the status line would not run. */
	| "marker"
	/** The tab prints nothing for `idle_ms`. */
	| "idle";

/** Shell mode settings of `tabs.run_command`. */
export interface ShellOptions {
	completion?: ShellCompletion;
	/** With `completion = "idle"` only: the quiet time that ends the command, 200 to 60000 ms (default 1000). */
	idle_ms?: number | null;
	/** With `completion = "prompt"` only: a regex matched against the last output line, used instead of the prompt shown when the command is typed. */
	prompt?: string | null;
}

export type SmartCardKey = "auto" | SmartCardKeyChoice;

/** Filters picking one smart card key. A filter left unset matches any value; all unset means any key. A choice with a `key_id` or `key_label` but no `fingerprint` (typed, not picked from a listing) also names a key on a token that shows its keys only after PIN login: when no key listed without the PIN matches, the token is logged in to and searched for exactly one private key with that id and label. */
export interface SmartCardKeyChoice {
	/** OpenSSH SHA-256 fingerprint (`SHA256:...`). */
	fingerprint?: string | null;
	/** PKCS#11 key id (`CKA_ID`) as hex digits in either case, two per byte (`01`, `A1B2`). */
	key_id?: string | null;
	key_label?: string | null;
	token_label?: string | null;
}

/** The SOCKS protocol version a [`ProxyRef::Socks`] hop speaks. */
export type SocksVersion =
	| "v5"
	/** IPv4 targets only, a user id but no password. */
	| "v4"
	/** SOCKS4 plus host names resolved by the proxy. */
	| "v4a";

/** SSH authentication method. Concrete auth modules (FIDO, Kerberos, PKCS#11, agent forwarding) are implemented in their own crates; this only selects which one a session uses. */
export type SshAuthMethod = "Password" | "PublicKey" | "Agent" | "KeyboardInteractive";

/** Ordered SSH algorithm preferences (KEX, host key, cipher, MAC, compression). Order matters - it is the negotiation preference list. Enforcement lands in the SSH client and the algorithm profile; this only models the data. `allow_legacy` is the per-profile legacy-algorithm opt-in from `security.md` section 3: legacy algorithms are never enabled silently, only via this explicit, persistently-warned flag. */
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

/** How an SSH, SFTP or SCP session authenticates and negotiates. */
export interface SshConnectionOverrides {
	/** Resolves to nothing when no layer chooses, so the engine applies its default profile. */
	algorithms?: AlgorithmChoice | null;
	auth_method?: SshAuthMethod | null;
	/** Delegate the Kerberos credential to the server (GSSAPI delegation). */
	delegate_credentials?: boolean | null;
	/** Sent before the server is dialled; an empty sequence is "explicitly no knock". */
	knock?: KnockSequence | null;
	smartcard_key?: SmartCardKey | null;
}

/** The resolved values of [`SshConnectionOverrides`]. */
export interface SshConnectionSettings {
	/** Resolves to nothing when no layer chooses, so the engine applies its default profile. */
	algorithms?: AlgorithmChoice | null;
	auth_method: SshAuthMethod;
	/** Delegate the Kerberos credential to the server (GSSAPI delegation). */
	delegate_credentials: boolean;
	/** Sent before the server is dialled; an empty sequence is "explicitly no knock". */
	knock: KnockSequence;
	smartcard_key: SmartCardKey;
}

/** What an SSH terminal session asks of the server beyond connecting (file sessions never forward). */
export interface SshExtrasOverrides {
	agent_forwarding?: boolean | null;
	/** One unit, the whole list: a list set on a layer (an empty one is "explicitly no forwards") replaces the lists below it entirely; an unset unit takes the next layer's whole list. Lists are never merged and single forwards never inherit. */
	forwards?: PortForwardSpec[] | null;
	transfer_mode?: TransferMode | null;
	x11?: X11Settings | null;
}

/** The resolved values of [`SshExtrasOverrides`]. */
export interface SshExtrasSettings {
	agent_forwarding: boolean;
	/** One unit, the whole list: a list set on a layer (an empty one is "explicitly no forwards") replaces the lists below it entirely; an unset unit takes the next layer's whole list. Lists are never merged and single forwards never inherit. */
	forwards: PortForwardSpec[];
	transfer_mode: TransferMode;
	x11: X11Settings;
}

/** The defaults of SSH terminal sessions. */
export interface SshProtocolProfile {
	connect?: ConnectAttemptsOverrides;
	connect_through?: ConnectThroughOverrides;
	endpoint?: EndpointOverrides;
	id: string;
	keepalive?: KeepaliveOverrides;
	login?: LoginOverrides;
	name: string;
	schema_version: number;
	ssh?: SshConnectionOverrides;
	ssh_extras?: SshExtrasOverrides;
	tab_title?: TabTitleOverrides;
	/** A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default. */
	tags?: string[];
	terminal?: TerminalOverrides;
	transfer?: TransferOverrides;
	typography?: TypographyOverrides;
}

export interface SshSessionConfig {
	/** Reference to the [`crate::model::SshConfigProfile`] governing KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out, resolved via [`crate::model::resolve`]). With `options.algorithm_override` one algorithms unit ([`Self::algorithms`]). */
	algorithm_profile?: string | null;
	/** How the session signs in; absent inherits (public key). */
	auth_method?: SshAuthMethod | null;
	/** Total connect attempts, the first included; absent inherits (3). */
	connect_attempts?: number | null;
	/** Seconds one connect attempt may take; absent inherits (5). */
	connect_timeout_secs?: number | null;
	/** The vault entry the session signs in with; absent inherits (none). */
	credential?: CredentialChoice | null;
	host: string;
	/** Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card key; absent in sessions saved before they existed. */
	options?: SshSessionOptions;
	/** The port; absent inherits (22). */
	port?: number | null;
	/** The jump host or proxy the session connects through; absent inherits (direct). */
	proxy?: ProxyChoice | null;
	/** Transfers that run at once, uploads and downloads together; absent inherits (5). */
	transfer_limit?: TransferLimit | null;
	/** File transfer protocol; absent inherits (SFTP), as in sessions saved before it existed. */
	transfer_mode?: TransferMode | null;
	/** The login name; used before the credential's name and the prompt, also when this session is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at connect) and an empty name is "explicitly none". */
	username?: string | null;
}

/** Everything an SSH session can ask of the engine beyond connecting: port forwards, agent and X11 forwarding, an inline algorithm override, Kerberos delegation and a smart card key choice. Every unit inherits while absent (forwards: none; agent and X11 forwarding and delegation: off; smart card key: the signer chooses); a session that sets none of the options does not write the table at all. */
export interface SshSessionOptions {
	/** Forward the local SSH agent to the server. */
	agent_forwarding?: boolean | null;
	/** Algorithm lists stored on the session itself. When set it wins over `SshSessionConfig::algorithm_profile`, which is then ignored. */
	algorithm_override?: InlineAlgorithms | null;
	/** Delegate the Kerberos credential to the server (GSSAPI delegation). */
	delegate_credentials?: boolean | null;
	/** The port forwards, one unit: a list set here (an empty one is "explicitly no forwards") replaces the inherited list entirely, an absent one takes the inherited whole list. There is no merge and no per-forward inheritance. */
	forwards?: PortForwardSpec[] | null;
	/** The port knock sent before the server is dialled; an empty one is "explicitly no knock". */
	knock?: KnockSequence | null;
	/** Which smart card key to sign with. */
	smartcard_key?: SmartCardKey | null;
	x11?: X11Settings | null;
}

export type StopBits = "One" | "Two";

/** Identifies an open tab for its lifetime; not stable across restarts (use the session id). */
export type TabId = number;

/** An open tab. */
export interface TabInfo {
	id: TabId;
	kind: TabKind;
	/** Whether the tab is a local shell on this computer; left out when false. Typing into it or running a command in it needs the `tabs:local` scope. */
	local_shell?: boolean;
	/** The saved session the tab was opened from; null for a quick connect. */
	session?: SessionId | null;
	state: TabState;
	title: string;
}

/** What an open tab shows. */
export type TabKind =
	/** SSH, Telnet, serial or local shell terminal. */
	| "terminal"
	/** RDP or VNC desktop; read, wait-for and run-command do not apply, and text send works on VNC tabs only. */
	| "remote_display"
	/** SFTP, SCP or FTP file manager; text send, read, wait-for and run-command do not apply. */
	| "files";

export interface TabRequest {
	tab: TabId;
}

/** The connection state of a tab, as the GUI shows it. */
export type TabState =
	| { state: "connecting" }
	| { state: "connected" }
	| { state: "reconnecting" }
	| { reason: string; state: "disconnected" };

/** A tab title choice: the mode and the template kept for [`TabTitleMode::Template`] (it is kept when the mode changes, so switching back finds it again). */
export interface TabTitle {
	mode?: TabTitleMode;
	template?: string;
}

/** How a tab is titled. */
export type TabTitleMode =
	/** Inherit: the protocol profile decides, then the built-in title (the session name). */
	| "inherit"
	/** The session name. */
	| "name"
	/** The session name followed by the title the host set. */
	| "name_and_host"
	/** The title the host set; the session name until the host sets one. */
	| "host"
	/** A template over the session's properties. */
	| "template";

/** What a session's tab shows (every protocol). */
export interface TabTitleOverrides {
	tab_title?: TabTitle;
}

/** The resolved values of [`TabTitleOverrides`]. */
export interface TabTitleSettings {
	tab_title: TabTitle;
}

/** Telnet negotiation. */
export interface TelnetOverrides {
	terminal_type?: string | null;
}

/** The defaults of Telnet sessions. */
export interface TelnetProtocolProfile {
	cleartext?: CleartextOverrides;
	connect?: ConnectAttemptsOverrides;
	connect_through?: ConnectThroughOverrides;
	endpoint?: EndpointOverrides;
	id: string;
	keepalive?: KeepaliveOverrides;
	login?: LoginOverrides;
	name: string;
	schema_version: number;
	tab_title?: TabTitleOverrides;
	/** A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default. */
	tags?: string[];
	telnet?: TelnetOverrides;
	terminal?: TerminalOverrides;
	typography?: TypographyOverrides;
}

export interface TelnetSessionConfig {
	/** Whether a credential inherited from a profile may be sent over Telnet, which encrypts nothing; absent inherits (off). */
	allow_cleartext_credential?: boolean | null;
	/** Total connect attempts, the first included; absent inherits (3). */
	connect_attempts?: number | null;
	/** Seconds one connect attempt may take; absent inherits (5). */
	connect_timeout_secs?: number | null;
	/** The vault entry of the device login; absent inherits (none). */
	credential?: CredentialChoice | null;
	host: string;
	/** The port; absent inherits (23). */
	port?: number | null;
	/** The jump host or proxy the session connects through; absent inherits (direct). */
	proxy?: ProxyChoice | null;
	/** The terminal type sent to the server; absent inherits (`xterm-256color`). */
	terminal_type?: string | null;
}

/** The resolved values of [`TelnetOverrides`]. */
export interface TelnetSettings {
	terminal_type: string;
}

/** The resolved values of [`TerminalOverrides`]. */
export interface TerminalGroupSettings {
	alternate_scroll: boolean;
	color_profile: ColorProfileChoice;
	confirm_multiline_paste: boolean;
	copy_on_select: boolean;
	/** The cursor blinks while it is a blinking shape. */
	cursor_blink: boolean;
	highlight_profile: HighlightProfileChoice;
	/** The key mapping that replaces what some keys send; a key it does not bind keeps its usual encoding. */
	key_mapping_profile: KeyMappingProfileChoice;
	logging: SessionLogging;
	/** Lines of history kept above the screen; 0 keeps none. Used clamped to [`SCROLLBACK_MAX_LINES`] ([`TerminalGroupSettings::scrollback_limit`]). */
	scrollback_lines: number;
	/** Text a program marks as blinking (SGR 5) is drawn blinking; unrelated to `cursor_blink`. */
	text_blink: boolean;
	/** The characters that end a word on a double-click (SSH and Telnet only). */
	word_delimiters: WordDelimiters;
}

/** How an SSH, Telnet or serial terminal looks, logs and takes input. */
export interface TerminalOverrides {
	alternate_scroll?: boolean | null;
	color_profile?: ColorProfileChoice | null;
	confirm_multiline_paste?: boolean | null;
	copy_on_select?: boolean | null;
	/** The cursor blinks while it is a blinking shape. */
	cursor_blink?: boolean | null;
	highlight_profile?: HighlightProfileChoice | null;
	/** The key mapping that replaces what some keys send; a key it does not bind keeps its usual encoding. */
	key_mapping_profile?: KeyMappingProfileChoice | null;
	logging?: SessionLogging;
	/** Lines of history kept above the screen; 0 keeps none. Used clamped to [`SCROLLBACK_MAX_LINES`] ([`TerminalGroupSettings::scrollback_limit`]). */
	scrollback_lines?: number | null;
	/** Text a program marks as blinking (SGR 5) is drawn blinking; unrelated to `cursor_blink`. */
	text_blink?: boolean | null;
	/** The characters that end a word on a double-click (SSH and Telnet only). */
	word_delimiters?: WordDelimiters;
}

/** One page of a tab's text. Indices are absolute row numbers, counted in physical rows even when joined lines make `lines` shorter. */
export interface TextPage {
	/** The index of the first row returned. */
	first_line: number;
	lines: string[];
	/** Rows between `from_line` and `oldest_line` that were evicted before they were read. */
	lost_lines: number;
	/** The index of the first row not returned: pass it as `from_line` to continue. */
	next_line: number;
	/** The index of the oldest row the terminal still holds. */
	oldest_line: number;
	/** A limit stopped the page before the last row. */
	truncated: boolean;
}

export type TransferLimit = "unlimited" | number;

/** Which protocol carries file transfers for an SSH session. An explicit per-session choice: the client never negotiates between the two on its own, so a server that has no SFTP is never quietly switched to legacy SCP. */
export type TransferMode =
	/** SFTP only. A server without the `sftp` subsystem fails instead of falling back. */
	| "Sftp"
	/** Legacy SCP over an exec channel only, for devices that have no SFTP subsystem. */
	| "Scp"
	/** SFTP, and legacy SCP when (and only when) the server refuses the `sftp` subsystem. */
	| "SftpWithScpFallback";

/** How many transfers an SFTP, SCP or FTP session runs at once, uploads and downloads together. */
export interface TransferOverrides {
	transfer_limit?: TransferLimit | null;
}

/** The resolved values of [`TransferOverrides`]. */
export interface TransferSettings {
	transfer_limit: TransferLimit;
}

/** The resolved values of [`TypographyOverrides`]. */
export interface TypographyGroupSettings {
	/** Bold text takes the bright variant of its ANSI colour. */
	bold_is_bright: boolean;
	/** Bold text is drawn with the font's bold weight. */
	bold_uses_bold_weight: boolean;
	/** The terminal font family; empty is "not set here" (the bundled font when no layer sets one). */
	font_family: FontFamily;
	font_size: number;
	/** Extra pixels after each cell's glyph. */
	letter_spacing: number;
	/** A multiple of the font's natural line height. */
	line_height: number;
}

/** How a terminal draws its text: the font and the spacing and weight of the glyphs. */
export interface TypographyOverrides {
	/** Bold text takes the bright variant of its ANSI colour. */
	bold_is_bright?: boolean | null;
	/** Bold text is drawn with the font's bold weight. */
	bold_uses_bold_weight?: boolean | null;
	/** The terminal font family; empty is "not set here" (the bundled font when no layer sets one). */
	font_family?: FontFamily;
	font_size?: number | null;
	/** Extra pixels after each cell's glyph. */
	letter_spacing?: number | null;
	/** A multiple of the font's natural line height. */
	line_height?: number | null;
}

export interface UpdateProfileRequest {
	id: ProfileId;
	kind: ProfileKind;
	/** The full profile as it should be stored, of the same `kind`; `id` above names the profile to replace, so the one inside is ignored. */
	profile: Profile;
}

export interface UpdateSessionRequest {
	/** The full session as it should be stored; `id` names the session to replace. A missing `scripts_read_blocked` keeps what is stored. */
	session: Session;
}

/** Where one resolved value came from, naming the profile for the two profile layers. */
export type ValueSource =
	/** The session itself. */
	| { source: "session" }
	/** The protocol profile the session names. */
	| { id: ProfileId; name: string; source: "profile" }
	/** The protocol profile the session's tag `tag` applies, as the session names none. */
	| { id: ProfileId; name: string; source: "tag_profile"; tag: string }
	/** The default profile of the session's protocol. */
	| { id: ProfileId; name: string; source: "default_profile" }
	/** The vault entry the session's tag `tag` applies to its unset credential, by id only. */
	| { id: VaultId; source: "tag_credential"; tag: string }
	/** A value the administrator policy supplies. */
	| { source: "policy" }
	/** A value of the application settings (Settings > Appearance). */
	| { source: "app_settings" }
	/** The built-in baseline. */
	| { source: "built_in" };

/** One vault entry by id. */
export interface VaultEntryRequest {
	/** The entry, by the id `vault.list` or `vault.find` returned. */
	id: VaultId;
}

/** Id of a vault entry; never the secret itself. */
export type VaultId = string;

/** The answer to one label of `vault.find`: the id of the one entry with that label, or why there is none. Never a username, a secret or a label that was not asked for. */
export interface VaultMatch {
	/** The entry with the label; null unless exactly one entry has it. */
	id?: VaultId | null;
	/** The label as asked, trimmed. */
	label: string;
	/** Why `id` is null; left out when it is set. */
	reason?: VaultMatchReason | null;
}

/** Why a label of `vault.find` has no id. */
export type VaultMatchReason =
	/** No vault entry has the label. */
	| "missing"
	/** Several vault entries have the label, so none is picked. */
	| "ambiguous"
	/** The vault has not been unlocked since the app started (or there is none), so no label is known. */
	| "unavailable";

/** The result of `vault.find`: one match per asked label, in the order asked. */
export interface VaultMatches {
	matches: VaultMatch[];
}

/** A vault entry by id, with the stored user name for the entries a script's manifest lists. It has no secret field: reading a secret is a separate, capability-gated call that no request reaches. */
export interface VaultRef {
	id: VaultId;
	/** Set only for ids in the run's manifest `vault` list while the vault is unlocked. */
	username?: string | null;
}

/** The result of `vault.set_tags` and `vault.clear_tags`: the entry and the tags it has now. Never a secret, a label or a user name. */
export interface VaultTags {
	id: VaultId;
	/** As stored: trimmed, without repeats and sorted; empty after `vault.clear_tags`. */
	tags: string[];
}

/** Clipboard directions a VNC session allows (deny by default, like OSC 52). */
export type VncClipboard = "Off" | "ToRemote" | "FromRemote" | "Both";

/** VNC session settings as a session stores them; a unit left out inherits. The username is the session's own. Multi-monitor layout is VNC multi-monitor's. */
export interface VncDisplayOverrides {
	/** VeNCrypt Plain (no TLS) sends the password in cleartext; absent inherits (off). */
	allow_plaintext_credentials?: boolean | null;
	/** Which clipboard directions are enabled; absent inherits (none). */
	clipboard?: VncClipboard | null;
	/** How the remote desktop is scaled into the tab; absent inherits (fit to tab). */
	scale?: VncScaleMode | null;
	/** Which RFB security type to negotiate; absent inherits (the strongest both sides offer). */
	security?: VncSecurityPreference | null;
	/** Username for the types that take one (VeNCrypt Plain, Apple ARD, RA2) and for SSH jump hosts on the way; the password comes from the session's vault credential. */
	username?: string | null;
	/** Open the session in view-only mode; absent inherits (off). */
	view_only?: boolean | null;
}

/** VNC security and display. */
export interface VncOverrides {
	/** VeNCrypt Plain (no TLS) may send the password in cleartext. */
	allow_plaintext_credentials?: boolean | null;
	clipboard?: VncClipboard | null;
	scale?: VncScaleMode | null;
	security?: VncSecurityPreference | null;
	view_only?: boolean | null;
}

/** The defaults of VNC sessions. */
export interface VncProtocolProfile {
	cleartext?: CleartextOverrides;
	connect?: ConnectAttemptsOverrides;
	connect_through?: ConnectThroughOverrides;
	endpoint?: EndpointOverrides;
	id: string;
	login?: LoginOverrides;
	name: string;
	remote_desktop?: RemoteDesktopUiOverrides;
	schema_version: number;
	tab_title?: TabTitleOverrides;
	/** A session of this protocol that names no profile and carries one of these tags resolves through this profile instead of the protocol default. */
	tags?: string[];
	vnc?: VncOverrides;
}

/** How the remote desktop is scaled into the tab. */
export type VncScaleMode =
	| "Fit"
	/** Blur-free whole factors, falling back to fit. */
	| "Smart"
	/** One remote pixel per screen pixel. */
	| "Actual";

/** How a VNC session picks its security type: the strongest both sides support, or one pinned type (the connection fails if the server does not offer it). */
export type VncSecurityPreference =
	| "Auto"
	| "None"
	| "VncAuth"
	| "VeNCrypt"
	| "Tight"
	/** RealVNC RA2/RA2ne (128 and 256 bit). */
	| "Ra2"
	/** Apple Remote Desktop. */
	| "Ard"
	/** UltraVNC MS-Logon II. */
	| "MsLogonIi";

export interface VncSessionConfig {
	/** Show the action bar over the remote desktop; absent inherits (shown). */
	action_bar?: boolean | null;
	/** Whether a credential inherited from a profile may be sent over a connection that does not authenticate and encrypt it; absent inherits (off). */
	allow_cleartext_credential?: boolean | null;
	/** Total connect attempts, the first included, which also bound the reconnects of a lost connection; absent inherits (5). */
	connect_attempts?: number | null;
	/** Seconds one connect attempt may take; absent inherits (30). */
	connect_timeout_secs?: number | null;
	/** The vault entry holding the password; absent inherits (none). */
	credential?: CredentialChoice | null;
	/** Security and display; a unit left out, or the whole table, inherits. */
	display?: VncDisplayOverrides;
	host: string;
	/** The port; absent inherits (5900). */
	port?: number | null;
	/** The jump host or proxy the session connects through; absent inherits (direct). */
	proxy?: ProxyChoice | null;
}

/** The resolved values of [`VncOverrides`]. */
export interface VncSettings {
	/** VeNCrypt Plain (no TLS) may send the password in cleartext. */
	allow_plaintext_credentials: boolean;
	clipboard: VncClipboard;
	scale: VncScaleMode;
	security: VncSecurityPreference;
	view_only: boolean;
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

/** The characters besides whitespace that end a word on a double-click. Whitespace always ends a word. Empty means "not set here": a blank value read from a file or typed in an editor becomes empty, so it inherits and is never written. */
export type WordDelimiters = string;

/** How X11 is forwarded. */
export type X11Mode =
	| "off"
	/** Restricted access through an untrusted cookie (`ssh -X`). */
	| "untrusted"
	/** Full access to the local X server (`ssh -Y`). Each connection still needs the user to confirm the warning; storing the choice confirms nothing. */
	| "trusted";

/** X11 forwarding choice for a session. */
export interface X11Settings {
	/** Local X server in `DISPLAY` syntax, overriding discovery. */
	display_override?: string | null;
	mode?: X11Mode;
	/** Screen number sent in the request (the remote `DISPLAY`'s `.N`). */
	screen?: number;
}

/** A TCP endpoint and what to send to it. */
export interface ExchangeParams {
	/** Sent after connecting, before the sending side is closed. */
	data?: string;
	/** With `port`, an endpoint listed in the manifest's `network`. */
	host: string;
	port: number;
	/** For the name lookup, the connect, the send and the reply together; bounded by the run's own time limit. */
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
	status: number | null;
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
	run: {
		/** The calling run's own binding: its tab, whether it may act on every tab, whether a user is attending and its label. Needs no scope, as it reveals only the caller's own origin. */
		info(): Promise<RunInfo>;
		/** Tells Transitus how far the calling run is and what it is doing, shown with the run. Needs no scope. Each call replaces the previous one. A caller that is not a Transitus run is accepted and nothing is shown. Text that holds a secret handle, a secret typed in this run or a script secret it read or wrote shows `<secret>` instead. */
		set_progress(params?: SetProgressRequest): Promise<void>;
		/** Tells Transitus what the calling run found, shown with the run. Needs no scope. Each call replaces the previous one. A caller that is not a Transitus run is accepted and nothing is shown. Text that holds a secret handle, a secret typed in this run or a script secret it read or wrote shows `<secret>` instead. */
		set_result(params?: SetResultRequest): Promise<void>;
	};
	sessions: {
		/** Saved sessions, optionally only those directly in one folder. */
		list(params?: ListSessionsRequest): Promise<Session[]>;
		/** One saved session, as stored: a setting the session leaves out inherits from its protocol profile and is absent here, and an explicit `"direct"`, `"none"` or `[]` is overridden to nothing. */
		get(params: SessionRequest): Promise<Session>;
		/** A saved session's settings as a connect resolves them: every unit taken from the session itself, its protocol profile or the default profile of its protocol, or the built-in baseline, with the layer each value came from. Credentials are vault ids, never secrets. */
		get_effective(params: SessionRequest): Promise<EffectiveSession>;
		/** Saves a new session in an existing folder or at the top level; a setting left out inherits from the session's protocol profile, and a setting an admin policy locks cannot be turned on, directly or through the profile. */
		create(params: CreateSessionRequest): Promise<Session>;
		/** Replaces a saved session; fields an admin policy locks must stay unchanged, directly or through the protocol profile, and `allow_cleartext_credential` cannot be turned on from a script. */
		update(params: UpdateSessionRequest): Promise<Session>;
		/** Moves a session to another folder or to the top level. */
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
		/** Profiles of one kind by id and name; the built-in profile of a protocol kind is listed too. */
		list(params: ListProfilesRequest): Promise<ProfileSummary[]>;
		/** The default profile of a kind by id and name, or null while the kind has none. Only the button bar and the `protocol_*` kinds keep a default of their own; for a `protocol_*` kind it is the profile that sessions of that protocol inherit from when they name none. Color, highlight, keepalive and ssh_config profiles have no default of their own: it is a unit of the protocol default profiles, and asking for it fails with an error saying so. */
		get_default(params: GetDefaultProfileRequest): Promise<ProfileSummary | null>;
		/** One saved profile in full; the built-in profile of a protocol kind is readable. */
		get(params: ProfileRequest): Promise<Profile>;
		/** Saves a new profile; its name must be unused among the kind and its settings valid, as in the profile editor. A `protocol_*` profile may not turn on what an admin policy locks, make a session connect through itself or turn `allow_cleartext_credential` on. */
		create(params: CreateProfileRequest): Promise<Profile>;
		/** Replaces a saved profile under the same checks as creating one; a built-in profile is refused. */
		update(params: UpdateProfileRequest): Promise<Profile>;
		/** Deletes a profile; while sessions use it a replacement or the default must be named, and they are pointed there first (to the default profile of the protocol for a `protocol_*` kind). A built-in profile is refused. */
		delete(params: DeleteProfileRequest): Promise<ProfileDeleted>;
		/** Makes a profile the default of its kind, or leaves the kind without a default. Only the button bar and the `protocol_*` kinds have one; color, highlight, keepalive and ssh_config profiles fail with an error: their default is a unit of the protocol default profiles, which `profiles.update` of a `protocol_*` profile sets. */
		set_default(params: SetDefaultProfileRequest): Promise<void>;
	};
	tabs: {
		/** Every open tab. */
		list(): Promise<TabInfo[]>;
		/** Disconnects a tab and leaves it open. */
		disconnect(params: TabRequest): Promise<void>;
		/** Sends text to a terminal tab as if typed, or to a VNC tab as key presses (text that is not UTF-8 is refused). Characters with no VNC key are left out and counted in `skipped`; a terminal tab skips nothing. */
		send_text(params: SendTextRequest): Promise<SendResult>;
		/** Sends named keys to a terminal tab, or to a VNC tab as key presses; what a VNC desktop has no key for is left out and counted in `skipped`. */
		send_keys(params: SendKeysRequest): Promise<SendResult>;
		/** The visible screen of a terminal tab. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`. */
		read_screen(params: TabRequest): Promise<ScreenText>;
		/** The newest scrollback lines of a terminal tab, oldest first. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`. */
		read_scrollback(params: ReadScrollbackRequest): Promise<string[]>;
		/** A page of a terminal tab's text (the history, and the screen when asked) from an absolute row index, so a script continues where its last read ended and learns when rows were evicted in between. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`. */
		read_text(params: ReadTextRequest): Promise<TextPage>;
		/** Waits until a terminal tab shows a pattern, failing after the mandatory timeout. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`. */
		wait_for(params: WaitForRequest): Promise<WaitMatch>;
		/** Runs a command on a terminal tab and returns what it printed, failing after the mandatory timeout: in exec mode on its own SSH channel, in shell mode typed into the tab. Remote display and file manager tabs are refused. A session that blocks scripts from reading its tabs (`scripts_read_blocked`) refuses it with `permission_denied`. */
		run_command(params: RunCommandRequest): Promise<CommandOutput>;
		/** The port forwards running on a connected SSH tab, oldest first. Needs the `tabs:forward` scope. SSH tabs only; any other tab fails with `invalid_request`. */
		forwards(params: TabRequest): Promise<ForwardInfo[]>;
		/** Starts a port forward on a connected SSH tab and returns it with the port it got. Needs the `tabs:forward` scope. The forward lasts for the tab's current connection only: it is not saved to the session and a reconnect starts the saved forwards again. The administrator policy applies as for a saved forward (forwarding switched off, binds beyond loopback forbidden), at most 32 forwards run per session, and a SOCKS forward with a login reads it from the vault password entry its `credential` names, which must be unlocked; a script or a scoped token needs that entry in its `vault` list or the `credentials:assign` scope, and the scripts the entry allows apply. A held tab refuses it with `tab_busy`. */
		add_forward(params: AddForwardRequest): Promise<ForwardInfo>;
		/** Stops a port forward of a connected SSH tab by the id `tabs.forwards` or `tabs.add_forward` returned. Needs the `tabs:forward` scope. A held tab refuses it with `tab_busy`. */
		remove_forward(params: RemoveForwardRequest): Promise<void>;
	};
	broadcast: {
		/** Sends text to several tabs at once (multi-session send); a VNC tab is typed as key presses, and one that cannot take the text is left out of the result. */
		send(params: BroadcastRequest): Promise<BroadcastResult>;
	};
	button_bars: {
		/** Every button bar with its button labels. */
		list(): Promise<ButtonBarSummary[]>;
		/** Runs one button of a bar against a tab, as a click does. The first chunk is written at once, also while a dialog is open; delayed sends after it wait for the dialog to close. */
		invoke(params: InvokeButtonRequest): Promise<void>;
	};
	vault: {
		/** Vault entries by id; an in-app script also gets the user name of the entries its manifest `vault` list names while the vault is unlocked. No password is ever returned. */
		list(): Promise<VaultRef[]>;
		/** Looks up vault entries by label without unlocking the vault: for each label (exact, case-sensitive after trimming) the id of the one entry that has it, or `id` null with a `reason` of `missing`, `ambiguous` (several entries share the label) or `unavailable` (the vault was not unlocked since the app started, or there is none). Labels are read when the vault is unlocked, so a rename made by another process shows after the next unlock. Only the labels asked for are answered; no list of labels, user name or secret is returned. */
		find(params: FindVaultRequest): Promise<VaultMatches>;
		/** Replaces the tags of a vault entry, the tags that pick the credential of a session that names none. Needs the `credentials:write` scope, which no other scope includes: a tag can make such a session sign in with this entry. The tags follow the rules of the session editor; an empty list is refused, `vault.clear_tags` removes them. A script or a scoped token also needs the entry in its `vault` list or the `credentials:assign` scope to add a tag, and the same for every other entry the change makes a session sign in with; the scripts those entries allow apply too. Only the tags change: the secret, label and user name stay as they are and never come back. The vault must be unlocked: a locked vault is `unavailable` (an attended run in the app asks to unlock it first, a headless run unlocks with the unattended key), an id no entry has is `not_found`. */
		set_tags(params: SetVaultTagsRequest): Promise<VaultTags>;
		/** Removes every tag of a vault entry, under the checks of `vault.set_tags` with the `credentials:write` scope: an entry that sessions sign in with once the tags are gone has to be allowed. */
		clear_tags(params: VaultEntryRequest): Promise<VaultTags>;
		/** Reads the secret of a vault entry. The secret is opaque: it prints as `<secret>` and is accepted only as the `text` of `tabs.send_text`. Needs a matching `vault` entry in the script's manifest; fails with `permission_denied` without one. */
		resolve(params: ResolveParams): Promise<Secret>;
	};
	secrets: {
		/** The value of a script secret, a value the user stored in the vault for scripts (such as an API token). Needs the `secrets:read` scope, the name listed under the `secrets` key of the script's manifest, and the script on the secret's allowed scripts (Credentials > Script secrets), checked in that order; a script without the scope learns nothing about which secrets exist. A caller that is not a script run is refused, and so is every call while an admin policy forbids script secrets. A locked vault is `unavailable` (an attended run in the app asks to unlock it first), a name no secret has is `not_found`. The run's progress and result show `<secret>` instead of the value, and so does output the app or a headless `transitus-cli` run captures; a run forwarded by `transitus-cli` to the running app cannot hide it in its own output, so never print it. */
		get(params: GetScriptSecretRequest): Promise<ScriptSecretAnswer>;
		/** Creates or replaces the value of a script secret, under the checks of `secrets.get` with the `secrets:write` scope. A new secret allows only the writing script; an existing one is replaced only when its allowed scripts name the writing script, and its allowed scripts never change. Scripts cannot list, rename or delete script secrets. */
		set(params: SetScriptSecretRequest): Promise<ScriptSecretSaved>;
	};
	export: {
		/** Writes an encrypted export file of the saved configuration, the file the Export window and `transitus-cli export` write, with the passphrase given as a secret handle. Needs the `export:write` scope. Credentials are never included; `import.apply` reads the file back. The path is absolute; a Lua or JavaScript script needs it inside its `filesystem` capability, and an existing file is replaced only with `force`. Categories left out or empty mean all of them; items an exported item uses come along. */
		write(params: ExportWriteRequest): Promise<ExportWritten>;
	};
	import: {
		/** Reads an encrypted export file, with the passphrase given as a secret handle, and says what importing it would do; with `mode` `apply` it imports it. Needs the `import:write` scope, for a preview too. A preview (the default) writes nothing. An apply always asks the user to confirm in a Transitus dialog listing the counts, the conflicts and, with `apply_settings`, the settings and script settings it changes; holding the scope does not skip it, an unattended run is refused, and Cancel fails with `cancelled` and writes nothing. A headless `transitus-cli run-script` applies only when started with `--allow-import` and is refused (`permission_denied`) without it. Credentials, credential links and credential sources in the file are never imported; an item can still name a credential already saved here, which the dialog and `names_saved_credentials` count; settings an administrator manages never change and are listed in `locked`. The write is all or nothing. The path is absolute; a Lua or JavaScript script needs it inside its `filesystem` capability. Categories left out or empty mean all of them. */
		apply(params: ImportApplyRequest): Promise<ImportReport>;
	};
	ui: {
		/** Asks the user a yes/no question in a dialog; an unattended run gets `default` or fails. */
		confirm(params?: ConfirmRequest): Promise<Confirmed>;
		/** Asks the user to pick one entry of a list; an unattended run gets `default` or fails. */
		select(params: SelectRequest): Promise<Picked>;
		/** Asks the user to press one of a few buttons; an unattended run gets `default` or fails. */
		choose(params: ChooseRequest): Promise<Picked>;
		/** Asks the user to check entries of a list; an unattended run gets the `checked` entries or fails when none is. */
		checklist(params: ChecklistRequest): Promise<Checked>;
		/** Asks the user for text; an unattended run gets `default` or fails. */
		input(params?: InputRequest): Promise<Picked>;
		/** Asks the user to fill in a form; an unattended run gets the field defaults or fails when a required field has none. */
		form(params: FormRequest): Promise<FormAnswer>;
		/** Asks the user for a password or other secret in a masked field and returns a handle that stands for it in this run; the script never gets the text. An unattended run fails. */
		secret(params?: SecretRequest): Promise<SecretAnswer>;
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
