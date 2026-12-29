# Settings and data folders

Audience: users

Choose **Settings** (the gear icon at the right end of the toolbar), or press Ctrl+Shift+P, to open the settings in a window of their own. If the window is already open, the same action brings it forward. Change the theme, window mode, the terminal's clipboard policy, the smart card module, the local automation API, how Transitus updates itself and when the credential vault locks. Changes are saved at once. A setting that differs from its default offers **Reset** beside it, which puts the default back. The proxy, send default, panel open-on and SSH host key rows have no **Reset**. An administrator can lock any of them; a locked setting is shown as text with a **Locked** badge and cannot be edited. The window lists the sections on the left and shows only the selected one on the right, under a translucent title bar with the section name centered in it. It opens on **Appearance**. Choose a section with the mouse, or Tab to the list and press Enter or Space; with the list focused, Up and Down select the section above or below. The selected section is marked with `>` as well as a filled background. The window opens at 1200 by 860 pixels, can be made as small as 720 by 500, and remembers the size and position you give it

The box above the section list searches the settings: press Ctrl+F to jump to it, type part of a setting's name, its description or its current value (for example `direct3d`), and the list keeps only the sections with a match, while the section shows only the matching settings. Every word you type has to match. Up and Down in the box select the section above or below, and Esc or **Clear** empties the box

Each setting with more to say has an **i** icon after its name. Point at it, or Tab to it, to read what the setting does; the text under a row is kept for its state, such as **Locked**, a fixed value, or a mistake in what you typed

Close the settings window when you are done. Ctrl+Shift+B brings the main window and its workspace forward from any window

![The settings window on Appearance: the alphabetical section list on the left and, under the Appearance section header, the theme, window mode, title bar, tooltip delay, connect bar shortcut and graphics backend settings on the right, the Windows section with its size and position checkboxes below them and a Search settings box above the section list](../assets/screenshots/settings.png)

## Settings window

**Administrator policy problems** and **Settings problems** appear first, only while there is something to report; the other sections are listed alphabetically, with **About** last

| Section | Holds |
| --- | --- |
| Administrator policy problems, Settings problems | Values that were not used, see below the table |
| Appearance | Theme, window mode, title bar, tooltip delay, connect bar shortcut, graphics backend, use X11 on Linux, and a **Windows** card with the remember size and position ticks, a **Typography** card (the interface font and the terminal's text) and a **Custom themes** card, see [Create, edit and delete a custom theme](#create-edit-and-delete-a-custom-theme) |
| Automation | Automation API, script folder, a **Scheduled** card, see [Scheduled scripts](#scheduled-scripts), and an **Allowed scripts** card, see [Revoke an allowed script](#revoke-an-allowed-script) |
| Credential vault | Lock vault when idle, lock vault on screen lock or sleep |
| File system | See [File system](#file-system) |
| Import and export | See [Import and export](#import-and-export) |
| Logging | See [Logging](#logging) |
| Network | The app-wide proxy and the missed keepalive limit, see [Network](#network) |
| Panels & tabs | What opens the session list and the Extensibility drawer, folder state, close tab on disconnect, sessions to keep and clear history on exit, send line ending, ask before sending and ask before connecting |
| Protocols | Four cards: **Protocol defaults** (the **Open protocol profiles** button, see [Protocol defaults](#protocol-defaults)), **SSH host keys** (confirm new hosts, strict KEX, legacy host keys), **Smart cards** (PKCS#11 module path) and **Terminal escape sequences** (The clipboard, title report, terminal replies and hyperlink rows, and **Strict terminal escapes** while an administrator manages it) |
| Updates | See [Updates](#updates) |
| About | See [About](#about) |

| Setting | Choices | Default | Notes |
| --- | --- | --- | --- |
| Theme | Dark, Light, High contrast dark, High contrast light, Follow system, System + contrast | Dark | Also drives the terminal colors. See [Theme](#theme) |
| Window mode | Central, Session list | Central | See [Window modes](window-modes.md) |
| Title bar | Themed, System | Themed | Under **Appearance**. Themed draws the title bar of the main, session, session properties and settings windows in the theme's colors; System gives them back the desktop's bar. Applies at once to open windows. Stored as `title_bar` (`Custom` or `Native`) in `settings.toml`; no administrator policy governs it. See [Title bar](window-modes.md#title-bar) |
| Tooltip delay | A whole number of milliseconds from 0 to 5000 | 500 ms | Under **Appearance**. Type the number and choose **Apply**. How long the pointer rests on a control before its tooltip shows; 0 shows it at once. Applies at once to every window. Stored as `tooltip_delay_ms` (0 to 5000) in `settings.toml`; a file saved by an earlier version keeps its stored value, and a value above 5000 acts as 5000. No administrator policy governs it |
| Connect bar shortcut | Alt+R, Ctrl+Shift+G, Off | Alt+R | Under **Appearance**. The keys that focus the [connect bar](sessions.md#connect-bar) from anywhere. Off reserves no chord for the bar, so a terminal or remote tab receives Alt+R (nano Replace, readline revert-line); the toolbar's bar stays usable with the pointer. Ctrl+Shift+G is never sent to a host, and no other Transitus chord uses it. Applies at once to every window and to the tips and names that mention the chord. Stored as `connect_bar_chord` (`alt_r`, `ctrl_shift` or `off`) in `settings.toml`; no administrator policy governs it |
| Graphics backend | Automatic, Direct3D 12, Vulkan, OpenGL, Software | Automatic | Under **Appearance**. The graphics backend Transitus draws with; takes effect after a restart, and the line under the row names the adapter in use. Automatic tries Direct3D 12, Vulkan and OpenGL in turn on Windows (Vulkan and OpenGL on Linux) and then a software adapter, so a driver that stops working falls through to the next one. A named backend is the only one tried; Software uses only the software adapter (WARP on Windows) and is slow. The `WGPU_BACKEND` environment variable (`dx12`, `vulkan`, `gl`) overrides this setting. Stored as `graphics_backend` (`auto`, `direct3d12`, `vulkan`, `opengl`, `software`) in `settings.toml`; an unknown value acts as Automatic. The administrator policy `GraphicsBackend` locks it, and an export does not carry it |
| Use X11 on Linux | On, Off | Off | Under **Appearance**. Linux only. Wayland gives an application no window position, so on a Wayland session only the size and maximized state are restored. On connects through X11 (XWayland) instead, which also restores the position; it needs `DISPLAY` to be set, otherwise Transitus logs a warning and keeps the default. Takes effect after a restart. Stored as `use_x11` in `settings.toml`. No administrator policy governs it, and an export does not carry it |
| Size and position | One tick per window kind: Settings, Import and export, Session properties, Bulk session properties, Credentials, Profile editors, Theme editor, File viewer, Update, Failure details, Script properties, Script results, Session warnings, Log file name help, Keyboard shortcuts, Send text options, Edit several scripts, Session details, Forwards, Failed automatic runs | All ticked | The **Windows** card under **Appearance**. A ticked kind reopens at the size and position it was closed with, see [Window size and position](window-modes.md#window-size-and-position); an unticked kind opens at its default size centered over the main window and its place is not saved. What was saved before comes back when you tick it again. **Enable all** and **Disable all** tick or untick every kind at once. The main window always remembers its place. Stored as `windows_not_remembered` in `settings.toml`, a list of the unticked kinds (the names used in `window-state.toml`) |
| Interface font | A font installed on this computer, or the default | Default (JetBrains Mono) | Under **Appearance**, **Typography**. The font the interface text is drawn with. A font that is not installed any more falls back to the default. Takes effect after a restart. Stored as `ui_font_family` in the `[typography]` table of `settings.toml`. No administrator policy governs it, and an export does not carry it |
| Interface font size | A number of pixels from 9 to 24 | 13 | Under **Appearance**, **Typography**. Type the number and choose **Apply**. The whole interface scales with it. A stored value outside the range is held to it. Takes effect after a restart. Stored as `ui_font_size` in `[typography]`. No administrator policy governs it, and an export does not carry it |
| Clipboard write | Allow, Ask, Deny | Allow | Lets a program on the remote side set your clipboard (OSC 52). See [terminal security](terminal-behaviour.md#what-the-remote-host-may-do-to-your-terminal) |
| Clipboard read | Deny | Fixed | Whether a program may read your clipboard (OSC 52). Shown for information, not configurable |
| Window title report | Deny | Fixed | Shown for information |
| Terminal replies | Validated replies only | Fixed | How Transitus answers terminal queries such as DECRQSS and color queries. Shown for information |
| Strict terminal escapes | On, Off | Not shown | Appears only while an administrator manages it (**Managed by your administrator**). On denies every reply and every OSC 52 clipboard action a program in a terminal can ask for. See [policy](../admin/policy-reference.md#what-each-setting-does) |
| Hyperlinks | Confirm | Fixed | What happens when a link a program drew is activated (OSC 8). Shown for information |
| PKCS#11 module path | The full path of the module file, or empty | Auto-discover | The smart card module used for SSH authentication. Type a path and choose **Apply**. A name alone or a relative path is refused, because the system would look it up in folders others may write to, and a network path is left to the administrator |
| Automation API | On, Off | On | Lets [scripts](scripting.md) and command-line tools drive Transitus. A running Transitus instance that already serves the API is reached instead of starting a second server |
| Script secrets for forwarded runs | On, Off (**Let transitus-cli runs forwarded to this app read script secrets**) | Off | Under **Automation**, below **Automation API**. On lets a `transitus-cli run-script` run forwarded to the running Transitus act as its script, so it can read the [script secrets](scripting-secrets.md) its manifest lists. The run proves nothing but that `transitus-cli` started it, which any program you run can do, so with this on any program you run can read every script secret a script lists. Off, such a run fails with `permission_denied`; runs from the Scripts panel, a button or `transitus-cli run-script --headless` never need it. Applies at once, also to a running API. Stored as `local_api_script_identities` in `settings.toml`; no administrator policy governs it and an export does not carry it |
| Script folder | An absolute folder path, or empty | `Default` (`scripts` in the data folder) | Under **Automation**. Where the [script library](scripting.md) lives. Type a path and choose **Apply**, or choose **Browse...** to pick a folder. Empty or `Default` restores the default; a relative path is not used and is listed under the settings problems. Applies after Transitus restarts; existing scripts are not moved. A warning is listed when other users can write to the folder. Stored as `script_library_dir` in `settings.toml`; no administrator policy governs it |
| Open result window | `Use the script's setting`, `Always open`, `Never open` | `Use the script's setting` | Under **Automation**. Whether the result window of a run started from the Scripts panel opens when the run ends. By default each script decides with `result_window` in its [parameters block](scripting.md): the built-in scripts open it, a script that says nothing does not. Stored as `script_result_window` in `settings.toml`; no administrator policy governs it |
| Enable built-in scripts | On, Off | On | Under **Automation**. Whether the [built-in scripts](builtin-scripts.md) are listed in the Scripts panel, its search box and the script lists of the button bar editor. The Scripts panel has a check box of the same name next to its Refresh button, which flips the same setting. Turning it off only hides them: a button that already runs a built-in script, and `transitus-cli run-script builtin:...`, keep working unless **Allow running built-in scripts** is off. Stored as `enable_builtin_scripts` in `settings.toml`; no administrator policy governs it |
| Allow running built-in scripts | On, Off | On | Under **Automation**, below **Enable built-in scripts**. Whether button bar buttons and `transitus-cli run-script builtin:...` (also `transitus --run-script builtin:...`) may run the [built-in scripts](builtin-scripts.md). When off, a button shows a notice in its bar and the command ends with exit code 6; the Scripts panel's Run button and scripts you wrote are not affected. Applies at once. Stored as `allow_builtin_script_runs` in `settings.toml`; no administrator policy governs it |
| Pause automatic runs | On, Off | Off | Top row of the **Scheduled** card under **Automation**. Stops every script from running by itself (at app start, on unlock or lock, at a set time or at an interval) without editing each script. The Scripts panel has a check box of the same name in its header, which flips the same setting. Runs you start, button bar buttons and `transitus-cli run-script` are not affected, and runs already under way finish. Events that happen while paused are not made up afterwards. When an administrator policy turns automatic runs off the row shows On and is locked. Stored as `pause_script_triggers` in `settings.toml`; the policy `ForbidScriptTriggers` wins over it |
| Lock vault when idle | Never, 5, 15, 30 minutes, 1 hour, 2, 4, 8, 12 hours, 1, 2, 3 or 7 days | 1 day | Under **Credential vault**. Locks an unlocked [vault](vault.md#locking) when no keyboard, mouse or touch input reached any Transitus window for that long. Stored as `vault_idle_lock_minutes` in `settings.toml`, `0` for never; another value written into the file is kept within 1 to 10080 minutes (7 days) and shown as it is. An administrator can set a maximum (`VaultIdleLockMaxMinutes`): a longer time or **Never** is then held to it and the row is locked |
| Lock vault on screen lock or sleep | On, Off (**Lock the vault when the screen locks or the machine sleeps**) | Off | Under **Credential vault**. Locks an unlocked [vault](vault.md#locking) when the operating system reports that the screen locked or the machine is about to suspend; with it off, neither locks the vault. Stored as `lock_vault_on_screen_lock` in `settings.toml`. An administrator can turn it on or off and lock it (`LockVaultOnScreenLock`) |
| Send line ending | CR, LF, CR+LF | CR | Under **Send to sessions** on the **Panels & tabs** page. The line ending the [send panel](broadcast.md#send-modes) starts from; raw sends add none. Stored in `command-panel.toml`, where the panel's own list changes the same value |
| Ask before sending to more than | A whole number from 0 to 1000 | 1 | Under **Send to sessions** on the **Panels & tabs** page. Type the number and choose **Apply**. A send to more sessions than this [asks first](broadcast.md#confirmation-for-large-sends); 0 never asks. Stored as `confirm_threshold` in `command-panel.toml` |
| Ask before connecting to more than | A whole number from 0 to 1000 | 5 | Under **Send to sessions** on the **Panels & tabs** page. Type the number and choose **Apply**. Connecting to more sessions than this at once ([several selected sessions, or Connect to all sessions](folders.md#menus) on a folder without sessions in subfolders) asks first and states the number; 0 never asks. Applies at once. Stored as `connect_confirm_above` in `settings.toml` and carried by export. An administrator can set it by policy (`ConnectConfirmAbove`, see the [policy reference](../admin/policy-reference.md)); the row then shows the value as **Locked by policy** and an import leaves it alone. Connects started by scripts or the local API never ask |
| Close tab on disconnect | On, Off (**Close a session tab when its session disconnects**) | Off | Under **Session tab** on the **Panels & tabs** page. Closes a session tab of any protocol (terminal, remote desktop, VNC, file manager) once its session was connected and then ended, lost its connection or was disconnected by you. A tab whose connection failed or was cancelled stays open with the reason and **Retry**, and a tab a running [script](scripting.md) holds stays open. Applies at once. Stored as `close_tab_on_disconnect` in `settings.toml` and carried by export. An administrator can set it by policy (`CloseTabOnDisconnect`, see the [policy reference](../admin/policy-reference.md)); the row then shows the value as **Locked by policy** and an import leaves it alone |
| Ask before closing live sessions | On, Off (**Ask before closing several live sessions**) | On | Under **Session tab** on the **Panels & tabs** page. Asks before one action disconnects two or more connecting or connected sessions: closing a tile, several tabs or all tabs, closing an extra window, or restoring a layout over open tabs. Closing one tab never asks, and a tab a running [script](scripting.md) holds is asked about either way. Applies at once. Stored as `confirm_close_live_sessions` in `settings.toml` and carried by export. An administrator can set it by policy (`ConfirmCloseLiveSessions`, see the [policy reference](../admin/policy-reference.md)) |
| Clear session scrollback on reconnect | On, Off (**Clear a terminal tab's scrollback history each time it reconnects**) | Off | Under **Session tab** on the **Panels & tabs** page. Every reconnect of an existing terminal tab (**Retry**, the **Reconnect** action, a host-wide retry and an automatic reconnect after a lost connection) first erases the tab's scrollback history, the lines that scrolled off the top. The screen that is showing stays, and the first connect of a tab never clears. Applies at once. Stored as `clear_scrollback_on_reconnect` in `settings.toml` and carried by export. An administrator can set it by policy (`ClearScrollbackOnReconnect`, see the [policy reference](../admin/policy-reference.md)); the row then shows the value as **Locked by policy** and an import leaves it alone |
| Sessions to keep | A whole number from 1 to 100 | 20 | Under **Session history** on the **Panels & tabs** page. Type the number and choose **Apply**. How many sessions the [session history](folders.md#session-history) keeps, newest first; a lower number drops the oldest at once. Stored as `history_max` in `settings.toml` and carried by export; no administrator policy governs it |
| Clear history on exit | On, Off (**Clear the session history when Transitus exits**) | On | Under **Session history** on the **Panels & tabs** page. On empties the [session history](folders.md#session-history) when Transitus exits, and at the next start if Transitus did not exit normally; Off keeps it from one start to the next. Stored as `history_clear_on_exit` in `settings.toml` and carried by export; no administrator policy governs it. The history itself is `session-history.toml` |
| Mark downloads as from the internet | On, Off (**Mark files downloaded from servers as coming from the internet**) | On | Under **Downloads** on the **Panels & tabs** page. Windows only. On gives every file you download from a server into a folder of your choice the `Zone.Identifier` stream (zone 3, the Mark of the Web), so SmartScreen, Office Protected View and macro blocking treat it like a browser download. Copies that Transitus caches to open or view a server file are always marked, whatever this says. Off leaves your own downloads unmarked; the mark exists only on NTFS volumes and is skipped elsewhere. Stored as `mark_downloads` in `settings.toml` and carried by export; no administrator policy governs it |
| Session list opens on | Hover, Click | Hover | Under **Panels & tabs**. What opens the [session list](folders.md#pin-or-auto-hide-the-session-list) while it is unpinned: the pointer reaching its tab at the left edge, or a click on it. F6 opens it either way. Stored as `left_open_on` in `panel-layout.toml` |
| Collapse session list on open | On, Off (**Slide the session list away when a session opens from it**) | On | Under **Panels** on the **Panels & tabs** page. Opening a session from an unpinned [session list](folders.md#pin-or-auto-hide-the-session-list) (a double click, Enter or the context menu) slides the list away; off keeps it open. A pinned list always stays. Applies at once. Stored as `collapse_session_list_on_open` in `settings.toml` and carried by export. An administrator can set it by policy (`CollapseSessionListOnOpen`, see the [policy reference](../admin/policy-reference.md)); the row then shows the value as **Locked by policy** and an import leaves it alone|
| Collapse editor sections | On, Off (**Start every editor section except General collapsed**) | On | Under **Panels** on the **Panels & tabs** page. Editors open with only the General section expanded; off opens every section expanded. Applies to editors opened afterwards. Stored as `editor_collapse_sections` in `settings.toml` and carried by export. An administrator can set it by policy (`EditorCollapseSections`, see the [policy reference](../admin/policy-reference.md)); the row then shows the value as **Locked by policy** and an import leaves it alone |
| Expand sections that match a search | On, Off (**Expand the sections that hold a match while searching an editor**) | On | Under **Panels** on the **Panels & tabs** page. Typing in an editor's search box opens the collapsed sections that contain a match; off leaves them collapsed. Applies to editors opened afterwards. Stored as `editor_expand_on_search` in `settings.toml` and carried by export. An administrator can set it by policy (`EditorExpandOnSearch`, see the [policy reference](../admin/policy-reference.md)); the row then shows the value as **Locked by policy** and an import leaves it alone |
| Extensibility opens on | Hover, Click | Click | Under **Panels & tabs**. What opens the Extensibility drawer, the panel along the bottom edge that holds **Send to sessions**, the [button bars](button-bars.md), [scripts](scripting.md) and [SFTP](sftp.md): the pointer reaching a tab, or a click on it. Ctrl+Alt+Down opens it either way. Stored as `bottom_open_on` in `panel-layout.toml`; the tab last selected in the drawer is remembered across restarts as `drawer_tab`, and the drawer itself always starts closed |
| Folder state | Remember, Expanded, Collapsed | Remember | Under **Panels & tabs**. Remember reopens the folders of the session list as they were left, closed ones included; Expanded opens every folder and Collapsed closes every folder that has content at each start. The choice applies at the next start; switching back to Remember saves the folders as they are now. Stored as `folder_mode` in `panel-layout.toml`; `folder-state.toml` holds the closed folders and is used by Remember only. A file from an older version with `remember_folders = false` reads as Expanded |
| Confirm new hosts | Default, Yes, No | Default (Yes) | Under **Protocols**, **SSH host keys**. No refuses hosts that are not in the known hosts list instead of asking. Stored as `tofu` in the `[ssh_host_key]` table of `settings.toml` |
| Strict key exchange | Default, Yes, No | Default (No) | Under **Protocols**, **SSH host keys**. Yes refuses servers that do not support strict key exchange instead of only warning. Stored as `strict_kex_required` |
| Accept legacy host keys | Default, Yes, No | Default (No) | Under **Protocols**, **SSH host keys**. Yes accepts DSA, short RSA and SHA-1 `ssh-rsa` host keys. Stored as `allow_legacy_hostkey_algos`. See [host keys](ssh-authentication.md#host-keys) |
| Application log level | Error, Warning, Info, Debug, Trace | Info | Under **Logging**. How much detail the application log records, from Error (the least) to Trace (the most); Debug and Trace grow the log quickly. Applies at once, without a restart. Stored as `log_level` (`Error`, `Warn`, `Info`, `Debug`, `Trace`) in `settings.toml` and not carried by an export. The administrator policy `LogLevel` locks it (**Locked by policy**). See [Logging](#logging) |
| Delete app logs over | A whole number of days from 1 to 3650, or empty or `0` | 14 | Under **Logging**. At start-up, permanently deletes application logs dated more than that many days ago; empty or `0` keeps them all. Stored as `app_log_retention_days` in `settings.toml` and carried by export; no administrator policy governs it. See [Logging](#logging) |
| Session log file name | A format of tokens such as `{date}_{session}.log`, or empty | Empty, which is `{date}_{session}.log` | Under **Logging**. The name new [session logs](terminal-behaviour.md#session-logging) get. Type a format and choose **Apply**; a format that cannot make a file name (an unknown token, a slash, `..`) is refused with the reason and nothing is saved. The **Options** button next to it opens a window of common formats, each with an example and a copy button, and the list of tokens. Applies to logs started afterwards. Stored as `session_log_name_format` in `settings.toml` and carried by export; no administrator policy governs it |

The toolbar's **View** menu hides or shows the session list, the Extensibility drawer, the status bar and the session history and keeps the choice in `panel-layout.toml` under `[view]` (`session_list`, `drawer`, `status_bar`, `session_history`); the divider above the session history is saved there as `history_split`. See [View menu](window-modes.md#view-menu). The **Panels & tabs** settings apply at once. The **SSH host keys** settings on the **Protocols** page apply to the sessions that start afterwards (new tabs and reconnects); a tab that is already connected keeps what it connected with. A value the administrator sets by [policy](../admin/policy-reference.md) is shown with a **Locked** badge and cannot be changed here

If the settings file cannot be loaded, the screen says so and every field is read-only, so a save cannot overwrite it. Administrator values that were present but invalid are listed under **Administrator policy problems** with their source and the reason they were ignored. That section appears first in the list, with a warning mark, only while there are such values, and the window opens on it. Values of your own `settings.toml` that were not used (a custom proxy that breaks the rules, see [Network](#network)) are listed the same way under **Settings problems**, right after it. Load and save errors are shown above the selected section

### Theme

Transitus ships a dark theme (neutral near-black with grey text and one blue accent, the default) and a light theme and a high-contrast dark and light theme (white on black, black on white, every color at 7:1 or more against the page, an inverted active tab and a matching set of 16 terminal colors). **Follow system** follows only the operating system's light or dark mode. Light and Dark also set their own 16 terminal colors, readable as text on their background; on Dark, red and blue are kept dark enough for white text on them, and on Light, white and bright white are dark grays. A theme without a `[terminal]` table gets the usual xterm colors. **System + contrast** does the same as **Follow system** and switches to a high-contrast theme while the operating system's high-contrast setting is on; it is a separate choice so nobody gets high contrast unasked

| System | How high contrast is detected | Not detected |
| --- | --- | --- |
| Windows | The high-contrast flag, with the scheme's window color deciding dark or light | Switching high contrast while Transitus runs is noticed within about 2 seconds, with no restart and without changing this setting |
| Linux | The desktop portal `org.freedesktop.appearance contrast` setting through `gdbus`, else GNOME's `org.gnome.desktop.a11y.interface high-contrast` through `gsettings`; dark or light follows the system light or dark mode | A desktop with neither tool or neither setting (nothing happens, the theme stays as for Follow system). A change made while Transitus runs is noticed within about 10 seconds |
| Other systems | Not detected | Always behaves like Follow system |

![The custom theme editor with the name, the color fields and a live preview of a sample section and the 16 terminal colors](../assets/screenshots/theme-editor.png)

#### Create, edit and delete a custom theme

The **Custom themes** card on the **Appearance** page lists every custom theme with **Use**, **Edit** and **Delete** buttons, and has a **New custom theme** button. Both **New custom theme** and **Edit** open the theme editor in a window of its own over the settings; only one editor is open at a time, and pressing a button again brings that window forward

- **Theme** holds the name, which is also what the **Theme** list shows. A theme you edit shows its id (the name its selection is remembered by); the id never changes, so renaming a theme keeps it selected
- **Colors** are the eight palette colors, each a `#rrggbb` text field with a swatch of the color in force. Text that is not a color is marked **Not a color** and keeps the last good color in the preview until fixed. Every other color of the interface is derived from these eight
- **Terminal colors** is off by default, which keeps the usual xterm colors in the terminal. Switch on **Set the 16 ANSI colors** to edit all 16, starting from the xterm colors
- **Preview** draws a sample section, buttons, text in each color, a selected row and two tabs in the theme you are editing, and a terminal with the 16 colors. The editor window itself keeps the theme in use, so half-typed colors never make it unreadable
- Under the preview, **N pairs below the recommended contrast** lists the color pairs of the draft that are weaker than the contrast the built-in themes keep (stricter ones for a theme whose text and background are far enough apart to count as high contrast). This is advice only: the theme can still be saved
- A new theme starts as a copy of the theme in use, called **New theme**. Tick **Use this theme after saving** to select it as soon as it is saved (not offered when an administrator locks the theme)

**Save** is blocked only by a blank name or a text that is not a color; everything the editor reports at once is listed above the buttons. **Cancel**, Escape and the window's close button ask first when there are unsaved changes, with **Keep editing** as the answer Enter gives. Asking for another theme while the editor holds unsaved changes asks whether to discard them. A saved theme is written to the `themes` folder and applies at once, to the whole interface when it is the theme in use

**Use** selects the theme (disabled while it is in use, or when an administrator locks the theme). **Delete** asks first and removes the file; deleting the theme in use returns to the built-in choice and clears the remembered selection

Custom themes are TOML files in the `themes` folder of the config folder, in the shape of the built-in `themes/dark.toml`. The editor writes them, and you can write them by hand:

```toml
id = "solar"
name = "Solar"

[palette]
background = "#0a0a0b"
text = "#e4e4e7"
primary = "#4f8cff"
success = "#3fb97a"
warning = "#e0a030"
danger = "#f0616d"
inactive = "#3f3f46"
running = "#6b46c1"
```

Colors are `#rrggbb`. Every palette key is required except `inactive` (the fill of inactive pills such as drawer tabs) and `running` (the fill of Running pills such as an active script run), which are derived from the other colors when missing. The `success` and `danger` colors are labelled **Success** and **Failure** in the theme editor, and the remote desktop status bar uses them for its input capture pill. A theme can also set the terminal's 16 ANSI colors, black to bright white, with a `[terminal]` table holding `ansi = [...]` of exactly 16 colors; without it the terminal keeps the usual xterm colors. Unknown keys are rejected so a typo cannot silently fall back. A theme with a problem is not applied and is listed in the **Custom themes** card with the reason. A custom theme whose `id` is `dark`, `light`, `high-contrast-dark` or `high-contrast-light` replaces that built-in theme. A theme with another id is added to the **Theme** list as `name (custom)`, after the built-in choices. Picking it uses that theme in place of the built-in choice, and it is remembered across restarts as `custom_theme = "id"` in `settings.toml`; picking a built-in choice clears it. If the theme file is removed or fails to load, Transitus quietly uses the built-in choice again. When an administrator locks the theme by [policy](../admin/policy-reference.md), the locked theme is used and a custom theme is ignored. Files are read at startup, so a hand-edited theme file needs a restart. The font is the bundled JetBrains Mono

### Scheduled scripts

The **Scheduled** card under **Automation** starts with the **Pause automatic runs** row and lists every trigger that starts a script at a time: **daily** at a clock time, **every** so many minutes, a **cron** expression and **first unlock of the day**. Triggers that react to an event (app start or exit, every unlock, vault lock, session connect or disconnect, network change) are not listed. Each trigger has its own line, so a script with two scheduled triggers shows two lines. A line names the script as the script host does (a library script by its path, a built-in script as `builtin:<path>`) followed by when it runs, and has a check box and a **Remove** button. Clear the check box to switch the trigger off without losing it, tick it to switch it on again. **Remove** deletes that one trigger at once and without asking; the script's other triggers and choices stay. With nothing scheduled the card says **No script runs on a schedule**. The lines stay editable while **Pause automatic runs** is on or an administrator policy turns automatic runs off. The list follows a trigger saved in a script's Properties window or the bulk edit window while Settings is open. If the settings file cannot be read or written, the card says why. Triggers are added and edited in the script's Properties window

### Revoke an allowed script

The **Allowed scripts** card under **Automation** lists every script you allowed to use grants that need your consent, such as its whole folder or files outside it, one line each with a **Revoke** button; with none allowed it says **No scripts are allowed to run without asking**. A script is named as the script host names it: a library script by its path in the library, a built-in script as `builtin:<path>` and any other file as `file:<full path>`. A script whose file is gone or moved stays listed and says **The script file was not found**, so its consent can still be taken back. **Revoke** removes that script's consent at once and without asking; the script asks again on its next run, see [Grants that need your consent](scripting-capabilities.md#grants-that-need-your-consent). The list follows the consent file, so an answer given in a run, a **Revoke** in a script's Properties window or `transitus-cli script revoke` shows up while Settings is open. If the consent file cannot be read or written, the card says why. No administrator policy governs the list

### Protocol defaults

The **Protocol defaults** card on the **Protocols** page has one button, **Open protocol profiles**, which opens the **Profiles** window on its **Protocols** tab. Several settings that were in this window are now set per protocol, so a session, a protocol profile or the default profile of a protocol can each choose them. See [Protocol profiles](profiles.md#protocol-profiles)

| Setting that used to be here | Where it is now |
| --- | --- |
| Copy on select, Confirm multiline paste, Wheel as arrows | The rows of the same names in the **Terminal** group of a session and of the SSH, Telnet and Serial profiles. See [keys and clipboard](terminal-behaviour.md#keys-and-clipboard) |
| Remote action bar | The **Remote action bar** row of an RDP or VNC session and of the RDP and VNC profiles, and for RDP the **Remote action bar position** row. See [Remote desktop](remote-desktop.md#send-ctrlaltdel-and-other-keys-windows-keeps) |
| Tab text and Template | **Show in tab** and **Template** of a session and of every protocol profile. See [Tab text](terminal-behaviour.md#tab-text) |
| `session_logging_default` in `settings.toml` | **Logging** of a session and of the SSH, Telnet and Serial profiles. See [Session logging](terminal-behaviour.md#session-logging) |

The upgrade to protocol profiles moved the values you had set into the default profiles of the protocols, see [After upgrading](profiles.md#after-upgrading). The old keys stay in `settings.toml` and are no longer read. No administrator policy governs these settings, except the logging default, see [policy](../admin/policy-reference.md#locks-and-protocol-profiles)

### Updates

The **Updates** section shows how Transitus keeps itself up to date. What the notices and buttons do is in [Updates](updates.md)

| Row | Choices | Default | Notes |
| --- | --- | --- | --- |
| Version | The running version | | Shown for information |
| Background checks | On, Off (**Automatically check for updates**) | On | Looks for updates on a schedule. Stored as `update_checks` in `settings.toml`. Off stops the schedule only, **Check now** still works |
| Install type | Per-user MSI install, Per-machine MSI install, Portable, AppImage, Debian package, Flatpak, Not updatable | | Detected, not a choice |
| Update mode | Notify only, Automatic: install in a daily window | Notify only | Disabled while background checks are off |
| Install window starts, ends | Times in 30 minute steps | 02:00 and 04:00 | Shown only in Automatic mode |
| Install window days | Seven boxes, Mon to Sun | Every day | Shown only in Automatic mode. At least one day must stay ticked. A window that runs past midnight belongs to the day it starts on |
| Check interval | Every N hours | Every 24 hours | Set by an administrator only, shown for information |
| Last check | The time (your local time) and the result, or **Never checked** | | Shown for information. When the build is up to date but the newest release was signed more than 12 months ago, the result says so: that can mean the project stopped publishing, or that the release server only keeps answering with an old release. The signing time comes from the signed release manifest and cannot be forged; when the server does not deliver a signed manifest, the result says that the release signature could not be checked |
| Check for updates | **Check now** | | Runs one check now and records the result under Last check. Disabled while a check or update is already in progress, and for 30 seconds after the previous manual check began, with the note **Checked a moment ago - try again shortly**. Clicking the application name in the title bar starts the same check, see [Check for an update yourself](updates.md#check-for-an-update-yourself) |
| Update available | The version on offer and **Update now** | | Shown only while an update is available. **Update now** opens the update window ([Updates](updates.md#install-an-update)) |
| Release notes | **Release notes** | | Opens the list of releases and their changelogs on the project's releases page in your web browser. It is a link, not an update check, so it also shows while updates are turned off |

With background checks off, the mode and window rows say **Background checks are off**. If an administrator turned updates off, the section shows only **Status: Updates are turned off by your administrator** and the **Release notes** button, and **Check now** is not available. An administrator who keeps updates on locks **Background checks** on

### File system

The **File system** section lists the folders Transitus reads and writes, each with an **Open** button at the start of its row and its full path. The button shows the folder in your file manager (Explorer on Windows, the desktop's default handler through `xdg-open` on Linux)

| Folder | What it is |
| --- | --- |
| Application | The folder the program runs from. In portable mode it holds the `data` folder |
| Configuration | Your settings, panel and workspace layout and window sizes; see [Where files live](#where-files-live) |
| Data | Sessions, folders, profiles, button bars, send groups, trusted host keys, the script library, downloaded updates and everything else not listed here |
| Logs | The application log; its level is set under [Logging](#logging) |
| Backups | Backup copies kept for the data, and the copy made when [protocol profiles](profiles.md#after-upgrading) were introduced |
| Vault | The [credential vault](vault.md#files) |
| Scripts | The script library: inside the data folder, or the Script folder chosen under Automation |
| Session logs | Session transcripts, inside the data folder |
| Themes | Custom theme files, inside the configuration folder |

A folder that does not exist yet (the vault folder before a vault is created, session logs before the first transcript) has its **Open** button disabled; hover it for the reason. Nothing in this section creates a folder. If the file manager cannot be started, the reason is shown above the section. In portable mode a note says that everything is kept in the `data` folder next to the program

### Import and export

The **Import and export** section has an **Export...** and an **Import...** button. Both open the Import and export window, on its **Export** or **Import** tab. Export saves what you choose to one encrypted file ([Export to a file](import-export.md#export-to-a-file)). Import reads a Transitus export file, SecureCRT, PuTTY, Remmina or an OpenSSH config, shows a preview with a choice for every conflict and then imports ([Import](import-export.md#import))

### Logging

The **Logging** section sets how much detail the application log records and holds the settings of the session transcripts. The application log is for diagnosing problems and is not the same as a [session transcript](terminal-behaviour.md#session-logging)

**Application log level** chooses what the application log records: Error, Warning, Info (the default), Debug or Trace, from the least to the most. Debug and Trace grow the log quickly and are meant for finding a problem; set it back to Info afterwards. A change applies at once, to the running program, without a restart, and it is kept for the next start. The log files are in the Logs folder listed under [File system](#file-system). The value is stored as `log_level` in `settings.toml` and is not carried by a settings export. An administrator can set it by [policy](../admin/policy-reference.md#what-each-setting-does); the row then shows the value as **Locked by policy** and cannot be changed

**Delete session logs over** is a day count. Leave it empty (or enter `0`) to keep every transcript, which is the default. With a number from 1 to 3650, Transitus deletes old session logs each time it starts: only regular files whose name ends in `.log`, directly inside the session logs folder, that were last written more than that many days ago. Subfolders, links and other files are never touched. Deletion is permanent and the files do not go to the recycle bin or trash. Nothing is deleted while the program runs, and no administrator policy governs this setting. The value is stored as `session_log_retention_days` in `settings.toml`

**Delete app logs over** is a day count for the application log files, `transitus.YYYY-MM-DD.log` in the Logs folder. The default is 14 days. Leave it empty or enter `0` to keep every application log; a number from 1 to 3650 makes Transitus delete, each time it starts, the files dated more than that many days ago. The age is the date in the file name, today's file is never deleted, and other files in the folder are never touched. Deletion is permanent. Installs from before this setting existed start deleting application logs older than 14 days on their first start. Nothing is deleted while the program runs, and no administrator policy governs this setting. The value is stored as `app_log_retention_days` in `settings.toml` and travels with a settings export

**Session log file name** sets the name new session logs get. Leave it empty for the default, `{date}_{session}.log`. Type a format of [tokens](terminal-behaviour.md#log-file-names) and choose **Apply**; a format with an unknown token, a slash or nothing but dots is refused with the reason under the field and the saved one stays. The **Options** button opens a window listing common formats, each with the name it gives a sample session and a button that copies the format, the tokens and how names are made. The format applies to logs started afterwards, is stored as `session_log_name_format` in `settings.toml` and travels with a settings export. No administrator policy governs it

### Network

The **Network** section holds the app-wide proxy, which SSH, Telnet, VNC and RDP connections use, and the limit of missed keepalives

| Row | Choices | Default | Notes |
| --- | --- | --- | --- |
| Proxy | System, Custom | System | System follows the proxy of your system, see [Proxy](#proxy). Choosing **System** is saved at once. Choosing **Custom** lists the rows below and saves nothing until **Apply** |
| Proxy type | HTTP, SOCKS | HTTP | Custom only. HTTP is an HTTP CONNECT proxy. Changing the type moves a port still at the other type's default (8080 or 1080) to this type's |
| SOCKS version | SOCKS 5, SOCKS 4a, SOCKS 4 | SOCKS 5 | SOCKS only. SOCKS 4 only reaches IPv4 addresses, SOCKS 4a also lets the proxy look up host names |
| Proxy host, Proxy port | A host name or address, a port from 1 to 65535 | Empty, 8080 | Custom only |
| Proxy user name | Up to 255 bytes, no control characters, or empty | Empty | Custom only. The user name sent to the proxy, or the user id for SOCKS 4 and 4a. Empty uses the user name of the vault entry chosen below |
| Proxy credential | None, or a vault entry | None | Custom only, not offered for SOCKS 4 and 4a, which send no password. The entry holds the password; it is never stored in `settings.toml`. The list shows the vault's entries once it is unlocked. A password with `/`, `?`, `#`, `[`, a space or a non-ASCII character (or a colon, for SOCKS) cannot be carried by the update check: it then uses the proxy without logging in and logs a warning |
| Custom proxy | **Apply** | | Custom only. Saves the proxy when every row is valid, and Enter in a field does the same. A row that is not valid says why and nothing is saved. The next connection uses the saved proxy |
| Disconnect after missed keepalives | A whole number of probes from 0 to 100 | 3 | Type the number and choose **Apply**. How many protocol keepalive probes in a row an SSH or Telnet session lets go unanswered before it ends; 0 never ends it. Only sessions that use a [keepalive profile](profiles.md#keepalive-profiles) with a protocol keepalive send probes, so the limit does nothing for the others. A keepalive profile that sets its own **End the session after missed probes** uses that instead, see [Keepalive profiles](profiles.md#keepalive-profiles). It applies to connections made afterwards. Stored as `keepalive_miss_limit` in `settings.toml`; a file saved by an earlier version loads 3, and a value above 100 acts as 100. A settings export does not carry it. No administrator policy governs it |

A custom proxy that breaks the rules above when written by hand into `settings.toml` is not used and is listed under **Settings problems**, a section that appears (with a warning mark) only while there is such a value. **Administrator policy problems** is kept for values from an administrator. When an administrator locks the proxy every row shows **Locked** and cannot be changed, see [Administrator policy](#administrator-policy)

The session status bar, the RDP summary and the VNC summary show when a connection went through the app-wide proxy: **via system proxy host:port (type)** for the system proxy and **via proxy host:port (type)** for a custom one, followed by the rest of the route. A connection that is direct, or that uses only the session's own jump host or proxy, shows no such name

#### Proxy

`proxy = "System"` is the default. SSH, Telnet, VNC and RDP connections then use the proxy of your system, read each time you connect: the `ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, `SOCKS_PROXY` and `NO_PROXY` environment variables, and on Windows the Internet Settings proxy when no variable is set. Local addresses and the hosts on the bypass list connect directly, and so does everything when no proxy is set. Update checks follow the same sources. Proxy auto-configuration scripts (PAC, WPAD) are not supported

A proxy of your own replaces the system one for every connection. Set it in the **Network** section, or write it into `settings.toml`

```toml
[proxy.Custom]
kind = "Socks"
host = "proxy.example.com"
port = 1080
```

`kind` is `"Http"` (an HTTP CONNECT proxy) or `"Socks"`. A SOCKS proxy speaks SOCKS5 unless `socks_version` says otherwise, and two more optional fields refine it

```toml
[proxy.Custom]
kind = "Socks"
host = "proxy.example.com"
port = 1080
socks_version = "v4a"
username = "svc-transitus"
```

- `socks_version` is `"v5"` (default), `"v4"` or `"v4a"`, and is ignored for `"Http"`. SOCKS4 only reaches IPv4 addresses, SOCKS4a also lets the proxy look up host names
- `username` is the proxy user name, or the user id for SOCKS4 and SOCKS4a, at most 255 bytes with no control characters. A SOCKS4 or SOCKS4a proxy has no password, so it cannot also use a vault credential. A proxy that breaks these rules is reported and ignored, and the system proxy applies instead
- Update checks go through a SOCKS4 or SOCKS4a proxy too and send the user id there
- A system proxy given as `socks4://` or `socks4a://` is supported (without a user id). `https://` proxy URLs, which need TLS to the proxy, are not supported

An RDP session with an [RD Gateway](remote-desktop.md#rd-gateway) does not connect while a custom proxy is set or the system proxy applies to the gateway's host: the gateway is only connected to directly

An administrator can lock the proxy, which also ignores the jump host saved in a session. [Proxy configuration](../admin/deployment.md#proxy-configuration) lists the exact rules

### About

The **About** section, last in the list, names the program and the build:

| Row | Shows |
| --- | --- |
| Name | Transitus |
| Version | The running version; a build that is not a release says **(development build)** |
| Description | What the program is |
| License | The license Transitus is released under |
| Platform | The operating system and the CPU architecture |

Three buttons open a page in your web browser: **Repository** (the project's home), **License** (the license text) and **Release notes** (the releases and their changelogs, the same as under [Updates](#updates)). They are links only, nothing is sent to the project. If the browser cannot be started, the section says so above the card

The licenses of the components Transitus bundles are in `THIRD-PARTY-NOTICES` in the application folder, which the [File system](#file-system) section opens

## Accessibility

Buttons and fields can be reached with the Tab key (backwards while Shift is held) and pressed with Enter or Space, and the workspace and panels have [keyboard shortcuts](tiling.md). The pointer-only exceptions are those under [Keyboard and focus](tiling.md#keyboard-and-focus) and the drag handles of the SSH algorithm lists, whose rows move with their Up and Down buttons instead. A question too tall for its window scrolls with PageUp, PageDown, Home and End. High contrast is detected on Windows and on Linux desktops that set it through the portal or GNOME. Transitus has no screen-reader support, because the iced toolkit it is built on has no accessibility integration yet ([iced #552](https://github.com/iced-rs/iced/issues/552))

## Where files live

| | Windows | Linux |
| --- | --- | --- |
| Config folder | `%APPDATA%\Transitus` | `$XDG_CONFIG_HOME/Transitus`, else `~/.config/Transitus` |
| Data folder | `%LOCALAPPDATA%\Transitus` | `$XDG_DATA_HOME/Transitus`, else `~/.local/share/Transitus` |
| Log folder | `logs` in the data folder | `logs` in the data folder |

Portable mode: if an empty file named `portable` sits next to the program (the portable zip and tarball ship one), Transitus keeps everything in a `data` folder next to it, with `config`, `logs` and `backups` inside. Delete the marker file to use the standard folders instead

| File or folder | What it holds |
| --- | --- |
| Config: `settings.toml` | Your settings |
| Config: `panel-layout.toml`, `workspace-layout.toml` | Panel sizes, pins and open triggers, and the saved tab layout |
| Config: `folder-state.toml` | The folders of the session list that were left closed |
| Config: `session-history.toml` | The sessions you connected to last, by id only; deleted on exit while **Clear history on exit** is on |
| Config: `command-panel.toml` | Send panel line ending, confirmation threshold and history |
| Config: `themes/` | Custom themes |
| Data: `sessions/`, `folders/` | One file per session and folder |
| Data: `profiles/` | One file per profile in `color`, `highlight`, `keepalive`, `ssh-config` and `protocol/<protocol>`, plus `protocol/defaults.toml` (the default of each protocol) |
| Data: `button-bars/`, `button-bar-assignments.toml`, `broadcast-groups/` | Button bars, which bar each session shows, and send groups |
| Data: `ssh/known_hosts`, `rdp/certificates`, `vnc/known_servers` | Trusted SSH host keys, RDP certificates and VNC identities |
| Data: `scripts/` | The script library, unless a Script folder is set |
| Data: `session-logs/` | Session transcripts, when logging is on |
| Data: `updates/` | Downloaded update packages, the update state (`state.toml`) and Windows Installer logs |
| Data: `vault/` | The [credential vault](vault.md#files), when one exists |

The folders are created for your user only: mode `0700` on Linux, and on Windows an access list that allows only your account and SYSTEM and ignores the permissions of the folder above. On Windows Transitus does not change a folder that already exists; when other accounts can change one, for example a portable `data` folder made directly under `C:\`, every start writes a warning to the log. Every change writes a temporary file and renames it, under a lock shared with the command line, and keeps up to five earlier copies in a `.backups` folder beside the file. If a file is damaged, Transitus falls back to the newest valid copy. A file written by a newer version of Transitus is not damaged: it is neither replaced by a copy nor written over, and Transitus asks to be updated. Window and panel layout, histories and the trigger and update state start over instead

To back up Transitus, copy the config and data folders while it is not running, or [export](import-export.md#export-to-a-file) your sessions, profiles and button bars to one encrypted file from **Settings > Import and export**, and [import](import-export.md#import) it there to restore

## Administrator policy

An administrator can fix settings for every user: in the registry key `HKLM\Software\Policies\Transitus` on Windows, or in `/etc/transitus/policy.d/*.toml` on Linux. A setting that policy sets overrides the user's file and is shown locked. Every policy value is listed in the [policy reference](../admin/policy-reference.md). The policy pages for administrators are: [local API](../admin/local-api-policy.md), [changed server identities](../admin/changed-identity-policy.md), [update checks](../admin/update-check-policy.md), [local shell sessions](../admin/local-shell-policy.md), [protocol profiles](../admin/protocol-profiles-policy.md), [SSH forwarding](../admin/ssh-forwarding-policy.md), [SSH port knocking](../admin/ssh-port-knocking-policy.md), [terminal scrollback](../admin/terminal-scrollback-policy.md), [RDP without NLA](../admin/rdp-nla-policy.md), [RD Gateway](../admin/rdp-gateway.md), [RDP H.264 graphics](../admin/rdp-h264.md), [RDP WebAuthn redirection](../admin/rdp-webauthn-redirection.md), [Kerberos](../admin/kerberos.md), [smart card on Linux](../admin/smartcard-linux.md) and [RDP smart card sign-in](../admin/rdp-smartcard-sign-in.md). A policy change reaches new tabs and reconnects; a tab that is already open keeps what it connected with, and if it still holds something the policy now forbids (a forward, a shared folder, a redirected card) its status bar shows a warning to reconnect

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "Settings could not be loaded, so editing is disabled: ..." | `settings.toml` is unreadable, or a newer version of Transitus wrote it | Update Transitus for a newer file, otherwise fix or remove it; an earlier copy is in `.backups` |
| "The change was not saved: ..." | The config folder is not writable | Check permissions |
| "The settings are in use by another program and were not saved. Try again" | Another program, such as a command line import, is writing the settings | Make the change again. If the message stays, close other running copies of Transitus |
| The interface cannot be read | The chosen interface font or size | Start with `transitus --default-ui-font`, which draws this run with the default font at 13 px and writes nothing, then change **Interface font** or **Interface font size** |
| "Theme file ... was not loaded: ..." | The custom theme is invalid | Fix the field the message names |
| A setting shows **Locked** | An administrator manages it | Ask your administrator |
| The window goes blank or see-through after a graphics driver update | The graphics device was reset; Transitus rebuilds its display within a few seconds and shows a notice | Wait a few seconds. If it stays blank, Transitus restarts by itself and reopens your tabs. If it asks whether to restart, choose Yes |
| Notice: drawing in software, terminals show Waiting for the graphics device | No graphics adapter is available (driver being installed) | Wait for the driver install to finish; drawing returns by itself |
| Drawing problems with one graphics driver | Driver issue with the chosen backend | Set Graphics backend to Direct3D 12, Vulkan or Software and restart; or start with `WGPU_BACKEND=dx12` (or `vulkan`, `gl`) |
| Reporting a display problem | - | Send the log from the `logs` folder; the `Selected:` and `rendering stopped` lines name the adapter and the failure |
| A box asks whether to restart because Transitus stopped responding | The interface did not respond for 20 seconds, which can happen after a graphics driver update | Choose Yes to restart and reopen your tabs. Choose No to keep waiting; the box returns after a minute if the window is still stuck. The box does not appear while the computer sleeps or the screen is locked |

## Next steps

- [Profiles](profiles.md) for the defaults every session of a protocol inherits
- [Credential vault](vault.md) to create and lock the vault
- [Updates](updates.md) for the update notice and install types
