# Terminal behaviour

Audience: users

Control how a terminal tab handles keys, the clipboard, history, blinking text, logging and tab titles. Create and open the sessions themselves with [Sessions](sessions.md)

## Keys and clipboard

| Action | Keys |
| --- | --- |
| Copy the selection | Ctrl+Shift+C or Ctrl+Insert |
| Paste | Ctrl+Shift+V or Shift+Insert, or middle click |
| Scroll history by page | Shift+PageUp and Shift+PageDown |
| Select cells, a block, a word, a line | Drag, Alt+drag, double click, triple click |
| Open a link | Ctrl+click, then confirm |
| Context menu | Right-click, or the Menu key (at the cursor) |
| Scrollbar | Appears at the right edge once output has scrolled off the top; drag the thumb, or click the track to jump the thumb there. The wheel and Shift+PageUp and Shift+PageDown still work, and it is hidden on the alternate screen, for example in `vim` |
| Cancel a running paste | Escape |

A paste that is still being sent when a dialog opens pauses ("Paused while a dialog is open") and carries on when the dialog closes, so nothing is typed into a session behind a dialog. Selecting text also sets the primary selection on Linux. Copy on select to the normal clipboard is on until you turn off **Copy on select** on the session or in its [protocol profile](profiles.md#protocol-profiles). A paste that contains a line break opens a review popup over the window first, because without bracketed paste each line runs as it is pasted. The popup shows the text in a scrollable field you can edit before it is sent. **Cancel** is selected, so Enter and Escape send nothing; choose **Paste** with the mouse, or Tab to it and press Enter or Space. Enter inside the field is a line break. The checkbox **Ask before pasting text with line breaks** turns the question off (or back on) at once, whether you then paste or cancel, and the same switch is the **Confirm multiline paste** row. The checkbox saves its answer on the session when the session sets that row, and otherwise on its protocol profile (the default profile of the protocol unless the session names another), so the other tabs on that profile follow it at once. With no stored profile to save it in, it changes that tab only. Text that holds invisible or direction-control characters says how many and offers **Remove them**, since the field shows them as they are. Text over 256 KiB is shown, not edited, and is pasted as it is. The popup appears over the window that holds the tab, and RDP and VNC tabs do not use it. Pasted control characters are removed again from whatever you send, so pasted or typed text cannot end bracketed paste early. Pastes over 16 MiB are refused. How much history a tab keeps is set by **Scrollback lines**, see [Cursor and scrollback](#cursor-and-scrollback)

The context menu offers **Copy** (disabled while nothing is selected), **Paste**, **Select all**, **Clear scrollback** (disabled while there is none) and, over a link, **Open link**. **Paste** opens the same review as the keys do, and **Open link** asks the same question as Ctrl+click, showing the real address. **Select all** takes the whole history and screen up to the last line with text; **Clear scrollback** drops the history and keeps the screen. When the program in the terminal has turned on mouse reporting (an editor or a multiplexer, for example), right-click goes to that program as before: hold Shift and right-click to open the menu. Shift+F10 is also sent to the program; the Menu key is not, so it opens the menu below the cursor. Remote desktop tabs (RDP and VNC) keep sending right-click to the remote desktop

Dragging a selection above or below the terminal scrolls the history, faster the further the pointer is from the edge, and stops when you release or move back inside

On the alternate screen (full-screen programs such as `less` or `vim`) the mouse wheel sends cursor keys unless the program tracks the mouse. A program can turn this off or on itself (xterm alternate scroll, mode 1007); until it does, Transitus sends them unless **Wheel as arrows** is off for the session or its protocol profile. A sideways wheel or touchpad swipe reaches only programs that track the mouse

## Cursor and scrollback

The **Cursor blinks**, **Blinking text** and **Scrollback lines** rows are in the Terminal group of the session editor (SSH, Telnet and Serial sessions), next to **Logging**. Like those rows they inherit from the [protocol profile](profiles.md#protocol-profiles) of the session until you set them, and a row that is set has a **Reset to inherited** button. The bulk editor offers them when every selected session is an SSH, Telnet or Serial session

| Setting | Built-in value | Range |
| --- | --- | --- |
| Cursor blinks | On | On or off |
| Blinking text | On | On or off |
| Scrollback lines | 10,000 | 0 to 100,000 |

- **Cursor blinks**. A program in the terminal can still choose its own cursor style (an editor does, for example) and that choice wins while the program runs. `CSI 0 SP q` returns to the setting. The blinking redraws the terminal about twice a second while it has the focus and the cursor is visible, so switch it off where you want the window to stay idle. To keep a steady cursor everywhere, turn **Cursor blinks** off in the default profile of each protocol
- **Blinking text**. See [Blinking text](#blinking-text)
- **Scrollback lines**. The number of lines of history a tab keeps above the screen. A line that wraps counts once. 0 keeps no history. The editor refuses a number above 100,000, and a value above it that comes from a file or a script is used as 100,000. A tab also keeps its history within a memory cap that grows with the line count: 32 MiB up to 10,000 lines, then more, up to 256 MiB at 100,000 lines. Whichever limit is reached first drops the oldest lines. An administrator can [cap the history](../admin/terminal-scrollback-policy.md) of every tab: the row then says "Limited to N lines by your administrator", the editors refuse a larger number (a larger value already stored stays and is used up to the cap), and open tabs follow when settings are saved, dropping the oldest lines at once when the cap is below what they hold
- **When a change applies**. A value the session sets applies when its tab connects or reconnects. A value saved in a protocol profile in the Profiles window also reaches the open tabs that inherit it at once; a change a script makes to a profile applies when a tab connects or reconnects. A smaller limit removes the oldest history, scrolls the view to the newest output and clears the selection

## Blinking text

Text a program marks as blinking (SGR 5 and 6, for example `printf '\e[5mblink\e[0m'`) is shown and hidden on the rhythm of the blinking cursor, about twice a second. Only the letters disappear: the cell background and an underline or strike-through stay. A highlight rule that sets the blink style blinks the same way, see [Highlighting](highlighting.md#rules). The terminal redraws on that rhythm only while a blinking cell is on screen; a terminal with none requests no extra redraws

Text is drawn steadily when **Blinking text** is off for the session (or its [protocol profile](profiles.md#protocol-profiles)), and while the operating system asks for reduced motion. The cursor blink is a separate setting and does not follow the system motion setting. A change to **Blinking text** applies like the other terminal rows: when the tab connects or reconnects, and at once for a value saved in a profile

Reduced motion is read when Transitus starts and whenever the system light or dark mode changes, never while drawing, so a change to the system setting shows up at the next of those events:

| System | Where it is read | Reduced motion means |
| --- | --- | --- |
| Windows | The client area animations setting (Settings > Accessibility > Visual effects > Animation effects) | Animation effects are off |
| Linux | The desktop portal key `org.freedesktop.appearance reduced-motion`, else GNOME `org.gnome.desktop.interface enable-animations` through `gdbus` and `gsettings` | The portal reports reduced motion, or GNOME animations are off. A missing tool, a missing session bus or an unreadable answer counts as motion allowed |

Other systems are not detected; turn **Blinking text** off there

## What the remote host may do to your terminal

Programs on the remote side can send escape sequences. Transitus gates the ones that touch your machine:

| Action | Default | Configurable |
| --- | --- | --- |
| Write to your clipboard (OSC 52) | Allowed. Text that is not UTF-8 or holds control characters other than tab and line breaks asks first | Yes: Settings, Allow / Ask / Deny |
| Read your clipboard (OSC 52) | Denied | No |
| Report the window title (`CSI 20 t`, `CSI 21 t`) | Denied | No |
| Replies to terminal queries (DECRQSS, color queries) | Only validated, length-limited replies | No |
| Open a hyperlink (OSC 8) | Asks first, shows the real target, only `http`, `https` and `mailto` | No |

Clipboard write is allowed by default so remote editors can copy to your clipboard. If you work on hosts you do not trust, set **Clipboard write** to **Ask** or **Deny** under **Protocols**, **Terminal escape sequences** in [Settings](settings.md#settings-window). An administrator can lock this setting

## Session logging

Transcript logging is off by default. Each session chooses under **Logging** in the Terminal group of the session editor: **Off for this session** or **On for this session**. Until it chooses, the session inherits the **Logging** row of its [protocol profile](profiles.md#protocol-profiles), which is off unless you turn it on, for example in the default profile of SSH, Telnet or Serial to log every session of that protocol. A session set to **Off** never logs, even when its profile has logging on, and a session set to **On** logs even when its profile has it off. Logs are written to `session-logs` in the data folder as plain text, one file per session and local day named `{date}_{session}.log` (for example `2026-10-30_core-sw1.log`), rotated at 16 MiB. Every connection to the session on the same day appends to that file, and each connection begins with a separator line such as `--- 2026-10-30T14:02:11+01:00 | core-sw1 | ssh admin@10.0.0.1:22 ---` (a reconnect writes another one, and a session still connected at local midnight continues in the next day's file after one). A number like `-2` is added to a name only while another open log holds it, for example the same session open in two tabs at once. The name is built from the session's own values (name, host, port, protocol, user, folder) and the local date and time; text that is not safe in a file name becomes `_`, and `.log` is always the ending. [Log file names](#log-file-names) lists the tokens and how to choose another name. A transcript is not redacted: it contains everything the host printed, including anything echoed. Old transcripts are kept until you delete them, unless you set **Delete session logs over** under **Logging** in [Settings](settings.md#logging), which permanently removes `.log` files older than that many days each time Transitus starts. An administrator can force logging off for every session, whatever the session or its profile chooses, or make logging the starting value that profiles and sessions may still change ([policy](../admin/policy-reference.md#what-each-setting-does))

A log on a slow disk or network folder can fall behind. When 8 MiB of a session's output wait to be written, that tab shows new output only as fast as the disk takes it. Other tabs are not affected, and what you type is still sent. A log stops when its disk writes nothing for 5 seconds while the log is that far behind, or when writing fails, for example on a full disk. The session goes on without the log, output that was still waiting is not in the file, and the tab shows a warning with the reason. Reconnecting does not start the log again; open the session in a new tab for that

### Log file names

**Log file name** under **Logging** in [Settings](settings.md#logging) replaces the default `{date}_{session}.log` with a format of your own; its **Options** button opens a window with common formats to copy. A format is text with tokens in braces:

| Token | Becomes |
| --- | --- |
| `{date}` | The local date, `YYYY-MM-DD` |
| `{time}` | The local time, `HHMMSS` |
| `{year}`, `{month}`, `{day}` | Parts of the local date: four digits, then two each |
| `{hour}`, `{minute}`, `{second}` | Parts of the local time, two digits each, 00 to 23 for the hour |
| `{session}` | The session name |
| `{host}` | The host name or address |
| `{protocol}` | `ssh`, `sftp`, `scp`, `ftp`, `ftps`, `telnet`, `serial` or `local` |
| `{folder}` | The folder holding the saved session; empty for a session at the top level or one not saved |
| `{user}` | The login name; empty when it is asked for after connecting, and always for Telnet |
| `{port}` | The port number; empty for serial and local sessions |

- `.log` is added when the format does not end in it, and slashes, `:` and the other characters a file name cannot hold are refused
- A token with no value is left out together with the `_` next to it, so `{session}_{user}.log` gives `core-sw1.log` when no login is known
- Connections whose names come out the same append to one file. A format with `{time}` therefore makes one file per connection, and one without a date keeps a single file per session across days
- A session still connected when the local day changes moves on to the next day's file only when the format has `{date}`, `{year}`, `{month}` or `{day}`
- A format that cannot make a name for a session, such as `{user}.log` for a session without a known login, gives that session the default name

## Tab text

Each session chooses what its tab shows, with **Show in tab** in the **Tab text** group of the General tab. Until it chooses, it inherits the choice of its [protocol profile](profiles.md#protocol-profiles), which starts as **Session name**; **Reset to inherited** returns to it

| Choice | The tab shows |
| --- | --- |
| Session name | The session's saved name |
| Name + host title | The name, then the title the remote host set, in a quieter style (the name alone until the host sets one) |
| Host title | The title the remote host set, usually the prompt such as `admin@core:~`; the session name until the host sets one |
| Template | Your own text, filled from the session's properties |

RDP, VNC and file sessions have no host title, so they offer **Session name** and **Template** only

A template is up to 200 characters. These placeholders are replaced with the session's values

| Placeholder | Value |
| --- | --- |
| `{session}` | The saved session name |
| `{host}` | The host or device as saved in the session (an IP address if you typed one; the device for a serial session) |
| `{port}` | The port, empty for a serial session |
| `{user}` | The user name the connection uses, empty when none is known |
| `{protocol}` | `ssh`, `telnet`, `serial`, `rdp`, `vnc`, `sftp`, `scp`, `ftp` or `ftps` |
| `{folder}` | The name of the folder that holds the session, empty at the root |
| `{title}` | The title the remote host set |

- Write `{{` and `}}` for a literal brace
- A value that is not known is shown empty, and a template that ends up empty shows the session name
- Examples: `{user}@{host}:{port}` shows `admin@10.0.0.1:22`, and `{session} ({title})` shows the name followed by the host title in brackets
- Control characters and text direction marks are removed from every value, and the tab shows at most 100 characters
- A tab title never contains a secret and never asks a question, so `{vault:..}`, `{prompt:..}`, `{key:..}`, `{date}`, `{time}` and any other name are refused. **Save** is refused while the template is empty or invalid, and the row names the placeholder or position that is wrong
- A choice made on a session is applied when a tab connects or reconnects, and does not relabel tabs that are already open. A tab text saved in a protocol profile also updates the open tabs that inherit it. The window title, the send panel, button bar `{session}` and scripts keep using the session name
- No administrator policy governs the tab text

## Next steps

- [Protocol profiles](profiles.md#protocol-profiles) to set these rows once for every session of a protocol
- [Highlighting](highlighting.md) to color terminal output
- [Settings](settings.md#settings-window) for the app-wide terminal options
