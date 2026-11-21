# Button bars

Audience: users

A button bar is a named row of buttons in the **Button bars** panel, which opens from its tab at the bottom of the window. A button either sends a string to the active session, or runs a script from your script library

Switch on **Close on action** in the panel header to close the panel after a button was pressed. A button that asks questions or a group confirmation closes it once you answered, and cancelling leaves it open; a press with no session to send to leaves it open and shows the reason

The panel header holds **Use default**, **Export**, **Import** and **Edit bars...**. Below it the **Choose a bar** list is followed by **Make default** and **Edit bar** for the shown bar. The buttons of the bar run down the panel and continue in further columns to the right when the panel is too short; a scroll bar at the bottom reaches the columns that do not fit

## How bars are made

Bars are created and managed with **Edit bars...** (see [Managing bars](#managing-bars)), or come into Transitus by **Import**, from text on the clipboard in the format shown below, and leave by **Export**. The buttons of a bar are edited in the same dialog (see [Editing the buttons of a bar](#editing-the-buttons-of-a-bar)) or come from an import. Scripts can list bars and click their buttons on a given tab through the [automation API](scripting.md) (`button_bars.invoke`) but cannot create bars. A script answers the `{prompt:...}` questions of a button through the `answers` parameter of `button_bars.invoke`, an object of answers by prompt label (at most 16, each label and value at most 256 bytes with no control characters), and no dialog is shown. A prompt it leaves unanswered fails with an invalid request error naming the labels unless the call sets `use_defaults` to true, which gives it its default; an answer for a label the button does not ask is an invalid request error too. An unknown bar, button or tab is `not_found`, and a tab that is not connected is `unavailable`. A button the tab cannot take (see [When buttons are disabled](#when-buttons-are-disabled)) is an invalid request error naming the reason, or `permission_denied` for a script that lacks `tabs:local` on a local shell tab. The first chunk of the string is written at once, also while a dialog is open; the pieces after a `{delay:...}` wait for the dialog to close

## Quickstart: import a bar and click it

1. Copy this text to the clipboard

   ```toml
   format = 1

   [[bars]]
   name = "Diagnostics"

   [[bars.buttons]]
   label = "Show version"
   action = { SendString = 'show version\r' }

   [[bars.buttons]]
   label = "Ping a host"
   action = { SendString = 'ping {prompt:Address|10.0.0.1}\r' }
   ```

2. In the header of the **Button bars** panel choose **Import**. The notice reads `Imported 1 button bar`
3. Choose the bar in the **Choose a bar** list and choose **Make default** to show it for every session
4. Connect to a session and click **Show version**. The string is typed into the active session
5. Click **Ping a host**. The panel asks for **Address** with `10.0.0.1` filled in. Answer it, then choose **Send**

Buttons that send a string are enabled only when the target is a connected terminal session, VNC tab or RDP tab. To type a free line into several sessions use [Send to several sessions](broadcast.md)

## Which session a button sends to

The panel follows the window you are working in. The target is the active tab of the window that has focus, whatever it shows. In Session list mode the main window holds no tabs, so while it has focus (for example when you click the panel) the target stays the tab of the session window you used last. A tab hidden behind the active one is never the target

The panel names the tab its buttons act on on a line under the bar list (**Sends to: ...**, the tab's name as the tab strip shows it), so a wrong target is visible before you click. The line is hidden while a group is chosen in **Send to**, and when no tab is open

### When buttons are disabled

A button the target tab cannot take is greyed out, and hovering it says why. The automation API's `button_bars.invoke` refuses the same buttons with the same reason

| Button | Disabled when |
| --- | --- |
| A string | The target is not a connected terminal, local shell, VNC or RDP tab: a file manager takes no text, and a tab that is not connected receives nothing |
| A script that acts on its own tab (its manifest has `tabs:read`, `tabs:write` or `tabs:exec` without `tabs:any`) | The target is an RDP desktop, a file manager or a tab that is not connected, or a local shell while the script lacks `tabs:local` for typing into it |
| Any other script | Never: a script that needs no tab, may use any tab (`tabs:any`) or whose manifest cannot be read still runs, and reports at run time what it could not do |

With a group chosen in **Send to**, string buttons stay enabled while at least one open session of the group takes text. Script buttons follow the target tab as above, whatever **Send to** says

### Buttons on a VNC or RDP tab

A VNC or RDP tab receives the string as typed keys, not as terminal bytes. Text is typed one character at a time with the keys of your keyboard layout, `{key:...}` tokens press that key (`{key:ctrl-c}` holds Ctrl, presses C and lets go), and `\r` and `\n` press Enter, `\t` Tab, and `\e` Esc. Variables, `{prompt:...}`, `{delay:...}`, `{vault:...}` and `{vault-user:...}` work as for terminals; a vault password or username is typed like any other text and never logged. A character that has no key, such as an emoji, is left out and the notice says how many. A VNC tab that is still connecting or is set to view only receives nothing, and so does an RDP tab that is still connecting, asking a question or reconnecting, and the notice says why. An RDP tab gets the text as Unicode key events, so it lands as typed whatever the remote keyboard layout is, and the `{key:...}` tokens as key presses. Script buttons that act on their own tab still do not reach an RDP tab

### Send to a group

When you have saved [groups](broadcast.md) in the send panel, a **Send to** list appears next to the bar picker. **This session** is the default. Choose **Group: name** to make every string button send to all open, connected sessions of that group

- Each session gets the string with its own `{host}`, `{port}`, `{user}` and `{session}`, and a `{delay}` pauses each session on its own
- A `{prompt:...}` is asked once and the answer goes to every session
- Sessions of the group that are open but not connected are skipped, and the notice names them, for example `Sent to 2 sessions; not connected: sw3`
- Open file manager tabs of the group take no text and are skipped too, and the notice names them, for example `Sent to 2 sessions; takes no text: desk`
- A send to more sessions than the confirmation threshold of the send panel asks first: `Send Show version to 8 sessions?`. The threshold is the one in the send panel's settings (1 by default, 0 never asks). When a VNC or RDP tab is among them the question adds `VNC and RDP tabs receive typed keys`
- If no session of the group is open, nothing is sent and the notice says so

Script buttons run once, whatever **Send to** says. A script button's run holds its tab until it ends, so nothing is typed into that tab meanwhile, see [While a script runs](scripting.md#while-a-script-runs)

## Which bar shows

| Choice | Effect |
| --- | --- |
| **Choose a bar** | Sets the bar for the active saved session, or the default bar when the active tab is not a saved session |
| **Use default** (panel header) | Clears that override, so the session shows the default bar |
| **Make default** | Makes the shown bar the default for sessions without an override |
| **Edit bar** | Opens the editor on the shown bar; when the editors are open on another tab with unsaved changes it asks first and, once you discard them, shows the **Button bar** tab with that bar chosen |

A quick connect session has no override, so it always shows the default bar. Assignments are kept in `button-bar-assignments.toml` in the data folder, so assigning a bar never rewrites a session file. **Export** in the panel header copies the shown bar to the clipboard as TOML

## Managing bars

**Edit bars...** in the panel header opens the **Button bar** tab of the profile editors window (also reachable from the **Profiles** toolbar button). The list on the left holds your bars

| Action | Effect |
| --- | --- |
| **New profile** | Starts an empty bar. Give it a name and choose **Save** |
| Rename | Select a bar, change the **Name**, choose **Save**. Names are not case sensitive and must be unique |
| **Duplicate** | Opens an unsaved copy named `<name> copy` (`<name> copy 2` when that is taken) with the same buttons. Choose **Save** to keep it |
| **Set as default** / **Remove default** | Makes the selected bar the default, the bar shown to every session without its own choice, or clears it |
| **Delete** | Removes the bar after a confirmation |

Deleting a bar that sessions use as their own choice names those sessions and asks what they show instead: **Use default** or another bar. Deleting the default bar leaves no default; the panel then shows the first bar by name. The panel updates when you close the dialog

## Editing the buttons of a bar

Select a bar in the **Button bar** tab and use the **Buttons** list below its name. A bar holds at most 64 buttons. Each row has

- a **Label** of 1 to 40 characters without control characters. Two buttons may share a label
- a kind, **Send text** or **Run script**
- for **Send text**, the text to send, written in the syntax of [What a button string can contain](#what-a-button-string-can-contain). It holds at most 4096 bytes. For **Run script**, a **Search scripts** box (see [Choosing the script](#choosing-the-script))
- for **Run script**, up to 8 **arguments**, each a name and a value (see [Script arguments](#script-arguments))
- **Up**, **Down** and **Remove**, which move the button one place or delete it

A **Send text** row also has a line below it with the credential buttons and **Options**, so you never type a credential id

| Control | Effect |
| --- | --- |
| **Credential** | Picks one of the credentials in your [vault](vault.md), shown by label and username, or by a short id while the vault is locked. The pick only drives the buttons next to it; it is not saved and does not make the bar changed |
| **Insert password** | Inserts `{vault:<credential id>}` at the caret |
| **Insert username** | Inserts `{vault-user:<credential id>}` at the caret |
| **Password + Enter** | Replaces the text with `{vault:<credential id>}\r`, a button that types the password and presses Enter. An empty label becomes the credential's name |
| **Options** | Opens the [Send text options](#send-text-options) window for this button. It sits right of the credential buttons and needs no credential |

The three credential buttons stay disabled until a credential is picked. **Insert password** and **Insert username** put the token where the caret is in the text box and replace a selection; when the box was never clicked or typed in, they append it at the end of the text. The caret then sits after the token and the box has focus. **Password + Enter** replaces the whole text and puts the caret at its end. When the vault has no credentials the row says so and **Options** stays. The credentials are read again each time the profile editors window regains focus

**Add button** appends a row. Nothing is stored until you choose **Save**, and Escape asks before dropping changes

The text is checked while you type. A mistake is shown under the row in words, for example ``The text is not valid: unknown escape `\q` ``, and the bar cannot be saved until it is fixed. A `{vault:...}` or `{vault-user:...}` token is checked for its form only, because the vault may be locked. Under a valid text a line `Sends: ...` shows the result with variables and keys by their names, for example `Sends: ping <ask Address>\r`. A credential from the list is named, as `<password of prod-sw1>` or `<username of prod-sw1>`; any other id shows `<vault password>` or `<vault username>`. It never resolves a variable or reads the vault

The keyboard reaches every control with Tab, in reading order. After **Up** or **Down** the focus stays on the button you moved, and after **Remove** it stays at the same place in the list. Enter saves the bar, as in the other tabs

### The text box

The text box of a **Send text** row grows with its content, up to 10 lines, and then scrolls. Enter does not add a line break: it saves the bar. A line break you paste becomes the escape `\r`, an Enter keypress for the session, so the text stays on one line in the box. A stored text that holds a raw line break is shown the same way

### Send text options

**Options** opens the **Send text options** window for the button it was pressed on; its first line names that button. The window lists what a button text can contain, in four groups

| Group | Holds |
| --- | --- |
| **Variables** | `{host}`, `{port}`, `{user}`, `{session}`, `{date}` and `{time}` |
| **Control characters** | `\r` (Enter), `\n`, `\t` and the other escapes |
| **Keys** | `{key:...}` for the named keys, Ctrl+letter combinations and F1 to F12 |
| **Pauses and prompts** | `{delay:500ms}` and `{prompt:Label\|default}` |

Each entry shows its name, the text it inserts and a short hint, with an **Insert** button that types the text at the caret of the button's text box, or at the end of the text when the box was never clicked or typed in. The window stays open while you insert, so you can add several entries in a row. Esc, **Close** and the title bar close it. Passwords and usernames are not in the window: use the credential buttons. One of these windows is open at most, and it closes with the profile editors window

The window remembers its size and position. Untick **Send text options** in the **Windows** card under **Appearance** in [Settings](settings.md#settings-window) to open it at its default size every time

### Choosing the script

A **Run script** row has a **Search scripts** box. Type part of a name to narrow the list, then choose a script from it. The list holds the scripts of your library and the [built-in scripts](builtin-scripts.md) that are shown. The box accepts only a script that exists: text that names no listed script selects nothing, and the row reports `Pick a script from the list` and cannot be saved. A button that hooks to a built-in script still saves and runs while **Enable built-in scripts** in the Scripts panel is cleared, but the script is not offered in the list

The rule of an import applies: a script that is not in the library (for example one you deleted after assigning it) is reported as `The script ... is not in the script library`, and the bar cannot be saved until you pick another script or switch the button to **Send text**. The list is read again each time the profile editors window regains focus, so a script you added in the Scripts panel appears, and the report clears, when you return to the window. When the library cannot be read, the box is a plain text field with a note that scripts cannot be listed, and a typed name is kept with a warning that it could not be checked; the bar still saves

## Script arguments

A **Run script** row lists its arguments below the script choice. **Add argument** appends a name and value pair and **Remove argument** deletes one. When the script declares [parameters](scripting.md#script-parameters), the name box is a search list of the declared names that the other arguments do not use, and picking one moves to the value. A parameter that declares `choices` gives the value box a list of them to pick from. A name or value that matches nothing declared is kept as typed, so manual text is always accepted. The script reads them as `transitus.args`, the same as `--arg NAME=VALUE` on the command line, so a button with `mode` set to `quick` runs the script with `transitus.args.mode == "quick"`. A button without arguments runs the script with none. When the script declares [parameters](scripting.md#script-parameters), the button's arguments are checked against them and the defaults fill in the rest. A button that does not [ask for values](#ask-for-values-when-pressed) never opens the parameter form, so a required value without a default must be one of its arguments, or the script does not start and the bar says which one is missing

- A button has at most 8 arguments and each name is used once
- A name has 1 to 64 letters, digits, `_` or `-`
- A value is at most 256 bytes and holds no control characters. It is passed as typed: `{host}`, `{vault:...}` and other tokens are not expanded and nothing is asked per click
- A name that looks like a credential (for example `password`, `token`, `secret`, `passphrase`, `api_key` or `pin`) is refused. Keep secrets in the [vault](vault.md) and have the script read them from there

The rules are checked while you type and again when a bar is loaded or imported. A bar that breaks one is refused as a whole, like a bad string. Switching a row to **Send text** drops its arguments.

## Ask for values when pressed

Tick **Ask for values when pressed** on a **Run script** row to have the button open the script's parameter form instead of starting it at once. The form is the one of **Run (Prompt All)** in the [Scripts panel](scripting.md#script-parameters) and shows every parameter the script declares. The button's arguments fill in the matching fields as their defaults, so you can change them before you press **Run**; arguments the script does not declare are passed on unchanged. **Cancel**, Esc or closing the window starts nothing. Hover the box for a short reminder; the keyboard reaches it with Tab and Space ticks it

- A script without a `transitus:parameters` block has nothing to ask for: pressing the button starts nothing and the bar says so. Clear the box for such a script
- An argument that does not fit its declaration (a number that is not a number, a value that is not one of the `choices`) is refused when you press the button, with a notice in the bar naming the parameter, before any form opens
- A `secret` parameter is typed into the form and never comes from an argument
- Whether or not it asks, the script runs bound to the tab the button was pressed in, also when another tab is active, see [Tab binding](scripting.md#tab-binding)
- Switching a row to **Send text** clears the box. The flag is stored as `hook_ask = true` next to the action; a bar without it has no such line, and a bar that sets it on a **Send text** button is refused as a whole, like a bad string.

## What a button string can contain

| Syntax | Meaning |
| --- | --- |
| `\r` `\n` `\t` `\e` `\0` | Carriage return (Enter), line feed, tab, escape, NUL |
| `\\` `\{` `\}` | A literal backslash, `{` or `}` |
| `{key:ctrl-c}` `{key:f5}` `{key:up}` | A key. Names: `ctrl-a` to `ctrl-z`, `f1` to `f12`, `enter`, `tab`, `esc`, `backspace`, `delete`, `insert`, `space`, `nul`, `up`, `down`, `left`, `right`, `home`, `end`, `pageup`, `pagedown` |
| `{delay:500ms}` `{delay:2s}` | Wait before sending the rest. 1 ms to 60 s |
| `{host}` `{port}` `{user}` `{session}` | The session's host, port, user and name |
| `{date}` `{time}` | The current UTC date `YYYY-MM-DD` and time `HH:MM:SS` |
| `{prompt:Label}` `{prompt:Label\|default}` | Asks once per click. Answers are inserted as plain text |
| `{vault:<credential id>}` | The password of a [vault](vault.md) credential, never logged |
| `{vault-user:<credential id>}` | The username of a vault credential, never logged. A build before this token rejects a bar that uses it as `unknown variable` |

Anything else in braces, an unknown escape or a stray brace is rejected when the bar is imported or saved, so a typo cannot send literal text to a device. A string with a delay is sent in pieces, each resolved when it is written. If a variable is not available for the session, nothing is sent and the panel says so, for example `host is not available for this session`

A script button names a library script by its path below the scripts folder, for example `action = { RunScriptHook = 'network/backup.lua' }`. Clicking it starts the script in the [Scripts panel](scripting.md). A script button can also carry fixed arguments, stored as `hook_args = ['mode=quick']` next to the action, and ask for values when pressed, stored as `hook_ask = true`; a button without arguments or the flag has no such line. A bar whose script hook names no library script is refused as a whole on import

## Passwords and secrets

`{vault:<credential id>}` and `{vault-user:<credential id>}` are replaced inside the write to the session. Transitus keeps no resolved text, and logs only a version with `***` in place of the secret. Values typed into a prompt are redacted in logs the same way, because they may be passwords. Exports hold the credential id, never a password or username

Resolving a vault reference needs an unlocked vault. When you click a button while the vault is locked, the panel asks you to unlock it (the same dialog as for connections) and then sends the same string. Nothing of the string that needs the vault is sent before you unlock. If you skip the dialog nothing more is sent and the panel reports `The vault is locked or not available`; after a skip, further requests are refused for a minute. If the vault locks again before the text is written the panel reports that notice instead of asking a second time. A group send to several sessions asks once. A script that clicks a button through the automation API never opens the dialog: it fails with the same notice. It also needs every credential the string names in the `vault` list of its [manifest](scripting-capabilities.md#capabilities-what-a-script-may-touch); otherwise the call fails with `permission_denied` before anything is sent or read from the vault. A Python script, a script that `transitus-cli` forwards to a running Transitus and any other program on the local API cannot click such a button, as vault secrets never leave Transitus through the local API

A credential without a password (an SSH key) or without a username reports `A credential the button uses has no password` or `... has no username`. After **Import**, the notice also says how many credentials the imported buttons use that this vault does not hold, for example `Imported 1 button bar; 2 credentials the imported buttons use are not in this vault; those buttons will report it when pressed`. No such note appears when there is no vault to compare with

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "No button bars yet. Use Edit bars to create one, or copy an exported bar and use Import." | No bar exists | Choose **Edit bars...** to create one, or copy bar text to the clipboard and choose **Import** |
| "The clipboard has no text to import" | Empty clipboard | Copy the bar text first |
| "Not a button bar file: ..." | The text is not valid bar TOML, or a string does not parse | Fix the line the message names |
| "Button bar file format N is not supported" | Wrong `format` | Use `format = 1` |
| Buttons are greyed out | The target tab cannot take them, for example a file manager or a tab that is not connected | Hover a button to read the reason, then select a connected terminal, VNC or RDP tab, or choose a group in **Send to**. See [When buttons are disabled](#when-buttons-are-disabled) |
| "No session of the group is open" | None of the group's saved sessions has an open tab | Connect to a session of the group |
| "Button N (label): The text is not valid: ..." when saving | The text of that button has a mistake | Fix the text the message names |
| "Button N (label): The script ... is not in the script library" when saving | The script was removed or renamed | Pick another script, or put it back in the scripts folder and return to the profile editors window |
| "Not imported: button ... runs the script hook ..., which is not available" | The script is not in the library | Put it in the scripts folder, press **Refresh** in the Scripts panel, then import again |

## Next steps

- [Send to several sessions](broadcast.md) to reach many tabs at once
- [Scripting](scripting.md) for the scripts a button can run
- [Profiles](profiles.md) to share a bar between sessions
