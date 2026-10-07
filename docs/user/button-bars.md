# Button bars

Audience: end users who send the same commands to a session with one click

A button bar is a named row of buttons in the **Button bars** panel at the bottom of the window. A button either sends a string to the active session, or runs a script from your script library

## Status

There is no bar editor yet. Bars come into Transitus by **Import**, from text on the clipboard in the format shown below, and leave by **Export**. Scripts can list and click bars through the [automation API](scripting.md) but cannot create them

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

2. In the **Button bars** panel choose **Import**. The notice reads `Imported 1 button bar`
3. Choose the bar in the **Choose a bar** list and choose **Make default** to show it for every session
4. Connect to a session and click **Show version**. The string is typed into the active session
5. Click **Ping a host**. The panel asks for **Address** with `10.0.0.1` filled in. Answer it, then choose **Send**

Buttons that send a string are enabled only when the active tab is a connected terminal session in the main window. The panel never sends anywhere else. To send to several sessions use [Send to several sessions](broadcast.md)

## Which bar shows

| Choice | Effect |
| --- | --- |
| **Choose a bar** | Sets the bar for the active saved session, or the default bar when the active tab is not a saved session |
| **Use default** | Clears that override, so the session shows the default bar |
| **Make default** | Makes the shown bar the default for sessions without an override |

A quick connect session has no override, so it always shows the default bar. Assignments are kept in `button-bar-assignments.toml` in the data folder, so assigning a bar never rewrites a session file. **Export** copies the shown bar to the clipboard as TOML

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

Anything else in braces, an unknown escape or a stray brace is rejected when the bar is imported, so a typo cannot send literal text to a device. A string with a delay is sent in pieces, each resolved when it is written. If a variable is not available for the session, nothing is sent and the panel says so, for example `host is not available for this session`

A script button names a library script by its path below the scripts folder, for example `action = { RunScriptHook = 'network/backup.lua' }`. Clicking it starts the script in the [Scripts panel](scripting.md). A bar whose script hook names no library script is refused as a whole on import

## Passwords and secrets

`{vault:<credential id>}` is replaced inside the write to the session. Transitus keeps no resolved text, and logs only a version with `***` in place of the secret. Values typed into a prompt are redacted in logs the same way, because they may be passwords. Exports hold the credential id, never a password. Resolving a vault reference needs an unlocked vault, which the app cannot open yet (see [Vault](vault.md)), so for now the panel reports `The vault is locked or not available`

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "No button bars yet. Copy an exported bar and use Import." | Nothing imported | Copy bar text to the clipboard and choose **Import** |
| "The clipboard has no text to import" | Empty clipboard | Copy the bar text first |
| "Not a button bar file: ..." | The text is not valid bar TOML, or a string does not parse | Fix the line the message names |
| "Button bar file format N is not supported" | Wrong `format` | Use `format = 1` |
| Buttons are greyed out | The active tab is not a connected terminal session | Select a connected tab |
| "Not imported: button ... runs the script hook ..., which is not available" | The script is not in the library | Put it in the scripts folder, press **Refresh** in the Scripts panel, then import again |
