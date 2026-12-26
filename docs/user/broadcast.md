# Send to several sessions

Audience: users

The **Send to sessions** panel, one of the tabs along the bottom of the window, has one input box that sends a line, or raw text, to several open terminal tabs. It reaches SSH, Telnet and serial tabs, and VNC and RDP tabs, which receive keystrokes rather than lines

While the **Send to sessions** tab is the active one, the bar that holds the tabs also shows the target list, a text box and **Send**, so a line can be sent without opening the panel. The result of a send shows in the box, in place of the hint, until you type. The panel's text box is two lines high; a text of several lines shows its first line and `(+N more lines)` in the bar, where it cannot be edited, and is sent whole

## VNC and RDP tabs

A VNC or RDP tab is listed with a `VNC` or `RDP` mark before its title. A send types into the remote desktop, as if on its keyboard:

- Text is typed one character at a time (on VNC with the keys of your keyboard layout, on RDP as Unicode key events that do not depend on the remote layout), so it lands in whichever window has focus on the remote desktop. The line ending choice does not apply: a line is its text followed by one Enter press
- In raw mode a `{key:NAME}` token presses that key (`{key:ctrl-c}` holds Ctrl, presses C and lets go)
- A character that has no key, such as a control character other than Enter, Tab, Esc and Backspace or an emoji, is left out. The notice says how many, for example `1 character has no key and was not typed on VNC or RDP tabs`
- Only a connected tab that is not view-only is a target. A VNC or RDP tab that is still connecting, reconnecting, asking about a server identity or password, or set to view only is listed with the reason, cannot be ticked and receives nothing
- Because a send types into a desktop, the confirmation for a large send adds `VNC and RDP tabs receive typed keys` when a VNC or RDP tab is among the targets, and the threshold is the same as for terminals
- A group can mix SSH, VNC and RDP sessions. Only VNC and RDP tabs of saved sessions can be saved in a group
- A send of more than about 1000 characters is refused by a VNC or RDP tab as a whole and counted as not delivered

![The Send to sessions panel open at the bottom of the window: the target selector, text box and Send on the left, the options card on the right](../assets/screenshots/extensibility-drawer.png)

The options sit in a card at the right of the panel, in this order: **Add sent commands to history**, **Send raw**, the history list with **Clear history**, **Line endings** and **Group name** with **Save target as group**. In a narrow panel the card moves below the text box

## Quickstart: run a command on three switches

1. Connect to the three sessions
2. Open the **Send to sessions** panel by clicking the **Send to sessions** tab at the bottom of the window (the tab is part of the Extensibility drawer: the panel floats over the sessions without shrinking them; Esc, clicking outside it or clicking the tab again closes it). If you set **Extensibility opens on** to **Hover** in [Settings](settings.md), pointing at the tab opens it too. Switch on **Close on action** in the panel header to close the panel after every send, whether it reached every session or not
3. In the target list pick **All tabs in window**. Each tab row shows `»` when the next send reaches it
4. Type `show version` and press Enter, or choose **Send** (the text box in the bar next to the tabs does the same, with the panel closed). Shift+Enter adds a line to the text box instead of sending. The strip under the text box makes it taller or shorter: drag it, or Tab to it and press Up or Down
5. The notice reads `Sent to 3 sessions`. Each session receives the text and a line ending, as if you had typed it and pressed Enter

## Choose who receives it

| Target | Reaches |
| --- | --- |
| Current tab | The active tab of the focused tile |
| All tabs in window | Every session tab of the window |
| All tiles in view | The tab showing in each tile |
| Selected tabs | The tabs whose **Select** box is ticked |
| Group: name | The open tabs that were connected from the saved sessions in that group |

Each tab row has an **Exclude** box. An excluded tab never receives a send, whatever the target, until you untick it

While at least one **Select** box is ticked or a group is chosen, every tab that would receive a send shows a `»` after its title in the tab bar. Hover over it to read `Receives lines from the send panel`. The other targets do not mark tabs

A send reaches only connected tabs. If some tabs are disconnected or their input queue is full, the notice reads, for example, `Sent to 2 sessions; 1 not connected or busy`

A tab that a running script holds is left out and counted in the notice, for example `1 tab skipped: a script is running in it`, see [While a script runs](scripting.md#while-a-script-runs)

## Send modes

| Setting | Effect |
| --- | --- |
| Line (default) | Each line of the text followed by a line ending, as if typed and Enter pressed, so three lines in the box run three commands (an empty line in the middle is sent as an empty command, a newline at the very end adds nothing). The ending is **CR** by default, which is what the Enter key sends; pick **LF** or **CR+LF** for devices that need them |
| Send raw (raw mode) | The text as typed, with no ending, so it reaches the program as key input without completing a line. `{key:NAME}` tokens send control and function keys |

The line ending choice is remembered between runs. **Send line ending** under **Send to sessions** on the **Panels & tabs** page in [Settings](settings.md#settings-window) sets the same choice

### Keys in raw mode

With **Send raw** on, a row of buttons under the text box adds the common keys: **Esc**, **Tab**, **Ctrl+C**, **Ctrl+D**, **Ctrl+Z**, **Up**, **Down** and **Enter**. A button adds its token to the end of what is typed, not at the cursor. You can also type a token yourself:

| Text | Sends |
| --- | --- |
| `{key:ctrl-c}` | Ctrl+C (any letter, `ctrl-a` to `ctrl-z`) |
| `{key:f5}` | F5 (`f1` to `f12`) |
| `{key:up}` | Up arrow. Also `down`, `left`, `right`, `home`, `end`, `pageup`, `pagedown`, `insert`, `delete`, `backspace`, `enter`, `tab`, `esc`, `space` |
| `{{` and `}}` | A literal `{` and `}` |

For example `q{key:enter}` quits a pager and presses Enter. A line break in the text box is sent as a line feed character in raw mode, so use `{key:enter}` to press Enter. Any other `{` or `}` is an error: the panel shows what is wrong and at which position, and **Send** stays disabled until the text is fixed. Nothing is sent partly. Line mode and scripts do not read tokens, so braces there are sent as typed

## Groups

1. Choose the targets you want, type a name in **Group name**, and choose **Save target as group**
2. The group appears in the target list as `Group: name`

A group holds saved sessions, not tabs, so it finds its members again in later runs. Only tabs of saved sessions can be saved in a group: tabs from quick connect are left out, and saving fails if none of the targets is a saved session. Groups are stored one file per group in `broadcast-groups` in the data folder

### Change a group

With a group chosen, a **Manage group** row appears:

| Control | Effect |
| --- | --- |
| New group name and **Rename** | Gives the group a new name. A name is not empty, at most 64 characters and different from every other group, ignoring upper and lower case |
| **Use selected tabs as members** | Replaces the members with the saved sessions of the tabs whose **Select** box is ticked. Selected tabs from quick connect have no saved session and are left out; the notice says how many. Nothing changes if no selected tab has a saved session |
| **Delete group** | Removes the group |

A group whose sessions are all closed still appears in the list and can be changed

## Confirmation for large sends

By default a send to two or more sessions asks first: `Send to N sessions?` with **Send** and **Cancel**; a send to one session never asks. Change the threshold N with **Ask before sending to more than** under **Send to sessions** on the **Panels & tabs** page in [Settings](settings.md#settings-window), a whole number from 0 to 1000: a send to more than N sessions asks first and 0 never asks. It is stored as `confirm_threshold` in `command-panel.toml` in the config folder

## History

The panel remembers the last 100 lines you sent, newest first. The **Search history** box lists them: type part of a command to narrow the list, then choose a line to put it in the text box. Choosing **Clear history** empties the list. A line is added when it is sent, and repeats move to the top

In the text box, Up on its first line recalls the previous line and Down on its last line moves toward the newest one; elsewhere in a text of several lines the arrow keys move the caret. Down past the newest line brings back what you were typing. Typing, choosing a line from the list or sending ends the walk, and the next Up starts again at the newest line. A text of several lines is kept as one history entry and shows on one line in **Search history**, with a mark where each line breaks. Up and Down with Shift, Ctrl, Alt or the Windows key held are not used

### Keep a password out of the history

Sent text is kept in `command-panel.toml` in the config folder, in plain text and unencrypted, and the hosts may log it as ordinary input. Transitus does not write sent text to its own log. Transitus cannot tell when a session is asking for a password, so these switches are the protection (the same advice shows as a tip on **Add sent commands to history**):

| Control | Effect |
| --- | --- |
| **Don't add this send to history** (beside **Send**) | The next line you send is not added to the history. The tick clears itself after that send, so the next line is recorded again. It is not remembered between runs |
| **Add sent commands to history** | Untick it to stop recording. This also empties the saved history at once, and the choice is remembered between runs. Tick it again to resume |
| **Clear history** | Empties the list and the saved file |

These rules apply to **Send raw** sends too. If a password was already sent and recorded, use **Clear history**

## Scripts

Scripts can do the same through the `broadcast.send` call of the [automation API](scripting.md)

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "No session tabs are open" | No terminal session is open | Connect to sessions first |
| "No session to send to" | The target resolves to no connected tab, or all are excluded | Check the target, the **Exclude** boxes, and that the tabs are connected |
| "Give the group a name first" | **Save target as group** or **Rename** with an empty name | Type a name |
| "Another group already has that name" | The name matches another group | Pick a different name |
| "Select tabs of saved sessions first; the group keeps its members" | **Use selected tabs as members** with no selected tab from a saved session | Tick **Select** on tabs of saved sessions |
| An error message under the input in raw mode | A `{` or `}` is not part of a `{key:NAME}` token | Fix the text, or write `{{` or `}}` for a literal brace |
| "Only tabs of saved sessions can be saved in a group; none of the targets is one" | Every target came from quick connect | Save those hosts as sessions first |
| "The send panel's settings could not be read or saved" | `command-panel.toml` is unreadable or the folder is not writable | Check the config folder |

## Next steps

- [Button bars](button-bars.md) to send saved strings with one click
- [Scripting](scripting.md) to send from a script
- [Tabs and tiles](tiling.md) to arrange the targets
