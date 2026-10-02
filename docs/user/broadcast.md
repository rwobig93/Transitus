# Send to several sessions

Audience: end users who run the same command on several terminal sessions at once

The **Send to sessions** panel, docked at the bottom, has one input box that sends a line, or raw text, to several open terminal tabs. It reaches SSH, Telnet and serial tabs. RDP and VNC tabs are not included

## Quickstart: run a command on three switches

1. Connect to the three sessions
2. Open the **Send to sessions** panel (the **B** tab at the bottom edge, or Ctrl+Alt+Down to show the bottom area)
3. In the target list pick **All tabs in window**. Each tab row shows `»` when the next send reaches it
4. Type `show version` and press Enter, or choose **Send**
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

A send reaches only connected tabs. If some tabs are disconnected or their input queue is full, the notice reads, for example, `Sent to 2 sessions; 1 not connected or busy`

## Send modes

| Setting | Effect |
| --- | --- |
| Line (default) | The text followed by a line ending, as if typed and Enter pressed. The ending is **CR** by default, which is what the Enter key sends; pick **LF** or **CR+LF** for devices that need them |
| Raw keys | The text exactly as typed, with no ending, so it reaches the program as key input without completing a line |

The line ending choice is remembered between runs

## Groups

1. Choose the targets you want, type a name in **Group name**, and choose **Save target as group**
2. The group appears in the target list as `Group: name`. **Delete group** removes it

A group holds saved sessions, not tabs, so it finds its members again in later runs. Only tabs of saved sessions can be saved in a group: tabs from quick connect are left out, and saving fails if none of the targets is a saved session. Groups are stored one file per group in `broadcast-groups` in the data folder

## Confirmation for large sends

A send to more than 5 sessions asks first: `Send to N sessions?` with **Send** and **Cancel**. The threshold is `confirm_threshold` in `command-panel.toml` in the config folder; there is no setting for it in the window

## History

The panel remembers the last 100 lines you sent, newest first, in the **History** list. Choosing **Clear history** empties it. A line is added when it is sent, and repeats move to the top

Sent text is kept in `command-panel.toml` in the config folder, in plain text, and the hosts may log it as ordinary input. Do not type passwords into the panel, and use **Clear history** if you did. Transitus does not write sent text to its own log

## Scripts

Scripts can do the same through the `broadcast.send` call of the [automation API](scripting.md)

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "No session tabs are open" | No terminal session is open | Connect to sessions first |
| "No session to send to" | The target resolves to no connected tab, or all are excluded | Check the target, the **Exclude** boxes, and that the tabs are connected |
| "Give the group a name first" | **Save target as group** with an empty name | Type a name |
| "Only tabs of saved sessions can be saved in a group; none of the targets is one" | Every target came from quick connect | Save those hosts as sessions first |
| "The send panel's settings could not be read or saved" | `command-panel.toml` is unreadable or the folder is not writable | Check the config folder |
