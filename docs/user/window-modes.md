# Window modes

Audience: end users who choose between one window with tabs and tiles, or one window per session

Transitus has two ways to lay out your sessions. In Central mode everything is in the main window, like SecureCRT. In Session list mode the main window lists your sessions and each connected session gets its own window

## Choose a mode

1. Choose **Settings** in the toolbar
2. Under **Window mode**, pick **Central: tabs and tiles in one window** or **Session list: one window per session**
3. If you leave Central mode while tabs are open in the main window, a confirmation asks first. Choose **Close tabs and switch** or **Cancel**

Central is the default. An administrator can lock the setting, in which case it is shown read-only

## What each mode does

| | Central | Session list |
| --- | --- | --- |
| Main window | The Sessions panel, the other panels and the [tabs and tiles](tiling.md) | The session tree as its content, and no workspace |
| Opening a session | A tab in the main window | A new window for that session |
| Closing the main window | Exits Transitus | Exits Transitus |

The main window always exists, because without it there would be no way to open sessions. Closing it ends every session and closes every window

## Extra windows

Both modes can have extra windows, which look the same in either mode. Each has its own tabs and tiles and a title made of its active tab's title and the app name:

- Drag a tab out of any window and release it outside: the tab, with its live connection, moves into a new window at the platform's default position. Dragging out the only tab of an extra window does nothing, because it would only recreate the same window
- Dropping a tab onto another existing window is not supported
- Closing an extra window, or closing its last tab, closes its tabs and ends their connections

Windows that show one monitor of an [RDP or VNC desktop](remote-desktop.md) are separate again: switching modes never touches them

## Switching modes

| Switch | What happens to open tabs |
| --- | --- |
| Central to Session list | The main window's tabs are closed and their sessions disconnected, after you confirm. Tabs in extra windows stay open. The saved Central layout stays on disk |
| Session list to Central | A fresh main workspace opens and offers the saved layout. Nothing is closed, so nothing is asked |

The mode is saved before the running app switches. If saving fails, or an administrator locks the setting, the app does not switch

## Saved layout

Only the main window's workspace is saved and offered for restore. Extra windows are not saved and are closed when you exit

## Known limits

- Dropping a dragged tab onto an existing window is not supported, and the position of a new window cannot follow the pointer
