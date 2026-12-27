# Window modes

Audience: users

Transitus has two ways to lay out your sessions. In Central mode everything is in the main window, like SecureCRT. In Session list mode the main window lists your sessions and each connected session gets its own window

## Choose a mode

1. Choose **Settings** (the gear icon) in the toolbar, which opens the settings window
2. Under **Window mode**, pick **Central** (tabs and tiles in one window) or **Session list** (one window per session)
3. If you leave Central mode while tabs are open in the main window, a confirmation asks first in the main window, which comes forward for it. Choose **Close tabs and switch** or **Cancel**

Central is the default. An administrator can lock the setting, in which case it is shown read-only

## What each mode does

![The main window in Central mode and the light theme: the Sessions panel, a tab bar and the panel tabs in one window](../assets/screenshots/main-light.png)

| | Central | Session list |
| --- | --- | --- |
| Main window | The Sessions panel, the other panels and the [tabs and tiles](tiling.md) | The session tree as its content, and no workspace |
| Opening a session | A tab in the main window | A new window for that session |
| Closing the main window | Exits Transitus | Exits Transitus |

The main window always exists, because without it there would be no way to open sessions. Closing it ends every session and closes every window. While a session is connected or connecting, a confirmation states how many are active and asks whether to close the application; **Cancel** keeps everything open

## Extra windows

Both modes can have extra windows, which look the same in either mode. Each has its own tabs and tiles, a title made of its active tab's title and the app name, and a status bar with the same session segment as the main window for its active tab:

- Drag a tab out of any window and release it over the desktop: the tab, with its live connection, moves into a new window. On Windows and X11 the new window opens under the pointer; on Wayland the system places it
- Release a dragged tab over another Transitus window to move it into that window, as a new tab of its focused tile. Nothing reconnects
- While a tab is outside its window, a label in that window says where the tab goes when you release it, and the window it would move into is outlined with a label of its own. Releasing it back over its own window moves nothing, and Escape cancels the drag
- The tab menu does the same without dragging: **Move to new window**, and **Move to window**, which lists the other windows that hold tabs, most recently used first. Use it from the keyboard, or on Wayland, where a tab cannot be dropped onto another window (see [Window placement on Wayland and overlapping windows](#window-placement-on-wayland-and-overlapping-windows))
- The only tab of an extra window cannot move to a new window, because it would only recreate the same window, but it can move into another window: the emptied extra window then closes
- The main window can give away its last tab, to a new window or another window: it stays open with an empty tile
- Closing an extra window, or closing its last tab, closes its tabs and ends their connections. Closing a window with two or more live sessions asks first, unless **Ask before closing live sessions** is off

Windows that show one monitor of an [RDP or VNC desktop](remote-desktop.md) are separate again: switching modes never touches them

Ctrl+Alt+Enter in an RDP or VNC desktop puts its window, main or extra, in full screen, and every remote desktop tab in that window shows **Exit full screen** on its action bar, also a tab opened there later. **Exit full screen** or Ctrl+Alt+Enter again returns the window to its normal size, and a tab moved to another window follows that window: it shows **Exit full screen** there only while that window is in full screen. See [Leave full screen](remote-desktop.md#leave-full-screen)

The settings and session properties windows open centered over the main window, at the size you last gave that kind of window, also after a restart. All session properties windows share one size: the last one you close sets it

## Switching modes

| Switch | What happens to open tabs |
| --- | --- |
| Central to Session list | The main window's tabs are closed and their sessions disconnected, after you confirm. Tabs in extra windows stay open. The saved Central layout stays on disk |
| Session list to Central | A fresh main workspace opens and offers the saved layout. Nothing is closed, so nothing is asked |

The mode is saved before the running app switches. If saving fails, or an administrator locks the setting, the app does not switch

## View menu

The **View** button (an eye icon) in the toolbar, left of **Settings**, opens a menu with a check box for each part of the main window you can hide: **Session list**, **Extensibility drawer**, **Status bar** and **Session history** (the [recent sessions](folders.md#session-history) at the bottom of the session list). Choose an item to hide or show it; the choice is saved and applies at the next start too. Everything starts shown

- Hiding the session list also removes its tab at the left edge, and hiding the drawer removes the tabs along the bottom edge. Neither keeps the keyboard, an open overlay or a drop target while hidden
- Hiding the status bar removes it from the main window and from every extra window, and with it the session segment and the remote keyboard indicator; their shortcuts still work. Extra windows have no toolbar, so the main window's **View** menu is the one switch. The warnings pill is not lost: while the active tab has warnings it sits in the toolbar left of **View**, and an extra window shows a strip with the pill alone at its bottom edge
- While a part is hidden, Ctrl+Alt+Left (session list) and Ctrl+Alt+Down (drawer) do nothing, F6 skips it and Ctrl+Shift+F (Open SFTP) does nothing unless an SFTP panel is already open to close
- **Keyboard shortcuts**, below a line at the end of the menu, opens a window that lists every shortcut in groups, with the connect bar chord you chose in Settings. It is checked while the window is open, and choosing it again closes the window. A search box at the top filters the list by action or keys and hides sections with no match. It has no shortcut of its own
- In Session list mode the session list is the window itself and there is no drawer, so the menu offers **Status bar**, **Session history** and **Keyboard shortcuts** only
- A terminal or remote desktop that holds the keyboard keeps Tab for itself, so Ctrl+Shift+M opens the menu from anywhere in the main window. The arrow keys move, Enter toggles an item and closing the menu returns the keyboard to the workspace; a menu opened with the button returns it to the **View** button. A remote host never receives Ctrl+Shift+M

## Title bar

By default Transitus draws the title bar of the main window, the extra windows and the session properties windows itself, in the theme's colors. In the main window the toolbar is part of it. Windows that show one monitor of a remote desktop are not changed

| To | Do |
| --- | --- |
| Move a window | Drag an empty part of the title bar |
| Maximize or restore | Double-click an empty part of the title bar, or use the middle button. While the window is maximized the button shows two boxes and is named Restore |
| Snap the window into a layout (Windows 11) | Rest the pointer on the maximize button and pick a zone in the Snap Layouts menu, as on the desktop's title bar |
| Minimize or close | Use the buttons at the right end of the title bar |
| Resize | Drag any edge or corner of the window |
| Open the window menu | Right-click an empty part of the title bar (Windows and Wayland) |

Closing a session properties window with unsaved changes asks first, as the desktop's close button does. The buttons are also reached with **Tab** and pressed with **Enter** or **Space**. A focused terminal sends Tab to the host, so Tab does not reach the buttons from there: right-click an empty part of the title bar for the window menu instead

To use the desktop's own title bar instead, open **Settings** and under **Title bar** pick **System**. Open windows switch at once. While an update waits for you, the system title bar cannot show it, so Transitus adds its glowing name at the left end of the toolbar ([Updates](updates.md))

Platform notes:

- Wayland draws no shadow around a window without the desktop's title bar; Transitus draws a thin border instead

## Window size and position

The main window reopens at the size and position it had when you closed it, and maximized if it was maximized. Un-maximizing returns to the size and position it had before. This is stored in `window-state.toml` in the configuration folder

If the saved window would not fit entirely inside one display, for example because a display was unplugged, its resolution changed, or the window straddled two displays, it opens centered on the primary display, made smaller if needed to fit it

Windows and Linux under X11 (including XWayland) restore the position. Wayland does not let an application place or read the position of its windows, so there only the size and the maximized state are remembered and the compositor places the window; a position saved earlier on X11 is kept rather than overwritten. To get the position back on Wayland, turn on **Use X11 on Linux** under **Appearance** in [Settings](settings.md) and restart

To see where Transitus decided to open the main window, set the log level to Debug ([Settings](settings.md#logging)) and look in the log for the lines `main window saved geometry`, `main window placement` and `main window moved`, which show the saved position and the displays found. The `display session` line (always logged) shows the session type, whether `WAYLAND_SOCKET` is set, `DISPLAY` and the `display_backend` in use

Every other window (settings, profiles, credentials, import and export, session properties, the theme editor, the file viewer, the update window, failure details, script properties and script results, session warnings) remembers its own size and position, separately from the main window and from the other kinds, in the same `window-state.toml` (an `x` and `y` per window kind). These windows never reopen maximized. A window opens centered over the main window the first time, when its saved position is no longer entirely on one display, and where Transitus cannot list the displays. A second window of a kind that can be open several times, such as the file viewer, opens a little down and to the right of the first so it does not hide it

Each of these kinds has a tick in the **Windows** card under **Appearance** in [Settings](settings.md#settings-window). Unticking a kind makes its windows open at their default size centered over the main window and stops saving where they were; the place saved earlier is kept and comes back when you tick it again. The unticked kinds are stored as `windows_not_remembered` in `settings.toml`

## Saved layout

Only the main window's workspace is saved and offered for restore. Extra windows are not saved and are closed when you exit

## Window placement on Wayland and overlapping windows

- Wayland places new windows itself and does not tell Transitus where its other windows are, so a dragged tab always opens a new window there. Use **Move to window** in the tab menu to move a tab into another window
- Where two windows overlap, a tab dropped on the overlap goes to the one used most recently, which may not be the one in front

## Next steps

- [Tabs and tiles](tiling.md) to arrange sessions in the main window
- [Settings](settings.md) to choose the window mode
