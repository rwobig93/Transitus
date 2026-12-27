# Tabs and tiles

Audience: users

The workspace in the middle of the window holds your open sessions. It is divided into tiles, and each tile has its own tab bar and shows its active tab. One tile with several tabs behaves like a normal tabbed window; several tiles show several sessions at once

## Quickstart: two sessions side by side

1. Connect to a session. A new window starts with no tabs and a **New connection** button; the session opens in a tab in the only tile
2. Press Ctrl+Shift+E to split the tile side by side, or drag a tab onto the edge of the tile
3. Connect to a second session. It opens in the focused tile
4. Drag the divider between the tiles to resize them
5. Press Ctrl+Shift+X to maximize the focused tile, and again to restore the layout

## Tabs

| Task | How |
| --- | --- |
| New tab | **+** at the start of the tile's tab bar, Ctrl+Shift+T, or **New connection** in an empty tile. The tile shows the [connect bar](sessions.md#connect-bar): type a saved session's name or `[protocol>][user@]host[:port]` and press Enter, and the new tab opens in that tile. Escape, or clicking another tile, closes the bar and shows the tile's tab again. In a window of its own, the connect bar chord (Alt+R unless changed in Settings) opens the bar in the focused tile too |
| Switch tab | Click it, or Ctrl+Tab and Ctrl+Shift+Tab for the next and previous tab of the focused tile |
| Close tab | **x** on the tab, or Ctrl+Shift+W. Closing a tab ends its connection and frees its scrollback |
| Reorder | Drag a tab onto another tab's slot |
| Move to another tile | Drag it onto the middle of that tile |
| Split it off | Drag it onto the edge of a tile: a new tile opens on that side |
| Move to its own window | Drag it out of the window and release it over the desktop, or **Move to new window** in the tab menu. See [Extra windows](window-modes.md#extra-windows) |
| Move to another window | Drag it onto that window, or **Move to window** in the tab menu |

A tab is named after its session. Press Escape to cancel a drag. A tile with more tabs than fit scrolls its tab bar with the mouse wheel or the scrollbar, and the selected tab is brought into view

![Two tiles side by side in the main window: the left tile has the build-02 and web-01 tabs with build-02 selected and focused, the right tile has the db-01 tab](../assets/screenshots/main-tiled.png)

## Tab menu

Right-click any tab, not only the active one, to open its menu: **Disconnect**, **Reconnect**, **Properties**, **Convert to saved session**, **Move to new window**, **Move to window**, **Close**, **Close tabs to the right**, **Close tabs to the left** and **Close other tabs**. Items that do not apply are greyed out and say so, except **Convert to saved session**, which only shows on a tab opened by a quick connection: **Disconnect** is available while the tab is connecting or connected and **Reconnect** once it has ended, **Properties** only for a tab opened from a saved session (a quick connection is not a saved session), and **Close** always. **Convert to saved session** opens the new session window filled in from the quick connection (a name such as `user@host:port`, the top level folder and no credential) and shows a warning when a saved session already connects to the same place; the tab becomes the saved session, without reconnecting, only when you save there (a local shell cannot be saved this way)

- **Properties** opens the [session properties window](sessions.md#create-and-edit-a-session), or brings it to the front when it is already open
- **Reconnect** reads the saved session again, so edits made in its properties window apply on the next connect. A quick connection keeps the settings it was opened with. When the saved session was deleted, a notice says so and the tab reconnects with the settings it had
- **Move to new window** puts the tab, with its live connection, in a window of its own. It is greyed out for the only tab of an extra window. **Move to window** opens a list of the other windows that hold tabs, most recently used first, and moves the tab into the one you pick; it is greyed out while no other window is open. See [Extra windows](window-modes.md#extra-windows)
- **Close tabs to the right**, **Close tabs to the left** and **Close other tabs** close the other tabs of the same tile only and end their connections like **Close**. When two or more of them are connecting or connected, Transitus asks first; [**Ask before closing live sessions**](settings.md) turns that off. Each is greyed out when the tile has no tab on that side or no other tab
- The menu works from the keyboard too: press F6 to leave the terminal, Tab to the tab, then the Menu key or Shift+F10. Up and Down move, Enter chooses and Escape closes it. In the terminal itself Shift+F10 still goes to the program

What a tab shows is chosen per session or in a protocol profile, and is applied when the tab connects or reconnects. The choices are the session name; the name followed by the title the program in the terminal set, in a lighter style (for example `router - user@host:~`, the default); that title alone, which is the session name until the program sets one; or a template filled from the session's properties. Remote desktop tabs have no program title, so they show the name or a template. See [Tab text](terminal-behaviour.md#tab-text). The text is cut to fit the tab; hover over the tab to read all of it. The saved layout, the send panel, button bars, scripts and window titles keep using the session name, and program titles are never saved

A tab in the background that rings the terminal bell shows a leading `!`. It goes away when you switch to the tab. There is no sound. A tab that is a target of [multi-session send](broadcast.md) shows a `»` after its title

When two or more open tabs, in any window, show the same session, each shows a small number before its close button, such as `2` for the second of three. A tab keeps its number while it is open and a number freed by a closed tab goes to the next tab opened. Hover over the number or the tab to read it as `2 of 3`. A session's file manager tabs are numbered apart from its other tabs, and a tab that is alone shows no number

Each session tab shows the state of its session as a colored stripe on its left edge, a thin border of the same color and a mark before its title, so the state reads without color too. Hover over the mark to read the state. When several apply, the first one in this table wins

| State | Stripe | Mark |
| --- | --- | --- |
| Waiting for your answer to a prompt or question for this tab (password, host key, certificate) | Yellow | `?` |
| Disconnected, closed or failed | Red | `✗` |
| New output while the tab was in the background. It goes away when you switch to the tab | Blue | `*` |
| Connected | Green | `✓` |
| Connecting, reconnecting, or not a session | Grey | None |

A tab of a session that has a [color](sessions.md#create-and-edit-a-session) also shows a bar of that color along its top edge. The bar is an extra cue next to the stripe and the title, never the only one, and hovering the tab names the color

## Tiles

| Task | How |
| --- | --- |
| Split side by side | Ctrl+Shift+E, or drag a tab onto the left or right edge of a tile |
| Split one above the other | Ctrl+Shift+O, or drag a tab onto the top or bottom edge of a tile |
| Resize | Drag the divider. Neither side can shrink below 5 percent |
| Maximize or restore | Ctrl+Shift+X. The other tiles stay alive and keep running while hidden |
| Move focus | Click, or Alt+Shift+Arrow keys to the tile in that direction |
| Close a tab when it disconnects | Turn on **Close tab on disconnect** under **Panels & tabs** in [Settings](settings.md). A tab that was connected then closes when its session ends, drops or is disconnected; a tab whose connect failed stays |
| Reconnect a disconnected tab | Ctrl+Shift+R, or press Enter in the tab's terminal while it shows Disconnected. Enter is not sent to the host then and works in SSH, Telnet and serial tabs only: remote desktop tabs use their **Retry** button |
| Type into a remote desktop | Click it, or press Ctrl+Shift+K while its tile has focus. Ctrl+Shift+K again gives the keyboard back. See [Remote desktop](remote-desktop.md#keyboard) |
| Close a tile | **X** button at the right end of the tab bar, shown while there is more than one tile. It closes the tile and all its tabs, and asks first when two or more of them are live. Close the last tab to empty a single tile |

A split always makes two equal halves, and its new tile starts with no tabs and a **New connection** button. A tile whose last tab closes is closed too, except the last remaining tile, so the workspace never disappears. Only the active tab of each tile is drawn; the others keep running

RDP and VNC tabs sit in tiles like terminal tabs. [Multi-session send](broadcast.md) can target all tabs of a window, or the tab showing in each tile

## Saved layout

The layout of the main window is saved after every change to `workspace-layout.toml` in the config folder. The next time Transitus starts with a layout that holds something, it asks **Restore the previous layout (N tabs in M tiles)?** Choose **Restore** to reopen the tabs and reconnect them, or **Start fresh**. **Restore** replaces the tabs that are open, so it asks first when two or more of them are live. Saving pauses while the question is open. A damaged layout file falls back to an earlier copy, or to a fresh start. Layouts of extra windows are not saved

Restoring reconnects VNC tabs too, each in its own tile and position. The layout stores only which session or `host:port` a tab belongs to and, for a split VNC tab, the position and size of the monitors it was split over, never a password. Each restored tab connects like a new one, so it asks for an unknown or changed server identity or for a missing password in its own tab. A tab whose saved session was deleted, is no longer a VNC session, or cannot be resolved stays a placeholder and a notice names it

## Keyboard and focus

- The workspace, toolbar and panel shortcuts (including Ctrl+Tab and Ctrl+Shift+T, which tmux and vim bind) are reserved: a focused terminal or a remote desktop that has the keyboard does not send them to the remote side, so those keys cannot be typed into the session. Ctrl+Shift+C and Ctrl+Shift+V still copy and paste. Only the full-screen monitor windows of a remote desktop send every key except Ctrl+Alt+Enter, see [Remote desktop](remote-desktop.md#keyboard)
- Buttons, including those in the tab bar and tile headers, take keyboard focus: Tab and Shift+Tab move between them and Enter or Space press the focused one. Two kinds are pointer-only: the remote action bar over a desktop, whose keys are also in the tab menu, and the answer buttons of a terminal prompt, which Esc (decline) and Ctrl+Shift+Enter (accept) answer
- Transitus has no screen-reader support, because the iced toolkit it is built on has no accessibility integration yet ([iced #552](https://github.com/iced-rs/iced/issues/552)). High contrast is detected on Windows and on Linux desktops that set it through the portal or GNOME

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "Content of type ... is not available in this version" | The saved layout holds a tab kind this version cannot show, for example a tab saved by a newer version, or a VNC tab whose saved session no longer exists | Close the tab and reconnect from the session tree |

## Next steps

- [Window modes](window-modes.md) to choose one window or one window per session
- [Send to several sessions](broadcast.md) to type into many tabs at once
- [Sessions](sessions.md) to open and reconnect sessions
