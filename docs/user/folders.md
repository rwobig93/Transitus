# Folders and the session tree

Audience: users

The Sessions panel, docked on the left, shows your saved sessions in nested folders and at the root. The panel also has a search box; the [connect bar](sessions.md#connect-bar) in the toolbar opens a connection that is not saved

## Quickstart: organise sessions

1. Choose **New folder** (the folder-plus icon) in the button row at the top of the panel. A folder named `New folder` appears with its name ready to edit
2. Type a name and choose **OK**
3. Right-click the folder and choose **New session here...**, then fill in the [session dialog](sessions.md#create-and-edit-a-session)
4. Drag a session onto another folder to move it

## Work with the tree

| Task | How |
| --- | --- |
| Open a session | Double-click it, or right-click and choose **Connect** |
| Open several sessions | Select them (Ctrl+click toggles one, Shift+click selects a range), then press Enter, or right-click one of them and choose **Connect**. Each selected session opens, in the order of the list. Above **Ask before connecting to more than** sessions in [Settings](settings.md) a question asks first, see [Confirmation for many sessions](#confirmation-for-many-sessions) |
| Open or close a folder | Double-click it, or click its folder icon (closed when collapsed, open when expanded). The **Expand all** and **Collapse all** icon buttons at the top act on the whole tree. Transitus remembers which folders are closed and shows them closed again the next time it starts; set **Folder state** under **Panels & tabs** in [Settings](settings.md) to **Expanded** to start with every folder open or to **Collapsed** to start with every folder closed |
| Search | Type in **Search name, host, tag or folder**. Matching sessions are shown with the folders that hold them. A folder whose name matches is shown with everything in it. **Clear** resets it |
| Create | The **New folder** and **New session** icon buttons at the top create inside the selected folder (or the folder of the selected session), or at the root when nothing or several items are selected. **New folder here** and **New session here...** in a folder's menu create inside that folder |
| Edit | Right-click a session and choose **Properties...** |
| Rename | Right-click and choose **Rename**, type the name, choose **OK** |
| Duplicate | Right-click a session and choose **Duplicate**. The copy is named `name (copy)`, then `name (copy 2)` and so on |
| Copy and paste | Right-click a session and choose **Copy**, then right-click a folder and choose **Paste** (or right-click empty space to paste at the root). Ctrl+C and Ctrl+V do the same. A pasted copy keeps its name unless the folder already has an item with that name, then it is named `name (copy)`. The copied row shows `(copied)` after its name, and the copy can be pasted again and again until you press Escape |
| Delete | Right-click and choose **Delete...**, then confirm. Deleting a folder deletes the sessions and subfolders in it |
| Move | Drag a row onto the middle of a folder to move it into the folder. While you drag a folder or a session, a **Drop here for / (Root)** strip appears below the list once the pointer leaves the row you pressed |
| Drag to reorder | Drag a row onto the upper or lower edge of another row. A line along that edge and the words `(insert above)` or `(insert below)` show where it lands, and the row is placed there among that row's siblings, in the folder the other row is in (or at the root). For a session the upper half of a row is above and the lower half below. For a folder the top quarter is above, the bottom quarter below and the middle is into the folder. The bottom quarter of an open folder that has content means into it, because the rows under it are its content. A drop that would not change anything shows nothing. To move several rows at once, select them with Ctrl+click or Shift+click, then press the last row again with Ctrl or Shift held and drag it: they land in the order they have in the list. A folder cannot be dropped on or next to a row inside itself, and the row shows `(not allowed)` |
| Move to a folder | Right-click a session and choose **Move to folder...**. The dialog lists **/ (Root)** and every folder by its path (`/Lab/Core`). Pick one and choose **Move**. Escape or **Cancel** leaves the session where it is. The place it is in now is shown and cannot be picked. With several sessions selected, all of them move |
| Reorder with the keyboard | Select a row, then press Alt+Up or Alt+Down in the list, or right-click it and choose **Move up** or **Move down**. The row swaps places with its neighbour |

### Menus

Right-click a row, or empty space in the panel, to open a menu. The actions that do not apply are greyed out and say why

| Where | Actions |
| --- | --- |
| A session | In three groups separated by lines: **Connect**, **Rename**, **Properties...**; then **Copy**, **Duplicate**, **Move up**, **Move down**, **Move to folder...**; then **Delete...** |
| A folder | In three groups separated by lines: **Connect to all sessions**, **New session here...**, **New folder here**, **Rename**, **Bulk edit properties...**; then **Copy**, **Paste** (into this folder), **Collapse** and **Expand** (the folder and every folder in it), **Move up**, **Move down**, **Move to folder...**; then **Delete...**. To copy a folder, choose **Copy** on it, then **Paste** on the folder that should hold the copy. **Connect to all sessions** opens every session in the folder at once, or, when a subfolder holds sessions too, first asks whether to open the **Direct sessions** of the folder only or **All sessions** including the subfolders (collapsed ones too), with a count on each button; it is greyed out when the folder holds no session at any depth. **Bulk edit properties...** opens one [bulk properties](sessions.md#bulk-properties) window for every session in the folder and in all its sub folders, collapsed or not, and is greyed out when there are none |
| Several rows selected (right-click inside the selection) | In three groups separated by lines: **Connect to selected**, **Bulk properties...**; then **Move to folder...**; then **Delete selected...**. **Connect to selected** uses the selected sessions only and is greyed out when the selection holds only folders; **Bulk properties...** also covers every session in the selected folders and their sub folders, each session once, and is greyed out when the selection holds no session at any depth (it opens one window, or the session's own properties when that is the only session, see [Bulk properties](sessions.md#bulk-properties)); **Move to folder...** and **Delete selected...** cover every selected row, folders included. Right-clicking a row outside the selection selects just that row and shows its own menu |
| Empty space (below the rows, or over the empty-list text) | **New folder**, **New session...** (both at the root), **Paste** (at the root), **Expand all**, **Collapse all** |

**Paste** is greyed out until something is copied or cut

The right-click menu is a floating list of actions that opens at the pointer. With the keyboard, the Menu key or Shift+F10 opens it below the current row with its first action highlighted. Up, Down, Home and End move the highlight, Enter or Space chooses it, and Escape, Tab or a click outside closes the menu without choosing anything. A disabled action is greyed out and says why

### Confirmation for many sessions

Connecting more sessions at once than **Ask before connecting to more than** (default 5, set it to 0 to never ask; an administrator can fix it by policy) asks first: "Connect to 12 sessions?" with **Cancel** as the default button and **Connect**. It applies to **Connect to selected**, to Enter or **Connect** inside a selection of several sessions and to **Connect to all sessions** on a folder without sessions in subfolders. When the folder question (direct or all) is shown it is the confirmation, so picking a button connects without a second question. Scripts and the local API are not asked

### Session history

The **Session history** section at the bottom of the session list shows the saved sessions you connected to last, newest first, each with its protocol, its name and the path of its folder. It starts a quarter of the list's height; drag the divider above it, or focus the divider with Tab and press the arrow keys, to change that. Enter on the divider or a double click on it puts the quarter back, and the height is kept for the next start. With no sessions in it, it says **No recent sessions**

| Task | How |
| --- | --- |
| Connect again | Double-click a row. The session moves to the top |
| Remove one | Right-click a row and choose **Remove** |
| Empty it | Right-click a row and choose **Clear history** |
| Hide or show it | **Session history** in the toolbar's [View menu](window-modes.md#view-menu); hidden, the tree takes the whole list. It is shown in both window modes |

Every connect of a saved session you start yourself is recorded: from the tree, from the history, from the connect bar or a tile's connect prompt. A session connected again moves to the top instead of being listed twice. Connects made by scripts or the local API, reconnects and quick connects to a typed host are not recorded, and a session you delete leaves the history. Under **Session history** on the **Panels & tabs** page of [Settings](settings.md), **Sessions to keep** sets how many sessions it keeps (default 20, 1 to 100) and **Clear history on exit** (on by default) empties it when Transitus exits; turn it off to keep the history from one start to the next. The history is saved in `session-history.toml` in the config folder and holds session ids only

### Pin or auto-hide the session list

The first icon button in the row at the top of the Sessions panel is the pin. Its tooltip names what a click does: **Unpin panel (auto-hide)** while the panel is pinned (it stays open next to the sessions and takes its own space), **Pin panel** while it is auto-hidden (it takes no space and slides in over the sessions when you need it). **Collapse** in the panel header shrinks a pinned panel to its tab at the left edge

An auto-hidden list leaves a blank bar at the left edge. By default, point at any part of the bar and the list opens over the sessions without taking the keyboard from the session you are typing in. Move the pointer off the list and it closes. Click inside the list, press F6 or click its tab to keep it open: it then stays until you press Escape, click outside it or move the keyboard elsewhere. Drag the list's right edge to change its width. Pointing is optional: F6 opens and focuses the list and Escape closes it. Set **Session list opens on** to **Click** under **Panels & tabs** in [Settings](settings.md) and pointing opens nothing: a click on the bar or its tab opens the list and gives it the keyboard, and a second click closes it

By default, opening a session collapses an unpinned session list in every window mode, so the session you opened is not covered; a pinned list stays open. The **Collapse session list on open** switch in [Settings](settings.md) turns this off, and an administrator can lock it

The **View** menu in the toolbar can hide the session list altogether, rail and tab included; see [View menu](window-modes.md#view-menu). Hidden is different from auto-hidden: nothing of the list is drawn and F6 skips it

New and existing installs start pinned

### Keyboard

Press F6 to move to the Sessions panel, then Tab to the list of rows (it is one Tab stop after the search box). A frame marks the current row, which is the row the keys act on and can differ from the selected rows. Tab and Shift+Tab always move on, the list never traps the keyboard. Every button takes Tab, and Enter or Space presses it

| Key | Action |
| --- | --- |
| Up, Down, Home, End | Move to a row and select only it |
| Shift+Up, Shift+Down, Shift+Home, Shift+End | Extend the selection |
| Ctrl+Up, Ctrl+Down, Ctrl+Home, Ctrl+End | Move without changing the selection |
| Alt+Up, Alt+Down | Move the current row up or down among its siblings. The row stays selected. Holding the key moves one step only |
| Space | Select or deselect the current row |
| Right | Open a closed folder, or go to its first item |
| Left | Close an open folder, or go to the folder that holds the row |
| Enter | Open a session (all selected sessions when it is one of several), or open or close a folder |
| F2 | Rename. Enter saves, Escape cancels |
| Delete | Ask to delete in a popup over the window. Focus lands on **Cancel**, so Tab to **Delete** and press Enter to confirm, or press Escape to keep everything |
| Menu key, Shift+F10 | Open the menu below the current row with its first action highlighted. The list keeps the keyboard focus and gets it back when the menu closes. Escape closes it |
| Ctrl+X, then Ctrl+V | Cut the selected rows (the current row when it is not selected), then move them into the current folder, or next to the current session |
| Ctrl+C, then Ctrl+V | Copy the selected rows, then paste the copies into the current folder, or next to the current session |
| Ctrl+X or Ctrl+C, then Ctrl+Shift+V | Move or copy to the root |
| Escape | Close the menu, the delete question or a rename, or forget a cut or copy |

Nothing connects except Enter on a session (or **Connect** in the menu). A cut row shows `(cut)` after its name and a copied row `(copied)`

Folders are listed first, then sessions, and moving a row up or down only reorders within one of those two groups, so a session never moves above a folder. Dropping a session next to a folder puts it at the top of the sessions in that folder's parent, and dropping a folder next to a session puts it at the end of the folders there Rows you have never moved are sorted by name without regard to case, after the ones you have. The first move in a folder saves the current order of all the folders (or all the sessions) in it; later moves save only the two that swap. The order is kept across restarts and is the same in every Transitus window. New folders and imported sessions have no position yet and appear after the ordered ones. A folder cannot be moved into itself or into one of its own subfolders

Names have at most 128 characters and no control characters. The tree shows each session's protocol next to its name

### Quick connect

The [connect bar](sessions.md#connect-bar) in the toolbar opens an ad hoc connection without saving anything. Choose SSH, Telnet, RDP, VNC, SFTP or FTP, type `host`, `host:port` or `user@host:port` (IPv6 as `[2001:db8::1]:2222`), and choose **Connect**. Start the entry with `protocol>` (`ssh`, `telnet`, `rdp`, `vnc`, `sftp`, `ftp`, `ftps` or `local`), for example `rdp>host`, to pick the protocol without the list; the [connect bar](sessions.md#connect-bar) lists the rules. The default ports are 22 (SSH, SFTP), 23 (Telnet), 3389 (RDP), 5900 (VNC) and 21 (FTP). A quick connect starts from the default profile of its protocol, see [Inherited settings](sessions.md#inherited-settings). A quick connect that you want to keep has to be recreated as a saved session

### Changes from outside

The tree reloads when sessions change on disk, for example when a [script](scripting.md) or another Transitus window edits them. If a session file cannot be read, the tree skips it and shows how many files were skipped. Folders whose parent is missing, sessions whose folder is missing, and folder loops are shown at the root instead of failing. If the order of a folder's items was changed elsewhere while you reorder, nothing is saved: the tree reloads and a notice says "the order was changed elsewhere", then you can move the row again

## Where sessions are stored

Each session and folder is one TOML file in the data folder: `sessions/<id>.toml` and `folders/<id>.toml`. Writes are atomic, and up to five earlier copies of each file are kept in a `.backups` folder next to it, so a damaged file falls back to the newest valid copy. Files hold no passwords: a session only refers to a vault credential by id. See [Settings](settings.md#where-files-live) for the folder locations

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "No sessions yet. Create a session or folder to start." | The tree is empty | Choose **New session** or **New folder** |
| "The session store is not available" | The data folder cannot be opened | Check permissions on the data folder |
| "N files could not be read and are not shown" | Hand-edited or damaged session files | Fix or remove the named files; backups are in the `.backups` folder |
| "N files were written by a newer version of Transitus and are not shown" | The data folder was also used by a newer Transitus: a rollback, a second installation or a synced folder | Update Transitus. The files are left as they are |

## Next steps

- [Sessions](sessions.md) to create and edit a session
- [Profiles](profiles.md#protocol-profiles) to set defaults for a whole protocol
- [Import and export](import-export.md) to bring sessions in or back them up
