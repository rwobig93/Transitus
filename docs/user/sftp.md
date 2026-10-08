# SFTP file browser

Audience: end users who copy files to and from SSH servers

Each connected SSH session can open a two-pane file browser: your computer on the left, the server on the right, with a queue of transfers below. It reuses the session's connection, so it never asks for a password again

## Quickstart: upload a file

1. Connect an SSH session
2. In the tab's status bar choose **Open SFTP**. A panel titled `SFTP - <session name>` opens at the bottom
3. In the **This computer** pane, find the file. Double-click a folder to enter it, or type a path into **Folder** and press Enter
4. In the **Server** pane, open the destination folder
5. Select the file and choose **Upload >**, or drag it onto the **Server** pane
6. The file appears under **Transfers** as `Transferring`, then `Done`. Choose **Refresh** to see it on the server

Choose **Close SFTP** in the status bar when you are done. This cancels unfinished transfers and releases the channel. The panel also closes when its tab closes or the connection ends. If the server has no SFTP, a notice says `SFTP is not available on this server` and the session stays up

## Browse and transfer

| Task | How |
| --- | --- |
| Go up, refresh, type a path | **Up**, **Refresh** and the **Folder** box above each pane |
| Read a listing | Columns **Name**, **Size**, **Permissions** and **Modified (UTC)**. `[+]` marks a folder and `[>]` a link |
| Upload | Select one file or folder in the local pane (one item per pane can be selected), then **Upload >**. Or drag it onto the server pane. Or drop files from your file manager onto the window: they upload into the server folder shown |
| Download | Select an item in the server pane, then **< Download**, or drag it onto the local pane |
| Folders | Transfer a folder to copy everything below it, up to 50,000 entries and 32 levels deep. A bigger folder is refused: transfer it in parts |
| Change server permissions | Select an item, type the mode in **Permissions (octal)** (3 or 4 digits, for example `644`) and choose **Apply** |
| Create a server folder | Choose **New folder** under the server list, type a name and choose **Create** (or press Enter). The listing refreshes and the new folder is selected. Escape or **Cancel** closes the name row |
| Rename a server item | Select it, choose **Rename**, edit the name and choose **Rename** (or press Enter) |
| Delete a server item | Select a file, link or folder, choose **Delete** and answer the question under the list, for example `Delete logs and its 12 items?`. Choose **Delete** to go ahead; **Cancel** (or Escape) removes nothing |

A name is one path component: not empty, no `/`, not `.` or `..`, no control characters and at most 255 bytes. A rename never replaces an existing item: if the name is taken, a notice says `<name> already exists` and nothing changes. Folders, renames and deletes work in the server pane only

### Deleting on the server

Deleting is permanent: the server has no trash. The question names what goes and counts the items below a folder, so it first reads the folder (`Checking <name>...`). The keyboard starts on **Cancel**, so a stray Enter cannot delete. Files and links are removed first, then the folders from the inside out

- A symbolic link is removed as a link. What it points to is never followed or touched, and the question says when a folder holds links
- The server's root folder, your start (home) folder and any folder that contains it are never deleted
- A folder with more than 10,000 items, or nested more than 32 levels, is refused with a notice and nothing is removed: delete it in parts
- If something fails part-way (no permission, an item changed meanwhile) the delete stops at once. The notice says how many items were removed (`Deleted 3 of 12 items of logs, then stopped: ...`) and what is left stays on the server. A file created inside the folder after the question was asked is kept, and so is its folder
- **Cancel** while `Deleting ...` is shown stops after the item being removed

A long folder listing shows part of it and says `N more not shown; open a subfolder or narrow it down`

### From the keyboard

Everything above works without a mouse. Press F6 to move into the panel, then Tab and Shift+Tab to step through the controls. Each file list is one stop: a frame around the list shows it has the keyboard. The buttons, the **If a file exists** choice and the transfer buttons are stops too (Enter or Space presses a button, and the arrow keys change the choice). With a list focused:

| Key | Effect |
| --- | --- |
| Up, Down, Home, End | Move the selection. The list scrolls to keep it in view |
| Enter | Open the selected folder |
| Backspace | Go up one folder |
| Left, Right | Move to the **This computer** or the **Server** list |
| F7 | Create a folder in the server folder shown (server list only). The cursor moves to the name row |
| F2 | Rename the selected server item (server list only). The cursor moves to the name row; Enter applies and Escape cancels, and the cursor returns to the list |
| Delete | Ask to delete the selected server item (server list only). The cursor moves to **Cancel** when the question appears; Tab reaches **Delete**, Enter presses the focused button and Escape cancels |
| F5 or Ctrl+Enter | Upload the selection from the local list, or download it from the server list. It uses the same checks and the same **If a file exists** choice as the buttons and drag and drop, and holding the key starts only one transfer |

### If a file already exists

Choose **If a file exists** before you start:

| Choice | Effect |
| --- | --- |
| Stop with an error | The transfer fails and nothing is overwritten. This is the default |
| Skip the file | The transfer ends as `Skipped (already there)` |
| Replace it | The new file replaces the old one only once it is complete |
| Resume or replace | Continues an interrupted transfer, skips a destination that already has the source's size, and replaces any other. Only the length is compared, so use it only when the source did not change in between |

### The transfer queue

Up to two transfers run at a time. Each row shows the direction, the name, `done of total`, and a state: `Waiting`, `Transferring`, `Cancelling`, `Done`, `Skipped (already there)`, `Cancelled` or `Failed: reason`. **Cancel** stops a running transfer, **Retry** repeats a failed one, **Remove** drops a row, **Clear finished** drops every finished row, and **Dismiss** closes a notice

## Safety

- A download is written to a temporary file and renamed when complete, so an interrupted or cancelled transfer never leaves a partial file under the real name. Under **Resume or replace** the temporary file is kept so the next attempt can continue
- Downloads never copy the server's permission bits, so a downloaded file is not executable unless you make it so. Uploads create files with the server's default mode. Changing a mode is always an explicit action
- Names and error text from the server are shown with control characters replaced, and a downloaded name can never leave the folder you chose
- On Windows the local pane shows only `read-only` or `read-write` and cannot change permissions

## SCP

A stored SSH session carries a `transfer_mode`: `Sftp` (the default), `Scp` for legacy SCP only, or `SftpWithScpFallback`, which uses SCP when the server refuses the `sftp` subsystem. The session dialog does not edit it yet, so changing it means editing the session's TOML file. The browser panes always need the SFTP subsystem, because SCP cannot list folders. A server without SFTP therefore gets a notice and no panel, whatever the mode: `This server has no SFTP, so the file browser cannot open (SCP cannot list folders)`. SCP is only usable from the window on a server that offers both, with `transfer_mode = "Scp"` set

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "SFTP needs a connected SSH session" | The tab is disconnected, or not SSH | Connect the session first |
| "SFTP is not available on this server" | The server does not offer the `sftp` subsystem | Use another transfer method on that device |
| "Cannot open the folder: ..." | No permission, or the folder is gone | Pick another folder |
| Transfer `Failed: ... already exists` | The conflict choice is **Stop with an error** | Choose **Skip**, **Replace** or **Resume** and retry |
| "Select a file or folder first" | **Apply** with nothing selected | Select an item first |
| "Left out ...: ..." after a transfer starts | An item could not be planned, for example a special file | See the reason in the notice |
| "Cannot change the permissions: ..." | The server refused | Check ownership on the server |
| "Cannot delete: ..." | The folder is too big, or it holds your home folder | Delete it in parts, or pick a folder inside it |
| "Deleted N of M items ..., then stopped" | The server refused one item | See the reason in the notice. What was removed stays removed and the rest is still there |
