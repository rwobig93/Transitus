# SFTP file browser

Audience: users

Each connected SSH session can open a two-pane file browser: your computer on the left, the server on the right, with a queue of transfers beside them. It reuses the session's connection, so it never asks for a password again. An SFTP or SCP session opens the same browser as a tab of its own, with no terminal ([File-manager sessions](#file-manager-sessions))

## Quickstart: upload a file

1. Connect an SSH session
2. Open the **Open SFTP** tab of the Extensibility drawer along the bottom of the window and choose **Open SFTP**; it acts on the tab you are working in. A tab titled `SFTP - <session name>` joins the tabs along the bottom of the window and its panel is a tab of the Extensibility drawer and floats above them over the session. Esc or a click outside it closes the drawer; click the tab to bring it back (with **Extensibility opens on** set to **Hover** in [Settings](settings.md), pointing at the tab does too)
3. In the **This computer** pane, find the file. Double-click a folder to enter it, or type a path into **Folder** and press Enter
4. In the **Server** pane, open the destination folder
5. Select the file and press F5, or right-click it and choose **Upload**, or drag it onto the **Server** pane
6. The file appears under **Transfers** as `Transferring`, then `Done`. Choose **Refresh** to see it on the server

Choose **Close SFTP** in the **Open SFTP** tab, or in the header of the SFTP panel itself, when you are done. Ctrl+Shift+F opens and closes SFTP for the active tab too; with the Extensibility drawer hidden in the [View menu](window-modes.md#view-menu) it only closes a panel that is already open, so show the drawer first to open one. This cancels unfinished transfers and releases the channel. The panel also closes when its tab closes or the connection ends. If the server has no SFTP, a notice says `SFTP is not available on this server` and the session stays up, unless the session may use SCP: then the panel opens with typed remote paths ([SCP](#scp))

## File-manager sessions

A session whose type is **SFTP**, **SCP** or **FTP** opens a file-manager tab instead of a terminal: the same two panes and transfer queue fill the whole tab. Create one with **New session** and pick the type, or connect to `host` with **SFTP** or **FTP** in the connect bar. An SFTP or SCP session connects like an SSH session, with the same host key check, password or key prompts, vault credential and jump hosts, and uses one SSH connection per tab. FTP sessions are described in [FTP and FTPS sessions](#ftp-and-ftps-sessions)

1. Double-click the session in the session tree. A tab opens and its top line says `Connecting to user@host:port - attempt 1 of 3` (the attempt part only when the session makes more than one attempt, see [Connecting](sessions.md#connecting))
2. Once it says `SFTP - user@host:port`, browse and transfer as described in [Browse and transfer](#browse-and-transfer). When every attempt failed it says why, for example `could not connect after 3 attempts (5s each, 19s in total): ...` followed by the error of the last attempt
3. Close the tab when you are done

| Task | How |
| --- | --- |
| Disconnect, reconnect | The tab's right-click menu, Ctrl+Shift+D and Ctrl+Shift+R, or **Reconnect** in the tab's top line once it is disconnected. A saved session is read again on reconnect, so edits apply |
| Continue a transfer the connection broke off | Reconnect, then choose **Resume** on its row. It continues from the bytes already transferred |
| Drop files from your file manager | Drop them on the window: they upload into the server folder of the file-manager tab shown in the focused tile. An SFTP panel open in the Extensibility drawer over the window takes them instead |
| Move between controls | Tab and Shift+Tab, as in a panel |

- An **SCP** session never uses SFTP: the server side is browsed over the server's shell ([Servers without SFTP: browsing over the shell](#servers-without-sftp-browsing-over-the-shell)), or on a device without such a shell it is the typed path box of [Servers without SFTP: typed paths](#servers-without-sftp-typed-paths), and the bytes move over SCP. Choose **SFTP** for a server that has it, or **SFTP, SCP when there is no SFTP** to use SCP only when the server refuses the `sftp` subsystem ([SCP](#scp))
- An **SFTP** session needs the server's `sftp` subsystem: on a server without it the tab says `SFTP is not available on this server`. Use an **SCP** session there
- When the connection ends (the server goes away, the network drops, or you disconnect) the tab, both panes and the queue stay. Running transfers stop as `Failed` and keep what they received, so **Resume** after a reconnect does not start over. SCP transfers cannot continue and can only be restarted. Before it continues, **Resume** compares the last 64 KiB already received with the source, and starts the file over when they differ; the start of the file is not compared
- Closing the tab cancels its transfers, deletes the temporary files of transfers that stopped and then closes the connection. A temporary file on a server the tab is no longer connected to stays there
- After a restart, a restored layout reconnects its file-manager tabs in place
- A session that uses legacy algorithms shows the same standing warning as an SSH tab, in the [warnings pill](sessions.md#warnings-you-may-see) of the status bar

### FTP and FTPS sessions

An FTP session opens the same file-manager tab, with listing, transfers, **Resume**, rename, delete and new folder. Its top line says `FTPS - user@host:port` for an encrypted session and `FTP - user@host:port` for plain FTP

- **Encryption** on the session's FTP tab picks explicit FTPS (`AUTH TLS`, the default), implicit FTPS or plain FTP. Explicit FTPS never falls back to plain FTP: a server that refuses TLS shows `the server refused TLS` and nothing is signed in. **FTP** in the connect bar always uses explicit FTPS
- Plain FTP sends the user name, the password and the files unencrypted. Its tab adds a warning to the warnings pill of the status bar for as long as it is connected, and the warning cannot be dismissed
- The user name is the session's, else the vault credential's, else `anonymous`. The password comes from the vault credential. Without one, a named user is asked for the password before connecting. A quick connect that names no user, such as `ftp>host`, asks how to sign in: press Enter to sign in as `anonymous`, or choose a saved credential or type a login. To skip the question, type `ftp>anonymous@host` or save the session. If the server refuses the sign-in, Transitus asks for the user name and password again, up to three attempts. What you type is used for that connection only and is never saved; a reconnect asks again
- The first time an FTPS server presents a certificate this computer does not trust, a dialog shows its fingerprint, subject, issuer and expiry, like an RDP certificate. **Reject** (the default) does not connect, **Trust for this session** trusts it until Transitus closes, and **Trust and remember** saves it in `<data folder>/ftp/certificates`. A remembered certificate that changes opens a changed-certificate dialog with both fingerprints, even when this computer trusts the new one. **Close** (the default) does not connect and keeps the remembered one, **Update and connect** replaces it, and an administrator can remove that choice. A changed certificate is never trusted for one session only
- The session's jump host or proxy carries the connections, including the data connections. Active mode (**Passive mode** off) works only on a direct connection
- An FTP tab opens a few connections to the server as it needs them, so one dropped connection goes unnoticed: the next action signs in a new one. The tab goes down with the reason and offers **Reconnect** when such a new sign-in proves the server gone, because it cannot be reached or refuses the login. Transitus finds this at the next action or, while the tab is idle, by its keepalive check every minute. A transfer that failed part way resumes from its `.transitus-part` file with **Resume**, over a new connection

## Browse and transfer

| Task | How |
| --- | --- |
| Go up, refresh, type a path | **Up**, **Refresh** and the **Folder** box above each pane |
| Read a listing | Columns **Name**, **Size**, **Permissions** and **Modified**. `[+]` marks a folder and `[>]` a link |
| Upload | Select one file or folder in the local pane (one item per pane can be selected), then press F5 or Ctrl+Enter, or right-click it and choose **Upload**. Or drag it onto the server pane. Or drop files from your file manager onto the window: they upload into the server folder shown. While a dialog is open, dropped files are ignored and a drag in progress ends without a transfer |
| Download | Select an item in the server pane, then press F5 or Ctrl+Enter, or right-click it and choose **Download**. Or drag it onto the local pane |
| Folders | Transfer a folder to copy everything below it, up to 50,000 entries and 32 levels deep. A bigger folder is refused: transfer it in parts |
| Change server permissions | Select an item, type the mode in **Permissions (octal)** (3 or 4 digits, for example `644`) and choose **Apply** |
| Create a folder | Choose **New folder** under either list, type a name and choose **Create** (or press Enter). The listing refreshes and the new folder is selected. Escape or **Cancel** closes the name row |
| Rename an item | Select it in either list, choose **Rename**, edit the name and choose **Rename** (or press Enter) |
| Delete an item | Select a file, link or folder in either list, choose **Delete** and answer the question, for example `Delete logs and its 12 items?`. Choose **Delete** to go ahead; **Cancel** (or Escape) removes nothing |

A name is one path component: not empty, no `/`, not `.` or `..`, no control characters and at most 255 bytes. On Windows a name on this computer also cannot hold `\ < > : " | ? *`. A rename never replaces an existing item: if the name is taken, a notice says `<name> already exists` and nothing changes. Folders, renames and deletes work in both panes; deleting on this computer follows the same rules as on the server below, and your home folder is never deleted

Each pane has a **Filter by name** box under its **Folder** box, for finding a file in a long listing. It keeps the entries whose name contains the text, ignoring case (no wildcards), and **Clear** or Escape inside the box empties it; Enter moves the cursor to the list. A pane draws at most 2000 rows: when more entries match, a note under the rows says how many are hidden, and typing in the filter narrows the list. While the filter hides entries the line under the list reads `N of M shown`. Selecting, the arrow keys and transfers only reach the rows shown: a selected item the filter hides is deselected. The filter applies to the folder shown and is emptied when you open another folder

### Deleting on the server

Deleting is permanent: the server has no trash. The question names what goes and counts the items below a folder, so it first reads the folder (`Checking <name>...`). The keyboard starts on **Cancel**, so a stray Enter cannot delete. Files and links are removed first, then the folders from the inside out

- A symbolic link is removed as a link. What it points to is never followed or touched, and the question says when a folder holds links
- The server's root folder, your start (home) folder and any folder that contains it are never deleted
- A folder with more than 10,000 items, or nested more than 32 levels, is refused with a notice and nothing is removed: delete it in parts
- If something fails part-way (no permission, an item changed meanwhile) the delete stops at once. The notice says how many items were removed (`Deleted 3 of 12 items of logs, then stopped: ...`) and what is left stays on the server. A file created inside the folder after the question was asked is kept, and so is its folder
- **Cancel** while `Deleting ...` is shown stops after the item being removed

A long folder listing shows part of it and says `N more not shown; open a subfolder or narrow it down`

### Right-click menu

Right-click a row to select it and open a menu at the pointer with the actions the buttons and keys already offer. Choosing an item does exactly what the matching button or key does, with the same checks

| Item | List | Same as |
| --- | --- | --- |
| **Open** | Both. A folder opens in the pane, a file in its default application | Double-click, Enter |
| **Open with...** | Both, files only (greyed out with `Only files open`) | Choose the application, see [Open, Open with and View](#open-open-with-and-view) |
| **View** | Both, files only | F3 |
| **Upload** | This computer. Disabled until the server folder is known | F5, Ctrl+Enter, drag to the server pane |
| **Download** | Server | F5, Ctrl+Enter, drag to the local pane |
| **Rename**, **Delete**, **New folder** | Both | The buttons of the same name, F2, Delete, F7 |
| **Permissions** | Server | Moves the cursor to the **Permissions (octal)** box |

Use the arrow keys, Home and End to move through the menu, Enter or Space to choose and Escape to close it. Clicking anywhere else only closes it. A disabled item shows the reason where its key would be

### From the keyboard

Everything above works without a mouse. Press F6 to move into the panel (in a file-manager tab the controls are reached directly), then Tab and Shift+Tab to step through the controls. Each file list is one stop: a frame around the list shows it has the keyboard. The buttons are stops too (Enter or Space presses a button). With a list focused:

| Key | Effect |
| --- | --- |
| Up, Down, Home, End | Move the selection. The list scrolls to keep it in view |
| Enter | Open the selected folder, or the selected file in its default application |
| F3 | Show the selected file in the viewer |
| Backspace | Go up one folder |
| Left, Right | Move to the **This computer** or the **Server** list |
| F7 | Create a folder in the folder the list shows. The cursor moves to the name row |
| F2 | Rename the selected item. The cursor moves to the name row; Enter applies and Escape cancels, and the cursor returns to the list |
| Delete | Ask to delete the selected item. The cursor moves to **Cancel** when the question appears; Tab reaches **Delete**, Enter presses the focused button and Escape cancels |
| F5 or Ctrl+Enter | Upload the selection from the local list, or download it from the server list. It uses the same checks as the right-click menu and drag and drop, and holding the key starts only one transfer |
| Menu key or Shift+F10 | Open the right-click menu below the selected row. Escape closes it and the cursor returns to the list |

### When the name already exists

A download whose name is already taken in the local folder, or an upload whose name is already taken in the server folder, asks first in a popup over the window (`report.txt already exists in this folder` or `... on the server in this folder`). This covers every way of starting a transfer: the right-click menu, F5, a drag between the panes and files dropped from your file manager. Nothing is queued and no folder is created, on either side, until you answer. Files dropped together are one action, so the count and the second row below cover the whole drop

| Choice | Effect |
| --- | --- |
| **Replace** | Overwrites the existing item once the new one has arrived completely. For a folder it merges: files with the same name are replaced, files that only the existing folder has stay, and nothing is deleted. The files inside a folder are not asked about one by one |
| **Rename** | Saves the new item as `name (2)`, or `name (3)` and so on, the next free number, before the extension (`report.txt` becomes `report (2).txt`). The existing item, on this computer or on the server, is not touched |
| **Cancel** | Skips that item and changes nothing |

The keyboard starts on **Cancel**: Enter alone never replaces, and Escape is **Cancel** too. **Replace** is only offered when the existing item and the new one are the same kind. A file where a folder is (or the reverse) can only be renamed or cancelled. On a server without SFTP the kind of the server item is not known, so **Replace** is offered only when the existing item is a file

When one action sends several items and more than one already exists, the popup says how many (`3 of 7 items already exist`) and shows a second row:

| Choice | Effect |
| --- | --- |
| **Replace all** | Replaces this item and every other existing item of the action. An item that cannot be replaced (a file against a folder) is still asked on its own |
| **Rename all** | Gives this item and every other existing item its own next free number, so two items with the same name become `name (2)` and `name (3)` |
| **Cancel all** | Skips this item and the existing items still waiting. Items that do not exist yet are still transferred |

**Cancel** skips only the item in front of you and moves on to the next one. The second row disappears on the last existing item. A name that appears between the question and the end of the transfer is kept, and that transfer fails with `already exists`: a transfer never overwrites anything you were not asked about. The answer stays with the transfer. **Retry**, **Restart** and **Resume** replace a file only when you chose **Replace** for that transfer

When a server without SFTP cannot say whether a name exists, the popup says so and offers only **Replace** and **Cancel**

### Open, Open with and View

A file in either list offers three actions, in the right-click menu and on the keys above

| Action | Effect |
| --- | --- |
| **Open** | Opens the file in the application your system uses for that type. Double-click and Enter do the same. Programs and scripts (`.exe`, `.bat`, `.cmd`, `.ps1`, `.js`, `.desktop` and similar) are never started this way: a notice says so |
| **Open with...** | Shows the system's own application chooser (the **Open with** dialog on Windows, the desktop portal's chooser on Linux) and opens the file with the application you pick. Where the desktop has no chooser, a file dialog asks for the program to run instead |
| **View** | Shows the file in the built-in viewer below |

A file on the server is downloaded first, through the transfer queue (so its progress shows in the queue, and **Cancel** stops it), into a private cache folder in Transitus's data folder. The action runs on that copy when the download is done. The copy is read-only and edits to it are never sent back to the server. On Windows the copy carries the Mark of the Web, so the file opens as an internet download would (SmartScreen, Protected View). The copy is deleted when its tab or its SFTP panel in the Extensibility drawer closes, and a folder a crashed run left behind is cleared the next time Transitus starts. Each action starts a new download, so opening the same file twice downloads it twice

### The file viewer

A file on this computer, or a remote file you have downloaded, can be read inside Transitus in a viewer window. The window is read-only, so nothing in it changes the file, and you can open as many as you like, even several for one file. **Open with default app** in the toolbar hands the same file to its default application Escape or **Close** closes it

The viewer looks at the start of the file and chooses a view; the toolbar switches between the views the file supports

| View | Shown for | Details |
| --- | --- | --- |
| **Text** | UTF-8 text, and UTF-16 text that starts with a byte order mark, with few control characters | Monospace text you can select and copy. **Wrap lines** turns word wrap on or off; without it a long line scrolls sideways. **Line numbers** shows a numbered column beside the text (copying never includes the numbers); lines do not wrap while it is on, the numbers stay at the left edge when the text scrolls sideways, and they are offered for files of up to 500,000 lines. **Find** (or Ctrl+F) opens a search bar: type to select the first match (letter case is ignored), Enter or **Next** goes to the next match, **Previous** goes back, and both wrap around. Escape closes the bar first |
| **Image** | PNG, JPEG, GIF (the first frame), BMP and WebP, recognised by their first bytes and not by the file name | **Fit to window** scales a large image down to the window; **100%** shows one image pixel per screen pixel and scrolls |
| **Hex** | Every file, and the only view of a binary file | Three columns: the offset, the bytes in hex, and the bytes as ASCII (`.` for anything unprintable) |

To keep the window quick, the viewer reads only so much

| View | Limit |
| --- | --- |
| Text | Files up to 10 MiB. A larger text file opens as hex with a notice |
| Image | Files up to 50 MiB and no more than 16384 pixels wide or high. A larger or damaged image opens as hex with a notice that says why |
| Hex | The first 1 MiB. The status line under the dump says how much of the file is shown |

### The transfer queue

Up to five transfers run at a time, uploads and downloads together. The **Transfers at once** row in the **File transfer** section of the session dialog (SSH, SFTP, SCP and FTP) sets another limit from 1 to 64, or **Unlimited** to start every queued transfer at once; a session that sets nothing inherits the limit of its [protocol profile](profiles.md#protocol-profiles), else five. A change applies when the tab reconnects. Each row shows the direction, the name, `done of total`, and a state: `Waiting`, `Transferring`, `Cancelling`, `Done`, `Completed with warnings`, `Skipped (already there)`, `Cancelled` or `Failed: reason`. A note from the transfer, such as that the source changed and the transfer started over, shows below the state. Two transfers to the same file never run at once: the later one stays `Waiting` with the note `Waiting for another transfer to this file` and does not count towards the limit. **Cancel** stops a running transfer, **Resume** continues an SFTP or FTP transfer that failed part way from the bytes already received (in the Extensibility drawer the connection must still be open; a file-manager tab keeps its queue across a reconnect), **Retry** (**Restart** next to Resume, and on SCP rows) repeats a failed or cancelled transfer from zero without asking again (it still fails with `already exists` when a file has the name and you did not choose **Replace** for it), **Remove** drops a row and deletes the temporary file a failed or cancelled transfer left, **Clear finished** drops every finished row, and **Dismiss** closes a notice

### Resize the panes

A thin line in the gap between two areas is a handle. In the Extensibility drawer the three areas sit side by side at about 3:3:4 (**This computer**, **Server**, **Transfers**). In a file-manager tab the two file panes sit side by side over a full-width **Transfers** row that is a quarter of the height

- Drag the handle between **This computer** and **Server** to trade width between them. The handle in front of **Transfers** resizes **Transfers** only, and the file panes keep their ratio
- Press Tab to reach a handle (a focus ring shows it, between the two areas it divides), then use the keys below. The pointer is a resize cursor over a handle
- Every browser of the same kind follows a resize at once: two open file-manager tabs, or two drawers, always have the same sizes. The drawer and the file-manager tabs keep separate sizes
- Transitus saves the sizes when a resize ends and uses them again after a restart
- An area stops at its minimum: 180 pixels wide for a file pane and for the drawer's **Transfers**, 160 pixels high for the file panes of a tab and 80 pixels for its **Transfers** row. A window too small for both minimums shows the default proportions

| Key on a focused handle | Effect |
| --- | --- |
| Left, Right (Up, Down for the **Transfers** row of a tab) | Move the handle by 16 pixels |
| Shift with an arrow | Move the handle by 64 pixels |
| Home, End | Give the first area its smallest or its largest size |
| Enter, or a double click on the handle | Put the default sizes back |

## Safety

- A download is written to a temporary file and renamed when complete, so an interrupted or cancelled transfer never leaves a partial file under the real name. Every transfer has a temporary file of its own next to the destination, named after the file with eight random letters and digits, such as `report.txt.1f0c9a3e.transitus-part` (a very long name is shortened). A failed SFTP or FTP transfer keeps it so **Resume** can continue from it. Cancelling a transfer removes its temporary file, except for a transfer you resumed: that one keeps it. **Remove**, **Clear finished** and closing the tab delete the temporary file of a failed or cancelled transfer, except the one a failed **Replace** names (see the next point). A crash can leave one behind: Transitus never removes a `.transitus-part` file it did not write in this run, because another tab may still use it, so delete it yourself
- A file that grows while it is transferred, such as a log that is still being written, is copied up to the size it had at the start, and the row says so
- **Replace** puts the new file in place only when it is complete. Servers without an atomic rename (FTP, some SFTP servers) remove the old file first. If that last step fails, the new file stays whole under its temporary name and the row says `the complete upload is at ...`. **Retry** or **Resume** puts it in place first, or rename it on the server yourself
- Downloads never copy the server's permission bits, so a downloaded file is not executable unless you make it so. Uploads create new files with the server's default mode. Over SCP that is `rw-r--r--` for files and `rwxr-xr-x` for folders, less what the `umask` of your account on the server takes away. To share a new file with others there, set its permissions afterwards or change the `umask`. Changing the mode of a file is otherwise always an explicit action
- A file that replaces another one keeps the permissions of the old file, and its temporary file can be read only by you until then:
  - An SFTP or FTP upload asks the server to do this. When the server refuses and the new file would be more open than the old one, the transfer fails with `replacing this file would expose it` and the old file stays. An FTP server without `SITE CHMOD` leaves the temporary file readable by others during the upload, and the row says `The temporary file could not be made private`. A server that does not tell the permissions of the old file gives the new one its default, and the row says `The permissions of the old file are unknown`: check them on the server when the file is private
  - Over SFTP the owner and group are kept when the server allows it. When it does not, Transitus tries to keep the group alone, so the people it is shared with can still open the file. The row says so, the set-user-ID and set-group-ID bits are removed, and a group that changed gets no more access than everyone else
  - A download does this on Linux. On Windows a file takes the access list of its folder, as any new file there
  - Access lists, extended attributes and other names of the same file (hard links) are not kept over SFTP and FTP
- Names and error text from the server are shown with control characters replaced, and a downloaded name can never leave the folder you chose
- An SCP download is refused, before any byte is written, when the file does not fit in the free space of the destination drive or folder: the error names the drive, the space needed and the space free. A folder download checks every file and stops at the first one that does not fit, leaving the files it already finished
- On Windows the local pane shows only `read-only` or `read-write` and cannot change permissions

## SCP

The **File transfer** row of the SSH tab in the session dialog chooses the protocol: **SFTP** (the default), **SCP** for legacy SCP only, or **SFTP, SCP when there is no SFTP**, which uses SCP when the server refuses the `sftp` subsystem

SCP itself cannot list folders, so what the panel shows depends on the server:

- A server that offers both, with **SCP** chosen: the usual two-pane browser, with the bytes moving over SCP
- A server with no SFTP but a Unix (POSIX) shell, with **SCP** or **SFTP, SCP when there is no SFTP** chosen: the usual two-pane browser too, listed and changed over the shell ([Servers without SFTP: browsing over the shell](#servers-without-sftp-browsing-over-the-shell)), with the bytes moving over SCP
- A device with no SFTP and no such shell (network gear, embedded devices): the panel opens with typed remote paths and a notice that says why, for example `This server has no SFTP and cannot be browsed over its shell (its shell is not a POSIX shell); files are transferred over SCP with typed paths` ([Servers without SFTP: typed paths](#servers-without-sftp-typed-paths))
- With **SFTP** chosen, a server without SFTP does not open, and a notice says `SFTP is not available on this server`

SCP cannot resume: a transfer that stops (a dropped connection, **Cancel**) can only start over, so its row offers **Restart** but not **Resume**

### Servers without SFTP: browsing over the shell

When a server has no SFTP, Transitus checks over the same connection whether it can list and change files with ordinary shell commands: one harmless `printf` command that only a POSIX shell answers correctly, one command that asks which of `ls`, `mkdir`, `rmdir`, `rm`, `mv` and `chmod` exist, and a listing of the home folder. When all three work, the panes, **New folder**, **Rename**, **Delete**, **Permissions** and the right-click menu work as with SFTP

- Each action is one short command on the server: `ls` lists, `mkdir` creates, `mv` renames, `rm` and `rmdir` delete one item each, `chmod` sets permissions. An action whose command the server lacks is greyed out with the reason `The server has no command for this`
- Every name is sent quoted, so spaces, quotes, `;`, `$(...)`, `*` and a leading `-` are plain characters. A name with a line break or another control character is refused before anything is sent
- **Rename** never replaces: it fails with `already exists` when something has the new name, and never moves an item into a folder of that name
- **Delete** of a folder removes what is inside it one item at a time, files first and then the folders deepest first, and stops at the first failure. No recursive or forced delete is ever sent
- A listing leaves out entries whose names cannot be shown exactly: names with a line break or another control character, names that are not valid UTF-8, and on servers whose `ls` writes `?` for such characters (busybox and other small systems) every name with a `?`. They stay on the server; use a terminal session for them
- Symbolic links are listed as links and not followed
- A folder with more than 100,000 entries, or a listing over 16 MiB, is not shown in part: the pane says it is too large to list
- If any check fails the panel takes typed paths instead, and its notice gives the reason: the shell is not a POSIX shell, it has no `ls` command, its commands could not be run, or it did not answer the checks in time

### Servers without SFTP: typed paths

The right-hand side is a box for a remote path instead of a listing. **This computer** works as before

| Task | How |
| --- | --- |
| Download | Type the path of a file or folder, for example `/flash/config` or `flash:/startup.cfg`, then choose **Download to the local folder**. It is saved in the folder shown in **This computer** under the last part of the path. A folder is copied with everything below it |
| Upload | Type the folder to upload into, select an item in **This computer**, then choose **Upload selection**. Or drag the item onto the server side, or drop files from your file manager onto the window |

- `~`, `$VARIABLES`, `*`, `?` and `[...]` are not expanded: the path names exactly one file or folder. The server's shell receives it quoted, so spaces, quotes, `;` and `$(...)` in a name are plain characters
- Quoting is only safe with a Unix (POSIX) shell. Before the first upload or the first path that needs quoting, Transitus runs one harmless `printf` command to check the server's shell. If the shell is anything else, such as Windows `cmd` or PowerShell, or the device has no shell or runs no command but `scp`, a path that needs quoting is refused and nothing is sent: there a path may only use letters, digits and `_ - . / : + = @`, and must start with a letter, `/`, `_` or `.`. Names of files inside an uploaded folder are not affected: they travel inside SCP, not on the command line
- A path cannot be empty, contain a line break or another control character, or be longer than 4096 bytes. Spaces around it are ignored. A bad path shows its reason and nothing is sent
- A path with no usable file name to save under (the root `/`, one ending in `..` or `.`, or a drive letter such as `C:`) is refused
- A folder to upload may hold up to 10,000 files and folders and be 32 levels deep. A bigger one is refused: send it in parts. Symbolic links and special files inside it are left out, and a notice says which
- **New folder**, **Rename**, **Delete** and **Permissions** are disabled: they need SFTP or a POSIX shell. The right-click menu on this side lists them too, greyed out with the reason `Needs SFTP`, next to **Download** and **Upload**, which say `Type a valid remote path` or `Select a local item` until they can run. Right-clicking a row of **This computer** offers **Open**, **Open with...**, **View**, **Upload**, **Rename**, **Delete** and **New folder**
- A name that already exists asks first, as in the browser ([When the name already exists](#when-the-name-already-exists)). A download looks at the local folder. An upload asks the server with one short extra `scp` command per item, so with several files there are several short checks before the question. SCP cannot say what the server holds for a download, so **Replace** is offered there only when the existing local item is a file. If the server cannot answer a check (permission denied, a device that refuses the command), the question says so: **Replace** uploads the item and overwrites whatever has that name, **Cancel** leaves it out. For a folder upload the question is about the folder itself, not the files in it
- A download checks the destination for a link and then writes, with nothing locking it in between, and Windows short (8.3) names are not resolved. A local user who can write into the download folder can race a transfer with a link or a short-name alias, so download into a folder only you can write to
- The transfer queue, progress and **Cancel** work as in the browser. What an upload does to a file on the server depends on the server:
  - With a Unix (POSIX) shell that has `cat`, `mv` and `rm`, a file goes to a temporary name in the same folder first, and so does a folder that is not on the server yet. When all of it has arrived, it is moved into place. **Replace** writes the new contents into the existing file instead, which keeps its permissions, owner and links
  - That needs a folder you can write to with space for a second copy (`df` tells). Without them, and without such a shell, an upload writes under the real name from the start. An existing file keeps its permissions
  - An upload into a folder that exists adds to it and replaces files of the same name one by one, under their real names
  - An upload that writes under the real name and is cancelled or fails can leave a partial file on the server, also with **Replace**. The row then says `What is on the server may be incomplete`. Two tabs that upload to the same name at the same time can mix their contents, because only transfers of one tab wait for each other
  - A file you may not write to is refused before anything is sent. A device that runs no command but `scp` counts as a server without such a shell. When the server does not answer the check of its shell, an existing file is not replaced: choose **Restart**, or delete the file on the server first
  - When the last step of **Replace** fails, the existing file may be incomplete, and the row says where the complete upload is. **Restart** puts it in place first. If the server still cannot write the old file, for example on a full disk, the upload takes its place as a new file that only your account can read, and the row says so
  - When the connection is lost during an upload, the row names the temporary file that may be left on the server. Connect again, then choose **Remove** to delete it
- A folder download goes on when the server reports a problem with one item (for example a file it cannot read): that item is skipped, the rest is downloaded, and the row ends as `Completed with warnings` with the server's messages listed below it. A single-file download, an upload, or a serious server error still fails the transfer

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "SFTP needs a connected SSH session" | The tab you are working in is disconnected, or not SSH; the **Open SFTP** tab is disabled | Connect the session first, or switch to its tab |
| "SFTP is not available on this server" | The server does not offer the `sftp` subsystem and the session's **File transfer** is **SFTP** | Choose **SCP** or **SFTP, SCP when there is no SFTP** for that session |
| "This server has no SFTP and cannot be browsed over its shell (...)" | An SCP server without SFTP whose shell is not a POSIX shell, has no `ls`, or did not answer the checks | Use typed paths, or enable SFTP on the server |
| **New folder**, **Rename**, **Delete** or **Permissions** greyed out with "The server has no command for this" | An SCP server browsed over its shell lacks `mkdir`, `mv`, `rm` or `rmdir`, or `chmod` | Make the change in a terminal session, or install the command on the server |
| "Type the path on the server first" or "A path cannot contain control characters or line breaks" | The typed remote path (servers without SFTP) is empty or not one plain line | Type or fix the path |
| "Cannot open the folder: ..." | No permission, or the folder is gone | Pick another folder |
| "Cannot open NAME: ..." | The system has no application for the type, the file is a program or script, or the file is gone | Use **Open with...** or **View** |
| "Cannot download NAME to open it: ..." | The cache folder cannot be written | Free disk space or check the data folder's permissions |
| Transfer `Failed: ... the server's shell is not a POSIX shell ...` | An SCP path needs quoting (a space, a quote, `&`, `%`, a letter outside A-Z, a leading digit) and the server runs Windows `cmd` or PowerShell, or has no shell | Use a path made only of the plain characters listed in [SCP](#servers-without-sftp-typed-paths). To upload a file with such a name, upload it into a plain folder: then only the folder is on the command line |
| Transfer `Failed: ... already exists` | The name appeared after the question was answered, or an SCP upload stopped half way and left part of the file there. A transfer never overwrites on its own | Rename or remove the existing item, or start the transfer again and choose **Replace** |
| Transfer `Failed: ... replacing this file would expose it ...` | The server does not let Transitus set permissions, and the new file would be open to more people than the old one | Delete or rename the old file on the server, then upload again |
| Transfer `Failed: ... the complete upload is at ...` | The upload is complete but the server refused the last step, for example because its disk is full | Choose **Retry** or **Restart**, or rename that file on the server |
| Transfer `Failed: neither ... is the complete upload now ...` | A kept upload is gone from the server and the file is not complete | Check the folder on the server, choose **Remove** and upload the file again |
| Transfer `Failed: ... did not answer the check of its shell ...` | The connection was lost, or the server could not open another channel at that moment. An existing file was not touched | Choose **Restart**, or delete the file on the server first |
| "Select a file or folder first" | **Apply** with nothing selected | Select an item first |
| "Left out ...: ..." after a transfer starts | An item could not be planned, for example a special file | See the reason in the notice |
| "Cannot change the permissions: ..." | The server refused | Check ownership on the server |
| "Cannot delete: ..." | The folder is too big, or it holds your home folder | Delete it in parts, or pick a folder inside it |
| "Deleted N of M items ..., then stopped" | The server refused one item | See the reason in the notice. What was removed stays removed and the rest is still there |

## Next steps

- [Forwarding](forwarding.md) to tunnel ports through the same connection
- [Sessions](sessions.md#file-sessions) to save SFTP, SCP and FTP sessions
- [Credential vault](vault.md) to store the sign-in
