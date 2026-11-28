# Quickstart: your first connection

Audience: users

This page takes you from the first start to a connected terminal, a file transfer, a remote desktop and a saved password, in a few minutes. Each step links to the full guide for that task

## Before you start

- Transitus is installed. Packages for Windows and Linux are on the [releases page](https://gitlab.wobig.tech/applications/transitus/-/releases); the file names and install steps are in [Deploy Transitus](../admin/deployment.md#windows-msi). If your administrator installed it, skip to step 1
- For steps 3 to 6 you need a server you may sign in to: an SSH host for steps 3 to 5, an RDP or VNC host for step 6

## 1. Start Transitus and open a local shell

1. Start Transitus. The window opens with the **Sessions** panel on the left
2. When the panel holds no sessions, Transitus adds one named `localhost` as an example. Double-click it
3. A tab opens with a shell on this computer, with no network connection and no login. Type a command such as `echo hello` to see it work

Done when the tab shows your shell prompt. More: [Local shell](sessions.md#local-shell)

## 2. Find your way around

| Part of the window | What it does |
| --- | --- |
| **Sessions** panel (left) | Your saved connections in a [folder tree](folders.md). Double-click one to open it in a tab |
| Workspace (middle) | Your open sessions as tabs and [tiles](tiling.md), side by side if you split them |
| Tabs along the bottom edge | The Extensibility drawer: **Send to sessions**, **Button bars**, **Scripts**, **Open SFTP** and one tab per open SFTP panel. Click a tab to open its panel, Esc closes it; with **Send to sessions** active the bar also holds a target list, a text box and **Send**; the **Send to sessions** and **Button bars** panels have a **Close on action** switch in their header |
| Toolbar (top) | The [connect bar](sessions.md#connect-bar), the vault buttons, the **View** menu (the eye icon, Ctrl+Shift+M) and **Settings** (Ctrl+Shift+P) |
| Status bar (bottom) | The state of the active session, pills that open the session's warnings in their own window or show update notices and script failures, and the **Details** button at the far right. Right-click a pill to dismiss it. Hide it from the [View menu](window-modes.md#view-menu) |

Every keyboard shortcut is listed in **View** > **Keyboard shortcuts**

![The Transitus main window with the session tree on the left and a terminal tab in the middle](../assets/screenshots/main-dark.png)

## 3. Add and open an SSH session

1. In the Sessions panel choose the **New session** icon button (the plus) at the top
2. Enter a name and a host, and choose **SSH** as the protocol. The port starts at 22
3. Choose **Save**
4. Double-click the session. A tab opens and asks for your user name
5. If this is the first connection to that host, compare the host key it shows with the one the server's administrator gave you, then accept it. Answer the password or passphrase prompt

Done when the status bar reads **Connected**. More: [Connect over SSH](sessions.md#quickstart-connect-over-ssh), [Host keys](ssh-authentication.md#host-keys)

## 4. Connect without saving: the connect bar

1. Press Alt+R from anywhere in the window, or click the connect bar in the toolbar. You can change the shortcut in [Settings](settings.md)
2. Type part of a saved session's name and press Enter to open it, or type `user@host` or `host:port` and press Enter to connect without saving anything. Start with a protocol and `>` to pick it, for example `rdp>host` or `ssh>user@host:2222`
3. Press Escape to empty the bar and give the keyboard back to the terminal

Done when a new tab opens. More: [Connect bar](sessions.md#connect-bar)

## 5. Transfer files with SFTP

1. With an SSH session connected, choose **Open SFTP** in the **Open SFTP** tab of the Extensibility drawer. The SFTP panel floats above the terminal
2. Find the file in the **This computer** pane and open the destination folder in the **Server** pane
3. Select the file and press F5, or drag it onto the **Server** pane
4. Watch the file move from `Transferring` to `Done` under **Transfers**

Done when the file shows in the **Server** pane after you choose **Refresh**. More: [SFTP file browser](sftp.md)

## 6. Open a remote desktop

1. Choose **New session**, pick **RDP** or **VNC** as the protocol, and enter the host. The port starts at 3389 for RDP and 5900 for VNC
2. Choose **Save** and double-click the session
3. For RDP, enter the account (`user`, `DOMAIN\user` or `user@domain`) and the password. If Transitus does not trust the server's certificate, compare its fingerprint with the one the server's administrator gives you before you choose **Trust and remember**
4. Click into the desktop, or press Ctrl+Shift+K, to give it the keyboard. Press Ctrl+Shift+K again to take the keyboard back

Done when the remote desktop shows in the tab. More: [Remote desktop](remote-desktop.md)

## 7. Save a password in the vault

The vault keeps passwords and keys encrypted, so connections stop asking for them. Sessions only store the id of a vault entry

1. Choose **Create vault** (the shield with a plus at the right end of the toolbar)
2. Choose **With a master password** and type one of at least 12 characters twice, or **With the system keyring**, then choose **Create**
3. Choose **Credentials** (the key icon), then **New**. Give the entry a name, the **Username** and a **Password**, and save it
4. Open the session's properties, choose the entry in the **Credential** list and choose **Save**
5. Connect the session again. It signs in without asking

Done when the connection signs in without a password prompt. More: [Credential vault](vault.md)

## Automate with a script

1. Open the **Scripts** tab at the bottom of the window. The panel shows the scripts folder
2. Save a `hello.lua` file there with the two-line manifest and the `print` call from [Run your first script](scripting.md#quickstart-run-your-first-script)
3. Choose **Refresh**, then **Run**. The output appears in the log below the row

Done when the row reads `hello.lua - finished`. More: [Scripting](scripting.md), [Built-in scripts](builtin-scripts.md), [Command line and scheduled runs](cli-and-scheduler.md)

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| The `localhost` session is not in the Sessions panel | The panel already held sessions, or you deleted the example | Create a session with **Local shell** as the protocol, or type `localhost` in the connect bar |
| Local shell is missing from the protocol list | The administrator turned local shells off | See [Local shell policy](../admin/local-shell-policy.md) |
| A connection fails or warns | Each protocol lists its own causes and fixes | [Sessions troubleshooting](sessions.md#troubleshooting), [Remote desktop troubleshooting](remote-desktop.md#troubleshooting) |
| A setting is locked | An administrator manages it | See [Settings](settings.md#administrator-policy) |

## Next steps

- Organise sessions in [folders](folders.md) and set defaults once in [protocol profiles](profiles.md#protocol-profiles)
- Work with several sessions at once: [tabs and tiles](tiling.md), [send to several sessions](broadcast.md), [button bars](button-bars.md)
- Colour terminal output with [highlighting](highlighting.md)
- Bring your existing connections with [Import and export](import-export.md)
- Keep Transitus current: [Updates](updates.md)
