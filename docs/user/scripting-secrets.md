# Secrets in scripts

Audience: users

Scripts can use a password you type for one run and named values kept in the vault, without the secret appearing in the script, its output or its log. This page covers secret handles and script secrets

## Scrollback and secrets

A script can ask you for a password and use it in a command on a tab without ever seeing it. `ui.secret` (or a `secret` field of `ui.form`) shows a masked field; what you type stays in Transitus, in memory, and the script gets a secret handle that stands for it. The only things a script can do with a handle are pass it as the `secret_input` of `tabs.run_command`, which types the secret into the command when the command asks for it, and pass it as the `passphrase` of [`export.write`](scripting-api.md#write-an-export) or [`import.apply`](scripting-api.md#import-an-export-file)

- The secret lives for the run only. When the run ends, fails, is cancelled or runs out of time it is wiped, and its handle stops working. It is never written to disk, a log, the run's output or an error message. Asking again in another run is a new question
- A handle is opaque in every language: it prints as `<secret>` in Lua (`tostring`), JavaScript (`String`, `JSON.stringify`, `console.log`) and Python (`str`, `repr`, f-strings), has no field that shows it, and cannot be joined to text or used as a number. Python gets it as a `transitus.SecretHandle`, which cannot be pickled
- A handle works only in the run that created it, and only as `secret_input` or the `passphrase` of `export.write` and `import.apply`: `tabs.send_text`, `broadcast.send` and every other call refuse it. A handle of another run, one that has ended or a malformed one all fail with the same `invalid_request` ("unknown secret handle")
- A run holds at most 16 secrets of at most 1024 bytes each
- Nobody can type a secret into an unattended run (a scheduled run, `--non-interactive`, `--detach` or headless), so `ui.secret` fails there with `unavailable`
- A script can also declare a parameter with `type = "secret"` (see [Script parameters](scripting.md#script-parameters)): it is asked in the parameter form of `transitus-cli run-script --ask` and reaches the script in `transitus.args` as a handle, never as the text. In `transitus.args` the handle is a plain `sec_` text that is valid only in this run, so printing `args` shows the id (not the secret). It is never given with `--arg`
- Scrollback holds whatever the remote printed: a password typed where echo is on, the output of `cat` on a secrets file, a token an earlier command showed. `tabs.read_screen`, `read_scrollback`, `read_text`, `wait_for` and the output of `run_command` all return it, so the `tabs:read` scope means "can read everything the terminal printed". Grant it like `tabs:write`, and do not log or print what a script reads from a tab you do not trust the destination of. There is no per-session switch that hides a tab from scripts
- The secret is typed into the tab like keyboard input. Programs that ask for a password, such as `sudo`, switch echo off, so it appears neither on screen nor in the scrollback. A program that asks again (a wrong `sudo` password) fails the call at once and gets Ctrl-C instead of waiting for the timeout. Use `secret_input` only to answer a password question: a program that echoes its input would show the secret. If the remote prints the secret back, `stdout` and `stderr` show `<secret>` in its place. The remote's own echo of a secret is also kept in the tab's scrollback and session log: only the returned output is scrubbed
- A run that `transitus-cli` forwards to a running Transitus keeps its secrets in that Transitus for as long as the CLI stays connected to it. If a connection drops and the CLI reconnects during the run, the secrets are forgotten and their handles fail with `invalid_request` ("unknown secret handle"): run the script again

To run one command as root, ask once, let `sudo` read the password with a prompt you choose, and drop `sudo`'s cached credentials at the end:

```lua
-- transitus:capabilities
-- api = ["ui:prompt", "tabs:exec"]

-- Restarts nginx as root on the tab the run is bound to.
local function restart_nginx()
  local tab = transitus.run.info().tab
  local answer = transitus.ui.secret{ title = "Restart nginx", label = "sudo password" }
  if not answer.submitted then return end
  local out = transitus.tabs.run_command{
    tab = tab, mode = "shell", timeout_ms = 60000,
    command = "sudo -S -p 'sudo password: ' systemctl restart nginx",
    secret_input = { handle = answer.handle, prompt = "^sudo password: $" },
  }
  print(out.stdout)
  transitus.tabs.run_command{ tab = tab, mode = "shell", timeout_ms = 10000, command = "sudo -k" }
end
```

When `sudo` still has cached credentials it does not ask, the prompt never appears and nothing is typed. With `-S` on a terminal tab `sudo` still switches echo off, so the password does not show. The command line holds the question's text too: anchor `prompt` with `^` so only the line `sudo` prints matches

## Script secrets

A script secret is a named value kept in the [vault](vault.md) for scripts to read, such as the API token of an inventory system. It is a separate kind of vault item: credential lists and pickers, `vault.list` and `vault.find` never show one, and no session can sign in with one. Each script secret has a name (lowercase letters, digits, `.`, `_` and `-`, starting with a letter or digit, at most 64 characters), a value (1 to 4096 bytes) and a list of the scripts allowed to use it. Name, value and list are all encrypted in the vault

Credentials still never reach a script as text. A script secret does: `secrets.get` returns its value to the script, so give a script secret only to scripts you trust with it

| Call | Scope | Takes | Returns |
| --- | --- | --- | --- |
| `secrets.get` | `secrets:read` | `name` | `{ value }` |
| `secrets.set` | `secrets:write` | `name`, `value` | `{ created }`: `true` when the call created the secret, `false` when it replaced the value |

Scripts cannot list, rename or delete script secrets or change which scripts a secret allows; that stays with you in the vault. A script cannot ask which script secrets exist

### Which script may use a secret

A call succeeds only when all of these agree, checked in this order. The first one that fails ends the call with its error:

| Step | Condition | Error |
| --- | --- | --- |
| 1 | The manifest's `api` key has `secrets:read` (`secrets:write` for `secrets.set`) | `permission_denied` naming the scope only, so a script without it learns nothing about which secrets exist |
| 2 | The administrator does not forbid script secrets (`ForbidScriptSecrets`, see the [policy reference](../admin/policy-reference.md)) | `permission_denied`: `your administrator does not allow scripts to use script secrets` |
| 3 | The call comes from a script run | `permission_denied`: `only a script run can read script secrets`, for example `transitus-cli` calling the API itself |
| 4 | The manifest's `secrets` key lists the name, exactly (no wildcards) | `permission_denied`: ``script secret `NAME` is not listed in this script's manifest (`secrets` key)`` |
| 5 | The vault exists and is unlocked | `unavailable`, see below |
| 6 | A script secret has the name | `not_found`: ``no script secret `NAME` `` |
| 7 | The secret's allowed scripts name this script | `permission_denied`: ``script `SCRIPT` is not allowed to use script secret `NAME`; allow it in Credentials > Script secrets`` |

Steps 1 to 4 never look at the vault. A script that passes them can tell a missing secret (step 6) from one that does not allow it (step 7), so you know which of the two to fix

`secrets.set` with a name that does not exist yet creates the secret and allows only the script that wrote it, so it can read back what it stored. Replacing the value of an existing secret needs step 7: a script the secret does not allow cannot overwrite it. A write never changes the allowed scripts

### The script's identity

The allowed scripts of a secret name scripts by where the script file is, worked out by Transitus from the file it runs, never from anything the script says. Lua, JavaScript and Python get the same identity for the same file, and so do the window, a headless `transitus-cli run-script` and a run `transitus-cli` forwards to the window:

| Where the file is | Identity | Example |
| --- | --- | --- |
| In your [script folder](settings.md) | Its path below the folder, with `/` between folders | `network/netbox_sync.py` |
| In the [built-in scripts](scripting.md#built-in-scripts) | `builtin:` and its path inside that folder | `builtin:linux/inventory.py` |
| Anywhere else | `file:` and its full path, as the file system spells it | `file:C:\jobs\sync.lua` |

- Symbolic links are followed first: a link in the script folder that points outside it has the `file:` identity of its target, and a script in the folder given by its full path keeps its folder identity
- Renaming or moving a script changes its identity, so the secret refuses it until you allow the new name. A copy of a built-in script in your folder is a new script too. Moving the whole script folder together with the **Script folder** setting keeps every identity
- Editing a script keeps its identity. Unlike the [grants file](scripting-capabilities.md#grant-capabilities-to-a-script-without-a-manifest), no hash of the file is pinned: the manifest listing and the allowed scripts are both your explicit choice, and a hash would revoke access on every edit
- A run that `transitus-cli` forwards to the window has to send its identity on a connection any program you run can open by running `transitus-cli`, so the window refuses it unless **Settings - Automation - [Script secrets for forwarded runs](settings.md)** is on (off by default). Turning it on lets any program you run read every script secret a script lists; instead, run such a script with `--headless` or from the Scripts panel

### Locked vault

- A run you can answer (from the Scripts panel or a button, or with **Script secrets for forwarded runs** on a `transitus-cli run-script` from a terminal against the running window) opens the unlock dialog and waits for it. **Skip** ends the call with `unavailable` ("the vault is locked"), and for a minute after a Skip nothing asks again
- A run nobody can answer (a trigger or another unattended run in the window, or `--non-interactive`, `--detach` or a run without a terminal such as a scheduled one, forwarded to the window) gets `unavailable` at once, without a dialog
- Without a vault the call fails with `unavailable`
- A headless `transitus-cli run-script` opens the vault only with [unattended unlock](vault.md#unattended-unlock) turned on for the account it runs as, and not when the administrator forbids that. Otherwise the call fails with `unavailable`, naming `transitus-cli vault unattended enable`. A headless run writes every script secret it reads or writes, and every refusal at step 4 or 7, to `vault-audit.log` (see [Audit log](vault.md#audit-log)); the window writes the same to its log. Neither ever records the value

### Values in output

A value a run reads or writes is replaced by `<secret>` in what the run reports with `run.set_progress` and `run.set_result`, in the run's output lines from `print`, `console.log` or a Python script's output in the window and in a headless run, and in its errors. Only the whole value is matched: do not print part of it. A Python script that `transitus-cli` forwards to a running Transitus writes its output to the terminal or `--log` without passing it through Transitus, so nothing can hide a value it prints there. Never print a script secret

```lua
-- transitus:capabilities
-- api = ["secrets:read"]
-- secrets = ["netbox"]

local token = transitus.secrets.get{ name = "netbox" }.value
```

```python
# transitus:capabilities
# api = ["secrets:read"]
# secrets = ["netbox"]
from transitus import TransitusClient

with TransitusClient.connect() as transitus:
    token = transitus.secrets.get(name="netbox")["value"]
```

Take the secret's name from a parameter whose name does not look like a credential, such as `auth_name`: parameters named `token` or `secret` are refused by `--arg` and buttons

## Next steps

- [Vault](vault.md): where script secrets are kept and who may use them
- [Script parameters](scripting.md#script-parameters): bind a secret parameter to a script secret
- [Capabilities](scripting-capabilities.md): the manifest keys that gate secrets
