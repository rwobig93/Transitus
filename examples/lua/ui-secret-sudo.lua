-- transitus:capabilities
-- api = ["ui:prompt", "tabs:exec"]
-- transitus:parameters
-- description = "Run a command as root on an SSH tab, asking for the sudo password in a masked dialog"
-- [[parameter]]
-- name = "tab"
-- type = "integer"
-- label = "Tab id"
-- description = "The id of the SSH terminal tab, as tabs.list reports it; defaults to the tab this run is bound to"
-- min = 1
-- [[parameter]]
-- name = "command"
-- type = "string"
-- label = "Command to run as root"
-- description = "Command to run as root with sudo"
-- default = "id -un"
-- [[parameter]]
-- name = "timeout"
-- type = "integer"
-- label = "Timeout in seconds"
-- description = "Seconds to wait for the command to finish, 1 to 600"
-- default = 60
-- min = 1
-- max = 600

-- Runs one command as root on a terminal tab with sudo, without the script ever seeing the
-- password. `ui.secret` asks for the password in a masked dialog and returns a handle; the handle
-- can only be passed to `tabs.run_command` as `secret_input`, which types the secret when sudo
-- asks for it. `sudo -k` then drops the cached credentials of sudo, so nothing else on the tab
-- can reuse them. It needs somebody to answer the dialog, a live tab and the GUI, so it is run by
-- hand and is not part of the CI smoke tests; an unattended run fails with `unavailable`.
--
-- The command line holds the prompt text `sudo password: ` too, so `prompt` is anchored with `^`
-- and only the line sudo prints matches. When sudo still has cached credentials it never asks and
-- nothing is typed.
--
-- Arguments (transitus.args):
--   tab      id of the tab to run on                        (default: the tab the run is bound to)
--   command  the command to run as root                     (default id -un)
--   timeout  seconds to wait for the command to finish      (default 60)

local tab = tonumber(transitus.args.tab) or transitus.run.info().tab
	or error("this run is not bound to a tab; start it from a tab, or pass tab=<id of the tab, as tabs.list reports it>")
local command = transitus.args.command or "id -un"
local timeout_ms = (tonumber(transitus.args.timeout) or 60) * 1000

local answer = transitus.ui.secret{ title = "Run as root on tab " .. tab, label = "sudo password" }
if not answer.submitted then
	print("cancelled")
	return
end

local ran, out = pcall(transitus.tabs.run_command, {
	tab = tab,
	mode = "shell",
	timeout_ms = timeout_ms,
	command = "sudo -S -p 'sudo password: ' " .. command,
	secret_input = { handle = answer.handle, prompt = "^sudo password: $" },
})

-- Drop the credentials whether or not the command worked; a failure here must not hide the result.
pcall(transitus.tabs.run_command, { tab = tab, mode = "shell", timeout_ms = 10000, command = "sudo -k" })

if not ran then
	error(out, 0)
end
print(out.stdout)
