-- transitus:capabilities
-- api = ["tabs:exec"]
-- transitus:parameters
-- [[parameter]]
-- name = "tab"
-- type = "integer"
-- label = "Tab id"
-- description = "The id of the terminal tab, as tabs.list reports it; the tab this run is bound to"
-- required = true
-- min = 1
-- [[parameter]]
-- name = "command"
-- type = "string"
-- label = "Command"
-- default = "uname -a"
-- [[parameter]]
-- name = "timeout"
-- type = "integer"
-- label = "Timeout in seconds"
-- default = 30
-- min = 1
-- max = 600

-- Runs one command on a terminal tab and prints what it printed and how it ended. It shows the
-- tab model of a script run: the run acts only on the tab it was started from (the active tab
-- when started from the Scripts panel, or the tab `transitus-cli run-script --tab` names), so the
-- manifest does not list `tabs:any`, and naming any other tab fails with `tab_out_of_scope`. It
-- needs a live terminal tab and the GUI, so it is run by hand and is not part of the CI smoke tests.
--
-- Mode `auto` runs the command on the tab's own SSH connection when it has one (nothing shows in
-- the tab, and the exit status is reported) and types it into the tab otherwise (Telnet, serial).
--
-- Arguments (transitus.args):
--   tab      id of the tab to run on                       (required)
--   command  the command to run                            (default uname -a)
--   timeout  seconds to wait for the command to finish     (default 30)

local tab = tonumber(transitus.args.tab) or error("pass tab=<id of the tab, as tabs.list reports it>")
local command = transitus.args.command or "uname -a"
local timeout_ms = (tonumber(transitus.args.timeout) or 30) * 1000

-- Every run_command needs an explicit timeout; it fails the call instead of waiting forever.
local out = transitus.tabs.run_command{ tab = tab, command = command, mode = "auto", timeout_ms = timeout_ms }

local status = "unknown"
if out.exit_status ~= nil then
	status = tostring(out.exit_status)
end
print("ran in " .. out.mode .. " mode, exit status " .. status)
if out.truncated then
	print("output was cut at the size limit")
end
if out.stderr ~= "" then
	print("stderr: " .. out.stderr)
end
print(out.stdout)
