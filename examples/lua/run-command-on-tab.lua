-- transitus:capabilities
-- api = ["tabs:exec"]
-- transitus:parameters
-- description = "Run one command on a terminal tab and print the result"
-- [[parameter]]
-- name = "tab"
-- type = "integer"
-- label = "Tab id"
-- description = "The id of the terminal tab, as tabs.list reports it; defaults to the tab this run is bound to"
-- min = 1
-- [[parameter]]
-- name = "command"
-- type = "string"
-- label = "Command"
-- description = "Command to run on the tab"
-- default = "uname -a"
-- [[parameter]]
-- name = "timeout"
-- type = "integer"
-- label = "Timeout in seconds"
-- description = "Seconds to wait for the command to finish, 1 to 600"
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
--   tab      id of the tab to run on                       (default: the tab the run is bound to)
--   command  the command to run                            (default uname -a)
--   timeout  seconds to wait for the command to finish     (default 30)

-- run.info reports the tab this run was started from, so the tab argument is only needed on the
-- command line without --tab.
local tab = tonumber(transitus.args.tab) or transitus.run.info().tab
	or error("this run is not bound to a tab; start it from a tab, or pass tab=<id of the tab, as tabs.list reports it>")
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
