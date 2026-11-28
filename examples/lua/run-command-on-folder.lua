-- transitus:capabilities
-- api = ["sessions:read", "tabs:read", "tabs:write", "tabs:exec", "tabs:any"]
-- filesystem = ["output"]
-- transitus:parameters
-- description = "Run one command on every session of a folder and save what each printed"
-- [[parameter]]
-- name = "folder"
-- type = "string"
-- label = "Folder"
-- description = "Name of the folder whose sessions to use"
-- required = true
-- [[parameter]]
-- name = "command"
-- type = "string"
-- label = "Command"
-- description = "Command to run on every session of the folder"
-- default = "uname -a"
-- [[parameter]]
-- name = "prompt"
-- type = "string"
-- label = "Shell prompt"
-- description = "Regular expression for the shell prompt at the line end"
-- default = "[$#>] $"
-- [[parameter]]
-- name = "timeout"
-- type = "integer"
-- label = "Timeout in seconds"
-- description = "Seconds to wait for the command to finish on each session, 1 to 3600"
-- default = 30
-- min = 1
-- max = 3600

-- Runs one command on every session of a folder and saves what each printed to a file. It
-- needs live SSH targets and the GUI, so it is run by hand and is not part of the CI smoke tests.
--
-- The script opens a tab for every session that has none, so it acts on tabs other than the one
-- it was started from and its manifest lists `tabs:any`. It runs the command in exec mode, on the
-- tab's own SSH connection: nothing is typed into the tab, and the output, the error output and
-- the exit status come back separately. The shell prompt is only waited for, so a tab that has
-- just been opened is connected and logged in before the command runs.
--
-- Arguments (transitus.args):
--   folder   name of the folder whose sessions to use                 (required)
--   command  the command to run                                      (default uname -a)
--   prompt   regular expression for the shell prompt at the line end (default [$#>] $)
--   timeout  seconds to wait for the prompt and for the command       (default 30)
--
-- Failures are recorded per session, so one unreachable host does not stop the others.

local folder_name = transitus.args.folder or error("pass folder=<name of a folder>")
local command = transitus.args.command or "uname -a"
local prompt = transitus.args.prompt or "[$#>] $"
local timeout_ms = (tonumber(transitus.args.timeout) or 30) * 1000

local function find_by_name(items, name)
	for _, item in ipairs(items) do
		if item.name == name then
			return item
		end
	end
	return nil
end

local function open_tab(session)
	for _, tab in ipairs(transitus.tabs.list()) do
		if tab.session == session.id and tab.state.state == "connected" then
			return tab
		end
	end
	return transitus.sessions.connect{ id = session.id }
end

local function run_on(session)
	local tab = open_tab(session)
	-- Every wait-for needs an explicit timeout; it fails the call instead of waiting forever.
	transitus.tabs.wait_for{ tab = tab.id, pattern = prompt, regex = true, timeout_ms = timeout_ms }
	return transitus.tabs.run_command{ tab = tab.id, command = command, mode = "exec", timeout_ms = timeout_ms }
end

local function describe(out)
	local lines = { "exit status: " .. tostring(out.exit_status or out.signal or "unknown"), out.stdout }
	if out.stderr ~= "" then
		table.insert(lines, "stderr: " .. out.stderr)
	end
	return table.concat(lines, "\n")
end

local folder = find_by_name(transitus.folders.list(), folder_name) or error("no folder named " .. folder_name)

local report = {}
local failures = {}
local succeeded = 0
local sessions = transitus.sessions.list{ folder = folder.id }
local last_progress = -1 -- progress is sent when it moved by 1% or more, so a large folder does not flood the host
for index, session in ipairs(sessions) do
	if (index - 1) / #sessions - last_progress >= 0.01 then
		last_progress = (index - 1) / #sessions
		transitus.run.set_progress{ fraction = last_progress, message = session.name }
	end
	table.insert(report, "== " .. session.name)
	local ok, result = pcall(run_on, session)
	if ok then
		succeeded += 1
		table.insert(report, describe(result))
		print("ok " .. session.name)
	else
		table.insert(failures, session.name .. ": " .. tostring(result))
		table.insert(report, "failed: " .. tostring(result))
		print("failed " .. session.name .. ": " .. tostring(result))
	end
end

local summary = {
	status = #failures == 0 and "success" or "warning",
	summary = string.format("%d of %d sessions in %s ran the command", succeeded, #sessions, folder.name),
	rows = {
		{ label = "Sessions", value = tostring(#sessions) },
		{ label = "Succeeded", value = tostring(succeeded) },
		{ label = "Failed", value = tostring(#failures) },
	},
}
if #failures > 0 then
	summary.sections = { { title = "Failures", text = table.concat(failures, "\n"), monospace = true } }
end
transitus.run.set_result(summary)

local file_name = string.gsub(folder.name, "[^%w_-]", "_")
transitus.fs.write{ path = "output/" .. file_name .. ".txt", text = table.concat(report, "\n") .. "\n" }
print("wrote output/" .. file_name .. ".txt")
