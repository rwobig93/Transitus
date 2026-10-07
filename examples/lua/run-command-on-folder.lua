-- transitus:capabilities
-- api = ["sessions:read", "tabs:read", "tabs:write"]
-- filesystem = ["output"]

-- Runs one command on every session of a folder and saves what each printed to a file. It
-- needs live SSH targets and the GUI, so it is run by hand and is not part of the CI smoke tests.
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
local scrollback_lines = 200

-- The echoed command line contains `$((1+1))` literally while the output has `2`, so this
-- marker appears only once the command has finished.
local done_marker = "__transitus_done_2__"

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
	transitus.tabs.send_text{ tab = tab.id, text = command .. "; echo __transitus_done_$((1+1))__\r" }
	transitus.tabs.wait_for{ tab = tab.id, pattern = done_marker, timeout_ms = timeout_ms }
	return transitus.tabs.read_scrollback{ tab = tab.id, lines = scrollback_lines }
end

local folder = find_by_name(transitus.folders.list(), folder_name) or error("no folder named " .. folder_name)

local report = {}
for _, session in ipairs(transitus.sessions.list{ folder = folder.id }) do
	table.insert(report, "== " .. session.name)
	local ok, result = pcall(run_on, session)
	if ok then
		table.insert(report, table.concat(result, "\n"))
		print("ok " .. session.name)
	else
		table.insert(report, "failed: " .. tostring(result))
		print("failed " .. session.name .. ": " .. tostring(result))
	end
end

local file_name = string.gsub(folder.name, "[^%w_-]", "_")
transitus.fs.write{ path = "output/" .. file_name .. ".txt", text = table.concat(report, "\n") .. "\n" }
print("wrote output/" .. file_name .. ".txt")
