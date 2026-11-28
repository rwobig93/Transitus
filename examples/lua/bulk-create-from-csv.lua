-- transitus:capabilities
-- api = ["sessions:read", "sessions:write"]
-- filesystem = ["data"]
-- transitus:parameters
-- description = "Create one session per host of a CSV file"
-- [[parameter]]
-- name = "csv"
-- type = "string"
-- label = "CSV file"
-- description = "Path of the CSV file, relative to this script"
-- default = "data/hosts.csv"
-- [[parameter]]
-- name = "folder"
-- type = "string"
-- label = "Folder"
-- description = "Name of the target folder, created when absent"
-- default = "Imported"

-- Creates one SSH session per row of a CSV file (name,host,port,profile) in a folder, and
-- skips rows whose session already exists, so running it twice changes nothing.
--
-- Arguments (transitus.args, all optional):
--   csv     path of the CSV file, relative to this script   (default data/hosts.csv)
--   folder  name of the target folder, created when absent   (default Imported)
--
-- The `profile` column names an SSH algorithm profile; leave it empty for the default.

local csv_path = transitus.args.csv or "data/hosts.csv"
local folder_name = transitus.args.folder or "Imported"

local function split(line)
	local fields = {}
	for field in string.gmatch(line .. ",", "([^,]*),") do
		table.insert(fields, (string.gsub(field, "^%s*(.-)%s*$", "%1")))
	end
	return fields
end

local function find_by_name(items, name)
	for _, item in ipairs(items) do
		if item.name == name then
			return item
		end
	end
	return nil
end

local folder = find_by_name(transitus.folders.list(), folder_name) or transitus.folders.create{ name = folder_name }

local profile_ids = {}
for _, profile in ipairs(transitus.profiles.list{ kind = "ssh_config" }) do
	profile_ids[profile.name] = profile.id
end

local existing = transitus.sessions.list{ folder = folder.id }
local created = 0
local skipped = {}
local lines = {}
for line in string.gmatch(transitus.fs.read{ path = csv_path }, "[^\r\n]+") do
	table.insert(lines, line)
end
local total = #lines - 1 -- the first line is the header row
local last_progress = -1 -- progress is sent when it moved by 1% or more, so a long file does not flood the host
for index, line in ipairs(lines) do
	if index > 1 then
		local row = split(line)
		local name, host, port, profile = row[1], row[2], tonumber(row[3]), row[4]
		if name == "" or host == "" or port == nil then
			error("bad CSV row: " .. line)
		end
		local profile_id = nil
		if profile ~= "" then
			profile_id = profile_ids[profile]
			if profile_id == nil then
				error("unknown SSH profile `" .. profile .. "` in row: " .. line)
			end
		end
		if find_by_name(existing, name) then
			table.insert(skipped, name .. ": already exists")
			print("skipped " .. name .. " (exists)")
		else
			local session = transitus.sessions.create{
				folder = folder.id,
				name = name,
				protocol = {
					protocol = "Ssh",
					host = host,
					port = port,
					auth_method = "Password",
					algorithm_profile = profile_id,
				},
			}
			created += 1
			print("created " .. session.name)
		end
		-- Shown on the tab's card and in the run history; a run without a window accepts the call and shows nothing.
		if (index - 1) / total - last_progress >= 0.01 then
			last_progress = (index - 1) / total
			transitus.run.set_progress{ fraction = last_progress, message = name }
		end
	end
end

local result = {
	status = "success",
	summary = string.format("%d created, %d skipped in folder %s", created, #skipped, folder.name),
	rows = {
		{ label = "Created", value = tostring(created) },
		{ label = "Skipped", value = tostring(#skipped) },
	},
}
if #skipped > 0 then
	result.sections = { { title = "Skipped", text = table.concat(skipped, "\n") } }
end
transitus.run.set_result(result)
print(string.format("done: %d created in folder %s", created, folder.name))
