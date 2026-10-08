-- transitus:capabilities
-- api = ["sessions:read", "profiles:write"]

-- Creates a keepalive profile that probes the SSH connection every few seconds, unless a
-- keepalive profile with that name exists, so running it twice changes nothing. It is granted
-- no files, programs, endpoints or tabs.
--
-- Arguments (transitus.args, all optional):
--   name     name of the profile                                  (default Keepalive)
--   seconds  seconds between probes, 1 to 86400                   (default 30)
--   default  "true" to make it the default keepalive profile

local name = transitus.args.name or "Keepalive"
local seconds = tonumber(transitus.args.seconds or "30")

local profile
for _, existing in ipairs(transitus.profiles.list{ kind = "keepalive" }) do
	if existing.name == name then
		profile = existing
	end
end

if profile then
	print("unchanged " .. name)
else
	-- The API assigns the id and schema version, so any values do for them.
	profile = transitus.profiles.create{
		kind = "keepalive",
		profile = {
			kind = "keepalive",
			id = "00000000-0000-0000-0000-000000000000",
			name = name,
			schema_version = 1,
			protocol_keepalive = { secs = seconds, nanos = 0 },
		},
	}
	print("created " .. name)
end

if transitus.args.default == "true" then
	transitus.profiles.set_default{ kind = "keepalive", id = profile.id }
	print("default: " .. name)
end
