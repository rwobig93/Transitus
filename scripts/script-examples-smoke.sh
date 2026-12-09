#!/usr/bin/env bash
# Runs the Lua and JavaScript example scripts through transitus-cli, headless against a
# throwaway data directory, and checks what they left in the store: the folder `Imported`
# holds core-sw1, core-sw2 and edge-rtr1 (examples/lua/data/hosts.csv), and edge-rtr1 uses the
# session core-sw1 as its jump host. The keepalive examples leave exactly the profiles Keepalive
# (Lua) and Other (JavaScript), beside the built-in Network Gear. It also checks that a missing
# or misfitting parameter ends a run with a usage error naming it, and that a script with
# questions takes its defaults when nobody can answer (pick-and-confirm.js). CI runs it in
# ci/script-examples.yml.
#
# Usage: scripts/script-examples-smoke.sh
#   TRANSITUS_CLI   a prebuilt transitus-cli binary; without it the script builds one with cargo
set -euo pipefail
cd "$(dirname "$0")/.."

cli="${TRANSITUS_CLI:-}"
if [ -z "$cli" ]; then
    cargo build --locked -p transitus-cli
    cli="${CARGO_TARGET_DIR:-target}/debug/transitus-cli"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
data="$work/data"

# Runs a script headless on the throwaway store; prints its output.
run() {
    "$cli" run-script "$@" --data-dir "$data" --timeout 120
}

# Fails unless the last line of $1 is $2.
expect_last() {
    local last
    last="$(printf '%s\n' "$1" | tail -n 1)"
    if [ "$last" != "$2" ]; then
        echo "expected the last line to be \"$2\", got:" >&2
        printf '%s\n' "$1" >&2
        exit 1
    fi
    echo "ok: $2"
}

# Fails unless running script $1 with the remaining arguments ends with a usage error (exit
# code 2) whose message contains $2.
expect_usage_error() {
    local script="$1" fragment="$2" output status=0
    shift 2
    output="$(run "$script" "$@" 2>&1)" || status=$?
    if [ "$status" != 2 ] || [[ "$output" != *"$fragment"* ]]; then
        echo "expected exit code 2 and a message with \"$fragment\", got $status:" >&2
        printf '%s\n' "$output" >&2
        exit 1
    fi
    echo "ok: usage error naming $fragment"
}

output="$(run examples/lua/bulk-create-from-csv.lua)"
expect_last "$output" "done: 3 created in folder Imported"
output="$(run examples/lua/bulk-create-from-csv.lua)"
expect_last "$output" "done: 0 created in folder Imported"

jump=(--arg jump=core-sw1 --arg match=edge)
output="$(run examples/js/update-jump-host.js "${jump[@]}")"
expect_last "$output" "done: 1 to update (pass apply=true to save)"
output="$(run examples/js/update-jump-host.js "${jump[@]}" --arg apply=true)"
expect_last "$output" "done: 1 updated"

# A required parameter that is missing, or a value that does not fit, ends the run before the
# script starts and names the parameter.
expect_usage_error examples/js/update-jump-host.js '`jump`' --arg match=edge
expect_usage_error examples/js/update-jump-host.js '`apply`' "${jump[@]}" --arg apply=maybe

# Nobody can answer headless, so every question takes its default and the script goes on.
output="$(run examples/js/pick-and-confirm.js --non-interactive)"
expect_last "$output" "confirmed lab"

output="$(run examples/lua/ensure-keepalive-profile.lua)"
expect_last "$output" "created Keepalive"
output="$(run examples/lua/ensure-keepalive-profile.lua)"
expect_last "$output" "unchanged Keepalive"
output="$(run examples/js/ensure-keepalive-profile.js --arg name=Other)"
expect_last "$output" "created Other"

cat >"$work/check-store.lua" <<'LUA'
-- transitus:capabilities
-- api = ["sessions:read"]

local function find(items, name)
	for _, item in ipairs(items) do
		if item.name == name then
			return item
		end
	end
	return nil
end

local folder = find(transitus.folders.list(), "Imported") or error("no folder Imported")
local sessions = transitus.sessions.list{ folder = folder.id }
local names = {}
for _, session in ipairs(sessions) do
	table.insert(names, session.name)
end
table.sort(names)
local listed = table.concat(names, ",")
assert(listed == "core-sw1,core-sw2,edge-rtr1", "sessions in Imported: " .. listed)
local proxy = find(sessions, "edge-rtr1").protocol.proxy
local jump = find(sessions, "core-sw1")
assert(type(proxy) == "table" and proxy.kind == "Session" and proxy.value == jump.id,
	"edge-rtr1 does not use core-sw1 as its jump host")
print("store ok")
LUA
output="$(run "$work/check-store.lua")"
expect_last "$output" "store ok"

cat >"$work/check-profiles.lua" <<'LUA'
-- transitus:capabilities
-- api = ["sessions:read"]

local profiles = transitus.profiles.list{ kind = "keepalive" }
local counts = {}
for _, profile in ipairs(profiles) do
	counts[profile.name] = (counts[profile.name] or 0) + 1
end
assert(#profiles == 3 and counts.Keepalive == 1 and counts.Other == 1
	and counts["Network Gear"] == 1, "keepalive profiles: " .. #profiles)
print("profiles ok")
LUA
output="$(run "$work/check-profiles.lua")"
expect_last "$output" "profiles ok"
