#!/usr/bin/env bash
# Checks scripts/flatpak/add-release.sh against the committed metainfo (no flatpak-builder needed).
#
# Usage: scripts/flatpak/add-release-tests.sh
# Exit: 0 when every check passes, 1 on the first failure.
set +x
set -euo pipefail
cd "$(dirname "$0")/../.."

script="scripts/flatpak/add-release.sh"
metainfo="packaging/flatpak/tech.wobig.Transitus.metainfo.xml"

fail() { printf 'add-release-tests: FAIL: %s\n' "$*" >&2; exit 1; }

! grep -q "<releases" "$metainfo" || fail "the committed metainfo must not carry a per-release entry"

stable="$(bash "$script" "$metainfo" 1.2.3 2026-11-27)"
grep -q '^    <release version="1.2.3" date="2026-11-27"/>$' <<<"$stable" || fail "stable release entry missing"
grep -q 'type="development"' <<<"$stable" && fail "a tagged version must not be a development release"

for version in 0.0.0-dev 1.2.3-rc.1 1.2.3-rc1; do
    dev="$(bash "$script" "$metainfo" "$version" 2026-11-27)"
    grep -qxF "    <release version=\"$version\" date=\"2026-11-27\" type=\"development\"/>" <<<"$dev" ||
        fail "development release entry missing for $version"
done

[ "$(tail -n 1 <<<"$stable")" = "</component>" ] || fail "the component must stay closed"
[ "$(grep -c '<releases>' <<<"$stable")" -eq 1 ] || fail "exactly one <releases> element expected"
# The original content survives unchanged around the inserted lines.
diff <(grep -v -e '<releases>' -e '</releases>' -e '<release ' <<<"$stable") "$metainfo" >/dev/null ||
    fail "the rest of the metainfo changed"

for bad in "1.2" "v1.2.3" "1.2.3-" "1.2.3-rc..1" '1.2.3-rc"1'; do
    bash "$script" "$metainfo" "$bad" 2026-11-27 >/dev/null 2>&1 && fail "version '$bad' must be rejected"
done
bash "$script" "$metainfo" 1.2.3 27-11-2026 >/dev/null 2>&1 && fail "a malformed date must be rejected"

twice="$(mktemp)"
trap 'rm -f "$twice"' EXIT
printf '%s\n' "$stable" >"$twice"
bash "$script" "$twice" 1.2.4 2026-11-28 >/dev/null 2>&1 && fail "a metainfo that has releases must be rejected"

echo "add-release-tests: ok"
