#!/usr/bin/env bash
# Prints an AppStream metainfo file with a <releases> element for one build.
#
# Usage: scripts/flatpak/add-release.sh METAINFO VERSION DATE > out.metainfo.xml
#   METAINFO   the committed metainfo file (it carries no per-release entry and is not changed)
#   VERSION    MAJOR.MINOR.PATCH, or 0.0.0-dev for an untagged build
#   DATE       YYYY-MM-DD, the commit date of the build
#
# A tagged version gets a stable release; 0.0.0-dev gets type="development", which software
# listing releases hides while the installed build is stable. scripts/flatpak/build.sh stamps
# the version and date into the Flatpak manifest, whose transitus module runs this script on
# the metainfo it installs.
# Exit: 0 on success, 1 on a bad argument or a metainfo that cannot take the element.
set +x
set -euo pipefail

fail() { printf 'add-release: %s\n' "$*" >&2; exit 1; }

[ $# -eq 3 ] || fail "usage: add-release.sh METAINFO VERSION DATE"
metainfo="$1"
version="$2"
date="$3"

[ -f "$metainfo" ] || fail "no such file: $metainfo"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || "$version" == "0.0.0-dev" ]] ||
    fail "'$version' is not MAJOR.MINOR.PATCH or 0.0.0-dev"
[[ "$date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || fail "'$date' is not a YYYY-MM-DD date"
grep -q '<releases' "$metainfo" && fail "$metainfo already has a <releases> element"
grep -q '^</component>' "$metainfo" || fail "$metainfo has no closing </component> line"

type_attribute=""
[ "$version" != "0.0.0-dev" ] || type_attribute=' type="development"'

awk -v version="$version" -v date="$date" -v type_attribute="$type_attribute" '
    /^<\/component>/ {
        print "  <releases>"
        printf "    <release version=\"%s\" date=\"%s\"%s/>\n", version, date, type_attribute
        print "  </releases>"
    }
    { print }
' "$metainfo"
