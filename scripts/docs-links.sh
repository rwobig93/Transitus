#!/usr/bin/env bash
# Checks the Markdown documentation for broken links.
#
# Usage: scripts/docs-links.sh
#
# Checks, over README.md, CONTRIBUTING.md and every docs/**/*.md page:
#   1. every relative link resolves to an existing file or directory
#   2. every #anchor (same page or another page) matches a heading slug of the target page
#      (slug: lowercase, backticks and punctuation dropped, spaces to '-', repeated headings get -1, -2)
#   3. every docs/**/*.md page is linked from docs/README.md
# Links inside fenced code blocks and inline code spans are ignored, as are http(s) and mailto links.
# Prints one line per finding and exits 1 when there is any, otherwise exits 0.
# Needs only bash, grep, sed and awk.
set -euo pipefail
cd "$(dirname "$0")/.."

findings=0
report() {
    echo "docs-links: $*" >&2
    findings=$((findings + 1))
}

# Prints "line<TAB>target" for every inline link outside code.
extract_links() {
    awk '
        /^[ \t]*(```|~~~)/ { fence = !fence; next }
        fence { next }
        {
            line = $0
            gsub(/`[^`]*`/, "", line)
            while (match(line, /\]\([^)]+\)/)) {
                target = substr(line, RSTART + 2, RLENGTH - 3)
                sub(/[ \t]+".*$/, "", target)
                print NR "\t" target
                line = substr(line, RSTART + RLENGTH)
            }
        }
    ' "$1"
}

# Prints the heading slugs of a page, one per line.
heading_slugs() {
    awk '
        /^[ \t]*(```|~~~)/ { fence = !fence; next }
        fence { next }
        /^#+[ \t]/ {
            text = $0
            sub(/^#+[ \t]+/, "", text)
            sub(/[ \t]+#+[ \t]*$/, "", text)
            while (match(text, /\[[^]]*\]\([^)]*\)/)) {
                label = substr(text, RSTART + 1, index(substr(text, RSTART), "](") - 2)
                text = substr(text, 1, RSTART - 1) label substr(text, RSTART + RLENGTH)
            }
            slug = tolower(text)
            gsub(/[^a-z0-9 _-]/, "", slug)
            gsub(/ /, "-", slug)
            count = seen[slug]++
            print count ? slug "-" count : slug
        }
    ' "$1"
}

# Prints the normalised path of $1 relative to the repository root, or nothing if it leaves it.
normalise() {
    local path="$1" part
    local -a stack=()
    local IFS=/
    for part in $path; do
        case "$part" in
            '' | .) ;;
            ..)
                [ "${#stack[@]}" -eq 0 ] && return 0
                unset 'stack[${#stack[@]}-1]'
                ;;
            *) stack+=("$part") ;;
        esac
    done
    echo "${stack[*]}"
}

mapfile -t pages < <({ echo README.md; echo CONTRIBUTING.md; find docs -name '*.md' | sort; })

for page in "${pages[@]}"; do
    dir=$(dirname "$page")
    while IFS=$'\t' read -r line target; do
        case "$target" in
            http://* | https://* | mailto:* | '') continue ;;
        esac
        file_part="${target%%#*}"
        anchor=""
        case "$target" in *'#'*) anchor="${target#*#}" ;; esac
        if [ -z "$file_part" ]; then
            resolved="$page"
        else
            resolved=$(normalise "$dir/$file_part")
            if [ -z "$resolved" ] || [ ! -e "$resolved" ]; then
                report "$page:$line: missing target $target"
                continue
            fi
        fi
        if [ -n "$anchor" ]; then
            case "$resolved" in
                *.md)
                    if ! heading_slugs "$resolved" | grep -qxF -- "$anchor"; then
                        report "$page:$line: no heading #$anchor in $resolved"
                    fi
                    ;;
            esac
        fi
    done < <(extract_links "$page")
done

index_links=$(extract_links docs/README.md | cut -f2 | sed 's/#.*//' | while read -r link; do
    [ -n "$link" ] && normalise "docs/$link"
done)
while IFS= read -r page; do
    [ "$page" = docs/README.md ] && continue
    grep -qxF -- "$page" <<<"$index_links" || report "$page: not linked from docs/README.md"
done < <(printf '%s\n' "${pages[@]}" | grep '^docs/')

if [ "$findings" -gt 0 ]; then
    echo "docs-links: $findings finding(s)" >&2
    exit 1
fi
echo "docs-links: ${#pages[@]} pages checked, no findings"
