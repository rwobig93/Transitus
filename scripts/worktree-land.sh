#!/usr/bin/env bash
# Lands commits made in an agent worktree onto the current branch and cleans the worktree up
# only when told to. Without --yes it is a dry run: it prints what it would cherry-pick and
# remove and changes nothing.
#
# The commits are picked in the given order as one cherry-pick sequence with --ff (a pick whose
# parent is the current HEAD fast-forwards, so a branch that carried them counts as merged). A
# conflict aborts the whole sequence and leaves the checkout and the worktree as they were.
# After every pick succeeded, --yes removes <worktree>/target, runs `git worktree remove` (no
# --force: a worktree with uncommitted changes is kept) and `git branch -d` (never -D: a branch
# that is not merged into HEAD, for example after a non-fast-forward pick, is kept and reported).
#
# Usage: scripts/worktree-land.sh <commit>... [--worktree <path>] [--branch <name>] [--yes]
#        scripts/worktree-land.sh --self-test    (runs against a throwaway repository)
#   <commit>      commits to pick, oldest first
#   --worktree    linked worktree to remove after landing (its target/ goes first)
#   --branch      branch to delete after landing, when it is merged into HEAD
#   --yes         apply: pick the commits and clean up (default: dry run)
# Exit status: 0 landed or dry run, 1 refused or failed, 2 usage error.
set -euo pipefail

usage() {
    sed -n '/^# Usage:/,/^# Exit status/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

# Prints the message on stderr and exits with the given status.
fail() {
    local code="$1"
    shift
    echo "worktree-land: $*" >&2
    exit "$code"
}

land() {
    local commits=() worktree="" branch="" yes=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --worktree)
                [ "$#" -ge 2 ] || fail 2 "--worktree needs a path"
                worktree="$2"
                shift 2
                ;;
            --branch)
                [ "$#" -ge 2 ] || fail 2 "--branch needs a name"
                branch="$2"
                shift 2
                ;;
            --yes)
                yes=1
                shift
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            -*)
                fail 2 "unknown option $1"
                ;;
            *)
                commits+=("$1")
                shift
                ;;
        esac
    done
    if [ "${#commits[@]}" -eq 0 ]; then
        usage >&2
        exit 2
    fi

    git rev-parse --is-inside-work-tree > /dev/null 2>&1 || fail 2 "not inside a git work tree"
    if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
        fail 1 "the current tree has uncommitted changes; commit or stash them first"
    fi

    local shas=() sha c
    for c in "${commits[@]}"; do
        sha="$(git rev-parse --verify --quiet "$c^{commit}")" || fail 1 "not a commit: $c"
        shas+=("$sha")
    done

    local current
    current="$(git symbolic-ref --short -q HEAD || true)"
    if [ -n "$branch" ]; then
        git show-ref --verify --quiet "refs/heads/$branch" || fail 1 "no such branch: $branch"
        [ "$branch" != "$current" ] || fail 1 "refusing to delete the current branch: $branch"
    fi

    local wt_top=""
    if [ -n "$worktree" ]; then
        [ -d "$worktree" ] || fail 1 "no such worktree directory: $worktree"
        wt_top="$(git -C "$worktree" rev-parse --show-toplevel 2> /dev/null)" || fail 1 "not a git worktree: $worktree"
        [ "$wt_top" != "$(git rev-parse --show-toplevel)" ] || fail 1 "refusing to remove the current worktree: $worktree"
        local common_here common_wt git_dir_wt
        common_here="$(git rev-parse --path-format=absolute --git-common-dir)"
        common_wt="$(git -C "$wt_top" rev-parse --path-format=absolute --git-common-dir)"
        git_dir_wt="$(git -C "$wt_top" rev-parse --path-format=absolute --git-dir)"
        [ "$common_wt" = "$common_here" ] || fail 1 "$worktree belongs to another repository"
        [ "$git_dir_wt" != "$common_wt" ] || fail 1 "$worktree is the main worktree, not a linked one"
        if [ -n "$(git -C "$wt_top" status --porcelain)" ]; then
            fail 1 "the worktree $worktree has uncommitted changes; commit or discard them first"
        fi
    fi

    echo "cherry-pick onto ${current:-detached HEAD}:"
    for sha in "${shas[@]}"; do
        git log -1 --format='  %h %s' "$sha"
    done
    if [ -n "$wt_top" ]; then
        if [ -d "$wt_top/target" ]; then
            echo "remove $wt_top/target"
        else
            echo "remove $wt_top/target (absent)"
        fi
        echo "git worktree remove $wt_top"
    fi
    if [ -n "$branch" ]; then
        echo "git branch -d $branch (kept when not merged into HEAD)"
    fi

    if [ "$yes" -eq 0 ]; then
        echo "dry run: nothing changed (pass --yes to apply)"
        exit 0
    fi

    if ! git cherry-pick --ff "${shas[@]}"; then
        git cherry-pick --abort || true
        fail 1 "cherry-pick failed and was aborted; nothing was changed"
    fi
    echo "landed ${#shas[@]} commit(s)"

    local status=0
    if [ -n "$wt_top" ]; then
        rm -rf -- "$wt_top/target"
        if git worktree remove "$wt_top"; then
            echo "removed worktree $wt_top"
        else
            echo "worktree-land: could not remove worktree $wt_top" >&2
            status=1
        fi
    fi
    if [ -n "$branch" ]; then
        if git branch -d "$branch"; then
            echo "deleted branch $branch"
        else
            echo "kept branch $branch (not merged into HEAD)"
        fi
    fi
    exit "$status"
}

# Builds a throwaway repository and checks every guard against it; never touches this checkout.
self_test() {
    local self repo
    self="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
    # not local: the EXIT trap expands it after this function has returned
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    : > "$work/gitconfig"
    export GIT_CONFIG_GLOBAL="$work/gitconfig" GIT_CONFIG_NOSYSTEM=1
    repo="$work/repo"

    local failures=0 out="" rc=0
    check() {
        local desc="$1"
        shift
        if "$@"; then
            echo "  ok   $desc"
        else
            echo "  FAIL $desc"
            failures=$((failures + 1))
        fi
    }
    g() { git -C "$repo" "$@"; }
    exists() { [ -e "$1" ]; }
    absent() { [ ! -e "$1" ]; }
    equal() { [ "$1" = "$2" ]; }
    differ() { [ "$1" != "$2" ]; }
    nonzero() { [ "$1" -ne 0 ]; }
    has_branch() { g show-ref --verify --quiet "refs/heads/$1"; }
    no_branch() { ! has_branch "$1"; }
    tree_clean() { [ -z "$(g status --porcelain)" ]; }
    no_pick_state() { ! g rev-parse -q --verify CHERRY_PICK_HEAD > /dev/null; }
    said() { printf '%s' "$out" | grep -q -- "$1"; }
    commit_in() {
        local dir="$1" file="$2" content="$3"
        printf '%s\n' "$content" > "$dir/$file"
        git -C "$dir" add "$file"
        git -C "$dir" commit -q -m "edit $file"
    }
    land_in_repo() {
        out="$( (cd "$repo" && "$self" "$@") 2>&1)" && rc=0 || rc=$?
    }

    git init -q -b main "$repo"
    g config user.name "Land Test"
    g config user.email "land-test@example.invalid"
    g config commit.gpgsign false
    printf 'target/\n' > "$repo/.gitignore"
    commit_in "$repo" a.txt base
    g add .gitignore
    g commit -q -m "ignore target"
    local base
    base="$(g rev-parse HEAD)"
    local wt1="$work/wt1" wt2="$work/wt2" wt3="$work/wt3" wt4="$work/wt4"
    g worktree add -q -b agent-one "$wt1" "$base"
    g worktree add -q -b agent-two "$wt2" "$base"
    g worktree add -q -b agent-three "$wt3" "$base"
    g worktree add -q -b agent-four "$wt4" "$base"
    commit_in "$wt1" b.txt one
    commit_in "$wt2" c.txt two
    commit_in "$wt3" d.txt three-a
    commit_in "$wt3" a.txt three-b
    commit_in "$wt4" e.txt four
    local sha1 sha2 sha3a sha3b sha4 head0
    sha1="$(git -C "$wt1" rev-parse HEAD)"
    sha2="$(git -C "$wt2" rev-parse HEAD)"
    sha3a="$(git -C "$wt3" rev-parse HEAD~1)"
    sha3b="$(git -C "$wt3" rev-parse HEAD)"
    sha4="$(git -C "$wt4" rev-parse HEAD)"

    echo "dry run changes nothing"
    mkdir "$wt1/target"
    : > "$wt1/target/obj"
    head0="$(g rev-parse HEAD)"
    land_in_repo "$sha1" --worktree "$wt1" --branch agent-one
    check "exit 0" equal "$rc" 0
    check "says dry run" said "dry run"
    check "head unchanged" equal "$(g rev-parse HEAD)" "$head0"
    check "commit not landed" absent "$repo/b.txt"
    check "worktree kept" exists "$wt1"
    check "target kept" exists "$wt1/target/obj"
    check "branch kept" has_branch agent-one

    echo "a dirty current tree is refused"
    printf 'dirty\n' >> "$repo/a.txt"
    land_in_repo "$sha2" --worktree "$wt2" --branch agent-two --yes
    check "non-zero exit" nonzero "$rc"
    check "commit not landed" absent "$repo/c.txt"
    check "worktree kept" exists "$wt2"
    check "branch kept" has_branch agent-two
    g checkout -q -- a.txt

    echo "a dirty worktree is refused"
    : > "$wt2/stray"
    land_in_repo "$sha2" --worktree "$wt2" --branch agent-two --yes
    check "non-zero exit" nonzero "$rc"
    check "commit not landed" absent "$repo/c.txt"
    check "worktree kept" exists "$wt2"
    rm "$wt2/stray"

    echo "--yes lands the commit and removes the worktree and branch"
    land_in_repo "$sha1" --worktree "$wt1" --branch agent-one --yes
    check "exit 0" equal "$rc" 0
    check "commit landed" exists "$repo/b.txt"
    check "fast-forwarded to the commit" equal "$(g rev-parse HEAD)" "$sha1"
    check "worktree removed" absent "$wt1"
    check "branch deleted" no_branch agent-one

    echo "a branch not merged into HEAD is kept"
    land_in_repo "$sha2" --worktree "$wt2" --branch agent-two --yes
    check "exit 0" equal "$rc" 0
    check "commit landed" exists "$repo/c.txt"
    check "picked as a new commit" differ "$(g rev-parse HEAD)" "$sha2"
    check "worktree removed" absent "$wt2"
    check "branch kept" has_branch agent-two
    check "reports the kept branch" said "kept branch agent-two"

    echo "a conflicting pick leaves everything in place"
    commit_in "$repo" a.txt main-change
    head0="$(g rev-parse HEAD)"
    land_in_repo "$sha3a" "$sha3b" --worktree "$wt3" --branch agent-three --yes
    check "non-zero exit" nonzero "$rc"
    check "head unchanged" equal "$(g rev-parse HEAD)" "$head0"
    check "earlier pick rolled back" absent "$repo/d.txt"
    check "tree clean" tree_clean
    check "no pick in progress" no_pick_state
    check "worktree kept" exists "$wt3"
    check "branch kept" has_branch agent-three

    echo "a worktree that cannot be removed is reported"
    g worktree lock "$wt4"
    land_in_repo "$sha4" --worktree "$wt4" --branch agent-four --yes
    check "non-zero exit" nonzero "$rc"
    check "commit landed" exists "$repo/e.txt"
    check "worktree kept" exists "$wt4"
    check "branch kept" has_branch agent-four
    check "reports the worktree" said "could not remove worktree"

    if [ "$failures" -ne 0 ]; then
        echo "self-test: $failures check(s) failed" >&2
        exit 1
    fi
    echo "self-test: all checks passed"
}

if [ "${1:-}" = "--self-test" ]; then
    self_test
else
    land "$@"
fi
