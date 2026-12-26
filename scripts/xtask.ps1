<#
.SYNOPSIS
Thin wrapper that forwards arguments to `cargo run -p xtask`.

.DESCRIPTION
Passes all arguments through to the xtask crate unchanged, so CI and
developers on Windows invoke the exact same Rust code path as
`cargo run -p xtask -- <args>`. No build/test/lint logic is duplicated
here; xtask owns it.

Builds into target/xtask (via --target-dir) instead of the workspace's
default target dir: xtask's `test` command shells out to
`cargo nextest run --workspace`, which rebuilds the xtask crate (it has
integration tests) and would otherwise try to overwrite the exe that is
currently executing it ("Access is denied" on Windows).

--locked: without it this first cargo call would rewrite a stale
Cargo.lock, and the --locked builds xtask starts would then pass with
versions nobody committed.

.PARAMETER Arguments
Arguments forwarded verbatim to `cargo run -p xtask --`.

.EXAMPLE
scripts/xtask.ps1 lint

.NOTES
Author: Rick Wobig
Source: scripts/xtask.ps1
#>
[CmdletBinding()]
param(
	[Parameter(Mandatory = $false, ValueFromRemainingArguments = $true)]
	[string[]]$Arguments
)

try {
	& cargo run --locked -p xtask --target-dir target/xtask -- @Arguments
	exit $LASTEXITCODE
} catch {
	Write-Error $PSItem
	exit 1
}
