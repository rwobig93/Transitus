<#
.SYNOPSIS
Fails unless the Windows runner's rustc and cargo-about match the repository pins.

.DESCRIPTION
Reads the expected rustc version from the channel in rust-toolchain.toml and the expected
cargo-about version from the CargoAboutVersion default in scripts/setup-windows-runner.ps1, runs
`rustc --version` and `cargo about --version` as the account running the script (the runner
service account in CI) and exits 1 when either does not report its pinned version. Exits 0 when
both match.

.PARAMETER RepoRoot
Repository checkout holding rust-toolchain.toml and scripts/setup-windows-runner.ps1. Defaults to
the parent of the scripts directory.

.EXAMPLE
.\scripts\ci\check-windows-toolchain.ps1

.NOTES
Author: Transitus
Source: ci/quality.yml (lint:windows)
#>
[CmdletBinding()]
param(
	[Parameter(Mandatory = $false)]
	[string]$RepoRoot
)

#region Script Execution
try {
	if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
		$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
	}
	$checker = [ToolchainCheck]::new($RepoRoot)
	$ok = $checker.Run()
	if (-not $ok) {
		[ScriptControl]::StopOnFailure("The runner toolchain does not match the repository pins")
	}
	[Logger]::Logger.LogDisplay("Runner toolchain matches the repository pins", "Green")
	Exit 0
}
catch {
	[ScriptControl]::StopOnFailure($PSItem.ToString())
}
#endregion

#region Classes
class Logger {
	static [Logger]$Logger = [Logger]::new()

	[void] LogDisplay([string]$Message, [string]$Color) {
		Write-Host $Message -ForegroundColor $Color
	}
}

class ScriptControl {
	static [void] StopOnFailure([string]$Message) {
		[Logger]::Logger.LogDisplay("FAILURE: $Message", "Red")
		Exit 1
	}
}

class ToolchainCheck {
	[string]$RepoRoot

	ToolchainCheck([string]$RepoRoot) {
		$this.RepoRoot = $RepoRoot
	}

	[string] ReadPin([string]$RelativePath, [string]$Pattern) {
		$path = Join-Path $this.RepoRoot $RelativePath
		if (-not (Test-Path -Path $path -PathType Leaf)) {
			throw "$RelativePath not found at $path"
		}
		$content = Get-Content -Path $path -Raw
		if ($content -match $Pattern) {
			return $Matches[1]
		}
		throw "Could not read the pin from $RelativePath"
	}

	[bool] Verify([string]$Name, [string]$Expected, [string]$Output) {
		$pattern = "(^|\s)" + [regex]::Escape($Expected) + "(\s|$)"
		if ($Output -match $pattern) {
			[Logger]::Logger.LogDisplay("$Name OK: $Output", "Green")
			return $true
		}
		[Logger]::Logger.LogDisplay("FAILURE: $Name expected $Expected, got: $Output", "Red")
		return $false
	}

	[string] Capture([string[]]$Command) {
		$output = & $Command[0] $Command[1..($Command.Length - 1)] 2>&1 | Out-String
		if ($LASTEXITCODE -ne 0) {
			throw "$($Command -join ' ') exited with $LASTEXITCODE`: $output"
		}
		return $output.Trim()
	}

	[bool] Run() {
		$rustPin = $this.ReadPin("rust-toolchain.toml", 'channel\s*=\s*"([^"]+)"')
		$aboutPin = $this.ReadPin("scripts\setup-windows-runner.ps1", '\$CargoAboutVersion\s*=\s*"([^"]+)"')
		$rustOk = $this.Verify("rustc", $rustPin, $this.Capture(@("rustc", "--version")))
		$aboutOk = $this.Verify("cargo-about", $aboutPin, $this.Capture(@("cargo", "about", "--version")))
		return ($rustOk -and $aboutOk)
	}
}
#endregion
