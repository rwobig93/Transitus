<#
.SYNOPSIS
Installs the Transitus MSI silently, checks the installed CLI reports the expected version and
uninstalls it again.

.DESCRIPTION
Runs `msiexec /i <msi> /qn /l*v <log>` (a per-user install by default), reads the install folder
the MSI records under Software\Transitus in HKCU or HKLM, runs transitus-cli.exe --version and
requires the line `transitus <version>`, then runs `msiexec /x <msi> /qn` and requires the
install folder to be gone. A failure names the msiexec log. The installer is always removed
again, also after a failed check, so a runner is not left with a half-installed product.

.PARAMETER MsiPath
Path of the MSI to test. Defaults to the only target\package\dist\transitus-*.msi (SHA256SUMS.msi sits beside it).

.PARAMETER ExpectedVersion
The version the build stamped: the tag without its v, or 0.0.0-dev without a tag. Defaults to
CI_COMMIT_TAG without its v, else 0.0.0-dev.

.PARAMETER LogDirectory
Where the msiexec logs go. Defaults to target\package\smoke.

.EXAMPLE
.\scripts\ci\smoke-msi.ps1 -MsiPath .\target\package\dist\transitus-1.0.0-windows-x86_64.msi -ExpectedVersion 1.0.0

.NOTES
Author: Transitus
Source: ci/package.yml (smoke:msi)
#>
[CmdletBinding()]
param(
	[Parameter(Mandatory = $false)]
	[string]$MsiPath,

	[Parameter(Mandatory = $false)]
	[string]$ExpectedVersion,

	[Parameter(Mandatory = $false)]
	[string]$LogDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

#region Script Execution
try {
	$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
	if ([string]::IsNullOrWhiteSpace($MsiPath)) {
		$MsiPath = [MsiSmoke]::FindMsi($repoRoot)
	}
	if ([string]::IsNullOrWhiteSpace($ExpectedVersion)) {
		$ExpectedVersion = [MsiSmoke]::DefaultVersion($env:CI_COMMIT_TAG)
	}
	if ([string]::IsNullOrWhiteSpace($LogDirectory)) {
		$LogDirectory = Join-Path $repoRoot "target\package\smoke"
	}
	$smoke = [MsiSmoke]::new((Resolve-Path $MsiPath).Path, $ExpectedVersion, $LogDirectory)
	$smoke.Run()
	[Logger]::Logger.LogDisplay("MSI smoke test passed for $ExpectedVersion", "Green")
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

class MsiSmoke {
	[string]$MsiPath
	[string]$ExpectedVersion
	[string]$LogDirectory

	MsiSmoke([string]$MsiPath, [string]$ExpectedVersion, [string]$LogDirectory) {
		$this.MsiPath = $MsiPath
		$this.ExpectedVersion = $ExpectedVersion
		$this.LogDirectory = $LogDirectory
	}

	static [string] FindMsi([string]$RepoRoot) {
		$found = @(Get-ChildItem -Path (Join-Path $RepoRoot "target\package\dist") -Filter "transitus-*.msi")
		if ($found.Count -ne 1) {
			throw "Expected exactly one MSI in target\package\dist, found $($found.Count)"
		}
		return $found[0].FullName
	}

	static [string] DefaultVersion([string]$Tag) {
		$version = $Tag -replace "^v", ""
		if ([string]::IsNullOrWhiteSpace($version)) {
			return "0.0.0-dev"
		}
		return $version
	}

	[string] ReadInstallFolder() {
		foreach ($hive in @("HKCU:", "HKLM:")) {
			$key = Join-Path $hive "Software\Transitus"
			if (Test-Path $key) {
				$value = (Get-ItemProperty -Path $key).InstallFolder
				if (-not [string]::IsNullOrWhiteSpace($value)) {
					return $value
				}
			}
		}
		return ""
	}

	[void] Msiexec([string]$Verb, [string]$Log) {
		$process = Start-Process -FilePath "msiexec.exe" -Wait -PassThru -NoNewWindow `
			-ArgumentList @($Verb, "`"$($this.MsiPath)`"", "/qn", "/l*v", "`"$Log`"")
		# 3010 is success with a reboot pending.
		if (@(0, 3010) -notcontains $process.ExitCode) {
			throw "msiexec $Verb exited with $($process.ExitCode); see the log $Log"
		}
	}

	[void] Run() {
		New-Item -ItemType Directory -Force -Path $this.LogDirectory | Out-Null
		$installLog = Join-Path $this.LogDirectory "msi-install.log"
		$uninstallLog = Join-Path $this.LogDirectory "msi-uninstall.log"
		$installed = $false
		try {
			$this.Msiexec("/i", $installLog)
			$installed = $true
			$folder = $this.ReadInstallFolder()
			if ([string]::IsNullOrWhiteSpace($folder)) {
				throw "The MSI recorded no install folder; see the log $installLog"
			}
			$cli = Join-Path $folder "transitus-cli.exe"
			if (-not (Test-Path -Path $cli -PathType Leaf)) {
				throw "$cli was not installed; see the log $installLog"
			}
			$line = (& $cli --version | Out-String).Trim()
			if ($LASTEXITCODE -ne 0) {
				throw "$cli --version exited with $LASTEXITCODE"
			}
			$expected = "transitus $($this.ExpectedVersion)"
			if ($line -ne $expected) {
				throw "$cli reported '$line', expected '$expected'; see the log $installLog"
			}
			[Logger]::Logger.LogDisplay("Installed $line in $folder", "Cyan")
			$this.Msiexec("/x", $uninstallLog)
			$installed = $false
			if (Test-Path -Path $folder) {
				throw "$folder still exists after the uninstall; see the log $uninstallLog"
			}
		}
		finally {
			if ($installed) {
				try {
					$this.Msiexec("/x", $uninstallLog)
				}
				catch {
					[Logger]::Logger.LogDisplay("Cleanup uninstall failed: $($PSItem.ToString())", "Red")
				}
			}
		}
	}
}
#endregion
