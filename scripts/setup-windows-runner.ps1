<#
.SYNOPSIS
Idempotently provisions a Windows shell-executor GitLab Runner host for Transitus CI.

.DESCRIPTION
Installs (or repairs) the Rust toolchain pinned by rust-toolchain.toml, the Visual Studio
Build Tools C++ workload, the .NET SDK, WiX v5 with its UI extension and cargo-about, then reports what the gitlab-runner service sees on
PATH. When that service runs as another account than the current user (SYSTEM by default), the
per-user rustup install is exposed to it through machine-level RUSTUP_HOME, CARGO_HOME and PATH.
Before any tool is installed, the tools folder (and the transitus-ci folder above it) is made
writable by SYSTEM and Administrators only, and tool folders holding files of another account
are removed so that they are installed again.
Every step checks current state before acting, so re-running this script on an
already provisioned host is a no-op except for version drift (in which case the drifted
tool is brought back to the pinned version).

.PARAMETER RepoRoot
Path to the transitus repository checkout used to read rust-toolchain.toml. Defaults to
the parent of this script's own directory.

.PARAMETER CargoAboutVersion
cargo-about version to install; `cargo xtask package` runs `cargo about generate` for the
third-party notices. Kept in sync by hand with CARGO_ABOUT_VERSION in ci/linux/Dockerfile.

.PARAMETER CargoAboutSha256
sha256 of the pinned cargo-about x86_64-pc-windows-msvc.tar.gz release asset, taken from the
release's published .sha256 file on 2026-11-07 (it matches the digest GitHub lists for the
asset); re-verify against the release page if you bump CargoAboutVersion.

.PARAMETER WixVersion
WiX .NET tool version to install into <ToolsRoot>\wix (a dotnet tool path on the machine PATH, so the
runner service running as SYSTEM can resolve `wix`). Pinned to the v5 branch (not v6+, which carries an Open
Source Maintenance Fee above US$10k revenue - see docs/dev/design-notes.md). The same version of
WixToolset.UI.wixext (the installer wizard) and WixToolset.Util.wixext (its console-free registry write) go to the machine-wide WiX extension cache under
%CommonProgramFiles%\WixToolset\extensions; xtask's msi.rs pins the same version.

.PARAMETER ToolsRoot
Directory this script installs its own downloaded tools (cargo-about, the WiX dotnet tool
and the stale target cleanup script) into.

.PARAMETER BuildsRoot
GitLab Runner builds directory the scheduled "Transitus CI target cleanup" task sweeps. Only
<BuildsRoot>\*\*\applications\transitus\target directories not written to for 2 days are removed.

.EXAMPLE
scripts/setup-windows-runner.ps1

.EXAMPLE
scripts/setup-windows-runner.ps1 -WhatIf

.EXAMPLE
scripts/setup-windows-runner.ps1 -BuildsRoot "D:\GitLab-Runner\builds"

.NOTES
Author: Rick Wobig
Source: scripts/setup-windows-runner.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
	# No ValidateNotNullOrEmpty/default here: PowerShell does not reliably populate
	# $PSScriptRoot while evaluating advanced-function parameter defaults, so the actual
	# default (this script's own parent directory) is resolved in the script body instead.
	[Parameter(Mandatory = $false)]
	[string]$RepoRoot,

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$CargoAboutVersion = "0.9.3",

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$CargoAboutSha256 = "9e2942533ef1c592c4a70bdb384cae1550a3f5fc9ae40379b6662e3d2f16fe02",

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$WixVersion = "5.0.2",

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$ToolsRoot = "C:\ProgramData\transitus-ci\tools",

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$BuildsRoot = "C:\GitLab-Runner\builds"
)

try {
	$startTime = Get-Date
	# $WhatIfPreference is a SwitchParameter when -WhatIf is passed and a plain bool otherwise; [bool] covers both.
	$dryRun = [bool]$WhatIfPreference

	if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
		$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
	}

	[Logger]::Logger.LogDisplay("Setting up Windows shell runner host (WhatIf: $dryRun)", "Cyan")

	$toolchainPath = Join-Path $RepoRoot "rust-toolchain.toml"
	$rustChannel = [RustToolchain]::ReadChannel($toolchainPath)
	[Logger]::Logger.LogDisplay("Pinned Rust channel (from $toolchainPath): $rustChannel", "Cyan")

	$setup = [WindowsRunnerSetup]::new($RepoRoot, $rustChannel, $CargoAboutVersion, $CargoAboutSha256, $WixVersion, $ToolsRoot, $BuildsRoot, $dryRun)

	$results = [ordered]@{
		Rustup          = $setup.EnsureRustup()
		ToolsProtection = $setup.EnsureToolsProtection()
	}
	# Nothing is installed into a folder that other accounts may still write to.
	if (-not $results["ToolsProtection"]) {
		[ScriptControl]::StopOnFailure("Protecting the tools folder failed; no tool was installed")
	}
	$results["RunnerRust"] = $setup.EnsureRunnerRustAccess()
	$results["VsBuildTools"] = $setup.EnsureVsBuildTools()
	$results["DotNetSdk"] = $setup.EnsureDotNetSdk()
	$results["Wix"] = $setup.EnsureWix()
	$results["WixExtension"] = $setup.EnsureWixExtension()
	$results["CargoAbout"] = $setup.EnsureCargoAbout()
	$results["CleanupTask"] = $setup.EnsureCleanupTask()
	# Again, so that what the steps above just wrote is owned by Administrators too.
	if (-not $setup.DryRun) {
		$results["ToolsOwnership"] = $setup.EnsureToolsProtection()
	}

	$setup.ReportPath()
	$setup.ReportServiceRestart()

	$failed = $results.GetEnumerator() | Where-Object { -not $_.Value }
	if ($failed) {
		$names = ($failed | ForEach-Object { $_.Key }) -join ", "
		[ScriptControl]::StopOnFailure("One or more setup steps failed: $names")
	}

	[ScriptControl]::StopExecution($startTime)
} catch {
	[ScriptControl]::StopOnFailure($PSItem.ToString())
}

#region Classes

class Logger {
	static [Logger]$Logger = [Logger]::new()

	[void] Log([string]$Message) {
		Write-Output $Message
	}

	[void] LogDisplay([string]$Message, [string]$Color) {
		Write-Host $Message -ForegroundColor $Color
	}

	[void] LogPause([string]$Message) {
		Write-Host $Message -ForegroundColor "DarkGray"
	}

	[void] LogLoading([string]$Message) {
		Write-Host $Message -ForegroundColor "Cyan"
	}
}

class ScriptControl {
	static [void] StopExecution([datetime]$StartTime) {
		$elapsed = (Get-Date) - $StartTime
		[Logger]::Logger.LogDisplay("Completed in $($elapsed.ToString())", "Green")
		Exit 0
	}

	static [void] StopOnFailure([string]$Message) {
		[Logger]::Logger.LogDisplay("FAILURE: $Message", "Red")
		Exit 1
	}
}

class RustToolchain {
	static [string] ReadChannel([string]$TomlPath) {
		if (-not (Test-Path -Path $TomlPath -PathType Leaf)) {
			throw "rust-toolchain.toml not found at $TomlPath"
		}

		$content = Get-Content -Path $TomlPath -Raw
		if ($content -match 'channel\s*=\s*"([^"]+)"') {
			return $Matches[1]
		}

		throw "Could not parse a channel value from $TomlPath"
	}
}

class PathEnvironment {
	# Count of machine-scope changes actually written (not WhatIf); drives the service restart reminder.
	static [int]$MachineChanges = 0

	static [bool] EnsureOnPath([string]$Directory, [System.EnvironmentVariableTarget]$Scope, [bool]$DryRun) {
		try {
			$current = [Environment]::GetEnvironmentVariable("Path", $Scope)
			$entries = $current -split ";" | Where-Object { $_ -ne "" }
			if ($entries -contains $Directory) {
				[Logger]::Logger.LogPause("$Directory already on $Scope PATH")
				return $true
			}

			if ($DryRun) {
				[Logger]::Logger.LogDisplay("[WhatIf] Would add $Directory to $Scope PATH", "DarkGray")
				return $true
			}

			$updated = if ($current) { "$current;$Directory" } else { $Directory }
			[Environment]::SetEnvironmentVariable("Path", $updated, $Scope)
			$env:Path = "$env:Path;$Directory"
			if ($Scope -eq [System.EnvironmentVariableTarget]::Machine) {
				[PathEnvironment]::MachineChanges += 1
			}
			[Logger]::Logger.LogDisplay("Added $Directory to $Scope PATH", "Green")
			return $true
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	static [bool] EnsureVariable([string]$Name, [string]$Value, [System.EnvironmentVariableTarget]$Scope, [bool]$DryRun) {
		try {
			$current = [Environment]::GetEnvironmentVariable($Name, $Scope)
			if ($current -eq $Value) {
				[Logger]::Logger.LogPause("$Name already set to $Value at $Scope scope")
				return $true
			}

			if ($DryRun) {
				[Logger]::Logger.LogDisplay("[WhatIf] Would set $Scope $Name to $Value (currently: $(if ($current) { $current } else { "unset" }))", "DarkGray")
				return $true
			}

			[Environment]::SetEnvironmentVariable($Name, $Value, $Scope)
			if ($Scope -eq [System.EnvironmentVariableTarget]::Machine) {
				[PathEnvironment]::MachineChanges += 1
			}
			[Logger]::Logger.LogDisplay("Set $Scope $Name to $Value", "Green")
			return $true
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	# Resolves an executable the way a process with the given PATH directories would (PATHEXT aware).
	static [string] FindExecutable([string]$Name, [string[]]$Directories) {
		$extensions = @("") + @($env:PATHEXT -split ";" | Where-Object { $_ -ne "" })
		foreach ($directory in $Directories) {
			foreach ($extension in $extensions) {
				$candidate = Join-Path $directory "$Name$extension"
				if (Test-Path -LiteralPath $candidate -PathType Leaf) {
					return $candidate
				}
			}
		}
		return ""
	}
}

class StaleTargetCleanupScript {
	# Source of the script the scheduled task runs. Written to ToolsRoot by EnsureCleanupTask;
	# the here-string is single-quoted so nothing in it is expanded by this script.
	static [string] Render() {
		return @'
<#
.SYNOPSIS
Removes stale Transitus target directories from the GitLab Runner builds root.

.DESCRIPTION
Backstop for jobs cancelled or killed before their own after_script cleanup ran. Only
<BuildsRoot>\*\*\applications\transitus\target is ever considered; the path is built from
BuildsRoot and that literal suffix, never from job-controlled input. A target is removed
only when nothing in it, down to two levels, was written to in the last MaxAgeDays days.
Directories reached through a reparse point (junction or symlink) are skipped.

.PARAMETER BuildsRoot
GitLab Runner builds directory (contains <token>\<slot>\ directories).

.PARAMETER MaxAgeDays
Minimum days since the last write before a target directory is removed.

.EXAMPLE
cleanup-stale-targets.ps1 -WhatIf

.NOTES
Generated by scripts/setup-windows-runner.ps1; edit that script, not this file.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$BuildsRoot = "C:\GitLab-Runner\builds",

	[Parameter(Mandatory = $false)]
	[ValidateRange(1, 365)]
	[int]$MaxAgeDays = 2
)

try {
	$logPath = Join-Path $PSScriptRoot "cleanup-stale-targets.log"
	$cleanup = [StaleTargetCleanup]::new($BuildsRoot, $MaxAgeDays, [bool]$WhatIfPreference, $logPath)
	if (-not $cleanup.Run()) {
		Exit 1
	}
	Exit 0
} catch {
	Write-Host "FAILURE: $($PSItem.ToString())" -ForegroundColor "Red"
	Exit 1
}

#region Classes

class StaleTargetCleanup {
	[string]$BuildsRoot
	[int]$MaxAgeDays
	[bool]$DryRun
	[string]$LogPath

	StaleTargetCleanup([string]$BuildsRoot, [int]$MaxAgeDays, [bool]$DryRun, [string]$LogPath) {
		$this.BuildsRoot = $BuildsRoot
		$this.MaxAgeDays = $MaxAgeDays
		$this.DryRun = $DryRun
		$this.LogPath = $LogPath
	}

	[void] Log([string]$Message) {
		$line = "$((Get-Date).ToString("s")) $Message"
		Write-Host $line
		Add-Content -LiteralPath $this.LogPath -Value $line
	}

	[bool] IsReparsePoint([string]$Path) {
		$attributes = (Get-Item -LiteralPath $Path -Force).Attributes
		return [bool]($attributes -band [System.IO.FileAttributes]::ReparsePoint)
	}

	# Returns <SlotDir>\applications\transitus\target only when every segment exists as a
	# real directory (not a reparse point); otherwise $null.
	[string] ResolveTarget([string]$SlotDir) {
		$current = $SlotDir
		foreach ($segment in @("applications", "transitus", "target")) {
			$current = Join-Path $current $segment
			if (-not (Test-Path -LiteralPath $current -PathType Container)) {
				return $null
			}
			if ($this.IsReparsePoint($current)) {
				$this.Log("Skipping $current (reparse point)")
				return $null
			}
		}
		return $current
	}

	# Newest write time of the target directory and its entries down to two levels. cargo
	# touches target\<profile>\ (levels 1 and 2) during a build while the target directory
	# itself keeps an old timestamp, so the directory's own time alone is not enough.
	[datetime] NewestWrite([string]$Target) {
		$newest = (Get-Item -LiteralPath $Target -Force).LastWriteTime
		foreach ($entry in Get-ChildItem -LiteralPath $Target -Recurse -Depth 1 -Force -ErrorAction SilentlyContinue) {
			if ($entry.LastWriteTime -gt $newest) {
				$newest = $entry.LastWriteTime
			}
		}
		return $newest
	}

	[bool] Run() {
		$ok = $true
		$cutoff = (Get-Date).AddDays(-$this.MaxAgeDays)
		$this.Log("Sweeping $($this.BuildsRoot) for targets not written since $($cutoff.ToString("s")) (WhatIf: $($this.DryRun))")

		if (-not (Test-Path -LiteralPath $this.BuildsRoot -PathType Container)) {
			$this.Log("Builds root not found: $($this.BuildsRoot)")
			return $true
		}

		foreach ($tokenDir in Get-ChildItem -LiteralPath $this.BuildsRoot -Directory -Force) {
			if ($this.IsReparsePoint($tokenDir.FullName)) {
				continue
			}
			foreach ($slotDir in Get-ChildItem -LiteralPath $tokenDir.FullName -Directory -Force) {
				if ($this.IsReparsePoint($slotDir.FullName)) {
					continue
				}
				$target = $this.ResolveTarget($slotDir.FullName)
				if ([string]::IsNullOrEmpty($target)) {
					continue
				}

				$newest = $this.NewestWrite($target)
				if ($newest -gt $cutoff) {
					$this.Log("Keeping $target (last write $($newest.ToString("s")))")
					continue
				}

				if ($this.DryRun) {
					$this.Log("[WhatIf] Would remove $target (last write $($newest.ToString("s")))")
					continue
				}

				try {
					Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
					$this.Log("Removed $target (last write $($newest.ToString("s")))")
				} catch {
					$this.Log("FAILURE removing ${target}: $($PSItem.ToString())")
					$ok = $false
				}
			}
		}

		return $ok
	}
}

#endregion
'@
	}
}

# Keeps a folder writable by SYSTEM and Administrators only. Well-known SIDs, so that it works on
# a host in any language.
class ProtectedDirectory {
	static [string]$SystemSid = "S-1-5-18"
	static [string]$AdministratorsSid = "S-1-5-32-544"
	static [string]$UsersSid = "S-1-5-32-545"

	static [bool] Ensure([string]$Path, [bool]$DryRun) {
		try {
			if ((Test-Path -LiteralPath $Path) -and [ProtectedDirectory]::IsCompliant($Path)) {
				[Logger]::Logger.LogPause("$Path is already writable by SYSTEM and Administrators only")
				return $true
			}

			if ($DryRun) {
				[Logger]::Logger.LogDisplay("[WhatIf] Would make $Path writable by SYSTEM and Administrators only (Users read and execute)", "DarkGray")
				return $true
			}

			New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop | Out-Null
			[ProtectedDirectory]::Icacls(@($Path, "/setowner", "*$([ProtectedDirectory]::AdministratorsSid)", "/T", "/L", "/Q"))
			if (-not [ProtectedDirectory]::IsRestricted($Path)) {
				Set-Acl -LiteralPath $Path -AclObject ([ProtectedDirectory]::DesiredSecurity()) -ErrorAction Stop
			}
			foreach ($child in Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop) {
				[ProtectedDirectory]::Icacls(@($child.FullName, "/reset", "/T", "/L", "/Q"))
			}

			if (-not [ProtectedDirectory]::IsCompliant($Path)) {
				throw "$Path still grants other access after the change"
			}
			[Logger]::Logger.LogDisplay("Restricted write access on $Path to SYSTEM and Administrators", "Green")
			return $true
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	# Path and every item below it. A junction or link anywhere throws: changing or removing what
	# it points at would reach outside the folder.
	static [string[]] GetTree([string]$Path) {
		$found = [System.Collections.Generic.List[string]]::new()
		$pending = [System.Collections.Generic.Queue[System.IO.FileSystemInfo]]::new()
		$pending.Enqueue((Get-Item -LiteralPath $Path -Force -ErrorAction Stop))
		while ($pending.Count -gt 0) {
			$item = $pending.Dequeue()
			if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
				throw "$($item.FullName) is a junction or link; check where it points, delete it and re-run"
			}
			$found.Add($item.FullName)
			if ($item -is [System.IO.DirectoryInfo]) {
				foreach ($child in Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop) {
					$pending.Enqueue($child)
				}
			}
		}
		return $found.ToArray()
	}

	static [string] GetOwnerSid([string]$Path) {
		return (Get-Acl -LiteralPath $Path -ErrorAction Stop).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
	}

	static [bool] HasTrustedOwner([string]$Path) {
		return [ProtectedDirectory]::GetOwnerSid($Path) -in @([ProtectedDirectory]::SystemSid, [ProtectedDirectory]::AdministratorsSid)
	}

	# True when Path has exactly the desired rules and everything below it only inherits (or is
	# protected the same way), all owned by SYSTEM or Administrators.
	static [bool] IsCompliant([string]$Path) {
		$items = [ProtectedDirectory]::GetTree($Path)
		if (-not [ProtectedDirectory]::IsRestricted($items[0])) {
			return $false
		}
		foreach ($item in $items) {
			if ([ProtectedDirectory]::IsRestricted($item)) {
				continue
			}
			$acl = Get-Acl -LiteralPath $item -ErrorAction Stop
			$explicit = $acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])
			if ($acl.AreAccessRulesProtected -or $explicit.Count -gt 0 -or -not [ProtectedDirectory]::HasTrustedOwner($item)) {
				return $false
			}
		}
		return $true
	}

	static [bool] IsRestricted([string]$Path) {
		$acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
		return $acl.AreAccessRulesProtected -and
			[ProtectedDirectory]::HasTrustedOwner($Path) -and
			[ProtectedDirectory]::Describe($acl) -eq [ProtectedDirectory]::Describe([ProtectedDirectory]::DesiredSecurity())
	}

	static [string] Describe([System.Security.AccessControl.FileSystemSecurity]$Security) {
		$rules = $Security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
		return ($rules | ForEach-Object { "$($_.IdentityReference.Value) $($_.AccessControlType) $([int]$_.FileSystemRights) $($_.InheritanceFlags) $($_.PropagationFlags)" } | Sort-Object) -join ";"
	}

	static [System.Security.AccessControl.DirectorySecurity] DesiredSecurity() {
		$security = [System.Security.AccessControl.DirectorySecurity]::new()
		$security.SetAccessRuleProtection($true, $false)
		$rights = @{
			([ProtectedDirectory]::SystemSid)         = "FullControl"
			([ProtectedDirectory]::AdministratorsSid) = "FullControl"
			([ProtectedDirectory]::UsersSid)          = "ReadAndExecute"
		}
		foreach ($entry in $rights.GetEnumerator()) {
			$sid = [System.Security.Principal.SecurityIdentifier]::new($entry.Key)
			$security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, $entry.Value, "ContainerInherit, ObjectInherit", "None", "Allow"))
		}
		return $security
	}

	static [void] Icacls([string[]]$Arguments) {
		$output = & (Join-Path $env:SystemRoot "System32\icacls.exe") $Arguments 2>&1
		if ($LASTEXITCODE -ne 0) {
			throw "icacls $($Arguments -join " ") failed with exit code ${LASTEXITCODE}: $($output -join " ")"
		}
	}
}

class WindowsRunnerSetup {
	[string]$RepoRoot
	[string]$RustChannel
	[string]$CargoAboutVersion
	[string]$CargoAboutSha256
	[string]$WixVersion
	[string]$ToolsRoot
	[string]$BuildsRoot
	[bool]$DryRun

	# The wizard (WixUI) and its console-free registry write (util quiet exec); keep in step with EXTENSIONS in xtask's msi.rs.
	static [string[]]$WixExtensionIds = @("WixToolset.UI.wixext", "WixToolset.Util.wixext")

	static [string]$CleanupTaskName = "Transitus CI target cleanup"
	static [string]$CleanupScriptName = "cleanup-stale-targets.ps1"
	# Sub-folders of ToolsRoot holding downloaded programs; git-cliff is left on hosts set up earlier.
	static [string[]]$ToolFolderNames = @("cargo-about", "git-cliff", "wix")
	static [int]$CleanupMaxAgeDays = 2
	static [string]$CleanupStartTime = "03:00"

	WindowsRunnerSetup([string]$RepoRoot, [string]$RustChannel, [string]$CargoAboutVersion, [string]$CargoAboutSha256, [string]$WixVersion, [string]$ToolsRoot, [string]$BuildsRoot, [bool]$DryRun) {
		$this.RepoRoot = $RepoRoot
		$this.RustChannel = $RustChannel
		$this.CargoAboutVersion = $CargoAboutVersion
		$this.CargoAboutSha256 = $CargoAboutSha256
		$this.WixVersion = $WixVersion
		$this.ToolsRoot = $ToolsRoot
		$this.BuildsRoot = $BuildsRoot
		$this.DryRun = $DryRun
	}

	# The folders to protect, outermost first: for a ToolsRoot under ProgramData also the folder
	# directly below ProgramData (transitus-ci), whose owner could otherwise replace the tools.
	[string[]] GetProtectedFolders() {
		$root = [System.IO.Path]::GetFullPath($this.ToolsRoot).TrimEnd("\")
		$programData = [System.IO.Path]::GetFullPath($env:ProgramData).TrimEnd("\")
		if ($root -ieq $programData -or -not (Split-Path -Parent $root)) {
			throw "ToolsRoot $root must be a folder of its own"
		}
		if ($root.StartsWith("$programData\", [System.StringComparison]::OrdinalIgnoreCase)) {
			$top = Join-Path $programData $root.Substring($programData.Length + 1).Split("\")[0]
			if ($top -ine $root) {
				return @($top, $root)
			}
		}
		return @($root)
	}

	# Warns about everything another account owns and removes the tool folders that hold such an
	# item (all of them when a protected folder itself is foreign), so they are installed again from
	# the checked download. Runs before any ownership changes, which would hide what was planted.
	[void] RemoveUntrustedTools([string[]]$Folders) {
		if (-not (Test-Path -LiteralPath $Folders[0])) {
			return
		}
		$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
		$untrusted = @([ProtectedDirectory]::GetTree($Folders[0]) | Where-Object { -not [ProtectedDirectory]::HasTrustedOwner($_) -and [ProtectedDirectory]::GetOwnerSid($_) -ne $currentUser })
		foreach ($path in $untrusted) {
			[Logger]::Logger.LogDisplay("WARNING: $path is owned by $([ProtectedDirectory]::GetOwnerSid($path)), not by SYSTEM, Administrators or the current user", "Yellow")
		}

		$foreignFolder = @($untrusted | Where-Object { $Folders -icontains $_ }).Count -gt 0
		foreach ($name in [WindowsRunnerSetup]::ToolFolderNames) {
			$folder = Join-Path $Folders[-1] $name
			$holdsUntrusted = @($untrusted | Where-Object { $_ -ieq $folder -or $_.StartsWith("$folder\", [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
			if (-not (Test-Path -LiteralPath $folder) -or -not ($foreignFolder -or $holdsUntrusted)) {
				continue
			}
			if ($this.DryRun) {
				[Logger]::Logger.LogDisplay("[WhatIf] Would remove $folder", "DarkGray")
				continue
			}
			Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction Stop
			[Logger]::Logger.LogDisplay("Removed $folder; it is installed again from the checked download", "Green")
		}
	}

	# The tools folder holds programs on the machine PATH and a script a SYSTEM task runs.
	[bool] EnsureToolsProtection() {
		try {
			$folders = $this.GetProtectedFolders()
			$this.RemoveUntrustedTools($folders)
			foreach ($folder in $folders) {
				if (-not [ProtectedDirectory]::Ensure($folder, $this.DryRun)) {
					return $false
				}
			}
			return $true
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	[bool] EnsureRustup() {
		try {
			if (-not (Get-Command "rustup" -ErrorAction SilentlyContinue)) {
				[Logger]::Logger.LogLoading("Installing rustup via winget (Rustlang.Rustup)")
				if ($this.DryRun) {
					[Logger]::Logger.LogDisplay("[WhatIf] Would run: winget install -e --id Rustlang.Rustup --silent", "DarkGray")
				} else {
					winget install -e --id Rustlang.Rustup --silent --accept-package-agreements --accept-source-agreements
					if ($LASTEXITCODE -ne 0) {
						throw "winget install Rustlang.Rustup failed with exit code $LASTEXITCODE"
					}
				}
			} else {
				[Logger]::Logger.LogPause("rustup already installed")
			}

			[Logger]::Logger.LogLoading("Installing toolchain $($this.RustChannel) via rust-toolchain.toml in $($this.RepoRoot)")
			if ($this.DryRun) {
				[Logger]::Logger.LogDisplay("[WhatIf] Would run: rustup show (from $($this.RepoRoot)) to install channel $($this.RustChannel) with its pinned components", "DarkGray")
			} elseif (Get-Command "rustup" -ErrorAction SilentlyContinue) {
				Push-Location $this.RepoRoot
				try {
					rustup show
					if ($LASTEXITCODE -ne 0) {
						throw "rustup show failed with exit code $LASTEXITCODE"
					}
				} finally {
					Pop-Location
				}
			} else {
				[Logger]::Logger.LogDisplay("rustup still not on PATH after install; re-run in a new shell", "Red")
				return $false
			}

			return $true
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	# The gitlab-runner service and the account it runs as. RunsAsCurrentUser is true when that
	# account is the user running this script (then the user PATH and profile homes already apply).
	[object] GetRunnerService() {
		# Importing the CIM module under -WhatIf would echo its alias creation, so read the service with WhatIf off.
		$WhatIfPreference = $false
		$service = Get-CimInstance -ClassName Win32_Service -Filter "Name='gitlab-runner'" -ErrorAction SilentlyContinue
		if (-not $service) {
			return [pscustomobject]@{ Exists = $false; Account = ""; RunsAsCurrentUser = $false }
		}

		$account = "$($service.StartName)"
		$normalized = if ($account.StartsWith(".\")) { "$env:COMPUTERNAME\$($account.Substring(2))" } else { $account }
		$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
		return [pscustomobject]@{
			Exists            = $true
			Account           = $account
			RunsAsCurrentUser = ($normalized -ieq $currentUser)
		}
	}

	# CARGO_HOME of the install this script sees: the parent of the directory cargo (or rustup) runs from.
	[string] ResolveCargoHome() {
		foreach ($tool in @("cargo", "rustup")) {
			$resolved = Get-Command $tool -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
			if ($resolved) {
				return Split-Path -Parent (Split-Path -Parent $resolved.Source)
			}
		}

		if ($env:CARGO_HOME) {
			return $env:CARGO_HOME
		}
		return Join-Path $env:USERPROFILE ".cargo"
	}

	# RUSTUP_HOME as rustup itself reports it (honours a RUSTUP_HOME override), with the profile default as fallback.
	[string] ResolveRustupHome() {
		if (Get-Command "rustup" -CommandType Application -ErrorAction SilentlyContinue) {
			$reported = (rustup show home 2>$null | Select-Object -First 1)
			if ($LASTEXITCODE -eq 0 -and $reported -and (Test-Path -LiteralPath "$reported".Trim() -PathType Container)) {
				return "$reported".Trim()
			}
		}

		if ($env:RUSTUP_HOME) {
			return $env:RUSTUP_HOME
		}
		return Join-Path $env:USERPROFILE ".rustup"
	}

	# rustup is installed per user (winget), so its homes and bin directory sit in the setup user's
	# profile and user PATH, which a service running as another account (SYSTEM by default) cannot
	# see. When the gitlab-runner service runs as someone else, point machine-level RUSTUP_HOME and
	# CARGO_HOME at this install and put its cargo bin directory on the machine PATH.
	[bool] EnsureRunnerRustAccess() {
		try {
			$service = $this.GetRunnerService()
			if (-not $service.Exists) {
				[Logger]::Logger.LogPause("gitlab-runner service not found; leaving machine-level Rust environment unchanged (re-run after installing the runner)")
				return $true
			}
			if ($service.RunsAsCurrentUser) {
				[Logger]::Logger.LogPause("gitlab-runner service runs as the current user ($($service.Account)); user PATH and Rust homes already apply")
				return $true
			}

			[Logger]::Logger.LogLoading("gitlab-runner service runs as $($service.Account); making the Rust toolchain visible through the machine environment")
			$cargoHome = $this.ResolveCargoHome()
			$cargoBin = Join-Path $cargoHome "bin"
			if (-not (Test-Path -LiteralPath (Join-Path $cargoBin "cargo.exe") -PathType Leaf)) {
				if ($this.DryRun) {
					[Logger]::Logger.LogDisplay("[WhatIf] cargo.exe not found in $cargoBin yet; the machine Rust environment would be set once rustup is installed", "DarkGray")
					return $true
				}
				[Logger]::Logger.LogDisplay("cargo.exe not found in $cargoBin; cannot expose the Rust toolchain to the gitlab-runner service", "Red")
				return $false
			}
			$rustupHome = $this.ResolveRustupHome()

			$machine = [System.EnvironmentVariableTarget]::Machine
			$ok = [PathEnvironment]::EnsureVariable("RUSTUP_HOME", $rustupHome, $machine, $this.DryRun)
			$ok = [PathEnvironment]::EnsureVariable("CARGO_HOME", $cargoHome, $machine, $this.DryRun) -and $ok
			$ok = [PathEnvironment]::EnsureOnPath($cargoBin, $machine, $this.DryRun) -and $ok
			return $ok
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	[bool] EnsureVsBuildTools() {
		try {
			$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
			$installPath = $null
			if (Test-Path $vswhere) {
				$installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Workload.VCTools -property installationPath
			}

			if (-not $installPath) {
				[Logger]::Logger.LogLoading("Installing Visual Studio Build Tools C++ workload via winget")
				if ($this.DryRun) {
					[Logger]::Logger.LogDisplay("[WhatIf] Would run: winget install -e --id Microsoft.VisualStudio.2022.BuildTools --override `"--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended`"", "DarkGray")
				} else {
					winget install -e --id Microsoft.VisualStudio.2022.BuildTools --silent --accept-package-agreements --accept-source-agreements --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
					if ($LASTEXITCODE -ne 0) {
						throw "winget install Microsoft.VisualStudio.2022.BuildTools failed with exit code $LASTEXITCODE"
					}
					if (Test-Path $vswhere) {
						$installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Workload.VCTools -property installationPath
					}
				}
			} else {
				[Logger]::Logger.LogPause("VS Build Tools C++ workload already installed at $installPath")
			}

			# cl.exe is not put on PATH by the VS Build Tools installer itself (MSVC supports
			# side-by-side toolset versions, so a Developer Command Prompt / vcvarsall.bat is
			# normally required). rustc's own MSVC linker discovery does not need PATH, but the
			# acceptance criteria for this runner wants cl.exe directly resolvable, so add the
			# current MSVC toolset's Hostx64\x64 bin directory to the machine PATH explicitly.
			if ($installPath) {
				$msvcRoot = Join-Path $installPath "VC\Tools\MSVC"
				if (Test-Path $msvcRoot) {
					$latestMsvc = Get-ChildItem -Path $msvcRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
					if ($latestMsvc) {
						$binDir = Join-Path $latestMsvc.FullName "bin\Hostx64\x64"
						return [PathEnvironment]::EnsureOnPath($binDir, [System.EnvironmentVariableTarget]::Machine, $this.DryRun)
					}
				}
			} elseif (-not $this.DryRun) {
				[Logger]::Logger.LogDisplay("Could not resolve a VS Build Tools installation path via vswhere", "Red")
				return $false
			}

			return $true
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	# WiX v5's `dotnet tool install` needs an actual .NET SDK, not just the
	# shared runtime a `dotnet`-on-PATH host may only have (e.g. a host with
	# the ASP.NET/.NET Core runtimes installed for some other app, but no
	# SDK). `dotnet --list-sdks` is empty on a runtime-only host even though
	# `dotnet` itself resolves fine, which is why EnsureWix() alone cannot
	# tell the two apart - this step runs first and installs the SDK when
	# missing. .NET SDK 6.0+ can run wix's net6.0 tool via its rollForward
	# policy; Microsoft.DotNet.SDK.10 is pinned here as the current LTS.
	[bool] EnsureDotNetSdk() {
		try {
			$hasSdk = (Get-Command "dotnet" -ErrorAction SilentlyContinue) -and (dotnet --list-sdks 2>$null)

			if ($hasSdk) {
				[Logger]::Logger.LogPause("dotnet SDK already installed")
				return $true
			}

			[Logger]::Logger.LogLoading("Installing .NET SDK via winget (Microsoft.DotNet.SDK.10)")
			if ($this.DryRun) {
				[Logger]::Logger.LogDisplay("[WhatIf] Would run: winget install -e --id Microsoft.DotNet.SDK.10 --silent", "DarkGray")
				return $true
			}

			winget install -e --id Microsoft.DotNet.SDK.10 --silent --accept-package-agreements --accept-source-agreements
			if ($LASTEXITCODE -ne 0) {
				throw "winget install Microsoft.DotNet.SDK.10 failed with exit code $LASTEXITCODE"
			}

			if (-not ((Get-Command "dotnet" -ErrorAction SilentlyContinue) -and (dotnet --list-sdks 2>$null))) {
				[Logger]::Logger.LogDisplay("dotnet SDK still not resolvable after install; re-run in a new shell", "Red")
				return $false
			}

			return $true
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	[bool] EnsureWix() {
		try {
			$hasDotNetSdk = (Get-Command "dotnet" -ErrorAction SilentlyContinue) -and (dotnet --list-sdks 2>$null)
			if (-not $hasDotNetSdk -and -not $this.DryRun) {
				[Logger]::Logger.LogDisplay("dotnet SDK not found; install the .NET SDK before running this script", "Red")
				return $false
			}

			# Tool path under ToolsRoot on the machine PATH, not --global: the runner service runs as SYSTEM and cannot see the setup user's profile or user PATH
			$installDir = Join-Path $this.ToolsRoot "wix"
			$installed = if ($hasDotNetSdk) { dotnet tool list --tool-path $installDir 2>$null | Select-String -Pattern "^wix\s" } else { $null }
			$hasPinnedVersion = $installed -and ($installed.ToString() -match [regex]::Escape($this.WixVersion))

			if ($hasPinnedVersion) {
				[Logger]::Logger.LogPause("wix $($this.WixVersion) already installed in $installDir")
			} else {
				$verb = if ($installed) { "update" } else { "install" }
				[Logger]::Logger.LogLoading("Running: dotnet tool $verb --tool-path $installDir wix --version $($this.WixVersion)")
				if ($this.DryRun) {
					[Logger]::Logger.LogDisplay("[WhatIf] Would run: dotnet tool $verb --tool-path $installDir wix --version $($this.WixVersion)", "DarkGray")
				} else {
					dotnet tool $verb --tool-path $installDir wix --version $this.WixVersion
					if ($LASTEXITCODE -ne 0) {
						throw "dotnet tool $verb --tool-path wix failed with exit code $LASTEXITCODE"
					}
				}
			}

			return [PathEnvironment]::EnsureOnPath($installDir, [System.EnvironmentVariableTarget]::Machine, $this.DryRun)
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	[bool] EnsureWixExtension() {
		$ok = $true
		foreach ($extensionId in [WindowsRunnerSetup]::WixExtensionIds) {
			if (-not $this.EnsureWixExtensionPackage($extensionId)) {
				$ok = $false
			}
		}
		return $ok
	}

	# The installer needs the WiX extensions (`wix build -ext <id>/<WixVersion>`).
	# `wix extension add -g` only fills the running user's profile, which the SYSTEM runner service
	# cannot see, so the extension goes to the machine-wide cache WiX searches for every account:
	# %CommonProgramFiles%\WixToolset\extensions\<id>\<version>. It is fetched into a scratch project
	# cache with `wix extension add` (no -g) and copied there.
	[bool] EnsureWixExtensionPackage([string]$extensionId) {
		try {
			$target = Join-Path $env:CommonProgramFiles "WixToolset\extensions\$extensionId\$($this.WixVersion)"
			$assembly = Join-Path $target "wixext5\$extensionId.dll"
			if (Test-Path $assembly) {
				[Logger]::Logger.LogPause("$extensionId $($this.WixVersion) already in $target")
				return $true
			}

			[Logger]::Logger.LogLoading("Running: wix extension add $extensionId/$($this.WixVersion), copied to $target")
			if ($this.DryRun) {
				[Logger]::Logger.LogDisplay("[WhatIf] Would run: wix extension add $extensionId/$($this.WixVersion) and copy it to $target", "DarkGray")
				return $true
			}

			$scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("transitus-wixext-" + [guid]::NewGuid().ToString("N"))
			New-Item -ItemType Directory -Path $scratch -Force | Out-Null
			try {
				Push-Location $scratch
				try {
					wix extension add "$extensionId/$($this.WixVersion)"
					if ($LASTEXITCODE -ne 0) {
						throw "wix extension add $extensionId/$($this.WixVersion) failed with exit code $LASTEXITCODE"
					}
				} finally {
					Pop-Location
				}
				Remove-Item -Recurse -Force -Path $target -ErrorAction SilentlyContinue
				New-Item -ItemType Directory -Path (Split-Path $target) -Force | Out-Null
				Copy-Item -Path (Join-Path $scratch ".wix\extensions\$extensionId\$($this.WixVersion)") -Destination $target -Recurse -Force
			} finally {
				Remove-Item -Recurse -Force -Path $scratch -ErrorAction SilentlyContinue
			}

			if (-not (Test-Path $assembly)) {
				throw "$assembly is missing after the copy"
			}
			return $true
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	[bool] EnsureCargoAbout() {
		try {
			$existing = Get-Command "cargo-about" -ErrorAction SilentlyContinue
			if ($existing) {
				$versionOutput = & cargo-about --version
				if ($versionOutput -match [regex]::Escape($this.CargoAboutVersion)) {
					[Logger]::Logger.LogPause("cargo-about $($this.CargoAboutVersion) already installed")
					return $true
				}
			}

			$installDir = Join-Path $this.ToolsRoot "cargo-about"
			[Logger]::Logger.LogLoading("Installing cargo-about $($this.CargoAboutVersion) into $installDir")

			$assetName = "cargo-about-$($this.CargoAboutVersion)-x86_64-pc-windows-msvc"
			if ($this.DryRun) {
				[Logger]::Logger.LogDisplay("[WhatIf] Would download, sha256-verify and extract $assetName.tar.gz into $installDir", "DarkGray")
				return [PathEnvironment]::EnsureOnPath($installDir, [System.EnvironmentVariableTarget]::Machine, $true)
			}

			New-Item -ItemType Directory -Path $this.ToolsRoot -Force | Out-Null
			$archiveUrl = "https://github.com/EmbarkStudios/cargo-about/releases/download/$($this.CargoAboutVersion)/$assetName.tar.gz"
			$archivePath = Join-Path $this.ToolsRoot "cargo-about-$($this.CargoAboutVersion).tar.gz"

			Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing

			$actualHash = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash
			if ($actualHash -ne $this.CargoAboutSha256.ToUpperInvariant()) {
				throw "cargo-about download sha256 mismatch: expected $($this.CargoAboutSha256), got $actualHash"
			}

			$extractDir = Join-Path $this.ToolsRoot "cargo-about-extract"
			if (Test-Path $extractDir) {
				Remove-Item -Path $extractDir -Recurse -Force
			}
			New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
			# System32 tar.exe ships with Windows 10 and later (Git tar would read C: as a host); Expand-Archive only reads zip.
			& (Join-Path $env:SystemRoot "System32\tar.exe") -xzf $archivePath -C $extractDir
			if ($LASTEXITCODE -ne 0) {
				throw "tar.exe extraction of $archivePath failed with exit code $LASTEXITCODE"
			}

			if (Test-Path $installDir) {
				Remove-Item -Path $installDir -Recurse -Force
			}
			New-Item -ItemType Directory -Path $installDir -Force | Out-Null
			Copy-Item -Path (Join-Path $extractDir "$assetName\cargo-about.exe") -Destination $installDir -Force

			Remove-Item -Path $archivePath -Force
			Remove-Item -Path $extractDir -Recurse -Force

			return [PathEnvironment]::EnsureOnPath($installDir, [System.EnvironmentVariableTarget]::Machine, $false)
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	# Registers (or updates when it drifts) a weekly SYSTEM task that removes stale Transitus
	# target directories under the builds root. Backstop for jobs cancelled or killed before
	# their own after_script cleanup ran. The deletion path is built by the generated script
	# from the fixed BuildsRoot argument and a literal suffix only, never from job input.
	[bool] EnsureCleanupTask() {
		try {
			$scriptPath = Join-Path $this.ToolsRoot ([WindowsRunnerSetup]::CleanupScriptName)
			$desiredScript = [StaleTargetCleanupScript]::Render()
			$arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$scriptPath`" -BuildsRoot `"$($this.BuildsRoot)`" -MaxAgeDays $([WindowsRunnerSetup]::CleanupMaxAgeDays)"

			# In-memory only (nothing is registered here); the desired task is signed with the same
			# GetTaskSignature as the registered one so the comparison cannot drift on formatting.
			$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arguments
			$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At ([WindowsRunnerSetup]::CleanupStartTime)
			$principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
			$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
			$desiredTask = New-ScheduledTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings
			$desiredSignature = $this.GetTaskSignature($desiredTask)

			$currentScript = $null
			if (Test-Path -LiteralPath $scriptPath -PathType Leaf) {
				$currentScript = Get-Content -LiteralPath $scriptPath -Raw
			}
			$scriptCurrent = $currentScript -and (($currentScript -replace "`r`n", "`n") -eq ($desiredScript -replace "`r`n", "`n"))

			$existing = Get-ScheduledTask -TaskName ([WindowsRunnerSetup]::CleanupTaskName) -ErrorAction SilentlyContinue
			$taskCurrent = $existing -and ($this.GetTaskSignature($existing) -eq $desiredSignature)

			if ($scriptCurrent -and $taskCurrent) {
				[Logger]::Logger.LogPause("Scheduled task '$([WindowsRunnerSetup]::CleanupTaskName)' already present and up to date")
				return $true
			}

			$verb = if ($existing) { "update" } else { "register" }
			$pastVerb = if ($existing) { "updated" } else { "registered" }
			[Logger]::Logger.LogLoading("Ensuring cleanup script $scriptPath and scheduled task '$([WindowsRunnerSetup]::CleanupTaskName)' (weekly Sunday $([WindowsRunnerSetup]::CleanupStartTime), SYSTEM)")

			if ($this.DryRun) {
				if (-not $scriptCurrent) {
					[Logger]::Logger.LogDisplay("[WhatIf] Would write $scriptPath", "DarkGray")
				}
				if (-not $taskCurrent) {
					[Logger]::Logger.LogDisplay("[WhatIf] Would $verb scheduled task '$([WindowsRunnerSetup]::CleanupTaskName)': powershell.exe $arguments", "DarkGray")
				}
				return $true
			}

			if (-not $scriptCurrent) {
				New-Item -ItemType Directory -Path $this.ToolsRoot -Force | Out-Null
				[System.IO.File]::WriteAllText($scriptPath, $desiredScript, [System.Text.UTF8Encoding]::new($true))
				[Logger]::Logger.LogDisplay("Wrote $scriptPath", "Green")
			}

			if (-not $taskCurrent) {
				Register-ScheduledTask -TaskName ([WindowsRunnerSetup]::CleanupTaskName) -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description "Removes Transitus target directories under $($this.BuildsRoot) not written to in $([WindowsRunnerSetup]::CleanupMaxAgeDays) days. Managed by scripts/setup-windows-runner.ps1." -Force | Out-Null
				[Logger]::Logger.LogDisplay("Scheduled task '$([WindowsRunnerSetup]::CleanupTaskName)' $pastVerb", "Green")
			}

			return $true
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	# Normalizes a task to an Execute|Arguments|DaysOfWeek|StartTime|User|TriggerCount string so
	# drift in any of them is detected.
	[string] GetTaskSignature([object]$Task) {
		$action = @($Task.Actions) | Select-Object -First 1
		$trigger = @($Task.Triggers) | Select-Object -First 1
		$startTime = ""
		if ($trigger -and $trigger.StartBoundary) {
			$startTime = ([datetime]$trigger.StartBoundary).ToString("HH:mm")
		}
		$user = "$($Task.Principal.UserId)" -replace "^NT AUTHORITY\\", ""
		return "$($action.Execute)|$($action.Arguments)|$($trigger.DaysOfWeek)|$startTime|$user|$(@($Task.Triggers).Count)"
	}

	# Resolves tools the way the gitlab-runner service would: the machine PATH (plus the user PATH
	# when the service runs as the current user) and the machine RUSTUP_HOME / CARGO_HOME, not this
	# shell's PATH. WhatIf runs show the host as it is now, before any pending machine change.
	[void] ReportPath() {
		$service = $this.GetRunnerService()
		$scopes = @([System.EnvironmentVariableTarget]::Machine)
		if ($service.RunsAsCurrentUser) {
			$scopes += [System.EnvironmentVariableTarget]::User
		}

		$directories = @()
		foreach ($scope in $scopes) {
			$directories += [Environment]::GetEnvironmentVariable("Path", $scope) -split ";" | Where-Object { $_ -ne "" } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) }
		}

		$serviceDescription = if ($service.Exists) { "gitlab-runner service, account $($service.Account)" } else { "gitlab-runner service not installed; machine environment shown" }
		[Logger]::Logger.LogDisplay("PATH resolution summary as seen by the runner ($serviceDescription):", "Cyan")
		foreach ($tool in @("rustup", "cargo", "rustc", "cl", "wix", "cargo-about")) {
			$resolved = [PathEnvironment]::FindExecutable($tool, $directories)
			if ($resolved) {
				[Logger]::Logger.LogDisplay("  $tool -> $resolved", "Green")
			} else {
				[Logger]::Logger.LogDisplay("  $tool -> not found on the machine PATH (open a new shell if just installed)", "Red")
			}
		}

		$variables = @{}
		foreach ($name in @("RUSTUP_HOME", "CARGO_HOME")) {
			$value = $null
			foreach ($scope in $scopes) {
				if (-not $value) {
					$value = [Environment]::GetEnvironmentVariable($name, $scope)
				}
			}
			$variables[$name] = $value
			if ($value -and (Test-Path -LiteralPath $value -PathType Container)) {
				[Logger]::Logger.LogDisplay("  $name = $value", "Green")
			} elseif ($value) {
				[Logger]::Logger.LogDisplay("  $name = $value (directory does not exist)", "Red")
			} elseif ($service.RunsAsCurrentUser) {
				[Logger]::Logger.LogPause("  $name not set (profile default applies to the current user)")
			} elseif (-not $service.Exists) {
				[Logger]::Logger.LogPause("  $name not set at machine scope")
			} else {
				[Logger]::Logger.LogDisplay("  $name not set at machine scope (the service would look in its own profile)", "Red")
			}
		}

		$cargoMissing = -not [PathEnvironment]::FindExecutable("cargo", $directories)
		$homesMissing = -not $service.RunsAsCurrentUser -and (-not $variables["RUSTUP_HOME"] -or -not $variables["CARGO_HOME"])
		if (($cargoMissing -or $homesMissing) -and -not $service.Exists) {
			[Logger]::Logger.LogPause("No gitlab-runner service to check; once it is installed, re-run this script so the Rust toolchain is exposed to it")
		} elseif ($cargoMissing -or $homesMissing) {
			$reason = if ($cargoMissing) { "cargo is not on the machine PATH" } else { "RUSTUP_HOME / CARGO_HOME are not set at machine scope" }
			[Logger]::Logger.LogDisplay("WARNING: the gitlab-runner service would NOT find a working Rust toolchain ($reason); CI jobs fail with 'The term cargo is not recognized'. Re-run this script elevated, then restart the service.", "Red")
		}

		foreach ($extensionId in [WindowsRunnerSetup]::WixExtensionIds) {
			$extension = Join-Path $env:CommonProgramFiles "WixToolset\extensions\$extensionId\$($this.WixVersion)\wixext5\$extensionId.dll"
			if (Test-Path $extension) {
				[Logger]::Logger.LogDisplay("  $extensionId -> $extension", "Green")
			} else {
				[Logger]::Logger.LogDisplay("  $extensionId -> not found at $extension", "Red")
			}
		}
	}

	# A running service keeps the environment it started with, so machine-level changes need a restart.
	[void] ReportServiceRestart() {
		if ([PathEnvironment]::MachineChanges -gt 0 -and $this.GetRunnerService().Exists) {
			[Logger]::Logger.LogDisplay("Machine-level environment changed: restart the gitlab-runner service so it picks it up (Restart-Service gitlab-runner)", "Cyan")
		}
	}
}

#endregion
