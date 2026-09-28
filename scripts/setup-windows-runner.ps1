<#
.SYNOPSIS
Idempotently provisions a Windows shell-executor GitLab Runner host for Transitus CI.

.DESCRIPTION
Installs (or repairs) the Rust toolchain pinned by rust-toolchain.toml, the Visual Studio
Build Tools C++ workload, the .NET SDK, WiX v5 and git-cliff, then reports what landed on
PATH. Every step checks current state before acting, so re-running this script on an
already provisioned host is a no-op except for version drift (in which case the drifted
tool is brought back to the pinned version).

.PARAMETER RepoRoot
Path to the transitus repository checkout used to read rust-toolchain.toml. Defaults to
the parent of this script's own directory.

.PARAMETER GitCliffVersion
git-cliff version to install. Kept in sync by hand with GIT_CLIFF_VERSION in
ci/linux/Dockerfile.

.PARAMETER GitCliffSha256
sha256 of the pinned git-cliff Windows x86_64-pc-windows-msvc.zip release asset. orhun/git-cliff
does not publish a checksum file for its Windows assets, so this hash is self-computed from
the exact asset downloaded on 2026-09-28; re-verify against the release page if you bump
GitCliffVersion.

.PARAMETER WixVersion
WiX .NET tool version to install. Pinned to the v5 branch (not v6+, which carries an Open
Source Maintenance Fee above US$10k revenue - see temp/research/stack-validation.md).

.PARAMETER ToolsRoot
Directory this script installs its own downloaded tools (currently just git-cliff) into.

.EXAMPLE
scripts/setup-windows-runner.ps1

.EXAMPLE
scripts/setup-windows-runner.ps1 -WhatIf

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
	[string]$GitCliffVersion = "2.14.2",

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$GitCliffSha256 = "6ece2112b3f4af462190ecbea4aeb1315fff6af415629b597f84319073c31131",

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$WixVersion = "5.0.2",

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$ToolsRoot = "C:\ProgramData\transitus-ci\tools"
)

try {
	$startTime = Get-Date
	$dryRun = $WhatIfPreference.IsPresent

	if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
		$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
	}

	[Logger]::Logger.LogDisplay("Setting up Windows shell runner host (WhatIf: $dryRun)", "Cyan")

	$toolchainPath = Join-Path $RepoRoot "rust-toolchain.toml"
	$rustChannel = [RustToolchain]::ReadChannel($toolchainPath)
	[Logger]::Logger.LogDisplay("Pinned Rust channel (from $toolchainPath): $rustChannel", "Cyan")

	$setup = [WindowsRunnerSetup]::new($RepoRoot, $rustChannel, $GitCliffVersion, $GitCliffSha256, $WixVersion, $ToolsRoot, $dryRun)

	$results = [ordered]@{
		Rustup       = $setup.EnsureRustup()
		VsBuildTools = $setup.EnsureVsBuildTools()
		DotNetSdk    = $setup.EnsureDotNetSdk()
		Wix          = $setup.EnsureWix()
		GitCliff     = $setup.EnsureGitCliff()
	}

	$setup.ReportPath()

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
			[Logger]::Logger.LogDisplay("Added $Directory to $Scope PATH", "Green")
			return $true
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}
}

class WindowsRunnerSetup {
	[string]$RepoRoot
	[string]$RustChannel
	[string]$GitCliffVersion
	[string]$GitCliffSha256
	[string]$WixVersion
	[string]$ToolsRoot
	[bool]$DryRun

	WindowsRunnerSetup([string]$RepoRoot, [string]$RustChannel, [string]$GitCliffVersion, [string]$GitCliffSha256, [string]$WixVersion, [string]$ToolsRoot, [bool]$DryRun) {
		$this.RepoRoot = $RepoRoot
		$this.RustChannel = $RustChannel
		$this.GitCliffVersion = $GitCliffVersion
		$this.GitCliffSha256 = $GitCliffSha256
		$this.WixVersion = $WixVersion
		$this.ToolsRoot = $ToolsRoot
		$this.DryRun = $DryRun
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

			$installed = dotnet tool list --global 2>$null | Select-String -Pattern "^wix\s"
			$hasPinnedVersion = $installed -and ($installed.ToString() -match [regex]::Escape($this.WixVersion))

			if ($hasPinnedVersion) {
				[Logger]::Logger.LogPause("wix $($this.WixVersion) already installed")
			} else {
				$verb = if ($installed) { "update" } else { "install" }
				[Logger]::Logger.LogLoading("Running: dotnet tool $verb --global wix --version $($this.WixVersion)")
				if ($this.DryRun) {
					[Logger]::Logger.LogDisplay("[WhatIf] Would run: dotnet tool $verb --global wix --version $($this.WixVersion)", "DarkGray")
				} else {
					dotnet tool $verb --global wix --version $this.WixVersion
					if ($LASTEXITCODE -ne 0) {
						throw "dotnet tool $verb --global wix failed with exit code $LASTEXITCODE"
					}
				}
			}

			$dotnetToolsDir = Join-Path $env:USERPROFILE ".dotnet\tools"
			return [PathEnvironment]::EnsureOnPath($dotnetToolsDir, [System.EnvironmentVariableTarget]::User, $this.DryRun)
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	[bool] EnsureGitCliff() {
		try {
			$existing = Get-Command "git-cliff" -ErrorAction SilentlyContinue
			if ($existing) {
				$versionOutput = & git-cliff --version
				if ($versionOutput -match [regex]::Escape($this.GitCliffVersion)) {
					[Logger]::Logger.LogPause("git-cliff $($this.GitCliffVersion) already installed")
					return $true
				}
			}

			$installDir = Join-Path $this.ToolsRoot "git-cliff"
			[Logger]::Logger.LogLoading("Installing git-cliff $($this.GitCliffVersion) into $installDir")

			if ($this.DryRun) {
				[Logger]::Logger.LogDisplay("[WhatIf] Would download, sha256-verify and extract git-cliff-$($this.GitCliffVersion)-x86_64-pc-windows-msvc.zip into $installDir", "DarkGray")
				return [PathEnvironment]::EnsureOnPath($installDir, [System.EnvironmentVariableTarget]::Machine, $true)
			}

			New-Item -ItemType Directory -Path $this.ToolsRoot -Force | Out-Null
			$zipUrl = "https://github.com/orhun/git-cliff/releases/download/v$($this.GitCliffVersion)/git-cliff-$($this.GitCliffVersion)-x86_64-pc-windows-msvc.zip"
			$zipPath = Join-Path $this.ToolsRoot "git-cliff-$($this.GitCliffVersion).zip"

			Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing

			$actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash
			if ($actualHash -ne $this.GitCliffSha256.ToUpperInvariant()) {
				throw "git-cliff download sha256 mismatch: expected $($this.GitCliffSha256), got $actualHash"
			}

			$extractDir = Join-Path $this.ToolsRoot "git-cliff-extract"
			if (Test-Path $extractDir) {
				Remove-Item -Path $extractDir -Recurse -Force
			}
			Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

			if (Test-Path $installDir) {
				Remove-Item -Path $installDir -Recurse -Force
			}
			New-Item -ItemType Directory -Path $installDir -Force | Out-Null
			Copy-Item -Path (Join-Path $extractDir "git-cliff-$($this.GitCliffVersion)\git-cliff.exe") -Destination $installDir -Force

			Remove-Item -Path $zipPath -Force
			Remove-Item -Path $extractDir -Recurse -Force

			return [PathEnvironment]::EnsureOnPath($installDir, [System.EnvironmentVariableTarget]::Machine, $false)
		} catch {
			[Logger]::Logger.LogDisplay("FAILURE: $($PSItem.ToString())", "Red")
			return $false
		}
	}

	[void] ReportPath() {
		[Logger]::Logger.LogDisplay("PATH resolution summary:", "Cyan")
		foreach ($tool in @("rustup", "cargo", "rustc", "cl", "wix", "git-cliff")) {
			$resolved = Get-Command $tool -ErrorAction SilentlyContinue
			if ($resolved) {
				[Logger]::Logger.LogDisplay("  $tool -> $($resolved.Source)", "Green")
			} else {
				[Logger]::Logger.LogDisplay("  $tool -> not found on PATH (open a new shell if just installed)", "Red")
			}
		}
	}
}

#endregion
