<#
.SYNOPSIS
Runs the end-to-end update test between two real builds on Windows: the portable zip, and
with -Msi a per-user MSI.

.DESCRIPTION
The portable zip flow is the Linux one in scripts/update-e2e/run.sh run through Git Bash with
`--kinds zip`: it builds an OLD (default 0.90.0) and a NEW (0.91.0) e2e-hooks zip, publishes the
NEW one on a loopback mock release server (GitHub shape, GitLab shape as fallback) signed with a key generated for the run, installs the OLD
one in a temp folder, updates it through the real updater, checks the restart, the rollback copy
and data\, then runs the negative and fallback cases (tampered package, untrusted signing key, older release, GitHub unavailable with the GitLab fallback answering,
a download cut half way and resumed, a new version that never starts and `--rollback-update`),
two running copies installing at once and a portable swap cut off halfway.

With -Msi it also builds both versions as MSI, installs the OLD one PER USER
(`msiexec /i old.msi /qn ALLUSERS=2 MSIINSTALLPERUSER=1`) into the profile of the account running
this script, updates it through the real updater (msiexec started by the app, the relaunch helper
of 15-5), checks the version, the msiexec result and the relaunch, and ALWAYS uninstalls it again,
even on failure. It refuses to run when any Transitus MSI is already installed, and never installs
per machine. Do not use -Msi on a machine whose own Transitus install you care about.
The installer choices ride along: the OLD MSI is installed with SC_DESKTOP=1 SC_STARTMENU=0
START_AT_SIGNIN=1 and the real update must keep the desktop shortcut and the sign-in Run value
without a Start menu shortcut; a second install with the defaults is then updated by msiexec with
the updater's own arguments plus SC_DESKTOP=1 SC_STARTMENU=0, which must win over the remembered
choices. Each uninstall must remove the shortcuts, the Run value and the remembered choices.

The hooks builds only talk to the loopback server and trust only the generated test key; nothing
here touches packaging/keys. The app runs with APPDATA and LOCALAPPDATA pointed at the temp
folder, so the test never reads or writes the account's own Transitus settings or data.

Needs Git Bash (Git for Windows) for the portable part, like the CI runner has, and for -Msi the
WiX tool of scripts/setup-windows-runner.ps1.

.PARAMETER OldVersion
Version of the installed (old) build, default 0.90.0.

.PARAMETER NewVersion
Version of the published (new) build, default 0.91.0.

.PARAMETER OldDist
Folder with the OLD packages already built (`--old-dist` of run.sh), instead of building them.

.PARAMETER MarkdownNotesFile
Markdown notes of the NEW release, embedded in the NEW build (`--markdown-notes-file` of
run.sh). Default: a sample.

.PARAMETER Window
Manual check of the windows instead of all cases: the portable zip only, started with a window,
waiting for Enter. Not with -Msi.

.PARAMETER Msi
Also run the per-user MSI case (installs and uninstalls a product in this account's profile).

.PARAMETER MsiInstallDir
Needs -Msi. Installs the OLD MSI into this folder (`APPLICATIONFOLDER=<path>`), updates it through
the app and checks that the new version runs from the same folder, that the default folder was
never created and that the uninstall removes the folder and the remembered-folder registry value.
The folder must not exist yet.

.PARAMETER LogDir
Folder that receives the logs (command log, server request logs, msiexec logs). Default: in the
temp folder, removed at the end.

.PARAMETER Keep
Keep the temp folder.

.PARAMETER ThirdStart
"1" runs the third failed start of the rollback case, which asks the rollback question: without
an interactive desktop (a service session, as the CI runner) it prints the rollback command; on a
desktop it would be a native dialog nobody answers. Default: "1" when this session is not
interactive, "0" otherwise.

.EXAMPLE
scripts/update-e2e/run.ps1

.EXAMPLE
scripts/update-e2e/run.ps1 -OldVersion 1.7.0 -NewVersion 1.8.0 -OldDist temp/update-e2e/dist-1.7.0 -Window

.EXAMPLE
scripts/update-e2e/run.ps1 -Msi -LogDir update-e2e-logs

.EXAMPLE
scripts/update-e2e/run.ps1 -Msi -MsiInstallDir $env:TEMP\tr-e2e

.NOTES
Author: Rick Wobig
Source: scripts/update-e2e/run.ps1
#>
[CmdletBinding()]
param(
	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$OldVersion = "0.90.0",

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$NewVersion = "0.91.0",

	[Parameter(Mandatory = $false)]
	[switch]$Msi,

	[Parameter(Mandatory = $false)]
	[string]$MsiInstallDir = "",

	[Parameter(Mandatory = $false)]
	[string]$LogDir = "",

	[Parameter(Mandatory = $false)]
	[switch]$Keep,

	[Parameter(Mandatory = $false)]
	[ValidateSet("", "0", "1")]
	[string]$ThirdStart = "",

	[Parameter(Mandatory = $false)]
	[string]$OldDist = "",

	[Parameter(Mandatory = $false)]
	[string]$MarkdownNotesFile = "",

	[Parameter(Mandatory = $false)]
	[switch]$Window
)

#region Script Execution
$startTime = Get-Date
$ErrorActionPreference = "Stop"

try {
	if ($MsiInstallDir -and -not $Msi) {
		throw "-MsiInstallDir needs -Msi"
	}
	if ($Window -and $Msi) {
		throw "-Window checks the portable zip only; leave out -Msi"
	}
	# Before the location changes, and with the slashes Git Bash reads.
	if ($OldDist) {
		$OldDist = (Resolve-Path $OldDist).Path -replace "\\", "/"
	}
	if ($MarkdownNotesFile) {
		$MarkdownNotesFile = (Resolve-Path $MarkdownNotesFile).Path -replace "\\", "/"
	}
	$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
	Set-Location $repoRoot

	$work = Join-Path ([System.IO.Path]::GetTempPath()) ("transitus-update-e2e." + [guid]::NewGuid().ToString("N").Substring(0, 8))
	New-Item -ItemType Directory -Force -Path $work | Out-Null
	if ([string]::IsNullOrEmpty($LogDir)) {
		$LogDir = Join-Path $work "logs"
	}
	New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
	$LogDir = (Resolve-Path $LogDir).Path

	$failed = $false
	try {
		$portable = [PortableFlow]::new($repoRoot, $work, $LogDir, $OldVersion, $NewVersion, $Msi.IsPresent, $ThirdStart)
		$portable.OldDist = $OldDist
		$portable.MarkdownNotesFile = $MarkdownNotesFile
		$portable.Window = $Window.IsPresent
		if (-not $portable.Run()) {
			$failed = $true
		}
		if ($Msi) {
			$msiCase = [MsiCase]::new($work, $LogDir, $OldVersion, $NewVersion, $MsiInstallDir)
			if (-not $msiCase.Run()) {
				$failed = $true
			}
			if (-not [ShortcutCase]::new($msiCase).Run()) {
				$failed = $true
			}
		}
	} finally {
		if ($Keep) {
			[Logger]::Log("kept $work", "Cyan")
		} else {
			Remove-Item -Recurse -Force -Path $work -ErrorAction SilentlyContinue
		}
	}

	if ($failed) {
		[ScriptControl]::StopOnFailure("the update end-to-end test failed (logs: $LogDir)")
	}
	[ScriptControl]::StopExecution($startTime)
} catch {
	[ScriptControl]::StopOnFailure($PSItem.ToString())
}
#endregion

#region Classes
class Logger {
	static [void] Log([string]$message, [string]$color) {
		Write-Host $message -ForegroundColor $color
	}
}

class ScriptControl {
	static [void] StopExecution([datetime]$startTime) {
		$elapsed = (Get-Date) - $startTime
		[Logger]::Log("update e2e passed in $([math]::Round($elapsed.TotalMinutes, 1)) min", "Green")
		Exit 0
	}

	static [void] StopOnFailure([string]$message) {
		[Logger]::Log("FAILURE: $message", "Red")
		Exit 1
	}
}

# The result of one program run.
class RunResult {
	[int]$ExitCode
	[string]$Out
	[string]$Err
}

# Runs programs with an environment, a time limit and a command log.
class Runner {
	[string]$CommandLog
	[hashtable]$Environment

	Runner([string]$commandLog, [hashtable]$environment) {
		$this.CommandLog = $commandLog
		$this.Environment = $environment
	}

	[RunResult] Run([string]$program, [string[]]$arguments, [int]$timeoutSeconds) {
		$info = New-Object System.Diagnostics.ProcessStartInfo
		$info.FileName = $program
		$info.Arguments = (($arguments | ForEach-Object { if ($_ -match "\s") { "`"$_`"" } else { $_ } }) -join " ")
		$info.UseShellExecute = $false
		$info.RedirectStandardOutput = $true
		$info.RedirectStandardError = $true
		$info.CreateNoWindow = $true
		foreach ($key in $this.Environment.Keys) {
			$info.EnvironmentVariables[$key] = [string]$this.Environment[$key]
		}
		$process = [System.Diagnostics.Process]::Start($info)
		$out = $process.StandardOutput.ReadToEndAsync()
		$err = $process.StandardError.ReadToEndAsync()
		$result = [RunResult]::new()
		if (-not $process.WaitForExit($timeoutSeconds * 1000)) {
			$process.Kill()
			$process.WaitForExit()
			$result.ExitCode = 124
		} else {
			$result.ExitCode = $process.ExitCode
		}
		$result.Out = $out.Result.Trim()
		$result.Err = $err.Result.Trim()
		Add-Content -Path $this.CommandLog -Value ("$ $program " + $info.Arguments + "`nexit " + $result.ExitCode + "`nstdout: " + $result.Out + "`nstderr: " + $result.Err)
		return $result
	}
}

# One failed expectation ends the case.
class Assert {
	static [void] Equal([object]$actual, [object]$expected, [string]$what) {
		if ("$actual" -ne "$expected") {
			throw "$what`: expected '$expected', got '$actual'"
		}
	}

	static [void] True([bool]$condition, [string]$what) {
		if (-not $condition) {
			throw $what
		}
	}
}

# The portable zip: the Linux flow of run.sh through Git Bash.
class PortableFlow {
	[string]$RepoRoot
	[string]$Work
	[string]$LogDir
	[string]$OldVersion
	[string]$NewVersion
	[bool]$WithMsi
	[string]$ThirdStart
	[string]$OldDist
	[string]$MarkdownNotesFile
	[bool]$Window

	PortableFlow([string]$repoRoot, [string]$work, [string]$logDir, [string]$oldVersion, [string]$newVersion, [bool]$withMsi, [string]$thirdStart) {
		$this.RepoRoot = $repoRoot
		$this.Work = $work
		$this.LogDir = $logDir
		$this.OldVersion = $oldVersion
		$this.NewVersion = $newVersion
		$this.WithMsi = $withMsi
		$this.ThirdStart = $thirdStart
	}

	# Git Bash, never the WSL launcher in System32.
	static [string] FindBash() {
		$candidates = @()
		$git = Get-Command git.exe -ErrorAction SilentlyContinue
		if ($git) {
			$gitRoot = Split-Path (Split-Path $git.Source)
			$candidates += (Join-Path $gitRoot "bin\bash.exe")
		}
		$candidates += (Join-Path $env:ProgramFiles "Git\bin\bash.exe")
		foreach ($candidate in $candidates) {
			if (Test-Path $candidate) {
				return $candidate
			}
		}
		throw "Git Bash was not found (install Git for Windows); the portable zip flow runs through it"
	}

	[bool] Run() {
		$bash = [PortableFlow]::FindBash()
		$kinds = "zip"
		if ($this.WithMsi) {
			$kinds = "zip,msi"
		}
		$third = $this.ThirdStart
		if ([string]::IsNullOrEmpty($third)) {
			$third = "0"
			if (-not [Environment]::UserInteractive) {
				$third = "1"
			}
		}
		$env:UPDATE_E2E_THIRD_START = $third
		[Logger]::Log("portable zip: $bash scripts/update-e2e/run.sh --kinds $kinds", "Cyan")
		# cargo and the script write progress to stderr; Windows PowerShell 5.1 must not turn
		# those lines into errors (a method-local preference, the script sets Stop).
		$ErrorActionPreference = "Continue"
		# A class method drops unreturned output, so stream run.sh to the job log.
		$options = @()
		if ($this.OldDist) {
			$options += @("--old-dist", $this.OldDist)
		}
		if ($this.MarkdownNotesFile) {
			$options += @("--markdown-notes-file", $this.MarkdownNotesFile)
		}
		if ($this.Window) {
			$options += "--window"
		}
		& $bash "scripts/update-e2e/run.sh" --kinds $kinds --old $this.OldVersion --new $this.NewVersion --work-dir $this.Work --log-dir $this.LogDir $options 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { Write-Host $_.Exception.Message } else { Write-Host "$_" } }
		$exitCode = $LASTEXITCODE
		return ($exitCode -eq 0)
	}
}

# Whether this script's own process is elevated (an administrator, or the SYSTEM account).
class SelfIdentity {
	static [bool] Elevated() {
		$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
		$principal = New-Object Security.Principal.WindowsPrincipal($identity)
		return ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $identity.IsSystem)
	}
}

# The per-user MSI case. Builds and the release come from the run.sh work dir.
class MsiCase {
	[string]$Work
	[string]$LogDir
	[string]$OldVersion
	[string]$NewVersion
	[string]$AppData
	[string]$Exe
	[string]$InstallDir
	[bool]$Leftovers
	[string]$ProductCode
	[object]$Server
	[Runner]$Runner
	[string]$UpgradeCode = "{6F6E2F1A-6B0D-4F0E-9A7A-2F2F6E6F9C11}"

	MsiCase([string]$work, [string]$logDir, [string]$oldVersion, [string]$newVersion, [string]$installDir) {
		$this.Work = $work
		$this.LogDir = $logDir
		$this.OldVersion = $oldVersion
		$this.NewVersion = $newVersion
		$this.AppData = Join-Path $work "msi-appdata"
		if ($installDir) {
			$this.InstallDir = [System.IO.Path]::GetFullPath($installDir).TrimEnd("\")
		}
	}

	# The per-user default folder of the package (the account's own profile, as the installer uses).
	[string] DefaultDir() {
		return (Join-Path $env:LOCALAPPDATA "Programs\Transitus")
	}

	# The InstallFolder value the package remembers for the next install (per-user hive).
	[string] RememberedFolder() {
		$key = Get-ItemProperty -Path "HKCU:\Software\Transitus" -ErrorAction SilentlyContinue
		return [string]$key.InstallFolder
	}

	# The Windows Installer products registered under the Transitus upgrade code, for this user
	# and for the machine.
	[string[]] Products() {
		$installer = New-Object -ComObject WindowsInstaller.Installer
		$codes = @()
		foreach ($code in $installer.RelatedProducts($this.UpgradeCode)) {
			$codes += [string]$code
		}
		return $codes
	}

	# The OLD and the NEW MSI built by run.sh.
	[string[]] Packages() {
		$oldMsi = (Get-ChildItem (Join-Path $this.Work "dist-$($this.OldVersion)") -Filter "transitus-$($this.OldVersion)-windows-*.msi").FullName
		$newMsi = (Get-ChildItem (Join-Path $this.Work "release-dist") -Filter "transitus-$($this.NewVersion)-windows-*.msi").FullName
		[Assert]::True(([bool]$oldMsi -and [bool]$newMsi), "the old and new MSI were not built")
		return @($oldMsi, $newMsi)
	}

	[void] MsiExec([string[]]$arguments, [string]$what) {
		$process = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
		if ($process.ExitCode -notin 0, 3010) {
			throw "$what failed (msiexec exit code $($process.ExitCode))"
		}
	}

	[RunResult] App([string[]]$arguments) {
		return $this.Runner.Run($this.Exe, $arguments, 600)
	}

	[void] StartServer() {
		$serverExe = Join-Path $this.Work "bin\update-e2e-server.exe"
		$ready = Join-Path $this.LogDir "server-msi.ready"
		$log = Join-Path $this.LogDir "server-msi.log"
		$arguments = @(
			"--dist", "`"$(Join-Path $this.Work 'release-dist')`"",
			"--manifest", "`"$(Join-Path $this.Work 'release\release-manifest.json')`"",
			"--version", $this.NewVersion, "--port", "0",
			"--key-dir", "`"$(Join-Path $this.Work 'keys-msi')`"", "--max-seconds", "3000"
		)
		$this.Server = Start-Process -FilePath $serverExe -ArgumentList $arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $ready -RedirectStandardError $log
		$line = $null
		for ($i = 0; $i -lt 150 -and -not $line; $i++) {
			Start-Sleep -Milliseconds 200
			try {
				$stream = [System.IO.File]::Open($ready, "Open", "Read", "ReadWrite")
				$reader = New-Object System.IO.StreamReader($stream)
				$line = $reader.ReadToEnd().Split("`n") | Where-Object { $_ -like "ready *" } | Select-Object -First 1
				$reader.Dispose()
			} catch {
				$line = $null
			}
		}
		[Assert]::True([bool]$line, "the release server never became ready")
		$url = [regex]::Match($line, "url=(\S+)").Groups[1].Value
		$fallbackUrl = [regex]::Match($line, "gitlab_url=(\S+)").Groups[1].Value
		$pubkey = [regex]::Match($line, "pubkey=(.+?) version=").Groups[1].Value
		$this.Runner = [Runner]::new((Join-Path $this.LogDir "commands-msi.log"), @{
				"TRANSITUS_E2E_UPDATE_URL" = $url
				"TRANSITUS_E2E_UPDATE_FALLBACK_URL" = $fallbackUrl
				"TRANSITUS_E2E_UPDATE_PUBKEY" = $pubkey
				"APPDATA" = (Join-Path $this.AppData "Roaming")
				"LOCALAPPDATA" = (Join-Path $this.AppData "Local")
			})
	}

	# `true` when the process of `pid` runs with an elevated token.
	static [bool] IsElevated([int]$processId) {
		if (-not ([System.Management.Automation.PSTypeName]"UpdateE2eToken").Type) {
			Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class UpdateE2eToken {
	[DllImport("advapi32.dll", SetLastError = true)]
	static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
	[DllImport("advapi32.dll", SetLastError = true)]
	static extern bool GetTokenInformation(IntPtr token, int kind, out int value, int length, out int returned);
	[DllImport("kernel32.dll")]
	static extern bool CloseHandle(IntPtr handle);
	public static bool IsElevated(IntPtr process) {
		IntPtr token;
		if (!OpenProcessToken(process, 8, out token)) { return false; }
		try {
			int value; int returned;
			return GetTokenInformation(token, 20, out value, 4, out returned) && value != 0;
		} finally { CloseHandle(token); }
	}
}
"@
		}
		$process = Get-Process -Id $processId
		$tokenType = 'UpdateE2eToken' -as [type]
		return $tokenType::IsElevated($process.Handle)
	}

	[void] StopInstalledApps() {
		if ($this.Exe) {
			Get-Process -Name transitus -ErrorAction SilentlyContinue |
				Where-Object { $_.Path -eq $this.Exe } |
				ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
		}
	}

	[bool] Run() {
		[Logger]::Log("per-user MSI: install $($this.OldVersion), update to $($this.NewVersion)", "Cyan")
		$installed = $false
		try {
			if ($this.Products().Count -gt 0) {
				throw "a Transitus MSI is already installed; the MSI case only runs where none is, so it never touches a real install"
			}
			if ($this.InstallDir) {
				[Assert]::True(-not (Test-Path $this.InstallDir), "the custom install folder $($this.InstallDir) already exists")
				[Assert]::True(-not (Test-Path $this.DefaultDir()), "the default install folder $($this.DefaultDir()) already exists")
				[Assert]::Equal($this.RememberedFolder(), "", "remembered folder before the install")
			}
			$oldMsi = $this.Packages()[0]

			$installed = $true
			$installArguments = @("/i", "`"$oldMsi`"", "/qn", "/norestart", "ALLUSERS=2", "MSIINSTALLPERUSER=1", "/l*v", "`"$(Join-Path $this.LogDir 'msi-install-old.log')`"") + [ShortcutCase]::Chosen
			if ($this.InstallDir) {
				$installArguments += "APPLICATIONFOLDER=`"$($this.InstallDir)`""
			}
			$this.MsiExec($installArguments, "installing the old MSI")
			[ShortcutCase]::Expect($false, $true, $true, "after the install")
			$products = $this.Products()
			[Assert]::Equal($products.Count, 1, "registered Transitus products after the install")
			$this.ProductCode = $products[0]
			$installer = New-Object -ComObject WindowsInstaller.Installer
			$location = [string]$installer.ProductInfo($this.ProductCode, "InstallLocation")
			if ([string]::IsNullOrEmpty($location)) {
				$location = $this.DefaultDir()
			}
			$this.Exe = (Join-Path $location "transitus.exe")
			[Assert]::True((Test-Path $this.Exe), "the per-user install has no transitus.exe at $($this.Exe)")
			if ($this.InstallDir) {
				$this.CheckFolder("after the install")
			}

			$this.StartServer()
			$version = $this.App(@("--version"))
			[Assert]::Equal($version.Out, "transitus $($this.OldVersion)", "installed version before")
			$check = $this.App(@("--check-for-updates", "--json"))
			[Assert]::Equal($check.ExitCode, 10, "--check-for-updates exit code")
			$checkJson = $check.Out | ConvertFrom-Json
			[Assert]::Equal($checkJson.install_kind, "msi_per_user", "install kind")

			$install = $this.App(@("--e2e-update", "install"))
			[Assert]::Equal($install.ExitCode, 0, "--e2e-update install exit code")
			$installJson = $install.Out | ConvertFrom-Json
			[Assert]::Equal($installJson.outcome, "installer_launched", "install outcome")
			# Elevated with no desktop shell in this session (the SYSTEM runner), the relaunch helper refuses to relaunch at all rather than start Transitus elevated; CheckInstalledNew then checks the recorded install result.
			$sessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
			$hasShell = [bool](Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $sessionId })
			if ([SelfIdentity]::Elevated() -and -not $hasShell -and ([string]$installJson.relaunch_helper).StartsWith("failed:")) {
				[Logger]::Log("relaunch refused while elevated without a desktop shell (expected): $($installJson.relaunch_helper)", "Yellow")
			} else {
				[Assert]::True(([bool]$installJson.relaunch_helper -and -not ([string]$installJson.relaunch_helper).StartsWith("failed:")), "the relaunch helper did not start: $($installJson.relaunch_helper)")
			}

			# msiexec runs on its own after the app exits: wait until the new files are in.
			$arrived = $false
			for ($i = 0; $i -lt 150 -and -not $arrived; $i++) {
				Start-Sleep -Seconds 2
				$running = Get-CimInstance Win32_Process -Filter "Name = 'msiexec.exe'" | Where-Object { $_.CommandLine -like "*transitus-$($this.NewVersion)-*" }
				if (-not $running) {
					$arrived = $true
				}
			}
			[Assert]::True($arrived, "msiexec did not finish within 5 minutes")
			$this.CheckInstalledNew()
			[ShortcutCase]::Expect($false, $true, $true, "after the update")
		} catch {
			[Logger]::Log("FAIL msi: $($PSItem.ToString())", "Red")
			return $false
		} finally {
			$this.StopInstalledApps()
			if ($this.Server) {
				Stop-Process -Id $this.Server.Id -Force -ErrorAction SilentlyContinue
			}
			if ($installed) {
				$this.Uninstall()
			}
		}
		if ($this.Leftovers) {
			return $false
		}
		[Logger]::Log("PASS msi", "Green")
		return $true
	}

	# The custom folder is the one registered and remembered, and the default folder was never used.
	[void] CheckFolder([string]$when) {
		$products = $this.Products()
		[Assert]::Equal($products.Count, 1, "registered Transitus products $when")
		$installer = New-Object -ComObject WindowsInstaller.Installer
		$location = ([string]$installer.ProductInfo($products[0], "InstallLocation")).TrimEnd("\")
		[Assert]::Equal($location, $this.InstallDir, "InstallLocation $when")
		[Assert]::Equal($this.RememberedFolder().TrimEnd("\"), $this.InstallDir, "remembered folder $when")
		[Assert]::True((Test-Path (Join-Path $this.InstallDir "transitus.exe")), "no transitus.exe in $($this.InstallDir) $when")
		[Assert]::True(-not (Test-Path $this.DefaultDir()), "the default folder $($this.DefaultDir()) exists $when")
	}

	[void] CheckInstalledNew() {
		$version = $this.App(@("--version"))
		[Assert]::Equal($version.Out, "transitus $($this.NewVersion)", "installed version after the update")
		if ($this.InstallDir) {
			$this.CheckFolder("after the update")
		}

		# The msiexec result of the record: the verbose log is the evidence.
		$updates = Join-Path $this.AppData "Local\Transitus\updates"
		$log = Get-ChildItem $updates -Filter "*.log" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
		[Assert]::True([bool]$log, "no msiexec log in $updates")
		Copy-Item $log.FullName (Join-Path $this.LogDir "msi-update-msiexec.log")
		[Assert]::True([bool](Select-String -Path $log.FullName -Pattern "MainEngineThread is returning 0" -Quiet), "msiexec did not end with 0")

		# The relaunch by the helper: a new Transitus process of the installed executable,
		# not elevated unless this script is. Checkable only where a desktop shows the app.
		$relaunched = $null
		for ($i = 0; $i -lt 30 -and -not $relaunched; $i++) {
			Start-Sleep -Seconds 2
			$relaunched = Get-Process -Name transitus -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $this.Exe } | Select-Object -First 1
		}
		if ($relaunched) {
			[Logger]::Log("relaunched by the helper (pid $($relaunched.Id))", "Green")
			if (-not [SelfIdentity]::Elevated()) {
				[Assert]::True(-not [MsiCase]::IsElevated($relaunched.Id), "the relaunched app is elevated")
			} else {
				[Logger]::Log("this script runs elevated, so the relaunched app is not checked for elevation", "Yellow")
			}
			$this.StopInstalledApps()
		} else {
			[Logger]::Log("no relaunched app seen (a service session has no desktop); the record stays for the next start", "Yellow")
			$status = $this.App(@("--e2e-update", "status"))
			$statusJson = $status.Out | ConvertFrom-Json
			[Assert]::Equal($statusJson.msi_result.result, "succeeded", "the 15-3 install result")
			[Assert]::Equal($statusJson.msi_result.version, $this.NewVersion, "the 15-3 install result version")
		}
	}

	[void] Uninstall() {
		$this.StopInstalledApps()
		foreach ($code in $this.Products()) {
			try {
				$this.MsiExec(@("/x", $code, "/qn", "/norestart", "/l*v", "`"$(Join-Path $this.LogDir 'msi-uninstall.log')`""), "uninstalling $code")
			} catch {
				[Logger]::Log("could not uninstall ${code}: $($PSItem.ToString())", "Red")
			}
		}
		if ($this.Products().Count -gt 0) {
			[Logger]::Log("A Transitus MSI is still installed; remove it with: msiexec /x <product code>", "Red")
		}
		if ($this.InstallDir -and ((Test-Path $this.InstallDir) -or $this.RememberedFolder())) {
			[Logger]::Log("FAIL msi: the uninstall left $($this.InstallDir) or the remembered folder value (HKCU:\Software\Transitus) behind", "Red")
			$this.Leftovers = $true
		}
		try {
			[ShortcutCase]::ExpectRemoved("after the uninstall")
		} catch {
			[Logger]::Log("FAIL msi: $($PSItem.ToString())", "Red")
			$this.Leftovers = $true
		}
	}
}

# The installer choices per user: the Start menu and desktop shortcuts, the sign-in Run value
# and the HKCU:\Software\Transitus values that remember them for the next install. MsiCase installs
# with Chosen and checks that the real update keeps them; Run checks the defaults and that a
# property given on the update command line wins over the remembered value.
class ShortcutCase {
	[MsiCase]$Msi

	static [string[]]$Chosen = @("SC_DESKTOP=1", "SC_STARTMENU=0", "START_AT_SIGNIN=1")
	# What crates/transitus-update/src/install/msi.rs passes to msiexec for a per-user update.
	static [string[]]$UpdaterArguments = @("/passive", "/norestart", "ALLUSERS=2", "MSIINSTALLPERUSER=1")
	static [string[]]$Remembered = @("StartMenuShortcut", "DesktopShortcut", "StartAtSignIn", "LaunchAfterInstall")

	ShortcutCase([MsiCase]$msi) {
		$this.Msi = $msi
	}

	static [string] StartMenuLink() {
		return (Join-Path ([Environment]::GetFolderPath("Programs")) "Transitus.lnk")
	}

	static [string] DesktopLink() {
		return (Join-Path ([Environment]::GetFolderPath("DesktopDirectory")) "Transitus.lnk")
	}

	static [string] RunValue() {
		$run = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue
		return [string]$run.Transitus
	}

	static [string] RememberedValue([string]$name) {
		$key = Get-ItemProperty -Path "HKCU:\Software\Transitus" -ErrorAction SilentlyContinue
		return [string]$key.$name
	}

	static [string] Flag([bool]$on) {
		if ($on) {
			return "1"
		}
		return "0"
	}

	# The shortcuts and the Run value exist exactly for the choices that are on, and the
	# remembered values say so.
	static [void] Expect([bool]$startMenu, [bool]$desktop, [bool]$signIn, [string]$when) {
		[Assert]::Equal((Test-Path ([ShortcutCase]::StartMenuLink())), $startMenu, "Start menu shortcut $([ShortcutCase]::StartMenuLink()) $when")
		[Assert]::Equal((Test-Path ([ShortcutCase]::DesktopLink())), $desktop, "desktop shortcut $([ShortcutCase]::DesktopLink()) $when")
		[Assert]::Equal([bool][ShortcutCase]::RunValue(), $signIn, "sign-in Run value $when")
		[Assert]::Equal([ShortcutCase]::RememberedValue("StartMenuShortcut"), [ShortcutCase]::Flag($startMenu), "remembered StartMenuShortcut $when")
		[Assert]::Equal([ShortcutCase]::RememberedValue("DesktopShortcut"), [ShortcutCase]::Flag($desktop), "remembered DesktopShortcut $when")
		[Assert]::Equal([ShortcutCase]::RememberedValue("StartAtSignIn"), [ShortcutCase]::Flag($signIn), "remembered StartAtSignIn $when")
	}

	static [void] ExpectRemoved([string]$when) {
		[Assert]::True(-not (Test-Path ([ShortcutCase]::StartMenuLink())), "the Start menu shortcut is left $when")
		[Assert]::True(-not (Test-Path ([ShortcutCase]::DesktopLink())), "the desktop shortcut is left $when")
		[Assert]::Equal([ShortcutCase]::RunValue(), "", "sign-in Run value $when")
		foreach ($name in [ShortcutCase]::Remembered) {
			[Assert]::Equal([ShortcutCase]::RememberedValue($name), "", "remembered $name $when")
		}
	}

	[bool] Run() {
		[Logger]::Log("per-user MSI choices: default install, then an update that overrides them", "Cyan")
		$installed = $false
		try {
			if ($this.Msi.Products().Count -gt 0) {
				throw "a Transitus MSI is still installed; the choices case only runs where none is"
			}
			$packages = $this.Msi.Packages()

			$installed = $true
			$this.Msi.MsiExec(@("/i", "`"$($packages[0])`"", "/qn", "/norestart", "ALLUSERS=2", "MSIINSTALLPERUSER=1", "/l*v", "`"$(Join-Path $this.Msi.LogDir 'msi-choices-install.log')`""), "installing the old MSI with the default choices")
			[ShortcutCase]::Expect($true, $false, $false, "after a default install")
			[Assert]::Equal([ShortcutCase]::RememberedValue("LaunchAfterInstall"), "1", "remembered LaunchAfterInstall after a default install")

			$update = @("/i", "`"$($packages[1])`"") + [ShortcutCase]::UpdaterArguments + @("SC_DESKTOP=1", "SC_STARTMENU=0", "/l*v", "`"$(Join-Path $this.Msi.LogDir 'msi-choices-update.log')`"")
			$this.Msi.MsiExec($update, "updating with SC_DESKTOP=1 SC_STARTMENU=0")
			[ShortcutCase]::Expect($false, $true, $false, "after an update with SC_DESKTOP=1 SC_STARTMENU=0")
		} catch {
			[Logger]::Log("FAIL msi choices: $($PSItem.ToString())", "Red")
			return $false
		} finally {
			if ($installed) {
				$this.Msi.Uninstall()
			}
		}
		if ($this.Msi.Leftovers) {
			return $false
		}
		[Logger]::Log("PASS msi choices", "Green")
		return $true
	}
}
#endregion
