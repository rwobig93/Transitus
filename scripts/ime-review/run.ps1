<#
.SYNOPSIS
	IME review runner for Windows (12-58): prints the input method environment, writes it with a
	results template to a new output folder and starts the app with the IME trace on.

.DESCRIPTION
	The steps and the expected results are in docs/dev/ime-review.md. The results template is
	scripts/ime-review/results-template.md, shared with the Linux runner scripts/ime-review/run.sh.
	After each step press Ctrl+Shift+F12 in a terminal: the trace so far is appended to
	ime-trace.txt in the output folder.

.PARAMETER Platform
	Matrix row for the results template. Default: "Windows 11 + MS-IME (Japanese)".

.PARAMETER Connect
	ssh:<host>:<port> or telnet:<host>:<port>, opened at startup (debug builds only).

.PARAMETER Binary
	A built transitus.exe. Default: cargo build -p transitus-app (debug) and target/debug/transitus.exe.

.PARAMETER OutDir
	Parent output folder. Default: target/ime-review.

.PARAMETER EnvOnly
	Print the environment and write the template without starting the app.

.EXAMPLE
	scripts/ime-review/run.ps1 -Connect ssh:test-host:22

.NOTES
	Author: Rick Wobig
	Source: scripts/ime-review/run.ps1
#>
[CmdletBinding()]
param(
	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$Platform = "Windows 11 + MS-IME (Japanese)",

	[Parameter(Mandatory = $false)]
	[ValidatePattern("^(ssh|telnet):[^:]+:\d+$")]
	[string]$Connect,

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$Binary,

	[Parameter(Mandatory = $false)]
	[ValidateNotNullOrEmpty()]
	[string]$OutDir = "target/ime-review",

	[Parameter(Mandatory = $false)]
	[switch]$EnvOnly
)

#region Script Execution

try {
	$startTime = Get-Date
	$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
	Set-Location $repoRoot
	$review = [ImeReview]::new($OutDir, $Platform)
	$review.WriteEnvironment()
	$review.WriteTemplate()
	if ($EnvOnly) {
		[ScriptControl]::StopExecution($startTime, 0)
	}
	if (-not $Binary) {
		$Binary = $review.Build()
	}
	[ScriptControl]::StopExecution($startTime, $review.RunApp($Binary, $Connect))
}
catch {
	[ScriptControl]::StopOnFailure($PSItem.ToString())
}

#endregion

#region Classes

class Logger {
	static [void] LogDisplay([string]$message, [string]$color) {
		Write-Host $message -ForegroundColor $color
	}
}

class ScriptControl {
	static [void] StopExecution([datetime]$startTime, [int]$exitCode) {
		$elapsed = (Get-Date) - $startTime
		[Logger]::LogDisplay("Done in $([int]$elapsed.TotalSeconds) s", "DarkGray")
		Exit $exitCode
	}

	static [void] StopOnFailure([string]$message) {
		[Logger]::LogDisplay("FAILURE: $message", "Red")
		Exit 1
	}
}

class ImeReview {
	[string]$Out
	[string]$Platform

	ImeReview([string]$outDir, [string]$platform) {
		$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
		$folder = New-Item -ItemType Directory -Force -Path (Join-Path $outDir "$env:COMPUTERNAME-$stamp")
		$this.Out = $folder.FullName
		$this.Platform = $platform
	}

	# The OS build and every enabled language with its input methods (keyboard layouts and IMEs).
	[void] WriteEnvironment() {
		$os = Get-CimInstance Win32_OperatingSystem
		$lines = @(
			"date: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))",
			"os: $($os.Caption) $($os.Version) (build $($os.BuildNumber))"
		)
		foreach ($language in Get-WinUserLanguageList) {
			$lines += "language $($language.LanguageTag): $($language.InputMethodTips -join ', ')"
		}
		$override = Get-WinDefaultInputMethodOverride
		$lines += "default input method override: $(if ($override) { ($override | Out-String).Trim() } else { '<none>' })"
		$lines | Tee-Object -FilePath (Join-Path $this.Out "environment.txt") | Write-Host
	}

	[void] WriteTemplate() {
		$template = Get-Content -Raw -Path "scripts/ime-review/results-template.md"
		$template = $template.Replace("{{PLATFORM}}", $this.Platform).Replace("{{DATE}}", (Get-Date -Format "yyyy-MM-dd"))
		$path = Join-Path $this.Out "results.md"
		[System.IO.File]::WriteAllText($path, $template)
		[Logger]::LogDisplay("== results template: $path", "Cyan")
	}

	# Builds the debug app (quick connect works in debug builds only); returns the binary path.
	[string] Build() {
		& cargo build --locked -p transitus-app
		if ($LASTEXITCODE -ne 0) {
			throw "cargo build failed ($LASTEXITCODE)"
		}
		return "target/debug/transitus.exe"
	}

	# Starts the app with the trace on and waits for it to exit; returns its exit code.
	[int] RunApp([string]$binary, [string]$connect) {
		$env:TRANSITUS_DEBUG_IME = "1"
		$env:TRANSITUS_DEBUG_IME_OUT = Join-Path $this.Out "ime-trace.txt"
		if ($connect) {
			$env:TRANSITUS_DEV_QUICK_CONNECT = $connect
		}
		$log = Join-Path $this.Out "app.log"
		$exe = (Resolve-Path $binary).Path
		[Logger]::LogDisplay("== starting $exe; press Ctrl+Shift+F12 in a terminal after each step", "Cyan")
		$process = Start-Process -FilePath $exe -NoNewWindow -PassThru -Wait `
			-RedirectStandardOutput $log -RedirectStandardError "$log.err"
		[Logger]::LogDisplay("== app exited ($($process.ExitCode)); trace: $env:TRANSITUS_DEBUG_IME_OUT, log: $log", "Green")
		return $process.ExitCode
	}
}

#endregion
