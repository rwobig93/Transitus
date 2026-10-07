<#
.SYNOPSIS
    Performance review harness runner for Windows (11-2): runs the ignored perf tests in
    release mode and writes raw output plus the extracted PERF lines to the output folder.

.DESCRIPTION
    Thresholds live in temp/performance-review/report.md; nothing here asserts on a number.
    Suites: term, script, app, idle (host-native), vnc and rdp (Docker servers, delegated to the bash
    scripts through Git Bash). The Linux counterpart is scripts/perf-review/run-linux.sh.

.PARAMETER Suite
    One or more of term, script, app, idle (12-25 idle CPU breakdown), vnc, rdp. Default: term, script, app.

.PARAMETER OutDir
    Output folder, default target/perf-review.

.EXAMPLE
    scripts/perf-review/run.ps1 -Suite term,app
#>
[CmdletBinding()]
param(
    [ValidateSet('term', 'script', 'app', 'idle', 'vnc', 'rdp')]
    [string[]]$Suite = @('term', 'script', 'app'),
    [string]$OutDir = 'target/perf-review'
)

$ErrorActionPreference = 'Stop'

class PerfSuite {
    [string]$Name
    [string[]]$CargoArgs

    PerfSuite([string]$name, [string[]]$cargoArgs) {
        $this.Name = $name
        $this.CargoArgs = $cargoArgs
    }

    # Runs the suite in release mode; returns $true on success.
    [bool] Run([string]$outDir) {
        $raw = Join-Path $outDir "$($this.Name)-windows.raw.txt"
        Write-Host "== $($this.Name) -> $raw"
        $arguments = @('test', '--release', '--locked') + $this.CargoArgs +
            @('--', '--ignored', '--nocapture', '--test-threads=1')
        # cargo writes progress to stderr; keep both streams in the raw file. Windows PowerShell
        # 5.1 turns native stderr lines into error records, which must not stop the run.
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & cargo @arguments *> $raw
        $ErrorActionPreference = $previous
        if ($LASTEXITCODE -ne 0) {
            Write-Host "FAIL $($this.Name): see $raw"
            return $false
        }
        Select-String -Path $raw -Pattern 'PERF .*', '200x60 full frame build.*' |
            ForEach-Object { $_.Matches[0].Value } |
            Tee-Object -FilePath (Join-Path $outDir "$($this.Name)-windows.perf.txt")
        return $true
    }
}

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot '..\..')
Set-Location $repoRoot
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# One process per app test: memory readings of the leak run must not inherit the heap of the
# 50-session stress test.
$appTests = @(
    'perf_telnet_input_to_grid_latency', 'perf_ssh_input_to_grid_latency',
    'perf_session_memory_with_full_scrollback', 'perf_fifty_concurrent_ssh_sessions',
    'perf_open_close_thousand_tabs'
)
$appSuites = @($appTests | ForEach-Object {
        [PerfSuite]::new("app-$($_ -replace '^perf_', '')", @('-p', 'transitus-app', '--bin', 'transitus', $_))
    })
# The existing 4-2 measurement of a full 200x60 frame build (T6b); not modified.
$appSuites += [PerfSuite]::new('app-frame', @('-p', 'transitus-app', '--bin', 'transitus', 'full_screen_build'))

$suites = @{
    term   = @([PerfSuite]::new('term', @('-p', 'transitus-term', '--test', 'perf_review')))
    script = @([PerfSuite]::new('script', @('-p', 'transitus-script', '--test', 'perf_review')))
    app    = $appSuites
    idle   = @(
        [PerfSuite]::new('app-idle_cpu_breakdown', @('-p', 'transitus-app', '--bin', 'transitus', 'perf_idle_cpu_breakdown')),
        [PerfSuite]::new('app-fifty_concurrent_ssh_sessions', @('-p', 'transitus-app', '--bin', 'transitus', 'perf_fifty_concurrent_ssh_sessions'))
    )
}

$failed = $false
foreach ($name in $Suite) {
    if ($name -in 'vnc', 'rdp') {
        $env:PERF_OUT_DIR = (Resolve-Path $OutDir).Path
        & bash "scripts/perf-review/run-$name.sh"
        if ($LASTEXITCODE -ne 0) { $failed = $true }
        continue
    }
    foreach ($item in $suites[$name]) {
        if (-not $item.Run($OutDir)) { $failed = $true }
    }
}
if ($failed) { exit 1 }
