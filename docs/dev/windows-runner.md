# Windows shell-executor GitLab Runner setup

Audience: developers

This page registers the `windows`-tagged GitLab Runner that builds the MSI and zip packages and runs the Windows lint and test jobs. It uses GitLab's shell executor (not Docker): jobs run directly on the host, so the host itself needs the Rust toolchain, MSVC C++ toolchain, WiX and cargo-about pre-installed once, ahead of time

## Prerequisites

- Windows 11 or Windows Server host with administrator access
- [winget](https://learn.microsoft.com/en-us/windows/package-manager/winget/) available (bundled with current Windows, or install "App Installer" from the Microsoft Store)
- A checkout of this repository, so the setup script can read `rust-toolchain.toml`
- [GitLab Runner](https://docs.gitlab.com/runner/install/windows.html) installed as a Windows service
- [Git for Windows](https://gitforwindows.org/) with its bash (`bash.exe` next to `git.exe` or under `%ProgramFiles%\Git\bin`). The setup script does not install it. No CI job needs it; the local update end-to-end check (a release check, not run by CI) runs the portable zip flow of `scripts/update-e2e/run.sh` through it, and `run.ps1` stops with "Git Bash was not found" without it. The WSL `bash.exe` in `System32` is not used. `run.ps1 -Msi` also installs and uninstalls a per-user MSI in the current user's profile, see [the test README](../../scripts/update-e2e/README.md#safety)

## 1. Run the host setup script

From a checkout of this repository, in an elevated PowerShell session:

```powershell
scripts\setup-windows-runner.ps1
```

Before it installs any tool, the script restricts write access on `C:\ProgramData\transitus-ci` and `C:\ProgramData\transitus-ci\tools` to `SYSTEM` and `Administrators` (`Users` may read and run): the folder holds programs on the machine `PATH` and the script of a `SYSTEM` task, and the inherited rules of `ProgramData` would let any local user add files. It warns about every item owned by another account, removes the `wix`, `cargo-about` or `git-cliff` folder holding one (all of them when `transitus-ci` or `tools` itself belongs to another account) so that the tool is installed again from the checked download, and stops before installing anything when the protection fails. A junction or link below those folders stops it too

This installs (or repairs, if re-run):

- `rustup` and the Rust channel pinned in `rust-toolchain.toml`, plus its `clippy`/`rustfmt` components
- machine-level access to that Rust install for the runner service. `rustup` is installed per user, so its homes and `cargo\bin` directory sit in the setup user's profile and user `PATH`, which a `gitlab-runner` service running as `NT AUTHORITY\SYSTEM` (or any account other than the setup user) cannot see. When the script finds such a service (`Win32_Service` `gitlab-runner`) it sets the machine `RUSTUP_HOME` (from `rustup show home`) and `CARGO_HOME` (the parent of the `cargo.exe` directory in use) and adds that `cargo\bin` directory to the machine `PATH`. Nothing changes when the service is missing or runs as the setup user
- the Visual Studio Build Tools C++ workload (`Microsoft.VisualStudio.Workload.VCTools`), and adds the resolved MSVC toolset's `bin\Hostx64\x64` directory to the machine `PATH` so `cl.exe` is directly resolvable without a Developer Command Prompt
- the .NET SDK (`Microsoft.DotNet.SDK.10`, the current LTS), needed to run `dotnet tool install --tool-path` - a host with only a .NET *runtime* on `PATH` (no SDK) is detected and upgraded, not mistaken for one already satisfying this step
- WiX v5 as a `dotnet` tool installed with `--tool-path` into the machine tools folder (`C:\ProgramData\transitus-ci\tools\wix`), which is added to the machine `PATH` so the runner service (running as `NT AUTHORITY\SYSTEM`) can resolve `wix`; an existing `--global` install in a user profile is left alone
- the WiX extensions `WixToolset.UI.wixext` (the installer wizard) and `WixToolset.Util.wixext` (its console-free registry write) at the same version (`wix build -ext WixToolset.UI.wixext/5.0.2 -ext WixToolset.Util.wixext/5.0.2`). They go into WiX's machine-wide extension cache, `%CommonProgramFiles%\WixToolset\extensions`, which every account including SYSTEM searches; `wix extension add -g` would only reach the setup user's profile
- `cargo-about`, downloaded as a pinned, sha256-verified release binary (`cargo xtask package` runs `cargo about generate` for the third-party notices, so `package:windows` needs it for both the MSI and the zip)
- the weekly `Transitus CI target cleanup` scheduled task (see [Stale target cleanup](#5-stale-target-cleanup))

The script is idempotent: re-running it after a partial or failed run only performs the steps still needed, and does not reinstall tools already at the pinned version

To preview what the script would do without changing the host, run it with `-WhatIf`:

```powershell
scripts\setup-windows-runner.ps1 -WhatIf
```

At the end the script prints a `PATH` summary resolved the way the service sees it (machine `PATH` plus machine `RUSTUP_HOME`/`CARGO_HOME`, not your shell's `PATH`) and warns in red when the service would not find `cargo`

After the script installs anything for the first time, open a new shell and restart the `gitlab-runner` service (`Restart-Service gitlab-runner`) so the updated machine environment is picked up; the script prints this reminder whenever it changed a machine-level setting but does not restart the service itself

## 2. Verify the toolchain

In a new shell:

```powershell
rustup --version
cargo --version
rustc --version
cl
dotnet --list-sdks
wix --version
cargo-about --version
```

`rustc --version` must contain the channel pinned in `rust-toolchain.toml`. `cl` with no arguments prints the MSVC compiler banner if it resolved correctly

## 3. Register the runner

Register the GitLab Runner with the `windows` tag so the jobs targeting Windows land on this host:

```powershell
gitlab-runner register `
  --url "https://gitlab.wobig.tech" `
  --registration-token "<token from Settings > CI/CD > Runners>" `
  --executor "shell" `
  --shell "powershell" `
  --tag-list "windows" `
  --description "transitus-windows-runner"
```

Get the registration token from the project's **Settings > CI/CD > Runners** page in GitLab before running this command

## 4. Confirm the runner is live

- In GitLab, **Settings > CI/CD > Runners** should show the new runner online with the `windows` tag
- Trigger (or wait for) a pipeline job tagged `windows` and confirm it picks up this runner and its build succeeds

## 5. Stale target cleanup

The setup script registers a weekly scheduled task, `Transitus CI target cleanup`, as a backstop for jobs cancelled or killed before their own `after_script` target cleanup ran. It runs as `NT AUTHORITY\SYSTEM` every Sunday at 03:00 (and at the next start if the host was off) and removes `<builds-root>\*\*\applications\transitus\target` directories where nothing was written in the last 2 days. Other projects' build directories and the Cargo registry are never touched

- The sweep script is written by the setup script to `C:\ProgramData\transitus-ci\tools\cleanup-stale-targets.ps1`; each run appends to `cleanup-stale-targets.log` next to it
- The builds root defaults to `C:\GitLab-Runner\builds`; pass `-BuildsRoot` to the setup script if the runner uses another directory
- Activity is judged from the newest write time of the `target` directory and its entries two levels down, so a target with a build in progress is kept
- Paths are built only from the fixed builds root and the literal `applications\transitus\target` suffix, and anything reached through a junction or symlink is skipped
- Re-running the setup script rewrites the script and re-registers the task only when either differs; otherwise it reports the task as already present and up to date

Install or update the task (elevated PowerShell, from a checkout of this repository):

```powershell
scripts\setup-windows-runner.ps1
```

Preview what the sweep would remove, without deleting anything:

```powershell
C:\ProgramData\transitus-ci\tools\cleanup-stale-targets.ps1 -WhatIf
```

Run the task on demand, then read the result:

```powershell
Start-ScheduledTask -TaskName "Transitus CI target cleanup"
Get-ScheduledTaskInfo -TaskName "Transitus CI target cleanup"
Get-Content C:\ProgramData\transitus-ci\tools\cleanup-stale-targets.log -Tail 20
```

Remove the task (and optionally its script and log):

```powershell
Unregister-ScheduledTask -TaskName "Transitus CI target cleanup" -Confirm:$false
Remove-Item C:\ProgramData\transitus-ci\tools\cleanup-stale-targets.ps1, C:\ProgramData\transitus-ci\tools\cleanup-stale-targets.log
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `cl` not found after setup | New MSVC PATH entry not yet picked up by the current shell/service | Open a new shell, or restart the `gitlab-runner` service |
| CI jobs fail with `The term 'cargo' is not recognized` although `cargo` works in an interactive shell | `rustup` is installed per user, so `cargo` is only on the setup user's `PATH` and the SYSTEM `gitlab-runner` service cannot see it | Re-run the setup script elevated (it sets the machine `RUSTUP_HOME`, `CARGO_HOME` and `PATH`), then restart the `gitlab-runner` service |
| `wix` not found after setup, or `package:windows` fails with "failed to spawn `wix`" | The machine tools folder `...\transitus-ci\tools\wix` is not yet on the current shell's or service's `PATH`, or WiX was only installed with `--global` in a user profile, which the SYSTEM service cannot see | Re-run the setup script, then open a new shell and restart the `gitlab-runner` service; the script adds the folder to the machine `PATH` permanently |
| `package:windows` fails with `error WIX0144: The extension 'WixToolset.UI.wixext/5.0.2'` (or `WixToolset.Util.wixext/5.0.2`) `could not be found` | The runner was set up before the installer needed that extension | Re-run the setup script; it adds the missing extensions to `%CommonProgramFiles%\WixToolset\extensions`, no service restart needed |
| `winget install` fails with a source/agreement prompt | First-ever `winget` run on the host needs the source agreements accepted interactively once | Run any `winget install` command manually once, accept the prompt, then re-run the setup script |
| Setup script reports a Rust channel mismatch after a `rust-toolchain.toml` bump | The runner host has a stale toolchain | Re-run `scripts\setup-windows-runner.ps1`; it calls `rustup show` from the repo root, which installs whatever channel the checked-out `rust-toolchain.toml` currently pins |
| Cleanup task registration fails with access denied | The setup script was not run from an elevated session | Re-run `scripts\setup-windows-runner.ps1` in an elevated PowerShell |
| Setup stops with `Protecting the tools folder failed` | The session is not elevated, or a junction or link lies below `C:\ProgramData\transitus-ci` | Run the script in an elevated PowerShell; for a link, check where it points, delete the link and re-run |
| Setup warns that an item is owned by another account | A file or folder below `C:\ProgramData\transitus-ci` was created by an account other than `SYSTEM`, `Administrators` or yours | Find out who created it and why before you trust this host; the script removes the affected tool folder and resets the ownership of everything else, so also check files it names outside those folders |
