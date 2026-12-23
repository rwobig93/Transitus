# Update end-to-end test between two real builds

Audience: maintainers

This test checks that the self-updater works from one real build to the next, per install type. `run.sh` (Linux, and the Windows zip in Git Bash) and `run.ps1` (Windows, adds the MSI) build an old and a new version of Transitus with the e2e update hooks, publish the new one as a locally signed release on a loopback mock release server (GitHub shape first, GitLab shape as the fallback) and update the old install through the real updater code

## What a run does

1. Builds `update-e2e-server` (`crates/transitus-update/src/bin/update-e2e-server.rs`, feature `e2e-test-hooks`)
2. Builds the old (default `0.90.0`) and new (`0.91.0`) packages with `cargo xtask package <kind> --version <v> --e2e-update-hooks`
3. Writes the real `release-manifest.json` for the new version with `cargo xtask release-manifest`; kinds the host does not build are placeholder files, because the manifest needs every kind and a client only downloads its own
4. Per install type, starts the server (a fresh test key every time), installs the old package in a temp folder, runs the cases below and asserts `--version`, the rollback copy and that `data/` is unchanged

| Kind | Where | Update |
|------|-------|--------|
| tarball | Linux | extract, `transitus --e2e-update install`, restart; rollback copy `.transitus-update/rollback-<old>/` |
| AppImage | Linux | the same; rollback copy `<file>.previous`; runs with `APPIMAGE_EXTRACT_AND_RUN=1` and asserts the runtime still sets `APPIMAGE`/`APPDIR` (the install type must be `appimage`) |
| deb | Linux | `apt install` of the old deb in a container; the update is download only (`manual_install`), its file is compared with the published hash, then `apt install` of it |
| zip | Windows (Git Bash) | the tarball flow with `transitus.exe` |
| MSI | Windows, `run.ps1 -Msi` | per-user install with `msiexec /i old.msi /qn ALLUSERS=2 MSIINSTALLPERUSER=1`, update through msiexec and the relaunch helper, always uninstalled; `-MsiInstallDir <path>` installs the old MSI with `APPLICATIONFOLDER=<path>` and asserts the new version runs from there, the default folder was never created and the uninstall removes the folder and the remembered `HKCU\Software\Transitus` value |

`ShortcutCase` (MSI installer choices, `run.ps1 -Msi` only) runs per user after the main MSI case. The main case installs with `SC_DESKTOP=1 SC_STARTMENU=0 START_AT_SIGNIN=1` and checks that the real update keeps those choices. `ShortcutCase` asserts:

- the defaults: after installing the old MSI, the Start menu shortcut is on, the desktop shortcut and the sign-in Run value are off, and `LaunchAfterInstall` is remembered as `1`
- the update: msiexec runs with the updater's arguments plus `SC_DESKTOP=1 SC_STARTMENU=0`, and the command-line properties win over the remembered `StartMenuShortcut` and `DesktopShortcut` values (Start menu off, desktop on)
- the uninstall: both shortcuts, the `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Transitus` value and the remembered `HKCU\Software\Transitus` values (`StartMenuShortcut`, `DesktopShortcut`, `StartAtSignIn`, `LaunchAfterInstall`) are gone

Negative cases run on the portable archive (tarball on Linux, zip on Windows), each asserting the old version still runs and its files are unchanged:

- `tamper-asset`: a package that does not match the signed hash is refused
- `rogue-key`: a manifest signed by a key the client does not trust is refused before any package is downloaded
- `older-version`: an older release is not offered (`--check-for-updates` reports `up_to_date`)
- `drop-mid-download`: the first download is cut half way and fails, the second resumes with a `Range` request; with `no-range` the server ignores `Range` and the retry downloads the whole file again
- `github-unavailable` (server fault, not scripted as a case): the GitHub-shaped release answers 500 and a client with `TRANSITUS_E2E_UPDATE_FALLBACK_URL` falls back to the GitLab-shaped one; the server prints both URLs (`url=` and `gitlab_url=`) on its ready line
- failed start: `--e2e-crash-on-start` after an update; the new files stay in place (nothing is reverted without an answer), the third start prints `transitus --rollback-update` when no dialog is possible, and `--rollback-update` restores the old version

Every run also checks `transitus --check-for-updates --json`: `available` (exit 10) before the update and `up_to_date` (exit 0) after

## Running it

```bash
scripts/update-e2e/run.sh                         # Linux: tarball, AppImage, deb (deb in a Docker container)
scripts/update-e2e/run.sh --kinds tarball         # one kind (and the negative cases)
scripts/update-e2e/run.sh --deb-mode local        # deb with apt on THIS machine: only in a disposable container, as root
scripts/update-e2e/run.sh --kinds zip             # Windows, in Git Bash
```

```powershell
scripts\update-e2e\run.ps1                        # Windows: the portable zip (through Git Bash)
scripts\update-e2e\run.ps1 -Msi                   # also installs and uninstalls a per-user MSI
scripts\update-e2e\run.ps1 -Msi -MsiInstallDir $env:TEMP\tr-e2e   # the same MSI case into a custom folder
```

Options of both scripts: `--old/--new` (`-OldVersion/-NewVersion`), `--log-dir` (`-LogDir`), `--keep` (`-Keep`); `run.sh` also has `--old-dist`/`--new-dist` to reuse built packages, `--with-tests` (the hooks unit tests and the release guard test of `transitus-app`) and `--deb-image`. The first full run builds two release versions and takes a long time; the packages land in `target/package/dist` and the copies of this run are removed from there again

The logs are the command log (`commands.log`: every app run with exit code, stdout and stderr) and one request log per server (`server-N.log`, one line per request with the `Range` header, the status and any fault)

## Safety

- Only e2e hooks builds take part: they talk to `127.0.0.1` only (never through a proxy) and trust only the one test key of the run, replacing the release keys (`crates/transitus-update/src/e2e.rs`). The server writes only the public key, to the run's temp folder, never to the repository or `packaging/keys/`
- Every run lives in one temp folder (and, for the deb, a container) that is removed at exit, also on failure; servers are stopped in a trap
- The MSI case installs per user into the profile of the account that runs it, refuses to start when any Transitus MSI is installed, uninstalls in a `finally` block and never installs per machine. The choices case (`ShortcutCase`) also refuses to start while any Transitus MSI is installed and uninstalls in a `finally` block after its own install. Do not run it on a machine whose own Transitus you care about; the app under test runs with `APPDATA`/`LOCALAPPDATA` in the temp folder, so the account's settings are not read
- `xtask package --e2e-update-hooks` is refused on tag pipelines, so these packages can never become a release

## When to run it

This is a local release check, not a CI job: run it on each platform you ship (Linux, Windows with `-Msi`) before cutting a release and after a change to `transitus-update`, the installers or the packaging. Keep the command log of a run if you need to show the result

## Notes

- The Windows portable flow runs the Linux script through Git Bash, so there is one implementation of the cases. `run.ps1` adds the MSI case, which needs Windows Installer
- On a desktop the third failed start of the rollback case would show a native dialog, so it is skipped there (`UPDATE_E2E_THIRD_START=0`, the default in Git Bash on a desktop); a headless run (a server, a container) runs it (no dialog is possible there, the command is printed)
- The test keys come from `transitus_update::test_sign::TestKey`, whose seed is one byte: they are throwaway keys for a loopback server that only a hooks build talks to
