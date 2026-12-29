# Build, test and package

Audience: developers

Transitus is a Cargo workspace. Everything repeatable - formatting, lint, tests, license checks, packaging, versioning - lives in `cargo xtask`, so a developer and the CI pipeline run the same code. [`scripts/xtask.sh`](../../scripts/xtask.sh) and [`scripts/xtask.ps1`](../../scripts/xtask.ps1) are thin wrappers around it

## Quickstart: build and run

Prerequisites: Git, and the toolchain below for your system. Rust itself comes from [`rust-toolchain.toml`](../../rust-toolchain.toml), which pins channel `1.99.1` with `clippy` and `rustfmt`; `rustup` installs it on the first `cargo` call. The workspace uses edition 2024

1. Clone the repository and open its folder
2. Build everything

   ```bash
   cargo build --workspace
   ```

3. Start the app. The binary is named `transitus`, although its crate is `transitus-app`

   ```bash
   cargo run --bin transitus
   ```

   A window opens with the Sessions panel. The command-line client is `cargo run --bin transitus-cli -- run-script --help`

4. Check that your tree is healthy, the same checks CI runs

   ```bash
   cargo xtask ci
   ```

   It prints the four stages in order and stops at the first failure

The first build is slow: `transitus-script` compiles Luau (C++) and QuickJS-NG (C) from source

To keep your settings out of the way while developing, put an empty file named `portable` next to the built executable: Transitus then stores everything in a `data` folder beside it (see [Settings](../user/settings.md#where-files-live))

## Prerequisites by system

### Windows

- Rust through [rustup](https://rustup.rs/), with the MSVC target (the default)
- Visual Studio Build Tools with the C++ workload (`Microsoft.VisualStudio.Workload.VCTools`), for the C and C++ dependencies. The workload's recommended Windows SDK provides `rc.exe`, which `crates/transitus-app/build.rs` needs to embed the application icon in `transitus.exe` (the GNU toolchain needs `windres` and `ar` instead)
- Packaging only: the .NET SDK, WiX v5 (`dotnet tool install --global wix --version 5.0.2`) and its UI and util extensions for the installer wizard (`wix extension add -g WixToolset.UI.wixext/5.0.2` and `wix extension add -g WixToolset.Util.wixext/5.0.2`) for the MSI. [Windows runner setup](windows-runner.md) installs all of them and the pinned versions with one script, [`scripts/setup-windows-runner.ps1`](../../scripts/setup-windows-runner.ps1)

### Linux

The CI image is Ubuntu 24.04, so packages link against glibc 2.39 and need a distribution with glibc 2.39 or newer (Ubuntu 22.04, Debian 12 and RHEL 9 are below it). Other distributions work if they provide the same development packages:

| Package | Needed for |
| --- | --- |
| `build-essential`, `pkg-config`, `libssl-dev` | Compilers, and linking of sys crates |
| `libxkbcommon-dev`, `libgtk-3-dev` | The iced GUI |
| `libpcsclite-dev` | Smart cards (PC/SC) |
| `libudev-dev` | FIDO security keys over HID |
| `softhsm2` | The PKCS#11 tests (a software token) |

The GUI loads Wayland, X11, Vulkan and GL at run time, so a working graphics stack is needed to run it, not to build it. Kerberos support loads the system GSSAPI library at run time

The full list, with every pinned tool version and checksum, is [`ci/linux/Dockerfile`](../../ci/linux/Dockerfile)

### Developer tools

| Tool | Used by | Install |
| --- | --- | --- |
| `cargo-nextest` | `cargo xtask test` (it falls back to `cargo test` with a warning) | `cargo install --locked cargo-nextest` |
| `cargo-deny` | `cargo xtask deny` | `cargo install --locked cargo-deny` |
| `cargo-about` | `cargo xtask third-party-notices` and every `package` | `cargo install --locked cargo-about --features cli` |
| `cargo-deb`, WiX, `linuxdeploy`, `appimagetool`, `flatpak`, `appstream-compose` | The deb, MSI, AppImage and Flatpak packages | See the packaging section |
| `lefthook` | The local commit message and pre-push hooks | See [Contributing](contributing.md) |

Use the versions in `ci/linux/Dockerfile` when you want to match CI. Python 3.11 or newer is optional: the Python-backed tests skip with a `SKIPPED` line without it

## The xtask commands

Run them as `cargo xtask <command>`

| Command | What it does |
| --- | --- |
| `ci` | `fmt-check`, `lint`, `test`, `deny`, in order, stopping at the first failure |
| `fmt-check` | `cargo fmt --all -- --check` |
| `lint` | Checks that dev-only features are not enabled outside `[dev-dependencies]` and that `rust-toolchain.toml`, `ci/linux/Dockerfile` and the Docker scripts that name a `rust:` image tag pin the same Rust version and every `ci/**/Dockerfile` base image carries a digest, and that the `sspi`, `ironrdp-*` and `picky*` versions in `Cargo.lock` match the RDP credential logging audit record `ci/logging-audit.toml`, and runs the `docs-links` check, the project map check (`.claude/memories/repo/project-map.md` and its `map/` area files stay within their size, entry and line limits, name only existing paths, and the index names every area file) and the protected cache check (no CI job of a protected ref shares a cache key with a merge request job, see [ci-security.md](ci-security.md#cache-separation)), then `cargo clippy --workspace --all-targets -- -D warnings` |
| `docs-links` | Checks that every relative Markdown link in `README.md`, `CONTRIBUTING.md`, `docs/`, `builtin-scripts/`, `fuzz/`, `scripts/` and `ci/` resolves, that every `#anchor` matches a heading of its page and that every `docs/**/*.md` page is linked from [`docs/README.md`](../README.md), and that every screenshot link names a scenario, every PNG in `docs/assets/screenshots/` is linked and `main-tiled`, `status-pills` and `session-color` are shown. Prints `path:line: message` per finding and fails on any. `lint` and `pre-push` run it; run it directly after moving, renaming or adding a page. Takes well under a second, on every OS |
| `test` | `cargo nextest run --workspace` |
| `deny` | `cargo deny check`: advisories, bans, licenses and sources, then advisories, sources and bans of the `fuzz/` workspace (`fuzz/deny.toml`; no license check, because libfuzzer-sys is NCSA). `--only policy` runs bans, licenses and sources (no advisory database), `--only advisories` runs the advisories of both lockfiles (fetches the database). The merge request pipeline runs the two as separate jobs |
| `deps-audit` | Read-only report of what is behind: the direct crates.io dependencies of the workspace and `fuzz/` with required, locked and latest stable versions (`compatible` = `cargo update` reaches it, `INCOMPATIBLE` = needs a requirement change), the `cargo update --dry-run` delta and the `rust-toolchain.toml` pin against the latest stable Rust. `--tools` adds the `ci/linux/Dockerfile` tool pins (GitHub releases) and the `scripts/python-pins.sh` pin (PyPI). Needs network and `curl`, fails when a lookup fails, takes a few minutes (one crates.io request per second). Not part of `ci` |
| `pre-push` | The fast checks before a push, stopping at the first failure, with a time per step: `fmt-check`, the toolchain pin, dev-only feature, docs link, project map and protected cache checks of `lint`, `commit-lint` of `<base>..HEAD` (`--base`, default `origin/main`; fails if the base ref is missing), `deny` (needs network), then `cargo check --workspace --all-targets --locked` and `cargo check --manifest-path fuzz/Cargo.toml --locked --all-targets`. Run it before every push; `lefthook install` runs it on `git push`. Not part of `ci`. Clippy, tests, Linux and packaging run in the merge request pipeline |
| `release-guard` | Fails when `MINISIGN_SECRET_KEY_B64`, `MINISIGN_KEY_PASSWORD`, `RELEASE_TOKEN` or `WT_GITHUB_MIRROR_TOKEN` is in the environment (names only, see [ci-security.md](ci-security.md#secret-reachability)), then `cargo build --release -p transitus-app -p transitus-cli` and the release-mode `update_hooks_release_guard` test that scans the `transitus` binary for the e2e update hook marker. Two release compiles, so not part of `ci`; both package jobs run it after their packages. `--secrets-only` runs only the environment check, the first step of both package jobs |
| `fuzz` | The cargo-fuzz targets, for a bounded time. Not part of `ci`. See [fuzz/README.md](../../fuzz/README.md) |
| `package <kind>` | Builds `msi`, `zip`, `deb`, `appimage`, `tarball` or `flatpak`. `--e2e-update-hooks` builds a test package, see [Update end-to-end test](#update-end-to-end-test) |
| `version next` | The next version from Conventional Commits |
| `changelog` | Regenerates `CHANGELOG.md` |
| `commit-lint` | Lints a commit message, a ref range or a merge request title |
| `release-notes`, `release-manifest` | Release steps, see [Release process](release-process.md). `release-manifest --notes-file` embeds the release notes |
| `third-party-notices` | Writes the third-party license file |
| `icons` | Regenerates `packaging/icons/transitus.ico` (16 to 256 px) from `packaging/appimage/transitus.png`. The `.ico` is committed, so builds never need this; `--check` fails when the committed file is out of date, and `cargo xtask test` checks the same |
| `screenshots` | Renders the GUI scenarios to PNG files, see [Screenshots](#screenshots). Needs a desktop session, so not part of `ci` |

Always start xtask through the alias or the wrappers: they build it into `target/xtask`. Running it from `target/debug` fails on Windows, because the nested `cargo nextest run` rebuilds xtask while it is running

## Testing

`cargo xtask test` runs every unit and integration test. A few groups need something extra:

| Tests | Needs | Notes |
| --- | --- | --- |
| PKCS#11 smart card | SoftHSM2 | Set `TRANSITUS_REQUIRE_SOFTHSM=1` to fail instead of skipping |
| Python runner and CLI | Python 3.11 or newer | Point `TRANSITUS_PYTHON` at an interpreter; `TRANSITUS_REQUIRE_PYTHON=1` fails instead of skipping |
| GPU pixel tests in `transitus-app` | A wgpu adapter (WARP works on Windows) | `#[ignore]`: `cargo test -p transitus-app -- --ignored gpu_render` |
| GPU device loss in `transitus-app` | A wgpu adapter (WARP works on Windows) | `#[ignore]`: `cargo test -p transitus-app -- --ignored gpu_loss`. Includes the check that the Software backend plan returns a CPU adapter |
| Real-server interop | Docker | [`scripts/`](../../scripts/): `sftp-e2e.sh`, `scp-e2e.sh`, `kerberos-e2e.sh`, `ftp-e2e.sh` (vsftpd and ProFTPD, plain and explicit FTPS; IIS FTP is checked manually), `rdp-e2e.sh`, `rdp-smartcard-e2e.sh`, `vnc-e2e.sh`, `builtin-scripts-e2e.sh` (the built-in sysadmin scripts against pinned RHEL, Debian, Ubuntu and SUSE containers through `docker exec`; the `lvm` and `docker` lanes need `--privileged` and run once per release, see [its README](../../builtin-scripts/tests/e2e/README.md)). Not part of `cargo xtask ci` |
| Python client | Python, optionally Docker | [`scripts/python-client-tests.sh`](../../scripts/python-client-tests.sh) (`--docker`) |
| Lua and JavaScript examples | Built `transitus-cli` | [`scripts/script-examples-smoke.sh`](../../scripts/script-examples-smoke.sh) |
| RemoteFX decode timing | Nothing extra, a quiet machine | `#[ignore]` timing test `crates/transitus-rdp/tests/rfx_decode_timing.rs` (synthetic 64x64 tiles through the ironrdp-graphics decode path); [`scripts/rfx-decode-timing.sh`](../../scripts/rfx-decode-timing.sh) builds it per release profile variant and runs them in turn. Not part of `cargo xtask ci` |
| Update hooks | Nothing extra | `cargo xtask lint` and `test` also build `transitus-update` with `e2e-test-hooks` (its tests run) and `transitus-app` with `e2e-update-hooks` and with `screenshots` (clippy only). The app's hooks tests and the release guard are run by `scripts/update-e2e/run.sh --with-tests`, see [Update end-to-end test](#update-end-to-end-test) |
| Update end-to-end | Two release builds, Docker for the deb (Linux), Git for Windows with bash (Windows) | [`scripts/update-e2e/`](../../scripts/update-e2e/README.md). Not part of `cargo xtask ci` and not run by CI: a local release check |

To run clippy and tests of chosen packages on Linux from a Windows or macOS host, use [`scripts/linux-check.sh`](../../scripts/linux-check.sh) with Docker. It keeps `target/` in a Docker volume named per worktree path (`transitus-linux-target-<hash>`, so worktrees do not block each other or reuse stale artifacts) and shares one cargo cache volume (`transitus-linux-target-cargo`); `TRANSITUS_LINUX_TARGET_VOLUME` overrides the name. `scripts/python-client-tests.sh --docker` and `scripts/rdp-smartcard-e2e.sh` use the same per-checkout volumes (one helper, `scripts/linux-volume.sh`), so the old shared `transitus-linux-target` volume is no longer used and is swept as stale. CI jobs run as root in the container, so a test that depends on the user id must handle root, and plain `cargo test` (threads in one process) must pass as well as nextest

### Helper scripts

These are not part of `cargo xtask ci`. Each script documents its options in its header comment

| Script | What it does |
| --- | --- |
| [`scripts/builtin-scripts-tests.sh`](../../scripts/builtin-scripts-tests.sh) | Unit tests of the built-in sysadmin scripts and the `transitus_sysadmin` helper without SSH or a GUI; `--typecheck` runs mypy `--strict`, `--lint` runs ruff, `--docker` runs the same in the CI Python image for hosts without Python |
| [`scripts/builtin-scripts-e2e.sh`](../../scripts/builtin-scripts-e2e.sh) | The Docker lanes of the same scripts, see the interop row above |
| [`scripts/regenerate-api.sh`](../../scripts/regenerate-api.sh) | Regenerates the automation API schema, editor typings and Python stubs after a change to the model |
| [`scripts/fuzz-docker.sh`](../../scripts/fuzz-docker.sh) | Builds, tests and runs the cargo-fuzz targets in the CI Rust container, for hosts without Linux, see [Fuzzing](../../fuzz/README.md) |
| [`scripts/semgrep.sh`](../../scripts/semgrep.sh) | The Semgrep scan against its triaged baseline, see [CI security](ci-security.md) |
| [`scripts/ci-lint.sh`](../../scripts/ci-lint.sh) | Validates the working tree's GitLab CI files with the project's CI lint API, which `glab ci lint` cannot do for unpushed changes under `ci/` |
| [`scripts/ci/clean-target.sh`](../../scripts/ci/clean-target.sh) | CI cleanup: removes `target/` and `fuzz/target/` at the end of a Linux job, except the paths in `CI_KEEP_TARGET_PATHS`, see [Reclaiming disk space](#reclaiming-disk-space) |
| [`scripts/mr-pipeline-watch.sh`](../../scripts/mr-pipeline-watch.sh), [`scripts/worktree-land.sh`](../../scripts/worktree-land.sh) | Orchestration helpers: wait for the merge request pipeline of the pushed commit (`--sha`, default HEAD) and list its failed jobs (transient API errors are retried, `WATCH_API_RETRIES` and `WATCH_API_RETRY_DELAY`), and cherry-pick the commits of a secondary worktree onto the current branch (a dry run without `--yes`) |

To try the terminal widget without a connection, run the app with `TRANSITUS_DEV_TERMINAL_DEMO=1`. `TRANSITUS_DEV_REMOTE_DISPLAY_DEMO=1` opens a remote display demo panel

Criterion benchmarks for the terminal engine are in [`crates/transitus-term/benches`](../../crates/transitus-term/benches); `cargo bench -p transitus-term` runs them

### Update end-to-end test

`scripts/update-e2e/run.sh` (Linux, and the Windows zip in Git Bash) and `run.ps1` (Windows, adds the per-user MSI with `-Msi`) build an old and a new version, publish the new one as a locally signed release on a loopback server and update the old install through the real updater, per install type, plus the failure cases, two copies updating at once and an interrupted portable swap. The new release carries Markdown notes that the new build embeds. `--window` hands the install to a tester to check the update windows by hand. The [README](../../scripts/update-e2e/README.md) lists the cases, options and logs

```bash
scripts/update-e2e/run.sh --kinds tarball
```

It passes when it ends with `update e2e: N passed, 0 failed`. Use `--with-tests` to run the app's hooks tests and the release guard first. The hooks it needs are test-only

- `cargo xtask package <kind> --e2e-update-hooks` builds with the `e2e-update-hooks` feature of `transitus-app`. Such a build talks only to the loopback server named by `TRANSITUS_E2E_UPDATE_URL`, trusts only the test key in `TRANSITUS_E2E_UPDATE_PUBKEY` (it replaces the release keys, and a release key is refused), logs a warning at every start and shows `TEST BUILD` in the window title
- Packages refuse the hooks: `--e2e-update-hooks` fails when `CI_COMMIT_TAG` is set, and every package built without the flag fails when its binaries contain the marker `TRANSITUS-E2E-UPDATE-HOOKS-ENABLED`, so a hooks binary cannot reach a release
- A hooks build also offers `transitus --e2e-update {check|install|status}` and `--e2e-crash-on-start`, which the script drives. Other builds have neither
- `UPDATE_E2E_THIRD_START=0` skips the third failed start of the rollback case, which on a desktop would show a native dialog. It is the default in Git Bash on a desktop and `1` elsewhere
- On Windows the script needs Git for Windows (bash), see [Windows runner](windows-runner.md#prerequisites)

The scripts are a local release check: run them on the platforms you ship before cutting a release, and after a change to `transitus-update` or the packaging. CI does not run them. The MSI case (`run.ps1 -Msi`) installs a per-user MSI in the current user's profile; it refuses to start when any Transitus MSI is installed and uninstalls in a `finally` block

## Screenshots

`cargo xtask screenshots` renders the windows of the GUI to PNG files for the documentation. It builds `transitus-app` with the dev-only `screenshots` feature (debug profile), copies the executable with a `portable` marker into `<output>/stage` so the run owns a throwaway profile, and runs it. The app fills that profile with fictional `*.example.test` sessions, placeholder credentials and canned terminal text, opens each scenario at a fixed size and writes `<scenario>.png` and a `results.txt` report next to it. The command prints the pixel size of every file; `oxipng` shrinks them and the command fails before building when it is missing (`cargo install oxipng --locked`, or pass `--no-optimize` to skip the pass)

```bash
cargo xtask screenshots                         # every scenario at 1x into target/screenshots
cargo xtask screenshots --scale 2               # 2x pixels, for sharp documentation images
cargo xtask screenshots --scenario settings     # one scenario
cargo xtask screenshots --output docs/images    # somewhere else
cargo xtask screenshots --no-optimize           # without oxipng, PNGs stay unoptimized
```

- The PNG size is the scenario size times `--scale`, whatever the display scaling is. A window larger than the desktop allows (a 2x shot on a small monitor) is captured at the size it got, and the report says so
- A scenario whose window does not exist in this build (the update window until it lands) is skipped with a warning; the other scenarios still run
- The scenarios are `main-dark`, `main-light`, `settings`, `theme-editor`, `session-properties`, `credentials`, `script-secrets`, `update`, `extensibility-drawer`, `main-tiled`, `status-pills`, `session-color` and `sftp`.
- Scenarios are the rows of `SCENARIOS` in `crates/transitus-app/src/app/dev_screenshots/scenario.rs`. Add a row, and an arm in `App::screenshot_open` for a new window. The fake profile is `dev_screenshots/fixture.rs`
- Without `--scenario` the run takes the scenario list from the app, so a new row needs no change in xtask
- The feature is listed in `dev-only-features` of the root `Cargo.toml`: `cargo xtask lint` fails when a manifest enables it outside `[dev-dependencies]`, `xtask package` and the release builds never pass it, and `release-guard` fails when a default binary carries its marker `TRANSITUS-DEV-SCREENSHOTS-ENABLED`
- The app refuses to run a request outside portable mode, so a run never touches a real profile. Run it by hand from a staged folder with `TRANSITUS_DEV_SCREENSHOT=<directory>,<scenario or all>` (and `TRANSITUS_DEV_SCREENSHOT_SCALE`) in a build with the feature
- The `sftp` scenario shows the absolute path of its local folder inside the staged profile. Run it with `--output` on a path that carries no user name (on Windows a `subst` drive such as `S:`), or the image shows the home path of the machine
- The images in `docs/assets/screenshots/` are the output of `cargo xtask screenshots --scale 2 --output <directory>`, copied under the same names (the scenario names) and linked relatively from the README and `docs/user/`. Regenerate and recopy them after a visible GUI change, open every PNG to check that only fictional `*.example.test` content shows, and keep the set small (13 PNGs, about 3 MB unoptimized and roughly 2 MB after `oxipng`, no LFS): the command already runs `oxipng -o 4 --strip safe` over them. Remote desktop shots (RDP, VNC, the full-screen action bar) have no scenario because they need a live peer

## Reproducing a lost graphics device

A driver update or reset can take the graphics device away from a running window. Reproduce it without admin rights in a build with the dev-only `gpu-fault-injection` feature

```bash
TRANSITUS_DEV_GPU_FAULT=idle:10 cargo run --bin transitus --features gpu-fault-injection
```

- `idle:<secs>` destroys the device from a thread between frames: the window stops drawing and the log shows the `rendering stopped` line
- `hang:<secs>` blocks the UI thread for that long once, ten seconds after the start: after about 20 seconds the watchdog shows its restart box (Yes restarts with the tabs restored, No keeps the process and the window continues after the sleep). The watchdog stays quiet while a debugger is attached
- `present:<secs>` destroys it inside the first frame prepared after that time, the path that panics in wgpu 27 (best seen with `WGPU_BACKEND=dx12`): the window closes, then a message box appears, and the process exits with code 76
- Every window holds an invisible 1x1 probe (`widgets/gpu_probe.rs`) that counts devices and prepared frames
- The feature is listed in `dev-only-features` of the root `Cargo.toml` like `screenshots`, and the release guard fails when a default binary carries its marker `TRANSITUS-DEV-GPU-FAULT-ENABLED`

### GPU device loss manual check

On a Windows machine with a desktop session, with sessions open and an RDP tab connected

1. Find the display adapter with `pnputil /enum-devices /class Display`
2. Reset it from an elevated prompt with `pnputil /restart-device "<instance id>"`, or disable and enable it in Device Manager. With the Graphics Tools optional feature installed, `dxcap -forcetdr` forces a timeout detection and recovery instead
3. The window keeps its tabs: it rebuilds its display within a few seconds and shows the notice, and terminals and the remote display draw again. With the adapter disabled the pill says there is no graphics device until it comes back
4. Run it once with `WGPU_BACKEND=dx12` and once with `WGPU_BACKEND=vulkan`, because the two backends fail differently

## API documentation

Rustdoc is the reference for crate internals. Build and open it with

```bash
cargo doc --workspace --no-deps --open
```

Module-level docs explain each crate's contract; the [architecture](architecture.md) page says where to start

## Packages

`cargo xtask package <kind>` builds one package into `target/package/dist`, named `transitus-<version>-<os>-<arch>.<ext>`:

| Kind | Output | Builds on |
| --- | --- | --- |
| `msi` | Windows installer with a wizard, per-user by default, per-machine with `ALLUSERS=1 MSIINSTALLPERUSER=""`; checked with `wix msi validate` | Windows, WiX v5 and `WixToolset.UI.wixext` and `WixToolset.Util.wixext` |
| `zip` | Windows portable archive | Windows |
| `deb` | Debian or Ubuntu package | Linux, `cargo-deb` |
| `appimage` | AppImage | Linux, `linuxdeploy` and `appimagetool` |
| `tarball` | Linux portable archive | Linux |
| `flatpak` | Flatpak single-file bundle | Linux, `flatpak` and `appstream-compose`, and the PC/SC client library in `/opt/pcsc-lite` of the CI image |

The version is `--version`, else `CI_COMMIT_TAG` without its `v`, else `0.0.0-dev`. Each package is staged from the same layout: `transitus`, `transitus-cli`, the `LICENSE`, the third-party notices, the bundled Python runtime and the `transitus` Python client. The portable archives also carry the empty `portable` marker. Per-format notes are in [`packaging/`](../../packaging/)

Each run prints the package size. CI uploads every package as a GitLab artifact, which fails with `413 Request Entity Too Large` above the maximum artifacts size (100 MiB by default, raised for this project because `package:linux` uploads all four Linux packages, about 300 MB), and the run warns from 90 MiB per package. The deb keeps its symlinks as symlinks. The tarball has none, because released updaters refuse an archive with links: its packaging replaces them and fails when one is left. Keep the Linux Python runtime on the stripped asset (the plain one carries 190 MB of debug info); the `package:*` jobs run automatically in merge request and tag pipelines

The Flatpak is packed from the finished release build. [`scripts/flatpak/build.sh`](../../scripts/flatpak/build.sh) is the separate build from source with `flatpak-builder`, which CI does not run

Packages are built natively, so build the Linux ones on Linux; on Windows use the CI image with Docker and a named volume for `target/`, because a bind mount is too slow for the Python runtime's thousands of files

### Third-party notices

Every package includes `THIRD-PARTY-NOTICES`. It is generated, not committed:

```bash
cargo xtask third-party-notices
```

It starts with the project copyright line, then runs `cargo about` with [`about.toml`](../../about.toml) over the workspace, renders one section per license with the crates that use it, and appends the notices `cargo about` cannot see: the bundled Python runtime and the bundled fonts. The default output is `target/package/THIRD-PARTY-NOTICES`; `--output` changes it

`about.toml` mirrors the license policy of [`deny.toml`](../../deny.toml): the same allowed licenses and the same platforms, without dev-dependencies. The one non-permissive license in the tree is MPL-2.0 for `serialport`, accepted as a weak, file-level copyleft that applies to modifications of its own files. One crate has a license that is not on the shared lists: `portpicker` (Unlicense, a public-domain dedication), which sspi's `network_client` pulls in for the RD Gateway transport (ironrdp-mstsgu). Both files accept it through an exception for that crate only (`[[licenses.exceptions]]` in `deny.toml`, `[portpicker]` in `about.toml`); add a new crate-scoped exception the same way rather than widening the shared lists. When `cargo deny check licenses` or `cargo about` fails after a dependency change, update the lists in both files together. To check the result, open the generated file and confirm that every license of the tree has a section and that `serialport` appears under MPL-2.0

## Reclaiming disk space

CI removes `target/` and `fuzz/target/` at the end of each Linux job with `scripts/ci/clean-target.sh`, except the paths listed in the job's `CI_KEEP_TARGET_PATHS` (whitespace-separated, globs allowed), because the docker runners keep each slot's build directory between jobs. A job that publishes artifacts or a cache from under `target/` must list those paths there. CI also sets `CARGO_INCREMENTAL=0` for every job; local builds keep incremental compilation

Build output and the Docker objects of the test scripts are all regenerable, and they grow into tens of gigabytes: `target/` (cargo `incremental` caches alone reach 24 GB), the per-purpose `transitus-*-target` volumes, local test images and the Docker build cache. [`scripts/clean-storage.sh`](../../scripts/clean-storage.sh) lists them with sizes and removes them only with `--apply`:

```bash
scripts/clean-storage.sh                      # dry run: what would go, what is kept and why
scripts/clean-storage.sh --apply              # remove the listed items
scripts/clean-storage.sh --apply --all-target # also `cargo clean` the whole target/
```

| Object | Removed by default | Kept |
| --- | --- | --- |
| `target/*/incremental` | Yes | Everything else in `target/` unless `--all-target` |
| Volumes `transitus-*` | Stale ones, such as a per-worktree `transitus-linux-target-<hash>` or `transitus-fuzz-target-<hash>` not used by a container, and the legacy shared `transitus-linux-target` and `transitus-fuzz-target` | The defaults the scripts use (the shared `transitus-linux-target-cargo`, `transitus-fuzz-cargo`, `transitus-fuzz-rustup`, `transitus-krb5-target`, `transitus-scp-target`, `transitus-sftp-target`) unless `--include-defaults`; volumes a container uses |
| Images `transitus-*:*` and `registry.gitlab.wobig.tech/applications/transitus/*` | Local `:local`, `:flake` and `-perf` tags and unpinned registry tags | Images pinned by digest in `.gitlab-ci.yml` or `ci/*.yml`; images a container uses |
| Docker build cache | Yes | Left alone with `--only` |

`--only GLOB` limits the Docker part to matching names, and `--repo DIR` cleans the `target/` of another checkout or worktree. The script never touches anything outside the repo `target/` and `transitus-*` Docker objects, and never stops or removes a container

Deleting Docker data does not shrink Docker Desktop's disk image on Windows, so compact it afterwards. Quit Docker Desktop, then in an elevated PowerShell:

```powershell
wsl --shutdown
diskpart
```

and in diskpart, with the path of your `docker_data.vhdx` (by default `%LOCALAPPDATA%\Docker\wsl\disk\docker_data.vhdx`):

```text
select vdisk file="C:\Users\<you>\AppData\Local\Docker\wsl\disk\docker_data.vhdx"
attach vdisk readonly
compact vdisk
detach vdisk
exit
```

Then start Docker Desktop again

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Access is denied` when xtask runs tests on Windows | xtask was started from `target/debug` | Use `cargo xtask ...` or the wrappers |
| `cannot update the lock file ... because --locked was passed` from `cargo xtask` | `Cargo.lock` does not match a changed `Cargo.toml` | Run `cargo check --workspace` and commit `Cargo.lock` |
| rustc crashes with "no resolution for an import", or an rlib is missing | Parallel builds ran out of memory | Re-run; if it persists, `cargo clean -p <crate>`, then `cargo clean` |
| `cargo about generate` fails on a license | A new dependency has a license outside the allowed list, or the platform scope in `about.toml` and `deny.toml` differ | Decide whether the license is acceptable, then update both files |
| `no such command: about` | `cargo-about` is not installed | `cargo install --locked cargo-about --features cli` |
| Build is slow or fills the disk | Every worktree builds its own `target/`, 13 GB or more | Delete the `target/` of finished worktrees |
