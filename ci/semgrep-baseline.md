# Semgrep baseline

Audience: maintainers

This page helps you triage a failing `sast:semgrep-rust` job. `ci/semgrep.yml` runs `scripts/semgrep.sh`, which scans the tree with Semgrep OSS and fails on any finding that `ci/semgrep-baseline.json` does not list. This file explains the baseline; the design and the pins are in [docs/dev/ci-security.md](../docs/dev/ci-security.md)

## How a finding is matched

A finding is keyed by rule name (the last dotted segment of the Semgrep check id, for example `current-exe`) and file path, with an accepted count per pair. Lines are not part of the key, so moving code inside a file does not disturb it. More findings of a rule in a file than the baseline lists fails the job; fewer prints a note to lower the entry. `unsafe-usage` is informational: a new file or a higher count is printed, not failed, because every `unsafe` block already needs a SAFETY comment in review

## Triage on 2026-11-08 (245 findings, Semgrep 1.184.0, semgrep-rules `a84ff9c`)

Seeded from the first security review (117 findings, all accepted or false positives); the two differ only through the ruleset (a pinned semgrep-rules checkout instead of the registry packs) and the ignore file (`tests/` is no longer scanned)

| Rule | Count | Disposition | Reason |
|---|---|---|---|
| `unsafe-usage` | 187 | Accept (informational) | 25 reviewed FFI files plus one bench (the Windows parent console attach, its standard handles and the start-up message boxes, 6 blocks; the watchdog debugger check `IsDebuggerPresent`, 1 block; the Windows high-contrast query, 2 blocks; the Windows reduced-motion query, 1 block; the Windows keyboard layout query, 2 blocks; the update free-space query, 1 block; the SCP download free-space query, 1 block); the 15-5 update relaunch (token elevation, detached `CreateProcessW`, the Explorer `IShellDispatch2` handoff, the msiexec wait; 21 blocks) and rollback prompt (message box, desktop check; 6 blocks); the RDP shared folder on Windows (`NtCreateFile` relative to a folder handle, `NtSetInformationFile` rename and delete, file id and directory listing by handle, volume size by handle, status conversion; 7 blocks); the Windows Snap Layouts window subclass on the custom title bar (`SetWindowSubclass`/`RemoveWindowSubclass`/`DefSubclassProc`, mouse leave tracking, client point and size, maximized and style queries, the posted maximize or restore command; 10 blocks, no reference data handed to Windows); the Windows session lock and suspend message window of the vault lock (window class and module handle, `CreateWindowExW` under `HWND_MESSAGE`, `WTSRegisterSessionNotification` and `RegisterSuspendResumeNotification` with their unregistration, the message loop, `PostQuitMessage`/`DefWindowProcW` in the window procedure, the posted close and a test's posted messages; 12 blocks, all on the window's own thread except the posts, no pointer handed to Windows); the Windows Open with dialog of the file browser (`CoInitializeEx`, `SHOpenWithDialog` with a pointer to a NUL-terminated file name, `CoUninitialize`; 3 blocks); the local shell ConPTY (`CreatePipe`, `CreatePseudoConsole` without `PSEUDOCONSOLE_INHERIT_CURSOR`, `ResizePseudoConsole`, `ClosePseudoConsole` once per console off the output thread, the pseudo console thread attribute list, `CreateProcessW` with no inherited handles, the process wait, exit code and `TerminateProcess`; 14 blocks); every block has a SAFETY comment; GSSAPI signatures checked against RFC 2744 |
| `current-exe` | 13 | Accept | Portable-mode detection, updater and script launchers locate the running binary; the MSI relaunch helper copies the running binary out of the install folder and finds its own directory; the 15-9 e2e test build reports its own path in its headless JSON output; same-user only, never a trust decision; one site is a unit test; the process.exec tree tests (transitus-script host/system.rs, test module) start their own test binary as child and grandchild; the relaunch after an unrecoverable graphics device loss starts the running binary again |
| `temp-dir` | 11 | Accept | Ten test-only sites: seven unit tests (the default script folder name and the SCP free-space probe among them), the `export.write` path check that never writes, and the two transitus-script host test helpers naming an export file in the temp folder for the scope cases, which the test host refuses to write; and the Python run directory (random name, 0700, create-new) |
| `args-os` | 13 | False positive | Command-line parsing of the program's own arguments, including the `--version` flag and the updater's internal first-argument flags (`--rollback-update`, the MSI relaunch helper, whose values are re-validated) and the arguments passed on to a relaunch; 15-9 `--check-for-updates [--json]` (check only) and the e2e flags `--e2e-update`/`--e2e-crash-on-start` (test builds with the `e2e-update-hooks` feature only, kept out of release packages by `xtask package`); the relaunch after an unrecoverable graphics device loss passes its own arguments on (internal flags stripped, `--after-gpu-reset=<n>` set once) and reads that number back, which only reopens the saved tabs without asking and arms the relaunch loop guard |
| `args` | 2 | False positive | Command-line parsing of the update test release server's own flags (`crates/transitus-update/src/bin/update-e2e-server.rs`); it only builds with the `e2e-test-hooks` feature, listens on loopback only and is never packaged; the values it takes are validated before use; the process.exec tree test helper in transitus-script host/system.rs reads its own role from argv (test module only) |
| `insecure-hashes` | 1 | Accept | SHA-1 is mandated by the RA2 VNC security type |
| `is-function-without-parentheses` | 8 | False positive | `fixture.is_regex` is a bool dataclass field, `ctx.facts.is_root` and `EngineAccess.is_docker` (5 reads in the Docker cleanup script) are `@property` members; no method call lacks its parentheses (built-in script library) |
| `missing-user-entrypoint` | 4 | Accept | CI-only test-server images (xrdp, wayvnc, x11vnc, tigervnc), never shipped |
| `arbitrary-sleep` | 2 | False positive | 20 ms retry while the Windows named pipe of the local API is busy, at most 50 times; the capped back-off (50 ms doubling to 1 s, 8 tries) after the local API answers too many requests |
| `private-key` | 1 | False positive | PEM header names in doc comments, no key material |
| `return-in-init` | 2 | False positive | The default clock lambda `now or (lambda: datetime.now(UTC))` inside `__init__`; the return is the lambda's, `__init__` returns None (built-in scripts `01-lvm-expand`, `02-lvm-add-disk`) |
| `return-not-in-function` | 1 | False positive | `field(default_factory=lambda: RealmList([]))` in a dataclass body; the return is the lambda's (built-in script `10-ad-join`) |

## When the job fails

1. Read the `NEW FINDING` lines; the job log also prints the JSON entries to add
2. Fix the code if the finding is real
3. Otherwise triage it: add the rule and file to `ci/semgrep-baseline.json` with a `disposition` and a `reason`, and a row or a changed count to the table above, in the same merge request that adds the code
4. Never raise a count only to make the job green; a finding without a reason in the baseline does not belong there

## Updating the pins

Change `CI_SEMGREP_IMAGE`, `SEMGREP_RULES_COMMIT` and `SEMGREP_RULES_SHA256` together in `ci/semgrep.yml`, run `scripts/semgrep.sh --docker` (about five to ten minutes on Windows; it streams the tree into the container without `target/`, which makes a bind-mounted scan stall for tens of minutes), triage every difference and update the baseline in the same merge request
