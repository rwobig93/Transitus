# Built-in scripts: developer guide

Audience: developers

This guide is for adding or changing a built-in sysadmin script. Users read [Built-in scripts](../docs/user/builtin-scripts.md)

The scripts in `linux/` ship with every package, run through the Scripts panel or `transitus-cli run-script builtin:linux/<file>`, and act on the host behind the SSH tab they were started from. They share one helper package, `transitus_sysadmin`, that does the tab check, the host probe, the plan, the dry run, the confirmation, the apply steps and the summary. A script only describes its task

## Where things live

- `linux/` - the scripts, one file per task, named `NN-slug.py` (two digits, lowercase words with hyphens). `0x` is storage, `1x` identity and users, `2x` cleanup, `3x` reports and operations. Numbers have gaps (`33` is unused) and the identity `builtin:linux/<file>` of a shipped script never changes. The package stages `linux/*.py` and `inventory/*.py`, so a new file in either is shipped without a packaging change (`xtask/src/commands/package/builtin_scripts.rs`)
- `inventory/` - the NetBox and Nautobot inventory sync scripts (`inventory_netbox.py`, `inventory_nautobot.py`), run as `builtin:inventory/<file>`. Each is self-contained: it uses only the `transitus` client, not `transitus_sysadmin`, and has its own tests in `sdk/python/tests/test_inventory_sync.py`. The package stages `inventory/*.py` too
- `lib/transitus_sysadmin/` - the helper, staged next to the `transitus` client in `python-client`. `task.py` holds `SysadminTask` and `SysadminRunner` (the flow), `plan.py` the `Step` and `Plan` types, `command.py` `Command`, `privilege.py` the sudo handling, `facts.py` the probe, `params.py` the parameters, `validators.py` the input checks, `batch.py` the batched reads and the tool check, `lvm.py` the host snapshot, the state guard and the disk-grow steps shared by `01-lvm-expand` and `02-lvm-add-disk`, `_binding.py` the only module that talks to the SDK. `testing.py` holds the test doubles and is not staged
- `tests/` - `core/` tests the helper, `harness/` tests the doubles, `e2e/` is the container lane, `fixtures/` holds recorded and authored command output, `test_<script>.py` tests one script, `test_script_lint.py` lints every script
- `pyproject.toml` - ruff and mypy settings

## A script

A script has a header (capabilities, parameters), a docstring, one `SysadminTask` subclass and a `main()` that the file runs under `__main__`. This one prints the last lines of the journal and changes nothing:

```python
# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt"]
# transitus:parameters
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "lines"
# type = "integer"
# label = "Journal lines"
# default = 20
# min = 1
# max = 200
"""Shows the last lines of the system journal."""

# region Imports

# Python native packages
import sys

# Local packages
from transitus_sysadmin import Command, ParamSpec, ParamType, Plan, SysadminRunner, SysadminTask, TaskContext, require_api

# endregion


# region Classes


class JournalTailTask(SysadminTask):
	slug = "journal-tail"
	title = "Journal tail"

	def parameter_spec(self) -> list[ParamSpec]:
		return [ParamSpec("lines", ParamType.INTEGER, default="20", minimum=1, maximum=200)]

	def probe(self, ctx: TaskContext) -> None:
		result = ctx.run(Command.argv("journalctl", "-n", str(ctx.params.integer("lines")), "--no-pager", mutates=False))
		ctx.out(result.output)

	def build_plan(self, ctx: TaskContext) -> Plan:
		return Plan([])


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(JournalTailTask()))


# endregion

if __name__ == "__main__":
	main()
```

How the runner calls a task:

1. `tab_facts` - the bound tab must be a connected SSH terminal tab (a task with `mutating = True` also needs a saved SSH session)
2. `parameter_spec` is parsed against `sys.argv` before any command runs, so a bad value ends the run (exit code 2) with nothing typed in the tab. `dry_run_only` is added to every task; `ParamSpec(pattern=..., pattern_hint=...)` checks the shape of a string; `required_when=(param, value)` makes a parameter required while another has that value (a missing one is refused before any command runs), and `ignored_unless=(param, value)` drops the parameter silently while the other has a different value, so a form that sends every field still works, and the shared `dry_run_only` label and description are in `params.py` (`DRY_RUN_LABEL`, `DRY_RUN_DESCRIPTION`; the lint test compares every manifest). `pick.ListPicker` asks to pick from a list when a value is empty, `SectionReport.headline` sums findings in one line and `sections.RootText` holds the shared root-question wording
3. `HostProbe` - one read-only batch reads the distribution, user, tools, kernel and shell. A non-POSIX shell and a family outside `supported_families` are refused
4. `probe_needs_root = True` asks for root before `probe`; otherwise a step with `needs_root` asks when it first needs it
5. `probe(ctx)` reads the host into attributes of the task. Read-only commands only
6. `build_plan(ctx)` returns a `Plan` of `Step` objects. A read-only task returns `Plan([])` and reports from `probe` and `post_summary`
7. The dry run calls `check` and `preview` of every step. `mutates=False` commands only, or `refresh=True` metadata refreshes. A read-only task has no steps and prints no plan table
8. `dry_run_only` stops here. Otherwise one dialog shows the plan: `Planned changes:`, one numbered line per pending step and the plan's notes (undo hints and dry-run output stay in the run log). When a pending step is `destructive`, that same dialog is a text field that asks for its `confirm_phrase`; only a second destructive step with another phrase asks its own short typed dialog
9. `apply` and `verify` run per pending step. The first failure stops the run and marks the rest `not run`
10. `post_summary` and the summary run after success, failure and cancel. `sudo -k` runs when this run created the credentials

Exit codes: 0 done, nothing to do, cancelled or stopped at a declined step (a separate confirmation such as a package install); 1 a step failed or a time limit hit; 2 refused before or instead of changing anything; 3 the plan or the typed confirmation phrase was declined, nothing was changed. The app shows 3 of a built-in script as `Declined - nothing was changed` and `transitus-cli run-script` exits 9 for it, while a user script that exits 3 is still a failure

Rules for steps and commands:

- Build every command with `Command.argv(...)` or `Command.sh(...)`, and always pass `mutates=`. A command that changes the host is `mutates=True`; the runner refuses it before the plan is confirmed and re-checks the tab before it
- `Command.sh` takes a string literal as its script. Values travel only as positional arguments (`"$1"`). The lint test rejects anything else
- Pass `needs_root=True` instead of writing `sudo`. The runner renders `sudo -n` and handles the password
- A command that needs the user's secret (a join password) is built with `command.with_secret(ctx.ui.secret(...), prompt_regex)` and returned from `apply`; the runner has the host type it once at the prompt and reports a failure like any other command. A preview cannot carry a secret
- Check every value that reaches a command with `Validators` (paths, devices, names, domains) or a `ParamSpec(kind=...)`
- Read and write files in a user's home with `command.as_user(name)`, never with root rights: the user can plant links there
- A step that changes something returns commands from `apply` and a `verify` that reads the result. `check` returns True when the work is already done, which makes a second run skip the step
- Use `separate_confirm` for a step that needs its own yes (a package install): on the first pending step its question joins the plan dialog, on a later step it is asked right before that step. Use `destructive` with `confirm_phrase` for data loss
- Read the host in as few round trips as possible: `BatchRead` runs read-only commands of one privilege in one command, `BatchedReads` splits many of them to fit the line limit (give the commands of each untrusted user their own group), and `ToolCheck` finds several programs with one plain `command -v` loop. Check only the tools the plan needs
- Never ask for a password with a parameter. Use `ctx.ui.secret(...)` and pass the returned reference as `secret=` with an anchored `secret_prompt` regex. The lint test rejects `type = "secret"` parameters

## Manifest and parameter block

- `api` lists scopes and nothing else (Python scripts cannot hold `filesystem`, `exec`, `network` or `vault` grants)
- Allowed scopes are `sessions:read`, `tabs:read`, `tabs:exec`, `ui:prompt` and, for a task with `mutating = True`, `tabs:write` (used only for the Ctrl-C after a timeout). `tabs:any` is never allowed: a built-in script acts on its own tab only
- The `transitus:parameters` block is TOML in comment lines: an optional one-line `description = "..."` (shown under Overview in Properties; no line breaks, up to 200 characters) first, then `ask = "missing"`, then `result_window = "auto"` (every built-in script opens its result window when a run from the Scripts panel ends), then one `[[parameter]]` per value with `name`, `type`, `label`, optional `description`, `default`, `choices`, `min`, `max`, `pattern`, `max_length`. Types are `string`, `integer`, `number`, `boolean`, `choice` and `multichoice`. At most 32 parameters, names unique
- Declare `dry_run_only` in the block for a mutating task so the form shows it. The runner accepts it either way
- Header comments end at the first line that is not a comment. Put the docstring after them
- No shebang line. The lint lane checks a copy without executable bits, so a shebang fails `EXE001`, and the app runs the file through its Python host

The format is described for users in [Script parameters](../docs/user/scripting.md#script-parameters) and [Capabilities](../docs/user/scripting.md#capabilities-what-a-script-may-touch). `tests/test_script_lint.py` enforces the rules above and the structure: `require_api(1)`, `main()` under `if __name__ == "__main__":`, an exit through `sys.exit(SysadminRunner(...).run(...))`, no `subprocess`, no `shell=True`, no `eval` or `exec`, and none of the texts `rm -rf`, `curl `, `| sh`, `--force`, `wipefs -a`, `-ff`

## Language and style

- Python 3.11 syntax, and nothing newer: no `type` statements, no PEP 695 generics, no nested same-quote f-strings. The helper imports the `transitus` client from `sdk/python`
- `mypy --strict` clean. Type every function and attribute
- Tabs for indentation, line length 180, double quotes (`pyproject.toml`, enforced by `ruff format`)
- Group code in `# region Imports`, `# region Globals`, `# region Enums`, `# region Classes` and `# region Functions` blocks, each closed with `# endregion`, and leave two blank lines around the class and function regions. Imports are grouped under `# Python native packages`, `# Non-native packages` and `# Local packages`
- Prefer classes with methods over loose functions. One class per concept (`Area`, `Section`, `Step`)
- Comments only where the logic is not self-evident

## The SDK and `_binding.py`

`_binding.py` is the only module that imports or names the SDK (`transitus` client) and the only one that knows `run_command`, `ui.confirm`, `ui.secret` and the other API methods. Everything else works against three small protocols in `protocols.py`:

- `Remote` - `run(command, mode=, secret=, secret_prompt=)`, `interrupt()`, `tab_facts()`
- `Ui` - `confirm`, `select`, `checklist`, `text`, `secret`
- `Reporter` - `progress(fraction, message)` and `result(result)`, over `run.set_progress` and `run.set_result` (needs Transitus API 1.3; an older Transitus turns it off for the run without an error)

A script never names an SDK method and never imports `transitus`. Reasons: a script stays testable with plain stubs, the SDK surface can change in one place, and the mutation gate, tab re-check, timeouts and secret handling in `GuardedRemote` cannot be bypassed. `tests/core/test_binding.py` fails when an SDK method name appears outside `_binding.py`

## Progress and results

The runner tells Transitus how far a run is and what it found, so a script needs no plumbing of its own:

- Phases are automatic: `Checking the tab`, `Probing the host`, `Planning (dry run)`, `Waiting for your confirmation` (a plan that is not a dry run), then `Step k of n: <title>` with the fraction before and after each step, and `Checking the result`. A read-only task stays indeterminate
- `ctx.progress(fraction, message)` reports inside a long probe or apply step. The fraction is clamped to 0..1 or None while unknown; the same report twice in a row is sent once
- The result is built from the `RunReport` after the printed summary (also after a refusal, a cancel, a time limit or a failure): status from the outcome (`report.status_override` replaces it, for a read-only report that judges its findings), a summary line, the runner's rows (`Host`, `Changes applied` for a changing task, `Reboot needed` when it is) and sections (`Steps` for a changing task or a failed step, `Notes`, `Next actions`). The result window already shows the outcome and the duration, so the rows do not repeat them
- `report.add_row(label, value)` adds a row after the runner's; `report.add_change_row(label, before, after)` adds one `before -> after` row (only `before` while `after` is None); `report.add_section(title, text, rows=, monospace=)` adds a section before the runner's; `report.add_summary(line)` adds a line under the outcome. Call them in `post_summary`. Keep texts short and use `monospace=True` for command output or a table
- A good result says each thing once and only what the user acts on: the summary sums up what was found (`3 warnings, 0 failures`), rows hold the few numbers and names that matter (no row for a default or a zero count), a before and after pair is one row, the most important section comes first, and a full command dump stays in the log. `report.notes` reach the printed summary only; `report.result_note(text)` puts a note in the result's `Notes` section too, for text that appears nowhere else in it. Tests check a result with `ResultReview.repeats(result)` from `transitus_sysadmin.testing`, which lists anything said twice. `RunResult.to_params` cuts a text past the API limits with ` [cut]` and folds rows or sections past the counts into one `More` entry, so a long result never fails
- Tests read `harness.progress` and `harness.result`; `assert_no_secret_leaks` also scans them. `FakeReporter` refuses what Transitus would refuse

## Tests

```bash
scripts/builtin-scripts-tests.sh                       # unit tests, needs Python 3.11+
scripts/builtin-scripts-tests.sh --typecheck --lint    # mypy --strict, ruff check and format --check
scripts/builtin-scripts-tests.sh --docker --typecheck --lint   # the same in the CI Python image, for hosts without Python 3.11 (Windows)
```

The unit tests run without SSH, a GUI or a running Transitus. CI runs both forms in the `builtin-scripts:python` job (`ci/script-examples.yml`); they are not part of `cargo xtask ci`

Write one `tests/test_<script>.py` per script. Load the script with `ScriptLoader.load("<slug>")`, build a `Harness(distro=..., uid=...)`, install the fixtures of that distribution into `harness.table` and run the task with `harness.run(task, ["name=value"])`. The table is strict: a command no fixture or rule answers fails the test with `UnexpectedCommand`. Cover at least:

- the plan and the dry run change nothing (`assert_pure_before_confirm`);
- a declined or dismissed confirmation applies nothing (`assert_nothing_applied_after_decline`);
- a second run skips every step;
- hostile parameter values are refused with exit code 2 before the command that would use them;
- no secret reaches a command line, a dialog or the log (`harness.assert_no_secret_leaks()`);
- every command of a read-only task is `mutates=False`

Make each test fail when the rule it guards is removed: delete the rule once and see the test go red

`Harness`, `FakeRemote`, `FakeUi`, `FakeTransitusClient`, `CommandTable`, `SimulatedLvmHost` and `LvmToolHost` are in `lib/transitus_sysadmin/testing.py`. The fakes match commands, they never run a shell; quoting, pipes and redirections are covered by the real-shell tests under `tests/core` and by the e2e lane

## Fixtures

Recorded command output lives in `tests/fixtures/<distro>/<script-slug>/*.txt`, with `<distro>` one of `rhel9`, `fedora41`, `debian12`, `ubuntu2404`, `sles15`. A file is a header, one blank line, then the output verbatim:

```text
command: free -b
exit: 0
source: captured
image: public.ecr.aws/docker/library/debian:12@sha256:<digest>

               total        used        free
Mem:     16755875840  1671778304  5410222080
```

- `command:` is the display text of the command (without the `command env ...` and `sudo -n` prefix), or `re:<regex>`
- `exit:` is the exit code
- `source:` is `authored` (written from documentation) or `captured` (recorded from a real tool). A captured file names the `image:` it was recorded on, with its `@sha256:` digest, and `tests/harness/test_fixtures_and_loader.py` fails when it does not
- `tests/fixtures/docker-cleanup/` has no distro level; the Docker script test copies it into that shape
- Replace an authored file with a captured one whenever the e2e lane can produce it

## The e2e lane

`scripts/builtin-scripts-e2e.sh` runs the real task code against real RHEL, Debian, Ubuntu and SUSE containers through a `docker exec` implementation of `Remote`. It is a local lane, not part of `cargo xtask ci`. The `lvm` and `docker` lanes need `docker run --privileged`. Lanes, pinned images, what is not covered and how fixtures are captured are in [tests/e2e/README.md](tests/e2e/README.md)

## Adding a script

1. Create `linux/NN-slug.py` from the example above. Declare the narrowest scopes and a parameter block
2. Put commands behind `Command` with `mutates=` set, and checked values behind `Validators`
3. Add `tests/test_<slug>.py` and fixtures for each family you support. Run `scripts/builtin-scripts-tests.sh --docker --typecheck --lint` (or without `--docker`)
4. Add a lane to `tests/e2e/lanes.py` when the script can run in a container
5. Document it in [docs/user/builtin-scripts.md](../docs/user/builtin-scripts.md): the catalogue row, a subsection with its commands per family, and the manual checks it needs
6. No packaging change is needed. If the script is mutating, check the manifest scopes against [docs/admin/deployment.md](../docs/admin/deployment.md#built-in-scripts)
