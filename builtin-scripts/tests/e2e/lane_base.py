"""What every e2e lane works with: the container, the scripts it runs through `SysadminRunner` over `ExecRemote`, and the expectations it
collects. A lane whose script file does not exist yet is reported as pending, not as a failure."""

# region Imports

# Python native packages
import inspect
import shlex
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from types import ModuleType

# Local packages
from transitus_sysadmin import ExitCode, SysadminRunner, SysadminTask
from transitus_sysadmin.testing import FixtureError, ScriptLoader

from .containers import CLEANUP_FILE, Container, Distro
from .exec_remote import Docker, ExecBinding, ExecRemote, ExecUi

# endregion


# region Classes


@dataclass
class ScriptRun:
	"""One finished run of a script: exit code, the run log, the commands it ran and the dialogs it showed."""

	code: ExitCode
	output: str
	remote: ExecRemote
	ui: ExecUi

	@property
	def mutated(self) -> bool:
		return bool(self.remote.mutating)

	def ran(self, display: str) -> bool:
		"""Whether a command line, as `Command.display()` prints it, was run."""
		return display in self.remote.displays()


class LaneError(RuntimeError):
	"""A lane could not carry on (as opposed to a recorded expectation that did not hold)."""


@dataclass
class LaneContext:
	"""What a lane works with: the container, the Docker client, and the failed expectations collected so far."""

	container: Container
	docker: Docker
	distro: Distro
	failures: list[str] = field(default_factory=list)
	log: list[str] = field(default_factory=list)
	pending: list[str] = field(default_factory=list)
	cleanup: list[str] = field(default_factory=list, init=False)

	def sh(self, script: str, *, timeout_s: float = 120, check: bool = True) -> str:
		"""Runs `sh -c script` in the container as root and returns its output."""
		return self.container.sh(script, timeout_s=timeout_s, check=check).output

	def exists(self, path: str, flag: str = "-e") -> bool:
		return self.container.sh(f"test {flag} {shlex.quote(path)}", check=False).ok

	def defer(self, script: str) -> None:
		"""Registers a command to run when the lane ends, also after a failure or a kill of the driver: the shell wrapper runs the same
		file. Commands run last registered first. Use it for what outlives the container (loop devices, device-mapper volumes)."""
		self.cleanup.insert(0, script)
		body = "\n".join(self.cleanup)
		self.container.sh(f"printf '%s\\n' {shlex.quote(body)} > {CLEANUP_FILE}")

	def expect(self, condition: bool, message: str) -> bool:
		"""Records a failure when `condition` is false; the lane goes on so one run reports every broken expectation."""
		if not condition:
			self.failures.append(message)
		return condition

	def available(self, slug: str) -> bool:
		"""Whether the script exists; one that does not is listed as pending instead of failing the lane."""
		return slug not in self.pending

	def run_script(self, slug: str, argv: Sequence[str] = (), ui: ExecUi | None = None) -> ScriptRun:
		"""Runs the task of `builtin-scripts/linux/NN-<slug>.py` with `argv` (`name=value` words) in the container."""
		module = ScriptLoader.load(slug)
		remote = ExecRemote(self.container.name, self.docker)
		dialogs = ui or ExecUi()
		lines: list[str] = []
		code = SysadminRunner(ExecBinding(remote, dialogs), argv=list(argv), out=lines.append).run(self.__task_of(module)())
		run = ScriptRun(code, "\n".join(lines), remote, dialogs)
		self.log.append(f"--- {slug} {' '.join(argv)}\n{run.output}")
		return run

	def expect_run(self, run: ScriptRun, slug: str, *, outcome: str, code: ExitCode = ExitCode.OK) -> bool:
		"""The run ended with `code` and its summary reads `Outcome: <outcome>`."""
		ok = self.expect(run.code is code, f"{slug}: exit code {run.code.name}, expected {code.name}")
		return self.expect(f"Outcome: {outcome}" in run.output, f"{slug}: no `Outcome: {outcome}` in the summary") and ok

	@staticmethod
	def __task_of(module: ModuleType) -> type[SysadminTask]:
		tasks = [
			value
			for value in vars(module).values()
			if inspect.isclass(value) and issubclass(value, SysadminTask) and value is not SysadminTask and value.__module__ == module.__name__ and not inspect.isabstract(value)
		]
		if len(tasks) != 1:
			raise LaneError(f"{module.__name__}: expected one task class, found {len(tasks)}")
		return tasks[0]


class Lane(ABC):
	"""One group of checks. `scripts` are the slugs it runs; `packages` the logical groups installed first; `distros` limits where it runs;
	`default` lanes run when no `--lane` is given. A `systemd` lane runs
	in a privileged container whose PID 1 is systemd."""

	name: str = ""
	scripts: tuple[str, ...] = ()
	packages: tuple[str, ...] = ("core",)
	privileged: bool = False
	systemd: bool = False
	volumes: tuple[str, ...] = ()
	default: bool = True
	distros: tuple[str, ...] | None = None

	def pending(self) -> list[str]:
		"""The scripts of this lane that do not exist yet."""
		missing = []
		for slug in self.scripts:
			try:
				ScriptLoader.path_of(slug)
			except FixtureError:
				missing.append(slug)
		return missing

	def applies_to(self, distro: Distro) -> bool:
		return self.distros is None or distro.key in self.distros

	def skip_reason(self, distro: Distro, host_kernel: str | None) -> str | None:
		"""Why the lane cannot run on this distribution and Docker host kernel, or `None` to run it; `host_kernel` is `None` when it is unknown."""
		return None

	def prepare(self, container: Container) -> None:
		"""Installs the prerequisites; a lane overrides this when it needs more than packages."""
		if container.systemd:
			container.wait_for_systemd()
			return
		container.install(*self.packages)

	def teardown(self, container: Container) -> None:
		"""Runs the cleanup commands the lane registered with `LaneContext.defer`."""
		container.sh(f"[ -f {CLEANUP_FILE} ] && sh {CLEANUP_FILE}", check=False)

	@abstractmethod
	def run(self, ctx: LaneContext) -> None: ...


# endregion
