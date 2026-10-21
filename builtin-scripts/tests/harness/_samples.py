"""Small tasks the harness tests run through the real runner."""

# region Imports

# Python native packages
from collections.abc import Sequence

# Local packages
from transitus_sysadmin import Command, Plan, Step, SysadminTask, TaskContext

# endregion


# region Classes


class WriteFileStep(Step):
	"""Writes one file as root; the preview reads it."""

	def __init__(self, name: str, *, destructive: bool = False) -> None:
		self.name = name
		self.title = f"write {name}"
		self.destructive = destructive

	def preview(self, ctx: TaskContext) -> list[Command]:
		return [Command.argv("cat", f"/etc/{self.name}", mutates=False)]

	def apply(self, ctx: TaskContext) -> list[Command]:
		return [Command.write_file(f"/etc/{self.name}", ["managed"], "0644")]

	def expected(self, ctx: TaskContext) -> str:
		return f"/etc/{self.name} managed"

	def confirm_phrase(self, ctx: TaskContext) -> str:
		return self.name


class WriteFileTask(SysadminTask):
	slug = "write-file"
	title = "Write files"
	mutating = True

	def __init__(self, *names: str, destructive: bool = False) -> None:
		self.steps = [WriteFileStep(name, destructive=destructive) for name in names]

	def build_plan(self, ctx: TaskContext) -> Plan:
		return Plan(self.steps)


class GrowRootStep(Step):
	"""Grows the disk partition, the physical volume and the root logical volume with its filesystem."""

	title = "Grow / to the disk"
	DEVICE = "/dev/mapper/rhel-root"

	def __init__(self, disk: str = "/dev/sda", partition: str = "2") -> None:
		self.disk = disk
		self.partition = partition

	def preview(self, ctx: TaskContext) -> list[Command]:
		return [
			Command.argv("growpart", "--dry-run", self.disk, self.partition, mutates=False, needs_root=True),
			Command.argv("pvresize", "--test", f"{self.disk}{self.partition}", mutates=False, needs_root=True),
			Command.argv("lvextend", "-t", "-r", "-l", "+100%FREE", self.DEVICE, mutates=False, needs_root=True),
		]

	def apply(self, ctx: TaskContext) -> list[Command]:
		return [
			Command.argv("growpart", self.disk, self.partition, mutates=True, needs_root=True),
			Command.argv("pvresize", f"{self.disk}{self.partition}", mutates=True, needs_root=True),
			Command.argv("lvextend", "-r", "-l", "+100%FREE", self.DEVICE, mutates=True, needs_root=True),
		]

	def verify(self, ctx: TaskContext) -> bool:
		return ctx.run(Command.argv("df", "-B1", "--output=size,avail", "/", mutates=False)).ok


class GrowRootTask(SysadminTask):
	slug = "grow-root"
	title = "Grow root"
	mutating = True

	def __init__(self, steps: Sequence[Step] | None = None) -> None:
		self.steps = list(steps) if steps is not None else [GrowRootStep()]

	def build_plan(self, ctx: TaskContext) -> Plan:
		return Plan(self.steps)


# endregion
