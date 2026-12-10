# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Grows the disk, partition, LVM volume and filesystem behind a mount point you give or pick after the disk was enlarged; never shrinks anything"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "target"
# type = "string"
# label = "Mount point"
# description = "The mount point of the filesystem to grow, for example / or /var. Leave empty to choose from the mounted logical volumes that can grow."
# [[parameter]]
# name = "grow_by"
# type = "string"
# label = "Grow by"
# description = "Use all (every free byte of the volume group) or a size to add to the logical volume, such as 10G or 512M (K to P, at least 16 MiB). A plain partition always grows to the end of the disk."
# default = "all"
# [[parameter]]
# name = "rescan"
# type = "choice"
# label = "Rescan the disk"
# description = "Auto re-reads the disk size only when a partition or physical volume has to grow; always rescans even if no new space shows yet (run again after enlarging the disk); never skips the rescan"
# choices = ["auto", "always", "never"]
# default = "auto"
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# description = "Show the plan and stop before anything is changed"
# default = false
"""Grows the disk, partition, LVM physical volume, logical volume and filesystem behind a mount point of the open SSH tab's host,
after the hypervisor or cloud disk was enlarged. It never shrinks anything. A filesystem on a plain partition (no LVM) is grown too.

It stops (exit code 2, nothing changed) when the layout is not one it can grow with certainty: encrypted (LUKS) volumes, software RAID,
multipath, thin or stacked LVM, MBR logical partitions, btrfs or ZFS without LVM, a degraded RAID array, a volume group with a missing
physical volume, or a volume that spans several disks.

Without a mount point it lists the mounted logical volumes that can grow (their volume group has free space, a partition or disk below
is larger than its physical volume, or the filesystem is behind its volume) and asks which one; a single candidate is used without asking."""

# region Imports

# Python native packages
import sys
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime

# Local packages
from transitus_sysadmin import (
	Choice,
	DistroFamily,
	Outcome,
	PackageManager,
	ParamSpec,
	ParamType,
	Plan,
	RefusedError,
	RunReport,
	SizeFormatter,
	Step,
	StepStatus,
	SysadminRunner,
	SysadminTask,
	Table,
	TaskContext,
	ToolCheck,
	ValidatorKind,
	Validators,
	require_api,
)
from transitus_sysadmin.lvm import (
	FSADM_TYPES,
	GROW_THRESHOLD,
	PARTITION_TOOLS,
	ExpandFinder,
	FilesystemGrowStep,
	GrowBy,
	GrowLvStep,
	InstallPackageStep,
	LvmCommands,
	LvmPlanContext,
	LvmState,
	LvmStateReader,
	LvmStep,
	Measured,
	PartitionGrowStep,
	PvResizeStep,
	RescanStep,
	VgBackupStep,
)
from transitus_sysadmin.pick import ListPicker

# endregion

# region Globals

SLUG = "lvm-expand"
# Packages that provide growpart. SUSE grows with `parted resizepart` instead, which needs no install (the SUSE package is named `growpart`).
GROWPART_PACKAGES = {DistroFamily.RHEL: "cloud-utils-growpart", DistroFamily.DEBIAN: "cloud-guest-utils"}
RPM_MANAGERS = frozenset({PackageManager.DNF5, PackageManager.DNF, PackageManager.YUM})
BACKUP_FOLDER = "/root"
RESCAN_CHOICES = ("auto", "always", "never")
GROW_BY_FORMS = "`all` or a size such as `10G`, `512M` or `1.5GiB`"
GROW_BY_PATTERN = r"all|[0-9]+(?:\.[0-9]+)?(?:B|K|M|G|T|P|KiB|MiB|GiB|TiB|PiB|kB|MB|GB|TB|PB)?"

# endregion


# region Classes


class LvmExpandTask(SysadminTask):
	slug = SLUG
	title = "Grow disk, partition, LVM volume and filesystem"
	mutating = True
	probe_needs_root = True

	def __init__(self, now: Callable[[], datetime] | None = None) -> None:
		self.__now = now or (lambda: datetime.now(UTC))
		self.__state: LvmState | None = None
		self.__context: LvmPlanContext | None = None
		self.__grow = GrowBy()
		self.__rescan = "auto"
		self.__method = "growpart"
		self.__package: tuple[str, str] | None = None
		self.__backup_path = ""
		self.__backup_step: VgBackupStep | None = None

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("target", ParamType.STRING, kind=ValidatorKind.ABS_PATH),
			ParamSpec("grow_by", ParamType.STRING, default="all", pattern=GROW_BY_PATTERN, pattern_hint=GROW_BY_FORMS),
			ParamSpec("rescan", ParamType.CHOICE, default="auto", choices=RESCAN_CHOICES),
		]

	def probe(self, ctx: TaskContext) -> None:
		self.__grow = GrowBy.parse(ctx.params.require_text("grow_by"))
		self.__rescan = ctx.params.require_text("rescan")
		reader = LvmStateReader(ctx.run)
		target = ctx.params.text("target")
		if target:
			ctx.progress(None, f"Reading the filesystem, partitions and volumes of {target}")
			state = reader.read(target)
		else:
			state = self.__choose_target(ctx, reader)
		ctx.progress(None, "Checking the request and the tools")
		self.__check_request(state)
		state = self.__check_tools(ctx, state)
		self.__state = state
		stamp = self.__now().strftime("%Y%m%d-%H%M%S")
		self.__backup_path = Validators.abs_path(f"{BACKUP_FOLDER}/transitus-vg-{state.vg.name}-{stamp}.vg") if state.vg else ""

	def build_plan(self, ctx: TaskContext) -> Plan:
		state = self.__state
		assert state is not None
		context = LvmPlanContext(state)
		self.__context = context
		partitions = [member for member in state.members if member.number is not None]
		parts_needed = {member.device: state.partition_grows(member) for member in partitions}
		pvs_needed = {member.device: state.pv_grows(member) for member in state.members} if state.uses_lvm else {}
		lv_needed = state.lv_grows(self.__grow)
		fs_needed = state.fs_grows(self.__grow)
		disk_grows = any(parts_needed.values()) or any(pvs_needed.values())
		steps: list[Step] = []
		growing: list[LvmStep] = []
		if self.__package is not None:
			steps.append(InstallPackageStep(context, any(parts_needed.values()), *self.__package))
		if self.__rescan != "never":
			steps.append(RescanStep(context, self.__rescan == "always" or disk_grows, measure=not disk_grows))
		for member in partitions:
			growing.append(PartitionGrowStep(context, parts_needed[member.device], member, self.__method))
		for member in state.members if state.uses_lvm else ():
			growing.append(PvResizeStep(context, pvs_needed[member.device], member))
		if state.uses_lvm:
			self.__backup_step = VgBackupStep(context, lv_needed, self.__backup_path)
			growing += [self.__backup_step, GrowLvStep(context, lv_needed, self.__grow)]
		if fs_needed or not state.uses_lvm:
			growing.append(FilesystemGrowStep(context, fs_needed, self.__grow))
		steps += growing
		# One typed confirmation of the disk path, on the first step that changes the disk or the volumes.
		for step in growing:
			if step.needed and not isinstance(step, VgBackupStep):
				step.mark_destructive()
				break
		return Plan(steps, notes=[self.__describe(state), *state.warnings])

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		state = self.__state
		if state is None:
			return
		applied = any(result.status is StepStatus.APPLIED for result in report.results)
		# The checks after each change measured the layers they touched; the summary reads nothing more.
		measured = self.__context.measured if applied and self.__context is not None else None
		report.notes.append(self.__sizes(state, measured))
		report.add_row("Target", f"{state.target} ({state.lv.path})" if state.lv else state.target)
		after = None if measured is None else SizeFormatter.format(measured.df.get(state.target, state.df).size)
		report.add_change_row("Size", SizeFormatter.format(state.df.size), after)
		backup = self.__backup_step
		if backup is not None and any(result.title == backup.title and result.status is StepStatus.APPLIED for result in report.results):
			report.notes.append(f"LVM metadata backup: {backup.path} (LVM also keeps its own copies in /etc/lvm/backup)")
			report.add_row("Metadata backup", backup.path)
		if measured is not None and self.__kernel_grew(state, measured):
			report.next_actions.append("run this script again: the kernel now shows more space to grow")
		elif report.outcome == Outcome.NOTHING_TO_DO and self.__rescan == "auto":
			report.next_actions.append(
				"if the disk was enlarged just now and its size above has not changed, the kernel may not have noticed yet; run again with rescan=always (and then once more)"
			)

	@staticmethod
	def __choose_target(ctx: TaskContext, reader: LvmStateReader) -> LvmState:
		ctx.progress(None, "Looking for mounted logical volumes that can grow")
		candidates = ExpandFinder(reader).survey()
		for row in candidates:
			if not row.offered:
				ctx.out(f"Not offered: {row.mountpoint} ({row.lv_path}): {'; '.join(row.reasons)}")
		offered = [row for row in candidates if row.offered]
		if not offered:
			raise RefusedError(
				"no mounted logical volume can grow: "
				+ ("; ".join(f"{row.mountpoint}: {row.reasons[0]}" for row in candidates) or "there is no mounted logical volume")
				+ ". Enlarge the disk in the hypervisor or add a disk to the volume group, then run this script again"
			)
		chosen = offered[0]
		if len(offered) == 1:
			ctx.out(f"Mount point: {chosen.label()} (the only one that can grow)")
		else:
			options = [Choice(row.mountpoint, row.label()) for row in offered]
			value = ListPicker.one(ctx, "target", None, options, question="Which filesystem should be grown?", title="Grow a filesystem")
			chosen = next(row for row in offered if row.mountpoint == value)
		assert chosen.state is not None
		return chosen.state

	def __check_request(self, state: LvmState) -> None:
		if not state.uses_lvm:
			if not self.__grow.everything:
				raise RefusedError("grow_by with a size needs a logical volume; a filesystem on a plain partition always grows to the end of the disk (use grow_by=all)")
			return
		self.__grow.require_fit(state.vg_free_after())

	def __check_tools(self, ctx: TaskContext, state: LvmState) -> LvmState:
		"""The state with the tools its plan needs, found by one check (none when nothing grows); refuses when one is missing."""
		needed = self.__needed_tools(state)
		if not needed:
			return state
		state = replace(state, tools=ToolCheck.found(ctx, needed))
		grows_fs = state.lv_grows(self.__grow) or state.fs_grows(self.__grow)
		tool = LvmCommands.filesystem_tool(state.fstype)
		if grows_fs and not state.has(tool):
			raise RefusedError(f"`{tool}` is not installed, but it is needed to grow the {state.fstype} filesystem on {state.target}")
		if state.lv_grows(self.__grow) and not state.has("vgcfgbackup"):
			raise RefusedError("`vgcfgbackup` is not installed, so the volume group metadata cannot be saved before the change; install lvm2 completely")
		if not any(state.partition_grows(member) for member in state.members) or state.has("growpart"):
			return state
		manager = ctx.facts.package_manager
		package = GROWPART_PACKAGES.get(ctx.facts.family)
		if package is not None and manager is not None and (manager is PackageManager.APT or manager in RPM_MANAGERS):
			self.__package = (manager.value, package)
		elif state.has("parted"):
			self.__method = "parted"
		else:
			raise RefusedError("neither `growpart` nor `parted` is available to grow the partition, and growpart cannot be installed on this host")
		return state

	def __needed_tools(self, state: LvmState) -> list[str]:
		tools: list[str] = []
		if any(state.partition_grows(member) for member in state.members):
			tools += PARTITION_TOOLS
		if state.lv_grows(self.__grow):
			tools += ["vgcfgbackup", *(["fsadm"] if state.fstype in FSADM_TYPES else [])]
		if state.lv_grows(self.__grow) or state.fs_grows(self.__grow):
			tools.append(LvmCommands.filesystem_tool(state.fstype))
		return tools

	@staticmethod
	def __describe(state: LvmState) -> str:
		layers = [f"{state.disk_device} ({SizeFormatter.format(state.disk_size)})"]
		parts = [member.device for member in state.members if member.device != state.disk_device]
		if parts:
			layers.append(" + ".join(parts))
		if state.lv is not None:
			layers.append(f"{state.lv.vg}/{state.lv.name}")
		layers.append(f"{state.fstype} on {state.target}")
		return "Layers: " + " > ".join(layers)

	@staticmethod
	def __kernel_grew(state: LvmState, measured: Measured) -> bool:
		"""Whether a rescan showed space the plan could not use: the disk grew, but the plan grew no partition or physical volume."""
		grew = measured.kernel.get(state.disk_name, state.disk_size) - state.disk_size >= GROW_THRESHOLD
		return grew and not any(state.partition_grows(member) or state.pv_grows(member) for member in state.members)

	@staticmethod
	def __sizes(state: LvmState, measured: Measured | None) -> str:
		known = measured or Measured()
		rows = [(f"disk {state.disk_device}", state.disk_size, known.kernel.get(state.disk_name, state.disk_size))]
		rows += [(f"partition {member.device}", member.size, known.kernel.get(member.kname, member.size)) for member in state.members if member.number is not None]
		for member in state.members:
			if member.pv is not None:
				now = known.pvs.get(member.pv.device)
				rows.append((f"PV {member.pv.device}", member.pv.size, member.pv.size if now is None else now.size))
		if state.vg is not None:
			group = known.vgs.get(state.vg.name)
			rows.append((f"VG {state.vg.name} free", state.vg.free, state.vg.free if group is None else group.free))
		if state.lv is not None:
			volume = known.lvs.get(state.lv.path)
			rows.append((f"LV {state.lv.path}", state.lv.size, state.lv.size if volume is None else volume.size))
		rows.append((f"filesystem {state.target} (df)", state.df.size, known.df.get(state.target, state.df).size))
		fmt = SizeFormatter.format
		if measured is None:
			table = Table(["Layer", "Size"])
			for name, size, _ in rows:
				table.add(name, fmt(size))
			return "Sizes now:\n" + table.render()
		table = Table(["Layer", "Before", "After"])
		for name, size, now_size in rows:
			table.add(name, fmt(size), fmt(now_size))
		return "Sizes before and after:\n" + table.render()


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(LvmExpandTask()))


# endregion

if __name__ == "__main__":
	main()
