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
# description = "all (every free byte of the volume group), or a size to add to the logical volume such as 10G. A filesystem on a plain partition always grows to the end of the disk."
# default = "all"
# [[parameter]]
# name = "rescan"
# type = "boolean"
# label = "Rescan the disk"
# description = "Ask the kernel to re-read the disk size before growing (only when a partition or physical volume has to grow)."
# default = true
# [[parameter]]
# name = "force_rescan"
# type = "boolean"
# label = "Rescan even if nothing is visible to grow"
# description = "Rescan the disk although the kernel shows no new space yet, for a disk that was just enlarged in the hypervisor; run the script again afterwards."
# default = false
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Plan only"
# description = "Show the plan and the dry-run output, then stop without changing anything."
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
from datetime import UTC, datetime

# Local packages
from transitus_sysadmin import (
	CancelledError,
	Choice,
	DistroFamily,
	PackageManager,
	ParamSpec,
	ParamType,
	Plan,
	RefusedError,
	RunReport,
	SizeFormatter,
	SizeParser,
	Step,
	StepFailedError,
	StepStatus,
	SysadminRunner,
	SysadminTask,
	Table,
	TaskContext,
	ValidationError,
	ValidatorKind,
	Validators,
	require_api,
)
from transitus_sysadmin.lvm import (
	GROW_THRESHOLD,
	ExpandFinder,
	FilesystemGrowStep,
	GrowBy,
	GrowLvStep,
	InstallPackageStep,
	LvmCommands,
	LvmState,
	LvmStateReader,
	LvmStep,
	PartitionGrowStep,
	PvResizeStep,
	RescanStep,
	VgBackupStep,
)

# endregion

# region Globals

# Packages that provide growpart. SUSE grows with `parted resizepart` instead, which needs no install (the SUSE package is named `growpart`).
GROWPART_PACKAGES = {DistroFamily.RHEL: "cloud-utils-growpart", DistroFamily.DEBIAN: "cloud-guest-utils"}
RPM_MANAGERS = frozenset({PackageManager.DNF5, PackageManager.DNF, PackageManager.YUM})
EXTENT_SLACK = 8 * 1024 * 1024
BACKUP_FOLDER = "/root"

# endregion


# region Classes


class LvmExpandTask(SysadminTask):
	slug = "lvm-expand"
	title = "Grow disk, partition, LVM volume and filesystem"
	mutating = True
	probe_needs_root = True

	def __init__(self, now: Callable[[], datetime] | None = None) -> None:
		self.__now = now or (lambda: datetime.now(UTC))
		self.__state: LvmState | None = None
		self.__grow = GrowBy()
		self.__rescan = True
		self.__force_rescan = False
		self.__method = "growpart"
		self.__package: tuple[str, str] | None = None
		self.__backup_path = ""
		self.__backup_step: VgBackupStep | None = None

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("target", ParamType.STRING, kind=ValidatorKind.ABS_PATH),
			ParamSpec("grow_by", ParamType.STRING, default="all"),
			ParamSpec("rescan", ParamType.BOOLEAN, default="true"),
			ParamSpec("force_rescan", ParamType.BOOLEAN, default="false"),
		]

	def probe(self, ctx: TaskContext) -> None:
		self.__grow = self.__parse_grow(ctx.params.require_text("grow_by"))
		self.__rescan = ctx.params.flag("rescan")
		self.__force_rescan = ctx.params.flag("force_rescan")
		if self.__force_rescan and not self.__rescan:
			raise ValidationError("force_rescan=true and rescan=false contradict each other; choose one")
		target = ctx.params.text("target") or self.__choose_target(ctx)
		ctx.progress(None, f"Reading the filesystem, partitions and volumes of {target}")
		state = LvmStateReader(ctx.run).read(target)
		self.__state = state
		ctx.progress(None, "Checking the request and the tools")
		self.__check_request(state)
		self.__check_tools(ctx, state)
		stamp = self.__now().strftime("%Y%m%d-%H%M%S")
		self.__backup_path = Validators.abs_path(f"{BACKUP_FOLDER}/transitus-vg-{state.vg.name}-{stamp}.vg") if state.vg else ""

	def build_plan(self, ctx: TaskContext) -> Plan:
		state = self.__state
		assert state is not None
		partitions = [member for member in state.members if member.number is not None]
		parts_needed = {member.device: state.partition_grows(member) for member in partitions}
		pvs_needed = {member.device: state.pv_grows(member) for member in state.members} if state.uses_lvm else {}
		lv_needed = state.lv_grows(self.__grow)
		fs_needed = state.fs_grows(self.__grow)
		disk_grows = any(parts_needed.values()) or any(pvs_needed.values())
		steps: list[Step] = []
		growing: list[LvmStep] = []
		if self.__package is not None:
			steps.append(InstallPackageStep(state, any(parts_needed.values()), *self.__package))
		if self.__rescan:
			steps.append(RescanStep(state, self.__force_rescan or disk_grows))
		for member in partitions:
			growing.append(PartitionGrowStep(state, parts_needed[member.device], member, self.__method))
		for member in state.members if state.uses_lvm else ():
			growing.append(PvResizeStep(state, pvs_needed[member.device], member))
		if state.uses_lvm:
			self.__backup_step = VgBackupStep(state, lv_needed, self.__backup_path)
			growing += [self.__backup_step, GrowLvStep(state, lv_needed, self.__grow)]
		if not state.uses_lvm or not state.use_fsadm or fs_needed:
			growing.append(FilesystemGrowStep(state, fs_needed, self.__grow))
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
		after: LvmState | None = None
		if applied:
			after = LvmStateReader(ctx.run, StepFailedError).read(state.target)
		report.notes.append(self.__sizes(state, after))
		report.add_row("Target", f"{state.target} ({state.lv.path})" if state.lv else state.target)
		report.add_change_row("Size", SizeFormatter.format(state.df.size), None if after is None else SizeFormatter.format(after.df.size))
		backup = self.__backup_step
		if backup is not None and any(result.title == backup.title and result.status is StepStatus.APPLIED for result in report.results):
			report.notes.append(f"LVM metadata backup: {backup.path} (LVM also keeps its own copies in /etc/lvm/backup)")
			report.add_row("Metadata backup", backup.path)
		if after is not None and self.__more_to_grow(after):
			report.next_actions.append("run this script again: the kernel now shows more space to grow")
		elif report.outcome == "nothing to do" and self.__rescan and not self.__force_rescan:
			report.next_actions.append(
				"if the disk was enlarged just now and its size above has not changed, the kernel may not have noticed yet; run again with force_rescan=true (and then once more)"
			)

	@staticmethod
	def __choose_target(ctx: TaskContext) -> str:
		ctx.progress(None, "Looking for mounted logical volumes that can grow")
		candidates = ExpandFinder(ctx.run).survey()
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
		if len(offered) == 1:
			ctx.out(f"Mount point: {offered[0].label()} (the only one that can grow)")
			return offered[0].mountpoint
		options = [Choice(row.mountpoint, row.label()) for row in offered]
		value = ctx.ui.select("Which filesystem should be grown?", options, title="Grow a filesystem")
		if value is None:
			raise CancelledError("no mount point was chosen; nothing was changed")
		return value

	@staticmethod
	def __parse_grow(text: str) -> GrowBy:
		if text == "all":
			return GrowBy()
		size = SizeParser.parse(Validators.size(text))
		if size < GROW_THRESHOLD:
			raise ValidationError(f"grow_by `{text}` is smaller than {SizeFormatter.format(GROW_THRESHOLD)}; give at least that or `all`")
		return GrowBy(size)

	def __check_request(self, state: LvmState) -> None:
		if not state.uses_lvm:
			if not self.__grow.everything:
				raise RefusedError("grow_by with a size needs a logical volume; a filesystem on a plain partition always grows to the end of the disk (use grow_by=all)")
			return
		free = state.vg_free_after()
		if self.__grow.size is not None and self.__grow.size > free + EXTENT_SLACK:
			raise RefusedError(f"grow_by {SizeFormatter.format(self.__grow.size)} asks for more than the volume group will have free ({SizeFormatter.format(free)})")

	def __check_tools(self, ctx: TaskContext, state: LvmState) -> None:
		grows_fs = state.lv_grows(self.__grow) or state.fs_grows(self.__grow)
		tool = LvmCommands.filesystem_tool(state.fstype)
		if grows_fs and not state.has(tool):
			raise RefusedError(f"`{tool}` is not installed, but it is needed to grow the {state.fstype} filesystem on {state.target}")
		if state.lv_grows(self.__grow) and not state.has("vgcfgbackup"):
			raise RefusedError("`vgcfgbackup` is not installed, so the volume group metadata cannot be saved before the change; install lvm2 completely")
		if not any(state.partition_grows(member) for member in state.members) or state.has("growpart"):
			return
		manager = ctx.facts.package_manager
		package = GROWPART_PACKAGES.get(ctx.facts.family)
		if package is not None and manager is not None and (manager is PackageManager.APT or manager in RPM_MANAGERS):
			self.__package = (manager.value, package)
		elif state.has("parted"):
			self.__method = "parted"
		else:
			raise RefusedError("neither `growpart` nor `parted` is available to grow the partition, and growpart cannot be installed on this host")

	@staticmethod
	def __describe(state: LvmState) -> str:
		layers = [f"disk {state.disk_device} ({SizeFormatter.format(state.disk_size)})"]
		layers += [f"partition {member.device}" if member.number is not None else f"whole-disk {member.device}" for member in state.members]
		if state.vg is not None and state.lv is not None:
			layers += [f"volume group {state.vg.name}", f"logical volume {state.lv.path}"]
		layers.append(f"{state.fstype} filesystem on {state.target}")
		return "Layers: " + " > ".join(layers)

	@staticmethod
	def __more_to_grow(state: LvmState) -> bool:
		everything = GrowBy()
		return any(state.partition_grows(member) or state.pv_grows(member) for member in state.members) or state.lv_grows(everything) or state.fs_grows(everything)

	@staticmethod
	def __sizes(before: LvmState, after: LvmState | None) -> str:
		def layers(state: LvmState) -> list[tuple[str, int]]:
			rows = [(f"disk {state.disk_device}", state.disk_size)]
			rows += [(f"partition {member.device}", member.size) for member in state.members if member.number is not None]
			rows += [(f"PV {member.pv.device}", member.pv.size) for member in state.members if member.pv is not None]
			if state.vg is not None:
				rows.append((f"VG {state.vg.name} free", state.vg.free))
			if state.lv is not None:
				rows.append((f"LV {state.lv.path}", state.lv.size))
			rows.append((f"filesystem {state.target} (df)", state.df.size))
			return rows

		fmt = SizeFormatter.format
		old = layers(before)
		if after is None:
			table = Table(["Layer", "Size"])
			for name, size in old:
				table.add(name, fmt(size))
			return "Sizes now:\n" + table.render()
		new = dict(layers(after))
		table = Table(["Layer", "Before", "After"])
		for name, size in old:
			table.add(name, fmt(size), fmt(new[name]) if name in new else "-")
		return "Sizes before and after:\n" + table.render()


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(LvmExpandTask()))


# endregion

if __name__ == "__main__":
	main()
