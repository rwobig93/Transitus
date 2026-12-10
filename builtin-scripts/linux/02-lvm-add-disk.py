# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Adds an unused disk to an LVM volume group and grows a mounted logical volume and its filesystem into it"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "vg"
# type = "string"
# label = "Volume group"
# description = "The LVM volume group that gets the new disk. Leave empty to choose from the groups of the host (a host with one group uses it)."
# [[parameter]]
# name = "lv"
# type = "string"
# label = "Logical volume"
# description = "The name of the mounted logical volume to grow into the new disk, such as root. Leave empty to choose from the volumes that can grow (a group with one uses it)."
# [[parameter]]
# name = "grow_by"
# type = "string"
# label = "Grow by"
# description = "Use all (every free byte of the volume group once the disk is in it) or a size to add to the logical volume, such as 20G or 512M (K to P, at least 16 MiB)"
# default = "all"
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# description = "Show the plan and stop before anything is changed"
# default = false
"""Adds one unused whole disk of the open SSH tab's host to an LVM volume group and grows a mounted logical volume and its filesystem
into it. The disk is chosen from a list of the disks that are provably unused: no partitions, no signature (`wipefs -n`, `blkid -p`
and lsblk), not mounted, not a physical volume, not in a software RAID array, no device-mapper holders, at least 1 GiB, and not the
disk of / or /boot; a single such disk is used without asking. Nothing is ever wiped: a disk with any signature is simply not offered,
and pvcreate is told to answer no.

It stops (exit code 2, nothing changed) when no disk qualifies, when the volume group reports a missing physical volume, or when it
sits on encrypted, RAID or multipath devices (a plain disk would leave new data unencrypted or without redundancy). The disk path has
to be typed to confirm. Taking the disk out again needs pvmove and vgreduce; this script does not do that."""

# region Imports

# Python native packages
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

# Local packages
from transitus_sysadmin import (
	CancelledError,
	Choice,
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
	SUPPORTED_TYPES,
	BlockTree,
	DiskVerdict,
	FilesystemGrowStep,
	GrowBy,
	GrowLvStep,
	LvInfo,
	LvmCommands,
	LvmPlanContext,
	LvmState,
	LvmStateReader,
	LvmStep,
	Measured,
	Member,
	MountInfo,
	PvCreateStep,
	PvInfo,
	ShortSize,
	UnusedDiskFinder,
	VgBackupStep,
	VgExtendStep,
	VgInfo,
)
from transitus_sysadmin.pick import ListPicker

# endregion

# region Globals

SLUG = "lvm-add-disk"
BACKUP_FOLDER = "/root"
GROW_BY_FORMS = "`all` or a size such as `20G`, `512M` or `1.5GiB`"
GROW_BY_PATTERN = r"all|[0-9]+(?:\.[0-9]+)?(?:B|K|M|G|T|P|KiB|MiB|GiB|TiB|PiB|kB|MB|GB|TB|PB)?"
LVM2_TOOLS = ("pvcreate", "vgextend", "lvextend")
PROBE_TOOLS = ("wipefs", "blkid")
# Checked once with the first reads, before a volume is chosen, so the filesystem tools of every supported type are in it.
TOOLS = (*LVM2_TOOLS, *PROBE_TOOLS, "vgcfgbackup", "fsadm", "resize2fs", "xfs_growfs", "btrfs")
LVM2_INSTALL = {
	PackageManager.DNF5: "dnf5 install -y lvm2",
	PackageManager.DNF: "dnf install -y lvm2",
	PackageManager.YUM: "yum install -y lvm2",
	PackageManager.APT: "apt-get install -y lvm2",
	PackageManager.ZYPPER: "zypper -n install lvm2",
}

# endregion


# region Classes


@dataclass(frozen=True)
class LvChoice:
	"""A logical volume of the chosen group and why it cannot be grown (empty `reasons`: it can)."""

	lv: LvInfo
	mountpoint: str
	fstype: str
	reasons: tuple[str, ...]

	def label(self) -> str:
		return f"{self.lv.name}  {ShortSize.format(self.lv.size)}  {self.mountpoint or 'not mounted'}"


class LvmAddDiskTask(SysadminTask):
	slug = SLUG
	title = "Add a disk to an LVM volume group and grow a logical volume"
	mutating = True
	probe_needs_root = True

	def __init__(self, now: Callable[[], datetime] | None = None) -> None:
		self.__now = now or (lambda: datetime.now(UTC))
		self.__state: LvmState | None = None
		self.__context: LvmPlanContext | None = None
		self.__disk: DiskVerdict | None = None
		self.__grow = GrowBy()
		self.__backup_path = ""
		self.__backup_step: VgBackupStep | None = None

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("vg", ParamType.STRING, kind=ValidatorKind.VG_LV),
			ParamSpec("lv", ParamType.STRING, kind=ValidatorKind.VG_LV),
			ParamSpec("grow_by", ParamType.STRING, default="all", pattern=GROW_BY_PATTERN, pattern_hint=GROW_BY_FORMS),
		]

	def probe(self, ctx: TaskContext) -> None:
		self.__grow = GrowBy.parse(ctx.params.require_text("grow_by"))
		reader = LvmStateReader(ctx.run)
		ctx.progress(None, "Reading the disks, volume groups and logical volumes")
		check = ToolCheck.command(TOOLS)
		reader.prefetch([*reader.base_reads(["/"]), LvmCommands.disk_models(), check])
		result = reader.result(check)
		if not result.ok:
			raise RefusedError(f"the check for {', '.join(TOOLS)} failed (exit {result.exit_code}); nothing was changed")
		tools = ToolCheck.parse(result.output, TOOLS)
		self.__check_lvm2(ctx, tools)
		blocks = reader.blocks()
		reader.prefetch([*reader.lvm_reads(), *UnusedDiskFinder.probe_reads(blocks)])
		pvs, vgs, lvs = reader.pvs(), reader.vgs(), reader.lvs()
		vg = self.__choose_vg(ctx, ctx.params.text("vg"), vgs)
		self.__check_group(vg, pvs, blocks)
		choice = self.__choose_lv(ctx, ctx.params.text("lv"), vg, lvs, blocks)
		reader.prefetch(reader.mount_reads([choice.mountpoint]))
		mount = self.__mount_of(reader, choice)
		df = reader.df(choice.mountpoint)
		ctx.progress(None, "Surveying the disks")
		disk = self.__choose_disk(ctx, vg, UnusedDiskFinder(reader).survey(vg.name))
		ours = disk.pv is not None and disk.pv.vg == vg.name
		member = Member(disk.device, disk.name, None, disk.pv_capacity, 0, 0, PvInfo(disk.device, vg.name, disk.pv_capacity if ours else 0, 0))
		# The new disk is the one member: a physical volume that grows from nothing (or from what it already gives the group) to its
		# capacity, so the shared predictions (`vg_free_after`, `lv_growth`) and the LV and filesystem steps apply unchanged.
		state = LvmState(choice.mountpoint, mount, disk.device, disk.name, disk.size, "", (member,), vg, choice.lv, df, tools)
		self.__state, self.__disk = state, disk
		self.__check_request(state)
		self.__check_tools(state, adds_disk=not ours)
		stamp = self.__now().strftime("%Y%m%d-%H%M%S")
		self.__backup_path = Validators.abs_path(f"{BACKUP_FOLDER}/transitus-vg-{vg.name}-{stamp}.vg")

	def build_plan(self, ctx: TaskContext) -> Plan:
		state, disk = self.__state, self.__disk
		assert state is not None and disk is not None and state.vg is not None
		pv_needed = disk.pv is None
		vg_needed = disk.pv is None or disk.pv.vg != state.vg.name
		lv_needed = state.lv_grows(self.__grow)
		fs_needed = state.fs_grows(self.__grow)
		# The state guard judges the disk again only when the plan writes it; a disk already in the group is checked as a member.
		context = LvmPlanContext(state, new_disk=disk if pv_needed or vg_needed else None)
		self.__context = context
		self.__backup_step = VgBackupStep(context, pv_needed or vg_needed or lv_needed, self.__backup_path)
		growing: list[LvmStep] = [
			PvCreateStep(context, pv_needed),
			VgExtendStep(context, vg_needed, labelled=disk.pv is not None),
			GrowLvStep(context, lv_needed, self.__grow),
		]
		if not state.use_fsadm or fs_needed:
			growing.append(FilesystemGrowStep(context, fs_needed, self.__grow))
		# One typed confirmation of the disk path, on the first step that changes the disk or the volumes.
		for step in growing:
			if step.needed:
				step.mark_destructive()
				break
		steps: list[Step] = [self.__backup_step, *growing]
		return Plan(steps, notes=[f"Disk: {disk.label()} ({disk.state_text()})", "Taking the disk out again needs pvmove and vgreduce"])

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		state = self.__state
		if state is None:
			return
		applied = any(result.status is StepStatus.APPLIED for result in report.results)
		# The checks after each change measured the volumes they touched; the summary reads nothing more.
		measured = self.__context.measured if applied and self.__context is not None else None
		sizes, vg_after = self.__sizes(state, measured)
		report.notes.append(sizes)
		assert state.vg is not None
		report.add_row("Disk", state.disk_device)
		report.add_row("Volume group", state.vg.name)
		report.add_change_row("VG size", SizeFormatter.format(state.vg.size), None if vg_after is None else SizeFormatter.format(vg_after))
		backup = self.__backup_step
		if backup is not None and any(result.title == backup.title and result.status is StepStatus.APPLIED for result in report.results):
			report.notes.append(f"LVM metadata backup: {backup.path} (LVM also keeps its own copies in /etc/lvm/backup)")
			report.add_row("Metadata backup", backup.path)
		if applied and state.vg is not None:
			report.next_actions.append(
				f"nothing to add to /etc/fstab: LVM finds {state.disk_device} at boot. To take the disk out again, move its data off with "
				f"`pvmove {state.disk_device}` (needs that much free space on the other disks), then `vgreduce {state.vg.name} {state.disk_device}`"
			)

	@staticmethod
	def __check_lvm2(ctx: TaskContext, tools: frozenset[str]) -> None:
		missing = [tool for tool in LVM2_TOOLS if tool not in tools]
		if missing:
			manager = ctx.facts.package_manager
			hint = LVM2_INSTALL.get(manager, "install the lvm2 package") if manager is not None else "install the lvm2 package"
			raise RefusedError(f"`{missing[0]}` is not installed, so there is no LVM to add a disk to. Install lvm2 as root ({hint}) and run this script again")
		for tool in PROBE_TOOLS:
			if tool not in tools:
				raise RefusedError(f"`{tool}` is not installed, so this script cannot prove that a disk is blank; install util-linux")

	@staticmethod
	def __choose_vg(ctx: TaskContext, name: str | None, groups: tuple[VgInfo, ...]) -> VgInfo:
		if not groups:
			raise RefusedError("there is no LVM volume group on this host; this script adds a disk to an existing group")
		if name:
			group = next((row for row in groups if row.name == name), None)
			if group is None:
				raise RefusedError(f"volume group {name} does not exist; the groups are {', '.join(row.name for row in groups)}")
		elif len(groups) == 1:
			group = groups[0]
			ctx.out(f"Volume group: {group.name} (the only one)")
		else:
			options = [Choice(row.name, f"{row.name}  {ShortSize.format(row.size)}  {ShortSize.format(row.free)} free") for row in groups]
			value = ListPicker.one(ctx, "vg", None, options, question="Which volume group gets the new disk?", title="Add a disk to LVM")
			group = next(row for row in groups if row.name == value)
		Validators.vg_lv(group.name)
		if group.missing:
			raise RefusedError(f"volume group {group.name} reports {group.missing} missing physical volume(s); repair or remove them before adding a disk")
		return group

	@staticmethod
	def __check_group(group: VgInfo, pvs: tuple[PvInfo, ...], blocks: BlockTree) -> None:
		"""Refuses a group on encrypted, RAID or multipath devices: a plain disk added to it would weaken what the group relies on."""
		for pv in (row for row in pvs if row.vg == group.name):
			chains = blocks.chains(frozenset({pv.device.rsplit("/", 1)[-1]}))
			if not chains:
				raise RefusedError(f"pvs lists {pv.device} in volume group {group.name}, but lsblk does not show it")
			kinds = {node.kind for chain in chains for node in chain}
			if "crypt" in kinds:
				raise RefusedError(
					f"volume group {group.name} sits on encrypted (LUKS) devices; a plain disk added to it would hold new data unencrypted. Encrypt the disk first and add it by hand"
				)
			if any(kind.startswith("raid") or kind == "md" for kind in kinds):
				raise RefusedError(f"volume group {group.name} sits on software RAID; a single disk added to it would hold new data without redundancy")
			if "mpath" in kinds:
				raise RefusedError(f"volume group {group.name} sits on multipath storage; add a multipath LUN by hand instead of a local disk")

	def __choose_lv(self, ctx: TaskContext, name: str | None, group: VgInfo, lvs: tuple[LvInfo, ...], blocks: BlockTree) -> LvChoice:
		choices = [self.__lv_choice(lv, blocks) for lv in lvs if lv.vg == group.name]
		if name:
			choice = next((row for row in choices if row.lv.name == name), None)
			if choice is None:
				raise RefusedError(f"volume group {group.name} has no logical volume {name}; it has {', '.join(row.lv.name for row in choices) or 'none'}")
			if choice.reasons:
				raise RefusedError(f"logical volume {choice.lv.path} cannot be grown by this script: {'; '.join(choice.reasons)}")
			return choice
		usable = [row for row in choices if not row.reasons]
		for row in choices:
			if row.reasons:
				ctx.out(f"Not offered: {row.lv.path}: {'; '.join(row.reasons)}")
		if not usable:
			raise RefusedError(f"volume group {group.name} has no mounted logical volume this script can grow (ext2/3/4, XFS or btrfs, not thin or stacked)")
		if len(usable) == 1:
			ctx.out(f"Logical volume: {usable[0].label()} (the only one that can grow)")
			return usable[0]
		options = [Choice(row.lv.path, row.label()) for row in usable]
		value = ListPicker.one(ctx, "lv", None, options, question=f"Which logical volume of {group.name} should grow into the new disk?", title="Add a disk to LVM")
		return next(row for row in usable if row.lv.path == value)

	@staticmethod
	def __lv_choice(lv: LvInfo, blocks: BlockTree) -> LvChoice:
		chains = blocks.chains(frozenset({lv.mapper_name}))
		if not chains:
			return LvChoice(lv, "", "", ("it is not active (lsblk does not show it)",))
		node = chains[0][-1]
		reasons: list[str] = []
		if any([item.kind for item in chain].count("lvm") > 1 for chain in chains):
			reasons.append("it is a thin or stacked volume")
		if not Validators.is_valid(ValidatorKind.DEVICE, lv.path):
			reasons.append("its path cannot be used in a command")
		if not node.mountpoint:
			reasons.append("it is not mounted")
		elif node.mountpoint == "[SWAP]" or (node.fstype and node.fstype not in SUPPORTED_TYPES):
			reasons.append(f"it holds {node.fstype or 'swap'}, which this script does not grow")
		elif not Validators.is_valid(ValidatorKind.ABS_PATH, node.mountpoint):
			reasons.append("its mount point cannot be used in a command")
		return LvChoice(lv, node.mountpoint, node.fstype, tuple(reasons))

	@staticmethod
	def __mount_of(reader: LvmStateReader, choice: LvChoice) -> MountInfo:
		mount = reader.mount(choice.mountpoint)
		if mount.device not in (f"/dev/mapper/{choice.lv.mapper_name}", choice.lv.path):
			raise RefusedError(f"{choice.mountpoint} is mounted from {mount.source}, not from {choice.lv.path}")
		if mount.fstype not in SUPPORTED_TYPES:
			raise RefusedError(f"{choice.mountpoint} holds a {mount.fstype} filesystem; this script grows ext2/3/4, XFS and btrfs only")
		return mount

	@staticmethod
	def __choose_disk(ctx: TaskContext, group: VgInfo, verdicts: list[DiskVerdict]) -> DiskVerdict:
		offered = [verdict for verdict in verdicts if verdict.offered]
		for verdict in verdicts:
			if not verdict.offered:
				ctx.out(f"Not offered: {verdict.device}: {'; '.join(verdict.reasons)}")
		if not offered:
			causes = "; ".join(f"{verdict.device}: {verdict.reasons[0]}" for verdict in verdicts) or "lsblk lists no disks"
			raise RefusedError(f"no disk can be added to volume group {group.name} ({causes}). Attach a new blank disk and run this script again")
		# A sole disk is used without asking: the plan dialog still asks for its path to be typed.
		chosen: DiskVerdict | None = offered[0]
		if len(offered) == 1:
			ctx.out(f"Disk: {offered[0].label()} (the only one that can be added)")
		else:
			options = [Choice(verdict.device, verdict.label(), verdict.state_text()) for verdict in offered]
			value = ctx.ui.select(f"Which disk should be added to volume group {group.name}?", options, title="Add a disk to LVM")
			chosen = next((verdict for verdict in offered if verdict.device == value), None)
		if chosen is None:
			raise CancelledError("no disk was chosen; nothing was changed")
		LvmCommands.whole_disk(chosen.device)
		return chosen

	def __check_request(self, state: LvmState) -> None:
		self.__grow.require_fit(state.vg_free_after())

	def __check_tools(self, state: LvmState, *, adds_disk: bool) -> None:
		grows = state.lv_grows(self.__grow) or state.fs_grows(self.__grow)
		tool = LvmCommands.filesystem_tool(state.fstype)
		if grows and not state.has(tool):
			raise RefusedError(f"`{tool}` is not installed, but it is needed to grow the {state.fstype} filesystem on {state.target}")
		if (adds_disk or grows) and not state.has("vgcfgbackup"):
			raise RefusedError("`vgcfgbackup` is not installed, so the volume group metadata cannot be saved before the change; install lvm2 completely")

	@staticmethod
	def __sizes(before: LvmState, measured: Measured | None) -> tuple[str, int | None]:
		"""The sizes table for the console from what the checks measured, and the VG size after the change when it was measured."""
		assert before.vg is not None and before.lv is not None
		vg, lv, disk = before.vg, before.lv, before.disk_device
		pv = before.members[0].pv
		old: list[tuple[str, int | None]] = [
			(f"PV {disk}", pv.size if pv is not None and pv.size else None),
			(f"VG {vg.name} size", vg.size),
			(f"VG {vg.name} free", vg.free),
			(f"LV {lv.path}", lv.size),
			(f"filesystem {before.target} (df)", before.df.size),
		]
		fmt = SizeFormatter.format
		if measured is None:
			table = Table(["Layer", "Size"])
			for name, size in old:
				table.add(name, "-" if size is None else fmt(size))
			return "Sizes now:\n" + table.render(), None
		pv_now, vg_now, lv_now = measured.pvs.get(disk), measured.vgs.get(vg.name), measured.lvs.get(lv.path)
		new: list[int | None] = [
			pv_now.size if pv_now is not None else None,
			vg_now.size if vg_now is not None else None,
			vg_now.free if vg_now is not None else None,
			lv_now.size if lv_now is not None else None,
			measured.df.get(before.target, before.df).size,
		]
		table = Table(["Layer", "Before", "After"])
		for (name, size), now in zip(old, new, strict=True):
			table.add(name, "-" if size is None else fmt(size), "-" if now is None else fmt(now))
		return "Sizes before and after:\n" + table.render(), None if vg_now is None else vg_now.size


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(LvmAddDiskTask()))


# endregion

if __name__ == "__main__":
	main()
