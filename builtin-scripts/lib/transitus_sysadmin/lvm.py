"""Growing disks, partitions, LVM volumes and filesystems: the canonical command builders, a reader that turns the probe
outputs into an `LvmState`, and the steps both disk-grow scripts (`01-lvm-expand.py`, `NN-lvm-add-disk.py`) are made of.

Everything here is split in two halves. The reader and the state only read (every command is `mutates=False`), so a plan can be
built and shown without touching the host. The steps change the host, and each one checks what it expects before it acts and
verifies the result afterwards. Anything the reader cannot place with certainty is refused with a message naming the cause."""

# region Imports

# Python native packages
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

# Local packages
from .command import PACKAGE_TIMEOUT_S, Command
from .errors import RefusedError, StepFailedError
from .formatting import SizeFormatter
from .plan import Step
from .protocols import CommandResult
from .validators import TerminalText, Validators

if TYPE_CHECKING:
	from .task import TaskContext

# endregion

# region Globals

MIB = 1024**2
GIB = 1024**3
# A layer counts as grown only when it is at least this much larger than the layer below it; smaller gaps are metadata,
# alignment and extent rounding, not new space.
GROW_THRESHOLD = 16 * MIB
# A filesystem smaller than its container by more than a twentieth plus this much was not grown; ext4 and XFS keep less than that
# for their own structures, so the check never mistakes overhead for missing growth.
FS_SLACK = 256 * MIB
MBR_LIMIT = 2199023255552
EXT_TYPES = frozenset({"ext2", "ext3", "ext4"})
FSADM_TYPES = EXT_TYPES | {"xfs"}
SUPPORTED_TYPES = EXT_TYPES | {"xfs", "btrfs"}
# Tools whose presence the probe records (`command -v`).
TOOLS = ("growpart", "parted", "partprobe", "partx", "fsadm", "resize2fs", "xfs_growfs", "btrfs", "vgcfgbackup")
DISK_TYPES = frozenset({"disk", "loop"})
LVM_REPORT = ("--noheadings", "--separator", "|", "--units", "b", "--nosuffix", "-o")
PV_COLUMNS = "pv_name,vg_name,pv_size,pv_free"
VG_COLUMNS = "vg_name,vg_size,vg_free,vg_missing_pv_count"
LV_COLUMNS = "lv_path,vg_name,lv_size"
LSBLK_COLUMNS = "NAME,KNAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,PKNAME"
# The columns of each LVM report that must be whole numbers.
NUMERIC_COLUMNS = {"pvs": (2, 3), "vgs": (1, 2, 3), "lvs": (2,)}
_PARTED_ROW = re.compile(r"(\d+):(\d+)B:(\d+)B:(\d+)B:([^:;]*)(?::([^:;]*))?(?::([^;]*))?;")
_DEGRADED = re.compile(r"\[[U_]*_[U_]*\]")
_BRACKET_SUFFIX = re.compile(r"\[[^\]]*\]$")
_VG_LV_PATH = re.compile(r"/dev/(?!mapper/)([^/]+)/([^/]+)")

# endregion


# region Classes


class LvmCommands:
	"""The canonical command lines. Every device path, mount point and volume name passes `Validators` first, so a value read
	from the host (or typed by the user) cannot become more than one argument or an option."""

	@staticmethod
	def findmnt(target: str) -> Command:
		return Command.argv("findmnt", "-no", "SOURCE,FSTYPE,TARGET", Validators.abs_path(target), mutates=False)

	@staticmethod
	def lsblk() -> Command:
		return Command.argv("lsblk", "-J", "-b", "-o", LSBLK_COLUMNS, mutates=False)

	@staticmethod
	def partition_number(kname: str) -> Command:
		Validators.device(f"/dev/{kname}")
		return Command.argv("cat", f"/sys/class/block/{kname}/partition", mutates=False)

	@staticmethod
	def report(tool: str) -> Command:
		columns = {"pvs": PV_COLUMNS, "vgs": VG_COLUMNS, "lvs": LV_COLUMNS}[tool]
		return Command.argv(tool, *LVM_REPORT, columns, mutates=False, needs_root=True)

	@staticmethod
	def parted_print(disk: str) -> Command:
		# `-s` keeps parted from asking questions (a GPT backup header that is not at the end of a grown disk) in the tab.
		return Command.argv("parted", "-s", "-m", Validators.device(disk), "unit", "B", "print", "free", mutates=False, needs_root=True)

	@staticmethod
	def mdstat() -> Command:
		return Command.argv("cat", "/proc/mdstat", mutates=False)

	@staticmethod
	def tool(name: str) -> Command:
		return Command.sh('command -v "$1"', name, mutates=False, needs_root=True)

	@staticmethod
	def df(target: str) -> Command:
		return Command.argv("df", "-B1", "--output=size,avail", Validators.abs_path(target), mutates=False)

	@staticmethod
	def rescan(disk_name: str) -> Command:
		Validators.device(f"/dev/{disk_name}")
		return Command.sh('echo 1 > "/sys/class/block/$1/device/rescan"', disk_name, mutates=True, needs_root=True)

	@staticmethod
	def growpart(disk: str, number: int, *, dry_run: bool = False) -> Command:
		words = ["growpart", *(["--dry-run"] if dry_run else []), Validators.device(disk), str(number)]
		return Command.argv(*words, mutates=not dry_run, needs_root=True)

	@staticmethod
	def parted_resize(disk: str, number: int) -> Command:
		return Command.argv("parted", "-s", Validators.device(disk), "resizepart", str(number), "100%", mutates=True, needs_root=True)

	@staticmethod
	def partprobe(disk: str) -> Command:
		return Command.argv("partprobe", Validators.device(disk), mutates=True, needs_root=True)

	@staticmethod
	def partx_update(disk: str) -> Command:
		return Command.argv("partx", "-u", Validators.device(disk), mutates=True, needs_root=True)

	@staticmethod
	def pvresize(pv: str, *, test: bool = False) -> Command:
		words = ["pvresize", *(["--test"] if test else []), Validators.device(pv)]
		return Command.argv(*words, mutates=not test, needs_root=True)

	@staticmethod
	def vgcfgbackup(path: str, vg: str) -> Command:
		return Command.argv("vgcfgbackup", "-f", Validators.abs_path(path), Validators.vg_lv(vg), mutates=True, needs_root=True)

	@staticmethod
	def backup_exists(path: str) -> Command:
		return Command.argv("test", "-s", Validators.abs_path(path), mutates=False, needs_root=True)

	@staticmethod
	def lvextend(lv: str, grow: "GrowBy", *, test: bool = False, resize_fs: bool = False) -> Command:
		words = ["lvextend", *(["-t"] if test else []), *(["-r"] if resize_fs and not test else []), *grow.arguments(), Validators.device(lv)]
		return Command.argv(*words, mutates=not test, needs_root=True)

	@staticmethod
	def filesystem_grow(fstype: str, device: str, mountpoint: str) -> Command:
		"""The per-filesystem grow: ext* by device, XFS and btrfs by mount point."""
		if fstype in EXT_TYPES:
			return Command.argv("resize2fs", Validators.device(device), mutates=True, needs_root=True)
		if fstype == "xfs":
			return Command.argv("xfs_growfs", Validators.abs_path(mountpoint), mutates=True, needs_root=True)
		if fstype == "btrfs":
			return Command.argv("btrfs", "filesystem", "resize", "max", Validators.abs_path(mountpoint), mutates=True, needs_root=True)
		raise RefusedError(f"a {TerminalText.preview(fstype)} filesystem cannot be grown by this script")

	@staticmethod
	def filesystem_tool(fstype: str) -> str:
		return "resize2fs" if fstype in EXT_TYPES else ("xfs_growfs" if fstype == "xfs" else "btrfs")

	@staticmethod
	def install_package(manager: str, package: str) -> Command:
		words = ["apt-get", "install", "-y"] if manager == "apt-get" else [manager, "install", "-y"]
		return Command.argv(*words, Validators.package(package), mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S)


@dataclass(frozen=True)
class GrowBy:
	"""How much to add to the logical volume: everything the volume group has free (`size` None) or a number of bytes."""

	size: int | None = None

	@property
	def everything(self) -> bool:
		return self.size is None

	def arguments(self) -> tuple[str, str]:
		if self.size is None:
			return ("-l", "+100%FREE")
		return ("-L", f"+{max(1, self.size // MIB)}m")

	def text(self) -> str:
		return "all free space" if self.size is None else SizeFormatter.format(self.size)


@dataclass(frozen=True)
class MountInfo:
	source: str
	fstype: str
	target: str

	@property
	def device(self) -> str:
		"""The source without the `[/subvolume]` suffix btrfs adds."""
		return _BRACKET_SUFFIX.sub("", self.source)


@dataclass(frozen=True)
class BlockNode:
	"""One `lsblk` entry (`-J` output) with the devices stacked on it."""

	name: str
	kname: str
	kind: str
	size: int
	fstype: str
	mountpoint: str
	children: "tuple[BlockNode, ...]" = ()

	@classmethod
	def parse(cls, raw: object) -> "BlockNode":
		if not isinstance(raw, dict):
			raise TypeError("a block device entry is not an object")
		children = raw.get("children") or []
		if not isinstance(children, list):
			raise TypeError("children is not a list")
		return cls(
			name=str(raw["name"]),
			kname=str(raw.get("kname") or raw["name"]),
			kind=str(raw["type"]),
			size=int(raw["size"]),
			fstype=str(raw.get("fstype") or ""),
			mountpoint=str(raw.get("mountpoint") or ""),
			children=tuple(cls.parse(child) for child in children),
		)


class BlockTree:
	"""The `lsblk` forest. A volume that spans several physical volumes shows up under each of them, so a device can have more than one
	chain down to a disk."""

	def __init__(self, roots: "tuple[BlockNode, ...]") -> None:
		self.__roots = roots

	@classmethod
	def parse(cls, text: str) -> "BlockTree":
		raw = json.loads(text)
		if not isinstance(raw, dict) or not isinstance(raw.get("blockdevices"), list):
			raise TypeError("no blockdevices list")
		return cls(tuple(BlockNode.parse(entry) for entry in raw["blockdevices"]))

	def chains(self, names: frozenset[str]) -> "list[tuple[BlockNode, ...]]":
		"""Every path from a root device down to a device whose name or kernel name is in `names`."""
		return list(self.__walk((), self.__roots, names))

	def find(self, kname: str) -> BlockNode | None:
		for chain in self.__walk((), self.__roots, frozenset({kname})):
			return chain[-1]
		return None

	def __walk(self, path: "tuple[BlockNode, ...]", nodes: "tuple[BlockNode, ...]", names: frozenset[str]) -> "Iterator[tuple[BlockNode, ...]]":
		for node in nodes:
			here = (*path, node)
			if node.name in names or node.kname in names:
				yield here
			yield from self.__walk(here, node.children, names)


@dataclass(frozen=True)
class PvInfo:
	device: str
	vg: str
	size: int
	free: int


@dataclass(frozen=True)
class VgInfo:
	name: str
	size: int
	free: int
	missing: int


@dataclass(frozen=True)
class LvInfo:
	path: str
	vg: str
	size: int

	@property
	def name(self) -> str:
		return self.path.rsplit("/", 1)[-1]

	@property
	def mapper_name(self) -> str:
		"""The name `lsblk` and `findmnt` show (device-mapper doubles every `-` of the volume and group names)."""
		return f"{self.vg.replace('-', '--')}-{self.name.replace('-', '--')}"


@dataclass(frozen=True)
class FsSize:
	size: int
	avail: int


@dataclass(frozen=True)
class PartedPartition:
	number: int
	start: int
	end: int
	size: int
	fstype: str
	free: bool


@dataclass(frozen=True)
class PartedDisk:
	"""`parted -m ... unit B print free`: the partition table label and the partitions and gaps in byte offsets."""

	path: str
	size: int
	label: str
	rows: tuple[PartedPartition, ...]

	@classmethod
	def parse(cls, text: str) -> "PartedDisk":
		lines = [line.strip() for line in text.splitlines()]
		if "BYT;" not in lines:
			raise ValueError("no BYT; header")
		fields = lines[lines.index("BYT;") + 1 :]
		if not fields or not fields[0].startswith("/"):
			raise ValueError("no disk line")
		head = fields[0].rstrip(";").split(":")
		if len(head) < 6 or not head[1].endswith("B"):
			raise ValueError("the disk line is not in the machine format")
		rows: list[PartedPartition] = []
		for line in fields[1:]:
			match = _PARTED_ROW.fullmatch(line)
			if match is not None:
				rows.append(PartedPartition(int(match.group(1)), int(match.group(2)), int(match.group(3)), int(match.group(4)), match.group(5), match.group(5) == "free"))
		return cls(head[0], int(head[1][:-1]), head[5], tuple(rows))

	def partition(self, number: int) -> PartedPartition | None:
		return next((row for row in self.rows if not row.free and row.number == number), None)

	def free_after(self, number: int) -> int:
		"""The bytes of unallocated space that start right behind partition `number`."""
		partition = self.partition(number)
		if partition is None:
			return 0
		return next((row.size for row in self.rows if row.free and row.start == partition.end + 1), 0)


@dataclass(frozen=True)
class Member:
	"""A partition (or a whole disk, `number` None) that holds the physical volume or the filesystem."""

	device: str
	kname: str
	number: int | None
	size: int
	start: int
	free_after: int
	pv: PvInfo | None = None


@dataclass(frozen=True)
class LvmState:
	"""What the probe found about the mount point and every layer below it, plus the questions a plan asks of it."""

	target: str
	mount: MountInfo
	disk_device: str
	disk_name: str
	disk_size: int
	label: str
	members: tuple[Member, ...]
	vg: VgInfo | None
	lv: LvInfo | None
	df: FsSize
	tools: frozenset[str]
	warnings: tuple[str, ...] = field(default_factory=tuple)

	@property
	def fstype(self) -> str:
		return self.mount.fstype

	@property
	def uses_lvm(self) -> bool:
		return self.lv is not None

	@property
	def use_fsadm(self) -> bool:
		"""Whether `lvextend -r` (fsadm) grows the filesystem; btrfs always gets its own step."""
		return "fsadm" in self.tools and self.fstype in FSADM_TYPES

	def has(self, tool: str) -> bool:
		return tool in self.tools

	def partition_grows(self, member: Member) -> bool:
		return member.number is not None and member.free_after >= GROW_THRESHOLD

	def container_after(self, member: Member) -> int:
		return member.size + (member.free_after if self.partition_grows(member) else 0)

	def pv_gap(self, member: Member) -> int:
		"""How much larger the partition (after its growth) is than the physical volume on it."""
		return 0 if member.pv is None else self.container_after(member) - member.pv.size

	def pv_grows(self, member: Member) -> bool:
		return self.pv_gap(member) > GROW_THRESHOLD

	def vg_free_after(self) -> int:
		if self.vg is None:
			return 0
		return self.vg.free + sum(self.pv_gap(member) for member in self.members if self.pv_grows(member))

	def lv_growth(self, grow: GrowBy) -> int:
		"""The bytes the logical volume gains (0 when there is nothing to add)."""
		free = self.vg_free_after()
		if grow.size is None:
			return free if free >= GROW_THRESHOLD else 0
		return grow.size

	def lv_grows(self, grow: GrowBy) -> bool:
		return self.uses_lvm and self.lv_growth(grow) > 0

	def fs_container(self, grow: GrowBy) -> int:
		"""The size the filesystem can fill once the layers below it are grown."""
		if self.lv is not None:
			return self.lv.size + self.lv_growth(grow)
		return self.container_after(self.members[0])

	def fs_grows(self, grow: GrowBy) -> bool:
		"""Whether a filesystem step is needed: after an `lvextend` without `-r`, or when the filesystem is behind its container."""
		if self.lv is not None and self.lv_grows(grow):
			return not self.use_fsadm
		container = self.lv.size if self.lv is not None else self.container_after(self.members[0])
		return self.fs_behind(container, self.df.size)

	@staticmethod
	def fs_behind(container: int, fs_size: int) -> bool:
		return container - fs_size > container // 20 + FS_SLACK


class LvmStateReader:
	"""Runs the read-only probe commands and parses them. `failure` builds the exception for a read that fails: `RefusedError` while
	probing, `StepFailedError` while a step verifies."""

	def __init__(self, run: Callable[[Command], CommandResult], failure: Callable[[str], Exception] = RefusedError) -> None:
		self.__run = run
		self.__failure = failure
		self.__numbers: dict[str, int] = {}

	def read(self, target: str) -> LvmState:
		"""The state of mount point `target`; refuses anything the script cannot grow with certainty."""
		mount = self.mount(target)
		self.__check_filesystem(mount)
		blocks = self.blocks()
		self.__check_mdstat()
		chains = self.__chains(mount, blocks)
		self.__check_layers(mount, chains)
		lvm_chains = [chain for chain in chains if any(node.kind == "lvm" for node in chain)]
		pvs: tuple[PvInfo, ...] = ()
		vg: VgInfo | None = None
		lv: LvInfo | None = None
		if lvm_chains:
			pvs, vgs, lvs = self.pvs(), self.vgs(), self.lvs()
			lv = self.__logical_volume(chains[0][-1], lvs)
			vg = next((group for group in vgs if group.name == lv.vg), None)
			if vg is None:
				raise self.__failure(f"volume group {lv.vg} is not in the vgs output")
			if vg.missing:
				raise self.__failure(f"volume group {vg.name} reports {vg.missing} missing physical volume(s); repair or remove them before growing anything")
		elif mount.fstype == "btrfs":
			raise self.__failure("btrfs directly on a partition is not supported; only btrfs on LVM can be grown (v1)")
		pairs = [(self.__disk_of(chain, base), base) for chain, base in self.__members(chains, lvm=bool(lvm_chains))]
		if len({disk.kname for disk, _ in pairs}) > 1:
			names = ", ".join(sorted({f"/dev/{disk.kname}" for disk, _ in pairs}))
			raise self.__failure(f"{TerminalText.preview(target)} spans more than one disk ({names}); grow one disk at a time with the disk-add script or by hand")
		disk = pairs[0][0]
		bases = list({base.kname: base for _, base in pairs}.values())
		label, table = self.__table(disk, bases)
		members = tuple(self.__member(base, table, pvs, lvm=bool(lvm_chains)) for base in bases)
		warnings: list[str] = []
		if label == "msdos" and disk.size > MBR_LIMIT:
			warnings.append(f"{disk.kname} has an MBR (msdos) partition table and is larger than 2 TiB; a partition cannot use space past 2 TiB (convert to GPT)")
		return LvmState(target, mount, f"/dev/{disk.kname}", disk.kname, disk.size, label, members, vg, lv, self.df(target), self.tools(), tuple(warnings))

	def mount(self, target: str) -> MountInfo:
		result = self.__run(LvmCommands.findmnt(target))
		words = result.output.strip().splitlines()[0].split() if result.ok and result.output.strip() else []
		if len(words) != 3:
			raise self.__failure(f"{TerminalText.preview(target)} is not a mount point; name the mount point of the filesystem (for example /)")
		if words[2] != target:
			raise self.__failure(f"{TerminalText.preview(target)} is not a mount point (it is inside the mount {TerminalText.preview(words[2])}); name that mount point")
		return MountInfo(words[0], words[1], words[2])

	def blocks(self) -> BlockTree:
		result = self.__run(LvmCommands.lsblk())
		try:
			return BlockTree.parse(result.output)
		except (ValueError, KeyError, TypeError) as error:
			raise self.__failure(f"lsblk output could not be read ({error})") from error

	def kernel_size(self, kname: str) -> int:
		node = self.blocks().find(kname)
		if node is None:
			raise self.__failure(f"/dev/{kname} is no longer listed by lsblk")
		return node.size

	def pvs(self) -> tuple[PvInfo, ...]:
		rows = self.__rows("pvs", 4)
		return tuple(PvInfo(row[0], row[1], int(row[2]), int(row[3])) for row in rows)

	def vgs(self) -> tuple[VgInfo, ...]:
		rows = self.__rows("vgs", 4)
		return tuple(VgInfo(row[0], int(row[1]), int(row[2]), int(row[3])) for row in rows)

	def lvs(self) -> tuple[LvInfo, ...]:
		rows = self.__rows("lvs", 3)
		return tuple(LvInfo(row[0], row[1], int(row[2])) for row in rows)

	def parted(self, disk: str) -> PartedDisk:
		result = self.__run(LvmCommands.parted_print(disk))
		try:
			return PartedDisk.parse(result.output)
		except ValueError as error:
			raise self.__failure(f"the partition table of {disk} could not be read ({error})") from error

	def df(self, target: str) -> FsSize:
		result = self.__run(LvmCommands.df(target))
		numbers = result.output.strip().splitlines()[-1].split() if result.ok and result.output.strip() else []
		if len(numbers) != 2 or not all(number.isdigit() for number in numbers):
			raise self.__failure(f"df did not report the size of {TerminalText.preview(target)}")
		return FsSize(int(numbers[0]), int(numbers[1]))

	def tools(self) -> frozenset[str]:
		return frozenset(name for name in TOOLS if self.has_tool(name))

	def has_tool(self, name: str) -> bool:
		return self.__run(LvmCommands.tool(name)).ok

	def __rows(self, tool: str, columns: int) -> list[list[str]]:
		result = self.__run(LvmCommands.report(tool))
		if not result.ok:
			raise self.__failure(f"`{tool}` failed (exit {result.exit_code}); is lvm2 installed and is the user allowed root?")
		numeric = NUMERIC_COLUMNS[tool]
		rows = []
		for line in result.output.splitlines():
			if not line.strip():
				continue
			cells = [cell.strip() for cell in line.strip().split("|")]
			if len(cells) != columns or not all(cells[index].isdigit() for index in numeric):
				raise self.__failure(f"`{tool}` printed a line that was not understood: {TerminalText.preview(line.strip())}")
			rows.append(cells)
		return rows

	def __check_filesystem(self, mount: MountInfo) -> None:
		if mount.fstype == "zfs":
			raise self.__failure(f"{TerminalText.preview(mount.target)} is a ZFS filesystem; this script does not grow ZFS")
		if not mount.device.startswith("/dev/"):
			raise self.__failure(f"{TerminalText.preview(mount.target)} is mounted from {TerminalText.preview(mount.source)}, not from a local block device")
		if mount.fstype not in SUPPORTED_TYPES:
			raise self.__failure(
				f"{TerminalText.preview(mount.target)} holds a {TerminalText.preview(mount.fstype)} filesystem; this script grows ext2/3/4, XFS and btrfs (on LVM) only"
			)
		Validators.device(mount.device)

	def __check_mdstat(self) -> None:
		result = self.__run(LvmCommands.mdstat())
		if result.ok and any(_DEGRADED.search(line) for line in result.output.splitlines()):
			raise self.__failure("/proc/mdstat shows a degraded software RAID array ([U_]); repair the array before growing anything")

	def __chains(self, mount: MountInfo, blocks: BlockTree) -> "list[tuple[BlockNode, ...]]":
		names = {mount.device.rsplit("/", 1)[-1]}
		path = _VG_LV_PATH.fullmatch(mount.device)
		if path is not None:
			names.add(f"{path.group(1).replace('-', '--')}-{path.group(2).replace('-', '--')}")
		chains = blocks.chains(frozenset(names))
		if not chains:
			raise self.__failure(f"{TerminalText.preview(mount.device)} is not in the lsblk output")
		return chains

	def __check_layers(self, mount: MountInfo, chains: "list[tuple[BlockNode, ...]]") -> None:
		where = TerminalText.preview(mount.target)
		for chain in chains:
			kinds = [node.kind for node in chain]
			if "crypt" in kinds:
				raise self.__failure(
					f"{where} sits on an encrypted (LUKS) device; this script does not grow encrypted volumes. Grow the partition and run `cryptsetup resize` by hand, then the layers above it"
				)
			if any(kind.startswith("raid") or kind == "md" for kind in kinds):
				raise self.__failure(f"{where} sits on software RAID (md); this script does not grow RAID arrays")
			if "mpath" in kinds:
				raise self.__failure(f"{where} sits on multipath devices; this script does not grow multipath disks")
			unsupported = [kind for kind in kinds if kind not in DISK_TYPES | {"part", "lvm"}]
			if unsupported:
				raise self.__failure(f"{where} sits on a `{TerminalText.preview(unsupported[0])}` device, which this script does not know how to grow")
			if kinds.count("lvm") > 1:
				raise self.__failure(f"{where} sits on a thin or stacked LVM volume; this script grows plain logical volumes only")
			if kinds[0] not in DISK_TYPES:
				raise self.__failure(f"{where} does not start at a disk in the lsblk tree")

	def __logical_volume(self, node: BlockNode, lvs: tuple[LvInfo, ...]) -> LvInfo:
		matches = [lv for lv in lvs if lv.mapper_name == node.name]
		if len(matches) != 1:
			raise self.__failure(f"the logical volume {TerminalText.preview(node.name)} is not (or not once) in the lvs output")
		Validators.device(matches[0].path)
		Validators.vg_lv(matches[0].vg)
		return matches[0]

	def __members(self, chains: "list[tuple[BlockNode, ...]]", *, lvm: bool) -> "list[tuple[tuple[BlockNode, ...], BlockNode]]":
		"""The device under the logical volume (or the target itself without LVM) of every chain."""
		bases = []
		for chain in chains:
			if lvm:
				bases.append((chain, chain[[node.kind for node in chain].index("lvm") - 1]))
			else:
				bases.append((chain, chain[-1]))
		return bases

	@staticmethod
	def __disk_of(chain: "tuple[BlockNode, ...]", base: BlockNode) -> BlockNode:
		return base if base.kind in DISK_TYPES else chain[chain.index(base) - 1]

	def __table(self, disk: BlockNode, bases: list[BlockNode]) -> tuple[str, PartedDisk | None]:
		if all(base.kind in DISK_TYPES for base in bases):
			return "", None
		table = self.parted(f"/dev/{disk.kname}")
		for base in bases:
			if base.kind == "part" and table.label == "msdos" and self.__number(base) >= 5:
				raise self.__failure(f"/dev/{base.kname} is a logical partition inside an extended partition (MBR); this script does not grow those")
		return table.label, table

	def __number(self, base: BlockNode) -> int:
		if base.kname in self.__numbers:
			return self.__numbers[base.kname]
		result = self.__run(LvmCommands.partition_number(base.kname))
		text = result.output.strip()
		if not result.ok or not text.isdigit():
			raise self.__failure(f"the partition number of /dev/{base.kname} could not be read")
		self.__numbers[base.kname] = int(text)
		return int(text)

	def __member(self, base: BlockNode, table: PartedDisk | None, pvs: tuple[PvInfo, ...], *, lvm: bool) -> Member:
		device = f"/dev/{base.kname}"
		pv = next((row for row in pvs if row.device == device), None)
		if lvm and pv is None:
			raise self.__failure(f"{device} is not listed as a physical volume by pvs")
		if base.kind in DISK_TYPES or table is None:
			return Member(device, base.kname, None, base.size, 0, 0, pv)
		number = self.__number(base)
		partition = table.partition(number)
		if partition is None:
			raise self.__failure(f"partition {number} of {table.path} is not in the parted output")
		return Member(device, base.kname, number, base.size, partition.start, table.free_after(number), pv)


class StepIo:
	"""Small helpers the steps share."""

	@staticmethod
	def reader(ctx: "TaskContext") -> LvmStateReader:
		return LvmStateReader(ctx.run, StepFailedError)

	@staticmethod
	def run(ctx: "TaskContext", command: Command) -> CommandResult:
		"""Runs a command inside a step and fails the step like the runner does when it exits non-zero."""
		result = ctx.run(command)
		if not result.ok:
			lines = [line for line in result.output.splitlines() if line.strip()][-3:]
			raise StepFailedError(f"`{command.head}` failed (exit {result.exit_code}): {TerminalText.clean(' | '.join(lines), 400) or 'no output'}")
		return result


class LvmStep(Step):
	"""A step of a disk-grow plan: `needed` was decided from the probe, so `check` is pure. The first needed growing step is marked
	destructive, which asks once for the disk path to be typed."""

	def __init__(self, state: LvmState, needed: bool) -> None:
		self.state = state
		self.needed = needed

	def check(self, ctx: "TaskContext") -> bool:
		return not self.needed

	def confirm_phrase(self, ctx: "TaskContext") -> str:
		return self.state.disk_device

	def mark_destructive(self) -> None:
		self.destructive = True


class InstallPackageStep(LvmStep):
	"""Installs the package that provides `growpart`; asks for its own yes and stops cleanly when declined."""

	def __init__(self, state: LvmState, needed: bool, manager: str, package: str) -> None:
		super().__init__(state, needed)
		self.manager = manager
		self.package = package
		self.title = f"Install {package} (provides growpart)"
		self.undo_hint = f"remove the package with {manager}"
		self.separate_confirm = f"growpart is not installed. Install the package {package} now?\n\nIf you decline, nothing is changed. To do it yourself, run as root:\n{self.manual_command()}\nthen start this script again."

	def manual_command(self) -> str:
		return LvmCommands.install_package(self.manager, self.package).display()

	def apply(self, ctx: "TaskContext") -> list[Command]:
		return [LvmCommands.install_package(self.manager, self.package)]

	def verify(self, ctx: "TaskContext") -> bool:
		return StepIo.reader(ctx).has_tool("growpart")

	def expected(self, ctx: "TaskContext") -> str:
		return f"{self.package} installed with {self.manager}"


class RescanStep(LvmStep):
	"""Asks the kernel to re-read the size of the disk. A disk without a rescan file (virtio-blk, NVMe) reports size changes by
	itself, so a missing file is not an error."""

	undo_hint = "nothing to undo"

	def __init__(self, state: LvmState, needed: bool) -> None:
		super().__init__(state, needed)
		self.title = f"Rescan {state.disk_device} so the kernel sees its current size"

	def apply(self, ctx: "TaskContext") -> list[Command]:
		result = ctx.run(LvmCommands.rescan(self.state.disk_name))
		if not result.ok:
			text = result.output.lower()
			if not any(marker in text for marker in ("no such file", "nonexistent", "cannot create", "not found")):
				raise StepFailedError(f"the rescan of {self.state.disk_device} failed (exit {result.exit_code}): {TerminalText.clean(result.output, 200)}")
			ctx.out(f"{self.state.disk_device} has no rescan file; the kernel reports its size changes by itself")
		return []

	def expected(self, ctx: "TaskContext") -> str:
		return f"the kernel re-reads {self.state.disk_device} (now {SizeFormatter.format(self.state.disk_size)})"


class PartitionGrowStep(LvmStep):
	"""Grows one partition to the end of the disk with `growpart` (or `parted resizepart` where growpart is not available), then asks
	the kernel to re-read the table."""

	undo_hint = "not reversible; shrinking a partition by hand risks the data"

	def __init__(self, state: LvmState, needed: bool, member: Member, method: str) -> None:
		super().__init__(state, needed)
		self.member = member
		self.method = method
		self.title = f"Grow partition {member.device} to the end of {state.disk_device}"

	def preview(self, ctx: "TaskContext") -> list[Command]:
		if self.method != "growpart" or not self.state.has("growpart") or self.member.number is None:
			return []
		return [LvmCommands.growpart(self.state.disk_device, self.member.number, dry_run=True)]

	def apply(self, ctx: "TaskContext") -> list[Command]:
		number = self.__number()
		table = StepIo.reader(ctx).parted(self.state.disk_device)
		now = table.partition(number)
		if now is None or now.start != self.member.start or table.free_after(number) < GROW_THRESHOLD:
			raise StepFailedError(f"partition {number} of {self.state.disk_device} changed since the plan was made; nothing was changed by this step")
		if self.method == "growpart":
			StepIo.run(ctx, LvmCommands.growpart(self.state.disk_device, number))
		else:
			StepIo.run(ctx, LvmCommands.parted_resize(self.state.disk_device, number))
		informed = self.state.has("partprobe") and ctx.run(LvmCommands.partprobe(self.state.disk_device)).ok
		if not informed and self.state.has("partx"):
			ctx.run(LvmCommands.partx_update(self.state.disk_device))
		return []

	def verify(self, ctx: "TaskContext") -> bool:
		size = StepIo.reader(ctx).kernel_size(self.member.kname)
		if size - self.member.size < GROW_THRESHOLD:
			raise StepFailedError(f"the kernel still shows {self.member.device} as {SizeFormatter.format(size)}; a reboot may be needed for it to see the new partition size")
		return True

	def expected(self, ctx: "TaskContext") -> str:
		return f"{self.member.device} {SizeFormatter.format(self.member.size)} -> ~{SizeFormatter.format(self.state.container_after(self.member))}"

	def __number(self) -> int:
		if self.member.number is None:
			raise StepFailedError(f"{self.member.device} is not a partition")
		return self.member.number


class PvResizeStep(LvmStep):
	"""Grows one physical volume to the size of the partition (or disk) under it."""

	undo_hint = "pvresize to the old size by hand (only while the space is free)"

	def __init__(self, state: LvmState, needed: bool, member: Member) -> None:
		super().__init__(state, needed)
		self.member = member
		self.title = f"Resize physical volume {member.device}"

	def preview(self, ctx: "TaskContext") -> list[Command]:
		return [LvmCommands.pvresize(self.member.device, test=True)]

	def apply(self, ctx: "TaskContext") -> list[Command]:
		pv = self.member.pv
		now = next((row for row in StepIo.reader(ctx).pvs() if row.device == self.member.device), None)
		if pv is None or now is None or now.vg != pv.vg:
			raise StepFailedError(f"{self.member.device} is no longer a physical volume of {pv.vg if pv else 'a volume group'}; nothing was changed by this step")
		return [LvmCommands.pvresize(self.member.device)]

	def verify(self, ctx: "TaskContext") -> bool:
		reader = StepIo.reader(ctx)
		now = next((row for row in reader.pvs() if row.device == self.member.device), None)
		container = reader.kernel_size(self.member.kname)
		return now is not None and container - now.size <= GROW_THRESHOLD

	def expected(self, ctx: "TaskContext") -> str:
		pv = self.member.pv
		old = pv.size if pv else 0
		return f"{self.member.device} {SizeFormatter.format(old)} -> ~{SizeFormatter.format(old + self.state.pv_gap(self.member))}"


class VgBackupStep(LvmStep):
	"""Saves the volume group metadata to a file before the logical volume is changed (LVM also keeps `/etc/lvm/backup`)."""

	undo_hint = "delete the file"

	def __init__(self, state: LvmState, needed: bool, path: str) -> None:
		super().__init__(state, needed)
		self.path = path
		self.vg = state.vg.name if state.vg else ""
		self.title = f"Back up the metadata of volume group {self.vg}"

	def apply(self, ctx: "TaskContext") -> list[Command]:
		if not any(group.name == self.vg for group in StepIo.reader(ctx).vgs()):
			raise StepFailedError(f"volume group {self.vg} is gone; nothing was changed by this step")
		return [LvmCommands.vgcfgbackup(self.path, self.vg)]

	def verify(self, ctx: "TaskContext") -> bool:
		return ctx.run(LvmCommands.backup_exists(self.path)).ok

	def expected(self, ctx: "TaskContext") -> str:
		return f"metadata saved to {self.path}"


class GrowLvStep(LvmStep):
	"""Extends a logical volume (`lvextend`), with the filesystem in the same command (`-r`, through fsadm) where that is safe."""

	undo_hint = "not reversible without shrinking the filesystem; vgcfgrestore restores the volume group metadata only"

	def __init__(self, state: LvmState, needed: bool, grow: GrowBy) -> None:
		super().__init__(state, needed)
		self.grow = grow
		self.title = f"Grow logical volume {state.lv.path if state.lv else ''}" + (" and its filesystem" if state.use_fsadm else "")

	def preview(self, ctx: "TaskContext") -> list[Command]:
		lv = self.__lv()
		# lvextend -t refuses a size the volume group cannot hold yet, so the preview only runs when the space is already free.
		free = self.state.vg.free if self.state.vg else 0
		if (self.grow.size is None and free < GROW_THRESHOLD) or (self.grow.size is not None and free < self.grow.size):
			return []
		return [LvmCommands.lvextend(lv.path, self.grow, test=True)]

	def apply(self, ctx: "TaskContext") -> list[Command]:
		lv = self.__lv()
		now = next((row for row in StepIo.reader(ctx).lvs() if row.path == lv.path), None)
		if now is None or now.size != lv.size:
			raise StepFailedError(f"logical volume {lv.path} changed since the plan was made; nothing was changed by this step")
		return [LvmCommands.lvextend(lv.path, self.grow, resize_fs=self.state.use_fsadm)]

	def verify(self, ctx: "TaskContext") -> bool:
		lv = self.__lv()
		reader = StepIo.reader(ctx)
		now = next((row for row in reader.lvs() if row.path == lv.path), None)
		if now is None or now.size <= lv.size:
			return False
		if self.grow.size is not None and now.size - lv.size < self.grow.size - 2 * 4 * MIB:
			return False
		if self.grow.size is None:
			group = next((row for row in reader.vgs() if row.name == lv.vg), None)
			if group is None or group.free >= GROW_THRESHOLD:
				return False
		return not self.state.use_fsadm or not LvmState.fs_behind(now.size, reader.df(self.state.target).size)

	def expected(self, ctx: "TaskContext") -> str:
		lv = self.__lv()
		return f"{lv.path} {SizeFormatter.format(lv.size)} -> ~{SizeFormatter.format(lv.size + self.state.lv_growth(self.grow))} ({self.grow.text()})"

	def __lv(self) -> LvInfo:
		if self.state.lv is None:
			raise StepFailedError("there is no logical volume to grow")
		return self.state.lv


class FilesystemGrowStep(LvmStep):
	"""Grows the filesystem to fill its container: `resize2fs` for ext*, `xfs_growfs` and `btrfs filesystem resize max` by mount point."""

	undo_hint = "not reversible; shrinking a filesystem by hand risks the data"

	def __init__(self, state: LvmState, needed: bool, grow: GrowBy) -> None:
		super().__init__(state, needed)
		self.grow = grow
		self.title = f"Grow the {state.fstype} filesystem on {state.target}"

	def apply(self, ctx: "TaskContext") -> list[Command]:
		mount = StepIo.reader(ctx).mount(self.state.target)
		if (mount.source, mount.fstype) != (self.state.mount.source, self.state.mount.fstype):
			raise StepFailedError(f"{self.state.target} is no longer mounted from {self.state.mount.source}; nothing was changed by this step")
		device = self.state.lv.path if self.state.lv is not None else self.state.mount.device
		return [LvmCommands.filesystem_grow(self.state.fstype, device, self.state.target)]

	def verify(self, ctx: "TaskContext") -> bool:
		reader = StepIo.reader(ctx)
		if self.state.lv is not None:
			lv = self.state.lv
			container = next((row.size for row in reader.lvs() if row.path == lv.path), 0)
		else:
			container = reader.kernel_size(self.state.members[0].kname)
		return not LvmState.fs_behind(container, reader.df(self.state.target).size)

	def expected(self, ctx: "TaskContext") -> str:
		return f"{self.state.target} {SizeFormatter.format(self.state.df.size)} -> fills ~{SizeFormatter.format(self.state.fs_container(self.grow))}"


# endregion
