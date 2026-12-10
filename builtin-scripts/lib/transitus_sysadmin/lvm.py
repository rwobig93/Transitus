"""Growing disks, partitions, LVM volumes and filesystems: the canonical command builders, a reader that turns the probe
outputs into an `LvmState`, and the steps both disk-grow scripts (`01-lvm-expand.py`, `02-lvm-add-disk.py`) are made of.

Everything here is split in two halves. The reader, the state and the unused-disk survey only read (every command is
`mutates=False`), so a plan can be built and shown without touching the host. The steps change the host, and each one checks what
it expects before it acts and verifies the result afterwards. Anything the reader cannot place with certainty is refused with a
message naming the cause."""

# region Imports

# Python native packages
import json
import re
from abc import abstractmethod
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

# Local packages
from .batch import BatchRead, ToolCheck
from .command import PACKAGE_TIMEOUT_S, Command
from .errors import RefusedError, StepFailedError, ValidationError
from .formatting import SizeFormatter, SizeParser
from .output import tail
from .plan import Step
from .protocols import CommandResult
from .validators import TerminalText, ValidatorKind, Validators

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
# The tools a partition grow may use: growpart, or parted where growpart is not available, then partprobe or partx to tell the kernel.
PARTITION_TOOLS = ("growpart", "parted", "partprobe", "partx")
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
# The whole disks a new physical volume may be made of: SCSI/SATA, virtio, Xen and NVMe namespaces. Partitions, loop, md and
# device-mapper devices never match.
WHOLE_DISK = re.compile(r"/dev/(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+)")
MIN_NEW_DISK = GIB
LVM_SIGNATURE = "LVM2_member"
# What pvcreate keeps at the start of a disk and the extent size of a default volume group, to predict a new PV's usable size.
PV_LABEL_SPACE = MIB
DEFAULT_EXTENT = 4 * MIB
# How far the free space after pvresize can differ from the prediction (PV metadata and extent rounding), and the shortfall of a grown volume
# that still counts as the requested size.
EXTENT_TOLERANCE = 2 * DEFAULT_EXTENT
# Mount points whose disk is never offered as a new physical volume.
SYSTEM_MOUNTS = ("/", "/boot", "/boot/efi")
_MD_MEMBER = re.compile(r"([A-Za-z0-9_.-]+)\[\d+\]")
_BLKID_FIELD = re.compile(r'([A-Z_]+)="([^"]*)"')
MD_SIGNATURE = "linux_raid_member"

# endregion


# region Classes


class LvmCommands:
	"""The canonical command lines. Every device path, mount point and volume name passes `Validators` first, so a value read
	from the host (or typed by the user) cannot become more than one argument or an option. A read that needs no root takes
	`needs_root=True` only to join a batch of root reads; its command line and output stay the same."""

	@staticmethod
	def findmnt(target: str, *, needs_root: bool = False) -> Command:
		return Command.argv("findmnt", "-no", "SOURCE,FSTYPE,TARGET", Validators.abs_path(target), mutates=False, needs_root=needs_root)

	@staticmethod
	def lsblk(*, needs_root: bool = False) -> Command:
		return Command.argv("lsblk", "-J", "-b", "-o", LSBLK_COLUMNS, mutates=False, needs_root=needs_root)

	@staticmethod
	def partition_number(kname: str, *, needs_root: bool = False) -> Command:
		Validators.device(f"/dev/{kname}")
		return Command.argv("cat", f"/sys/class/block/{kname}/partition", mutates=False, needs_root=needs_root)

	@staticmethod
	def report(tool: str) -> Command:
		columns = {"pvs": PV_COLUMNS, "vgs": VG_COLUMNS, "lvs": LV_COLUMNS}[tool]
		return Command.argv(tool, *LVM_REPORT, columns, mutates=False, needs_root=True)

	@staticmethod
	def parted_print(disk: str) -> Command:
		# `-s` keeps parted from asking questions (a GPT backup header that is not at the end of a grown disk) in the tab.
		return Command.argv("parted", "-s", "-m", Validators.device(disk), "unit", "B", "print", "free", mutates=False, needs_root=True)

	@staticmethod
	def mdstat(*, needs_root: bool = False) -> Command:
		return Command.argv("cat", "/proc/mdstat", mutates=False, needs_root=needs_root)

	@staticmethod
	def df(target: str, *, needs_root: bool = False) -> Command:
		return Command.argv("df", "-B1", "--output=size,avail", Validators.abs_path(target), mutates=False, needs_root=needs_root)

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

	@staticmethod
	def whole_disk(path: str) -> str:
		"""`path` when it names a whole disk a physical volume may be made of (`WHOLE_DISK`); `ValidationError` otherwise."""
		if WHOLE_DISK.fullmatch(Validators.device(path)) is None:
			raise ValidationError(f"device: `{TerminalText.preview(path)}` is not a whole disk (sd*, vd*, xvd* or nvme*n*)")
		return path

	@staticmethod
	def disk_models() -> Command:
		return Command.argv("lsblk", "-dn", "-o", "NAME,MODEL", mutates=False)

	@staticmethod
	def wipefs_probe(disk: str) -> Command:
		"""Lists every signature on `disk` without touching it (`-n` is no-act)."""
		return Command.argv("wipefs", "-n", LvmCommands.whole_disk(disk), mutates=False, needs_root=True)

	@staticmethod
	def blkid_probe(disk: str) -> Command:
		"""Low-level probe of `disk` itself, not the udev cache: exit 2 with no output means nothing was found."""
		return Command.argv("blkid", "-p", LvmCommands.whole_disk(disk), mutates=False, needs_root=True)

	@staticmethod
	def pvcreate(disk: str, *, test: bool = False) -> Command:
		# `-qq` answers every question with no: pvcreate asks before it wipes a signature it finds, and this never says yes.
		words = ["pvcreate", "--test" if test else "-qq", LvmCommands.whole_disk(disk)]
		return Command.argv(*words, mutates=not test, needs_root=True)

	@staticmethod
	def vgextend(vg: str, disk: str, *, test: bool = False) -> Command:
		words = ["vgextend", *(["--test"] if test else []), Validators.vg_lv(vg), LvmCommands.whole_disk(disk)]
		return Command.argv(*words, mutates=not test, needs_root=True)


@dataclass(frozen=True)
class GrowBy:
	"""How much to add to the logical volume: everything the volume group has free (`size` None) or a number of bytes."""

	size: int | None = None

	@classmethod
	def parse(cls, text: str) -> "GrowBy":
		"""`all` or a size such as `10G` (at least `GROW_THRESHOLD`)."""
		if text == "all":
			return cls()
		size = SizeParser.parse(Validators.size(text))
		if size < GROW_THRESHOLD:
			raise ValidationError(f"grow_by `{text}` is smaller than {SizeFormatter.format(GROW_THRESHOLD)}; give at least that or `all`")
		return cls(size)

	@property
	def everything(self) -> bool:
		return self.size is None

	def require_fit(self, free: int) -> None:
		"""Refuses an explicit size above the free space the volume group is predicted to have."""
		if self.size is not None and self.size > free:
			raise RefusedError(f"grow_by {SizeFormatter.format(self.size)} asks for more than the volume group will have free ({SizeFormatter.format(free)})")

	def arguments(self) -> tuple[str, str]:
		if self.size is None:
			return ("-l", "+100%FREE")
		return ("-L", f"+{max(1, self.size // MIB)}m")

	def text(self) -> str:
		return "all free space" if self.size is None else SizeFormatter.format(self.size)


class ShortSize:
	"""Sizes for picker labels in `df -h` style: `8G`, `1.5G`, `512M` (binary units, one decimal below 10)."""

	@staticmethod
	def format(size: int) -> str:
		value = float(max(0, size))
		for unit in ("", "K", "M", "G", "T", "P"):
			if value < 1024 or unit == "P":
				break
			value /= 1024
		if not unit:
			return f"{int(value)}B"
		number = f"{value:.1f}".removesuffix(".0") if value < 10 else str(round(value))
		return f"{number}{unit}"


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

	@property
	def roots(self) -> "tuple[BlockNode, ...]":
		"""The top-level devices (disks, loop devices, optical drives)."""
		return self.__roots

	def chains(self, names: frozenset[str]) -> "list[tuple[BlockNode, ...]]":
		"""Every path from a root device down to a device whose name or kernel name is in `names`."""
		return list(self.__walk((), self.__roots, names))

	def find(self, kname: str) -> BlockNode | None:
		for chain in self.__walk((), self.__roots, frozenset({kname})):
			return chain[-1]
		return None

	def nodes(self) -> "Iterator[BlockNode]":
		"""Every device of the tree, parents before their children (a device under several parents comes once per parent)."""
		pending = list(reversed(self.__roots))
		while pending:
			node = pending.pop()
			yield node
			pending += reversed(node.children)

	@property
	def has_md(self) -> bool:
		"""Whether lsblk shows a software RAID array or a member of one, the only case in which /proc/mdstat is read."""
		return any(node.kind.startswith("raid") or node.kind in ("md", "linear") or node.fstype == MD_SIGNATURE for node in self.nodes())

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


class _Runner:
	"""A run function as the `CommandRunner` a `BatchRead` takes."""

	def __init__(self, run: Callable[[Command], CommandResult]) -> None:
		self.__run = run

	def run(self, command: Command) -> CommandResult:
		return self.__run(command)


class LvmStateReader:
	"""One snapshot of the host: the results of read-only commands by their command line. `prefetch` reads a list of commands in as few round
	trips as it can (a batch per privilege), and every parser below takes its command from the snapshot, running it on its own only when it
	was not read yet. The survey, the chosen target and the plan read from the same reader, so nothing is read twice. `failure` builds the
	exception for a read that fails: `RefusedError` while probing, `StepFailedError` while a step checks."""

	def __init__(self, run: Callable[[Command], CommandResult], failure: Callable[[str], Exception] = RefusedError) -> None:
		self.__run = run
		self.__failure = failure
		self.__results: dict[str, CommandResult] = {}
		self.__blocks: BlockTree | None = None

	@property
	def failure(self) -> Callable[[str], Exception]:
		return self.__failure

	def prefetch(self, commands: Iterable[Command]) -> None:
		"""Reads the `commands` the snapshot does not hold yet: the plain and the root ones each in as few batches as the command line limit
		allows, a lone command on its own. A part a batch did not reach is left out and runs on its own when it is asked for."""
		pending: dict[str, Command] = {}
		for command in commands:
			if command.display() not in self.__results:
				pending.setdefault(command.display(), command)
		for needs_root in (False, True):
			for chunk in self.__chunks([command for command in pending.values() if command.needs_root == needs_root]):
				if len(chunk) == 1:
					self.__results[chunk[0].display()] = self.__run(chunk[0])
				else:
					self.__batch(chunk, needs_root=needs_root)

	def result(self, command: Command) -> CommandResult:
		"""The result of `command` from the snapshot, read now when it is not there."""
		key = command.display()
		if key not in self.__results:
			self.__results[key] = self.__run(command)
		return self.__results[key]

	def base_reads(self, targets: Iterable[str] = ()) -> list[Command]:
		"""The plain reads a snapshot starts with: lsblk, and findmnt and df of each mount point in `targets`."""
		return [LvmCommands.lsblk(), *self.mount_reads(targets)]

	@staticmethod
	def mount_reads(targets: Iterable[str]) -> list[Command]:
		"""findmnt and df of each mount point that can be used in a command (any other is refused when its state is read)."""
		reads: list[Command] = []
		for target in dict.fromkeys(targets):
			if Validators.is_valid(ValidatorKind.ABS_PATH, target):
				reads += [LvmCommands.findmnt(target), LvmCommands.df(target)]
		return reads

	def lvm_reads(self, names: Iterable[str] = ()) -> list[Command]:
		"""The root reads once lsblk is read: the LVM reports, /proc/mdstat when lsblk shows software RAID, and the partition table and
		partition numbers below each device of `names` (lsblk names, such as the mapper name of a logical volume). A device over more
		than one disk is refused when its state is read, so nothing is read for it here."""
		blocks = self.blocks()
		reads = [LvmCommands.report(tool) for tool in ("pvs", "vgs", "lvs")]
		if blocks.has_md:
			reads.append(LvmCommands.mdstat(needs_root=True))
		below: dict[str, list[tuple[BlockNode, BlockNode]]] = {}
		for chain in blocks.chains(frozenset(names)):
			kinds = [node.kind for node in chain]
			index = kinds.index("lvm") - 1 if "lvm" in kinds else len(chain) - 1
			if index >= 1 and chain[index].kind == "part":
				below.setdefault(chain[-1].name, []).append((chain[index - 1], chain[index]))
		for pairs in below.values():
			if len({disk.kname for disk, _ in pairs}) != 1:
				continue
			try:
				reads.append(LvmCommands.parted_print(f"/dev/{pairs[0][0].kname}"))
				reads += [LvmCommands.partition_number(partition.kname, needs_root=True) for _, partition in pairs]
			except ValidationError:
				continue
		return reads

	def read(self, target: str) -> LvmState:
		"""The state of mount point `target` in two round trips, the plain reads and then the root ones; refuses anything the script cannot
		grow with certainty."""
		self.prefetch(self.base_reads([target]))
		mount = self.mount(target)
		self.__check_filesystem(mount)
		self.prefetch(self.lvm_reads(self.device_names(mount.device)))
		return self.state(target)

	def state(self, target: str) -> LvmState:
		"""The state of mount point `target` from the snapshot, with no tools recorded: the caller checks the tools its plan needs."""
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
		return LvmState(target, mount, f"/dev/{disk.kname}", disk.kname, disk.size, label, members, vg, lv, self.df(target), frozenset(), tuple(warnings))

	def mount(self, target: str) -> MountInfo:
		result = self.result(LvmCommands.findmnt(target))
		words = result.output.strip().splitlines()[0].split() if result.ok and result.output.strip() else []
		if len(words) != 3:
			raise self.__failure(f"{TerminalText.preview(target)} is not a mount point; name the mount point of the filesystem (for example /)")
		if words[2] != target:
			raise self.__failure(f"{TerminalText.preview(target)} is not a mount point (it is inside the mount {TerminalText.preview(words[2])}); name that mount point")
		return MountInfo(words[0], words[1], words[2])

	def blocks(self) -> BlockTree:
		if self.__blocks is None:
			result = self.result(LvmCommands.lsblk())
			try:
				self.__blocks = BlockTree.parse(result.output)
			except (ValueError, KeyError, TypeError) as error:
				raise self.__failure(f"lsblk output could not be read ({error})") from error
		return self.__blocks

	def kernel_size(self, kname: str) -> int:
		node = self.blocks().find(kname)
		if node is None:
			raise self.__failure(f"/dev/{kname} is no longer listed by lsblk")
		return node.size

	def mdstat(self) -> CommandResult | None:
		"""/proc/mdstat when lsblk shows software RAID; None (not read) otherwise."""
		return self.result(LvmCommands.mdstat()) if self.blocks().has_md else None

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
		result = self.result(LvmCommands.parted_print(disk))
		try:
			return PartedDisk.parse(result.output)
		except ValueError as error:
			raise self.__failure(f"the partition table of {disk} could not be read ({error})") from error

	def df(self, target: str) -> FsSize:
		result = self.result(LvmCommands.df(target))
		numbers = result.output.strip().splitlines()[-1].split() if result.ok and result.output.strip() else []
		if len(numbers) != 2 or not all(number.isdigit() for number in numbers):
			raise self.__failure(f"df did not report the size of {TerminalText.preview(target)}")
		return FsSize(int(numbers[0]), int(numbers[1]))

	@staticmethod
	def device_names(device: str) -> frozenset[str]:
		"""The lsblk names of a mount source: its kernel name, plus the mapper name of a `/dev/<vg>/<lv>` path."""
		names = {device.rsplit("/", 1)[-1]}
		path = _VG_LV_PATH.fullmatch(device)
		if path is not None:
			names.add(f"{path.group(1).replace('-', '--')}-{path.group(2).replace('-', '--')}")
		return frozenset(names)

	@classmethod
	def __chunks(cls, commands: list[Command]) -> list[list[Command]]:
		"""`commands` in runs that each fit on one batch command line."""
		chunks: list[list[Command]] = []
		for command in commands:
			if chunks and cls.__fits([*chunks[-1], command]):
				chunks[-1].append(command)
			else:
				chunks.append([command])
		return chunks

	@staticmethod
	def __fits(commands: list[Command]) -> bool:
		batch = BatchRead(needs_root=commands[0].needs_root)
		for index, command in enumerate(commands):
			batch.add(f"read{index}", command)
		try:
			batch.command()
		except ValidationError:
			return False
		return True

	def __batch(self, commands: list[Command], *, needs_root: bool) -> None:
		batch = BatchRead(needs_root=needs_root)
		for index, command in enumerate(commands):
			batch.add(f"read{index}", command)
		try:
			output = batch.run(_Runner(self.__run))
		except StepFailedError as error:
			raise self.__failure(str(error)) from error
		for index, command in enumerate(commands):
			result = output.get(f"read{index}")
			if result is not None:
				self.__results[command.display()] = result

	def __rows(self, tool: str, columns: int) -> list[list[str]]:
		result = self.result(LvmCommands.report(tool))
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
		result = self.mdstat()
		if result is not None and result.ok and any(_DEGRADED.search(line) for line in result.output.splitlines()):
			raise self.__failure("/proc/mdstat shows a degraded software RAID array ([U_]); repair the array before growing anything")

	def __chains(self, mount: MountInfo, blocks: BlockTree) -> "list[tuple[BlockNode, ...]]":
		chains = blocks.chains(self.device_names(mount.device))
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
		result = self.result(LvmCommands.partition_number(base.kname))
		text = result.output.strip()
		if not result.ok or not text.isdigit():
			raise self.__failure(f"the partition number of /dev/{base.kname} could not be read")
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


@dataclass(frozen=True)
class ExpandCandidate:
	"""A mounted logical volume and whether the layers below it can grow it (empty `reasons`: they can, by `gain` bytes, and `state` is
	what the survey read about it)."""

	mountpoint: str
	lv_path: str
	fstype: str
	size: int
	gain: int
	reasons: tuple[str, ...]
	state: LvmState | None = None

	@property
	def offered(self) -> bool:
		return not self.reasons

	def label(self) -> str:
		return f"{self.mountpoint}  {ShortSize.format(self.size)}  +{ShortSize.format(self.gain)}"


class ExpandFinder:
	"""Surveys every mounted logical volume with the growth rules of `LvmState`, in three round trips: lsblk, then the root reads below
	every mounted volume in one batch, then findmnt and df of their mount points in one more. The chosen volume's state comes from the same
	snapshot, so nothing is read again."""

	def __init__(self, reader: LvmStateReader) -> None:
		self.__reader = reader

	def survey(self) -> tuple[ExpandCandidate, ...]:
		reader = self.__reader
		reader.prefetch([LvmCommands.lsblk()])
		mounted = {node.name: node.mountpoint for node in reader.blocks().nodes() if node.kind == "lvm" and node.mountpoint and node.mountpoint != "[SWAP]"}
		reader.prefetch(reader.lvm_reads(mounted))
		reader.prefetch(reader.mount_reads(mounted.values()))
		blocks = reader.blocks()
		found = []
		for lv in reader.lvs():
			chains = blocks.chains(frozenset({lv.mapper_name}))
			node = chains[0][-1] if chains else None
			if node is None or not node.mountpoint or node.mountpoint == "[SWAP]":
				continue
			found.append(self.__candidate(lv, node))
		return tuple(found)

	def __candidate(self, lv: LvInfo, node: BlockNode) -> ExpandCandidate:
		def refused(*reasons: str) -> ExpandCandidate:
			return ExpandCandidate(node.mountpoint, lv.path, node.fstype, lv.size, 0, reasons)

		if not Validators.is_valid(ValidatorKind.ABS_PATH, node.mountpoint):
			return refused("its mount point cannot be used in a command")
		try:
			state = self.__reader.state(node.mountpoint)
		except RefusedError as error:
			return refused(str(error))
		everything = GrowBy()
		if state.lv_grows(everything):
			return ExpandCandidate(state.target, lv.path, state.fstype, lv.size, state.lv_growth(everything), (), state)
		if state.fs_grows(everything):
			return ExpandCandidate(state.target, lv.path, state.fstype, lv.size, max(0, lv.size - state.df.size), (), state)
		return refused("its volume group has no free space and no disk or partition below it is larger than its physical volume")


@dataclass(frozen=True)
class DiskVerdict:
	"""One top-level device as the unused-disk survey sees it: offered when `reasons` is empty. `pv` is the physical volume on the
	whole disk, if there is one (only a PV of the chosen group or of no group can be offered: a run that stopped half way)."""

	device: str
	name: str
	size: int
	model: str
	pv: PvInfo | None
	reasons: tuple[str, ...]

	@property
	def offered(self) -> bool:
		return not self.reasons

	@property
	def pv_capacity(self) -> int:
		"""What the disk adds to a volume group: the existing PV's size, or what pvcreate is expected to leave of the disk."""
		if self.pv is not None:
			return self.pv.size
		return max(0, (self.size - PV_LABEL_SPACE) // DEFAULT_EXTENT * DEFAULT_EXTENT)

	def label(self) -> str:
		return "  ".join(part for part in (self.device, ShortSize.format(self.size), self.model) if part)

	def state_text(self) -> str:
		if self.pv is None:
			return "blank"
		if self.pv.vg:
			return f"already a physical volume of {self.pv.vg}"
		return "a physical volume in no volume group, left by an earlier run"


class UnusedDiskFinder:
	"""Finds the whole disks that can be added to volume group `vg`. A blank disk is offered only when every rule holds: a disk (not a
	partition, loop, md or dm device) with a whole-disk name, at least 1 GiB, not the disk of / or /boot, not mounted, not in
	/proc/mdstat, not a physical volume, no partitions or holders in lsblk, no lsblk signature, and nothing found by `wipefs -n` and
	`blkid -p`. A disk that already is a physical volume of `vg` or of no group (with nothing on it but the LVM label) is offered too,
	so a run that stopped half way can be finished. Everything comes from `reader`'s snapshot: `probe_reads` lists the disk probes to read
	with the other root reads, and a probe that was not read yet runs on its own, only for a disk the cheap rules pass."""

	def __init__(self, reader: LvmStateReader) -> None:
		self.__reader = reader

	@staticmethod
	def probe_reads(blocks: BlockTree) -> list[Command]:
		"""`wipefs -n` and `blkid -p` of every disk that lsblk alone does not rule out, to read them in the batch of root reads."""
		reads: list[Command] = []
		for node in blocks.roots:
			device = f"/dev/{node.kname}"
			if node.kind != "disk" or WHOLE_DISK.fullmatch(device) is None or node.size < MIN_NEW_DISK or node.mountpoint:
				continue
			if any(child.kind == "part" for child in node.children) or node.fstype not in ("", LVM_SIGNATURE):
				continue
			reads += [LvmCommands.wipefs_probe(device), LvmCommands.blkid_probe(device)]
		return reads

	def survey(self, vg: str, only: str | None = None) -> list[DiskVerdict]:
		"""A verdict for every top-level device (or only for `only`, a device path, without the disk models)."""
		reader = self.__reader
		blocks = reader.blocks()
		pvs = reader.pvs()
		system = self.__system_disks(blocks)
		mdstat = reader.mdstat()
		raid = self.md_members(mdstat) if mdstat is not None else frozenset()
		models = self.__models() if only is None else {}
		roots = [node for node in blocks.roots if only in (None, f"/dev/{node.kname}")]
		return [self.__judge(node, vg, pvs, system, raid, models) for node in roots]

	def judge(self, device: str, vg: str) -> DiskVerdict:
		"""The verdict on one disk now, for the check right before it is changed."""
		verdicts = self.survey(vg, only=device)
		if not verdicts:
			return DiskVerdict(device, device.rsplit("/", 1)[-1], 0, "", None, ("it is no longer listed by lsblk",))
		return verdicts[0]

	@staticmethod
	def md_members(result: CommandResult) -> frozenset[str]:
		"""The device names /proc/mdstat lists in an array (`sdb[1]`, `sdc1[0](F)`); nothing when the file does not exist."""
		if not result.ok:
			return frozenset()
		return frozenset(match.group(1) for line in result.output.splitlines() if " : " in line for match in _MD_MEMBER.finditer(line))

	@staticmethod
	def wipefs_types(text: str) -> list[str] | None:
		"""The TYPE column of `wipefs -n` (empty when it printed nothing), or None when the output is not the table it prints.
		An older util-linux that prints another layout gives `None`, which refuses the disk."""
		lines = [line for line in text.splitlines() if line.strip()]
		if not lines:
			return []
		if lines[0].split()[:3] != ["DEVICE", "OFFSET", "TYPE"]:
			return None
		rows = [line.split() for line in lines[1:]]
		if not rows or any(len(row) < 3 for row in rows):
			return None
		return [row[2] for row in rows]

	@staticmethod
	def blkid_fields(text: str) -> dict[str, str]:
		return dict(_BLKID_FIELD.findall(text))

	def __judge(self, node: BlockNode, vg: str, pvs: tuple[PvInfo, ...], system: dict[str, str], raid: frozenset[str], models: dict[str, str]) -> DiskVerdict:
		device = f"/dev/{node.kname}"
		pv = next((row for row in pvs if row.device == device), None)
		ours = pv is not None and pv.vg == vg
		reusable = pv is not None and pv.vg in ("", vg)
		prefix = vg.replace("-", "--") + "-"
		reasons: list[str] = []
		if node.kind != "disk":
			reasons.append(f"it is a {TerminalText.preview(node.kind)} device, not a disk")
		if WHOLE_DISK.fullmatch(device) is None:
			reasons.append("its name is not a whole disk (sd*, vd*, xvd* or nvme*n*)")
		if node.size < MIN_NEW_DISK:
			reasons.append(f"it is smaller than {SizeFormatter.format(MIN_NEW_DISK)}")
		# The root LV reaches a disk once it was added to the group, so the disk of / is refused only as a new disk.
		if node.kname in system and not ours:
			reasons.append(f"it holds {system[node.kname]}")
		if node.mountpoint:
			reasons.append(f"it is mounted at {TerminalText.preview(node.mountpoint)}")
		if self.__in_raid(node.kname, raid):
			reasons.append("it is in a software RAID array (/proc/mdstat)")
		if pv is not None and not reusable:
			reasons.append(f"it is a physical volume of volume group {TerminalText.preview(pv.vg)}")
		partitions = [child.kname for child in node.children if child.kind == "part"]
		if partitions:
			reasons.append(f"it has partitions ({', '.join(TerminalText.preview(name) for name in partitions)})")
		holders = [child for child in node.children if child.kind != "part" and not (ours and child.kind == "lvm" and child.name.startswith(prefix))]
		if holders:
			reasons.append(f"it is in use by {', '.join(f'{TerminalText.preview(child.kind)} {TerminalText.preview(child.name)}' for child in holders)}")
		if node.fstype and not (reusable and node.fstype == LVM_SIGNATURE):
			reasons.append(f"lsblk shows a {TerminalText.preview(node.fstype)} signature")
		if not reasons:
			reasons += self.__signatures(device, labelled=pv is not None)
		return DiskVerdict(device, node.kname, node.size, models.get(node.kname, ""), pv, tuple(reasons))

	def __signatures(self, device: str, *, labelled: bool) -> list[str]:
		"""What `wipefs -n` and `blkid -p` find beyond what is allowed: nothing on a blank disk, only the LVM label on a known PV."""
		expected = [LVM_SIGNATURE] if labelled else []
		wipe = self.__reader.result(LvmCommands.wipefs_probe(device))
		if not wipe.ok:
			return [f"wipefs -n could not read it (exit {wipe.exit_code})"]
		found = self.wipefs_types(wipe.output)
		if found is None:
			return [f"wipefs -n printed something not understood: {TerminalText.preview(wipe.output.strip().splitlines()[0])}"]
		if sorted(set(found)) != expected:
			unexpected = sorted(set(found) - set(expected)) or ["no LVM"]
			return [f"wipefs -n finds a {', '.join(TerminalText.preview(kind) for kind in unexpected)} signature"]
		probe = self.__reader.result(LvmCommands.blkid_probe(device))
		fields = self.blkid_fields(probe.output)
		if labelled:
			if probe.exit_code == 0 and fields.get("TYPE") == LVM_SIGNATURE and "PTTYPE" not in fields:
				return []
		elif probe.exit_code == 2 and not probe.output.strip():
			return []
		named = [f"{key}={TerminalText.preview(value)}" for key, value in fields.items() if key in ("TYPE", "PTTYPE", "USAGE")]
		shown = ", ".join(named) or TerminalText.preview(probe.output.strip())
		return [f"blkid -p finds something (exit {probe.exit_code}): {shown or 'no output'}"]

	def __system_disks(self, blocks: BlockTree) -> dict[str, str]:
		"""The disks that hold / (from findmnt) or a system mount point (from lsblk), by kernel name."""
		held: dict[str, str] = {}
		root = self.__reader.mount("/")
		if root.device.startswith("/dev/"):
			chains = blocks.chains(LvmStateReader.device_names(root.device))
			if not chains:
				raise self.__reader.failure(f"cannot tell which disk holds / ({TerminalText.preview(root.source)} is not in the lsblk output)")
			for chain in chains:
				held.setdefault(chain[0].kname, "/")
		for disk in blocks.roots:
			mounted = sorted(self.__mounts_below(disk) & set(SYSTEM_MOUNTS))
			if mounted:
				held.setdefault(disk.kname, mounted[0])
		return held

	def __mounts_below(self, node: BlockNode) -> set[str]:
		found = {node.mountpoint} if node.mountpoint else set()
		for child in node.children:
			found |= self.__mounts_below(child)
		return found

	@staticmethod
	def __in_raid(name: str, raid: frozenset[str]) -> bool:
		partition = re.compile(re.escape(name) + (r"p\d+" if name[-1:].isdigit() else r"\d+"))
		return any(member == name or partition.fullmatch(member) for member in raid)

	def __models(self) -> dict[str, str]:
		"""Disk models for the labels (`lsblk -dn -o NAME,MODEL`); an old lsblk without MODEL leaves only the size."""
		result = self.__reader.result(LvmCommands.disk_models())
		models: dict[str, str] = {}
		if result.ok:
			for line in result.output.splitlines():
				parts = line.strip().split(None, 1)
				if len(parts) == 2:
					models[parts[0]] = TerminalText.clean(parts[1].strip(), 40)
		return models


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
			raise StepFailedError(f"`{command.head}` failed (exit {result.exit_code}): {tail(result.output)}")
		return result


class Measured:
	"""The sizes the state guard and the checks after each change read, the latest read of each kind replacing the one before: what the
	summary shows as the sizes after the run, without reading the host again."""

	def __init__(self) -> None:
		self.kernel: dict[str, int] = {}
		self.pvs: dict[str, PvInfo] = {}
		self.vgs: dict[str, VgInfo] = {}
		self.lvs: dict[str, LvInfo] = {}
		self.df: dict[str, FsSize] = {}

	def take(self, reader: LvmStateReader, *, blocks: bool = False, pvs: bool = False, vgs: bool = False, lvs: bool = False, df: str | None = None) -> None:
		"""Records what `reader` read (each kind asked for must be in its snapshot or is read now)."""
		if blocks:
			self.kernel = {node.kname: node.size for node in reader.blocks().nodes()}
		if pvs:
			self.pvs = {row.device: row for row in reader.pvs()}
		if vgs:
			self.vgs = {row.name: row for row in reader.vgs()}
		if lvs:
			self.lvs = {row.path: row for row in reader.lvs()}
		if df is not None:
			self.df[df] = reader.df(df)


class LvmPlanContext:
	"""What the steps of one disk-grow plan share: the probed state, the one check right before the first change that the host still
	matches it, and the sizes read by that check and by the checks after each change (`measured`, the after-column of the summary).
	`new_disk` is the disk a plan adds to the volume group, judged again by the check."""

	def __init__(self, state: LvmState, *, new_disk: DiskVerdict | None = None) -> None:
		self.state = state
		self.new_disk = new_disk
		self.measured = Measured()
		self.__checked = False

	def guard(self, ctx: "TaskContext") -> None:
		"""Reads everything the plan relies on again, in one root batch, and stops the run before its first change when anything differs.
		Runs once per plan: from then on each step's own check after its change is what the next step relies on."""
		if self.__checked:
			return
		reader = StepIo.reader(ctx)
		reader.prefetch(self.__reads())
		try:
			change = self.__change(reader)
		except StepFailedError as error:
			raise StepFailedError(f"{error}; nothing was changed") from error
		if change is not None:
			raise StepFailedError(f"{change}; nothing was changed")
		self.__checked = True

	def __reads(self) -> list[Command]:
		state = self.state
		reads = [LvmCommands.findmnt(state.target, needs_root=True)]
		if state.uses_lvm:
			reads += [LvmCommands.report(tool) for tool in ("pvs", "vgs", "lvs")]
		if any(member.number is not None for member in state.members):
			reads.append(LvmCommands.parted_print(state.disk_device))
		if self.new_disk is not None:
			disk = self.new_disk.device
			reads += [LvmCommands.lsblk(needs_root=True), LvmCommands.findmnt("/", needs_root=True), LvmCommands.wipefs_probe(disk), LvmCommands.blkid_probe(disk)]
		return reads

	def __change(self, reader: LvmStateReader) -> str | None:
		"""What differs from the plan, or None."""
		state = self.state
		mount = reader.mount(state.target)
		if (mount.source, mount.fstype) != (state.mount.source, state.mount.fstype):
			return f"{state.target} changed since the plan was made (it is mounted from {TerminalText.preview(mount.source)} now)"
		if state.uses_lvm:
			self.measured.take(reader, pvs=True, vgs=True, lvs=True)
			changed = self.__lvm_change()
			if changed is not None:
				return changed
		partitions = [member for member in state.members if member.number is not None]
		if partitions:
			table = reader.parted(state.disk_device)
			for member in partitions:
				assert member.number is not None
				now = table.partition(member.number)
				if now is None or now.start != member.start or (state.partition_grows(member) and table.free_after(member.number) < GROW_THRESHOLD):
					return f"partition {member.number} of {state.disk_device} changed since the plan was made"
		return self.__disk_change(reader) if self.new_disk is not None else None

	def __lvm_change(self) -> str | None:
		state, measured = self.state, self.measured
		if state.vg is not None:
			group = measured.vgs.get(state.vg.name)
			if group is None or group.missing:
				return f"volume group {state.vg.name} changed since the plan was made (it is gone or reports a missing physical volume)"
		if state.lv is not None:
			now = measured.lvs.get(state.lv.path)
			if now is None or now.size != state.lv.size:
				return f"logical volume {state.lv.path} changed since the plan was made"
		for member in state.members if self.new_disk is None else ():
			if member.pv is not None:
				pv = measured.pvs.get(member.device)
				if pv is None or pv.vg != member.pv.vg:
					return f"{member.device} changed since the plan was made (it is no longer a physical volume of {member.pv.vg})"
		return None

	def __disk_change(self, reader: LvmStateReader) -> str | None:
		planned = self.new_disk
		assert planned is not None and self.state.vg is not None
		verdict = UnusedDiskFinder(reader).judge(planned.device, self.state.vg.name)
		if verdict.reasons:
			return f"{planned.device} changed since the plan was made ({'; '.join(verdict.reasons)})"
		before = None if planned.pv is None else planned.pv.vg
		now = None if verdict.pv is None else verdict.pv.vg
		if before != now:
			what = "a physical volume already" if before is None else ("no physical volume" if now is None else f"a physical volume of {now or 'no volume group'}")
			return f"{planned.device} changed since the plan was made (it is {what})"
		return None


class LvmStep(Step):
	"""A step of a disk-grow plan: `needed` was decided from the probe, so `check` is pure. `apply` runs the plan's state guard (which
	reads only before the first change) and then `change`. The first needed growing step is marked destructive, which asks once for the
	disk path to be typed."""

	def __init__(self, context: LvmPlanContext, needed: bool) -> None:
		self.context = context
		self.state = context.state
		self.needed = needed

	def check(self, ctx: "TaskContext") -> bool:
		return not self.needed

	def confirm_phrase(self, ctx: "TaskContext") -> str:
		return self.state.disk_device

	def mark_destructive(self) -> None:
		self.destructive = True

	def apply(self, ctx: "TaskContext") -> list[Command]:
		self.context.guard(ctx)
		return self.change(ctx)

	@abstractmethod
	def change(self, ctx: "TaskContext") -> list[Command]:
		"""What `apply` does once the state guard passed: the commands to run, or the change made directly."""


class InstallPackageStep(LvmStep):
	"""Installs the package that provides `growpart`; its question joins the plan dialog, and declining changes nothing."""

	def __init__(self, context: LvmPlanContext, needed: bool, manager: str, package: str) -> None:
		super().__init__(context, needed)
		self.manager = manager
		self.package = package
		self.title = f"Install {package} (provides growpart)"
		self.undo_hint = f"remove the package with {manager}"
		self.separate_confirm = f"growpart is missing; declining changes nothing. To install it yourself, run as root: {self.manual_command()}"

	def manual_command(self) -> str:
		return LvmCommands.install_package(self.manager, self.package).display()

	def change(self, ctx: "TaskContext") -> list[Command]:
		return [LvmCommands.install_package(self.manager, self.package)]

	def verify(self, ctx: "TaskContext") -> bool:
		return "growpart" in ToolCheck.found(ctx, ["growpart"])


class RescanStep(LvmStep):
	"""Asks the kernel to re-read the size of the disk. A disk without a rescan file (virtio-blk, NVMe) reports size changes by
	itself, so a missing file is not an error. With `measure` (no later step reads the disk) it reads the size the kernel now shows."""

	undo_hint = "nothing to undo"

	def __init__(self, context: LvmPlanContext, needed: bool, *, measure: bool = False) -> None:
		super().__init__(context, needed)
		self.measure = measure
		self.title = f"Rescan {self.state.disk_device}"

	def change(self, ctx: "TaskContext") -> list[Command]:
		result = ctx.run(LvmCommands.rescan(self.state.disk_name))
		if not result.ok:
			text = result.output.lower()
			if not any(marker in text for marker in ("no such file", "nonexistent", "cannot create", "not found")):
				raise StepFailedError(f"the rescan of {self.state.disk_device} failed (exit {result.exit_code}): {TerminalText.clean(result.output, 200)}")
			ctx.out(f"{self.state.disk_device} has no rescan file; the kernel reports its size changes by itself")
		return []

	def verify(self, ctx: "TaskContext") -> bool:
		if self.measure:
			self.context.measured.take(StepIo.reader(ctx), blocks=True)
		return True

	def expected(self, ctx: "TaskContext") -> str:
		return f"re-read its size (now {SizeFormatter.format(self.state.disk_size)})"


class PartitionGrowStep(LvmStep):
	"""Grows one partition to the end of the disk with `growpart` (or `parted resizepart` where growpart is not available), then asks
	the kernel to re-read the table."""

	undo_hint = "not reversible; shrinking a partition by hand risks the data"

	def __init__(self, context: LvmPlanContext, needed: bool, member: Member, method: str) -> None:
		super().__init__(context, needed)
		self.member = member
		self.method = method
		self.title = f"Grow partition {member.device}"

	def preview(self, ctx: "TaskContext") -> list[Command]:
		if self.method != "growpart" or not self.state.has("growpart") or self.member.number is None:
			return []
		return [LvmCommands.growpart(self.state.disk_device, self.member.number, dry_run=True)]

	def change(self, ctx: "TaskContext") -> list[Command]:
		if self.member.number is None:
			raise StepFailedError(f"{self.member.device} is not a partition")
		if self.method == "growpart":
			StepIo.run(ctx, LvmCommands.growpart(self.state.disk_device, self.member.number))
		else:
			StepIo.run(ctx, LvmCommands.parted_resize(self.state.disk_device, self.member.number))
		informed = self.state.has("partprobe") and ctx.run(LvmCommands.partprobe(self.state.disk_device)).ok
		if not informed and self.state.has("partx"):
			ctx.run(LvmCommands.partx_update(self.state.disk_device))
		return []

	def verify(self, ctx: "TaskContext") -> bool:
		reader = StepIo.reader(ctx)
		self.context.measured.take(reader, blocks=True)
		size = reader.kernel_size(self.member.kname)
		if size - self.member.size < GROW_THRESHOLD:
			raise StepFailedError(f"the kernel still shows {self.member.device} as {SizeFormatter.format(size)}; a reboot may be needed for it to see the new partition size")
		return True

	def expected(self, ctx: "TaskContext") -> str:
		return f"~{SizeFormatter.format(self.state.container_after(self.member))} (now {SizeFormatter.format(self.member.size)})"


class PvResizeStep(LvmStep):
	"""Grows one physical volume to the size of the partition (or disk) under it."""

	undo_hint = "pvresize to the old size by hand (only while the space is free)"

	def __init__(self, context: LvmPlanContext, needed: bool, member: Member) -> None:
		super().__init__(context, needed)
		self.member = member
		self.title = f"Resize physical volume {member.device}"

	def preview(self, ctx: "TaskContext") -> list[Command]:
		return [LvmCommands.pvresize(self.member.device, test=True)]

	def change(self, ctx: "TaskContext") -> list[Command]:
		return [LvmCommands.pvresize(self.member.device)]

	def verify(self, ctx: "TaskContext") -> bool:
		measured = self.context.measured
		# A partition grown in this run was measured by its own check; only a whole disk or an untouched partition is read here.
		unknown = self.member.kname not in measured.kernel
		reader = StepIo.reader(ctx)
		reader.prefetch([LvmCommands.report("pvs"), LvmCommands.report("vgs"), *([LvmCommands.lsblk(needs_root=True)] if unknown else [])])
		measured.take(reader, pvs=True, vgs=True, blocks=unknown)
		now = measured.pvs.get(self.member.device)
		container = measured.kernel.get(self.member.kname)
		if container is None:
			raise StepFailedError(f"{self.member.device} is no longer listed by lsblk")
		return now is not None and container - now.size <= GROW_THRESHOLD

	def expected(self, ctx: "TaskContext") -> str:
		old = self.member.pv.size if self.member.pv else 0
		return f"~{SizeFormatter.format(old + self.state.pv_gap(self.member))} (now {SizeFormatter.format(old)})"


class VgBackupStep(LvmStep):
	"""Saves the volume group metadata to a file before the logical volume is changed (LVM also keeps `/etc/lvm/backup`)."""

	undo_hint = "delete the file"

	def __init__(self, context: LvmPlanContext, needed: bool, path: str) -> None:
		super().__init__(context, needed)
		self.path = path
		self.vg = self.state.vg.name if self.state.vg else ""
		self.title = f"Back up the metadata of volume group {self.vg}"

	def change(self, ctx: "TaskContext") -> list[Command]:
		return [LvmCommands.vgcfgbackup(self.path, self.vg)]

	def verify(self, ctx: "TaskContext") -> bool:
		return ctx.run(LvmCommands.backup_exists(self.path)).ok

	def expected(self, ctx: "TaskContext") -> str:
		return self.path


class GrowLvStep(LvmStep):
	"""Extends a logical volume (`lvextend`), with the filesystem in the same command (`-r`, through fsadm) where that is safe."""

	undo_hint = "not reversible without shrinking the filesystem; vgcfgrestore restores the volume group metadata only"

	def __init__(self, context: LvmPlanContext, needed: bool, grow: GrowBy) -> None:
		super().__init__(context, needed)
		self.grow = grow
		lv = self.state.lv
		self.title = f"Grow logical volume {lv.path if lv else ''}" + (" and its filesystem" if self.state.use_fsadm else "")

	def preview(self, ctx: "TaskContext") -> list[Command]:
		lv = self.__lv()
		# lvextend -t refuses a size the volume group cannot hold yet, so the preview only runs when the space is already free.
		free = self.state.vg.free if self.state.vg else 0
		if (self.grow.size is None and free < GROW_THRESHOLD) or (self.grow.size is not None and free < self.grow.size):
			return []
		return [LvmCommands.lvextend(lv.path, self.grow, test=True)]

	def change(self, ctx: "TaskContext") -> list[Command]:
		lv = self.__lv()
		return [LvmCommands.lvextend(lv.path, self.__request(ctx, lv), resize_fs=self.state.use_fsadm)]

	def verify(self, ctx: "TaskContext") -> bool:
		lv = self.__lv()
		target = self.state.target
		reader = StepIo.reader(ctx)
		reader.prefetch([LvmCommands.report("lvs"), LvmCommands.report("vgs"), LvmCommands.df(target, needs_root=True)])
		measured = self.context.measured
		measured.take(reader, lvs=True, vgs=True, df=target)
		now = measured.lvs.get(lv.path)
		if now is None or now.size <= lv.size:
			return False
		if self.grow.size is not None and now.size - lv.size < self.grow.size - EXTENT_TOLERANCE:
			return False
		if self.grow.size is None:
			group = measured.vgs.get(lv.vg)
			if group is None or group.free >= GROW_THRESHOLD:
				return False
		return not self.state.use_fsadm or not LvmState.fs_behind(now.size, measured.df[target].size)

	def expected(self, ctx: "TaskContext") -> str:
		lv = self.__lv()
		return f"~{SizeFormatter.format(lv.size + self.state.lv_growth(self.grow))} (now {SizeFormatter.format(lv.size)})"

	def __request(self, ctx: "TaskContext", lv: LvInfo) -> GrowBy:
		"""What `lvextend` is asked for. The free space was predicted before the partition and the physical volume grew, so an explicit size is
		measured again here (from the latest check, or read now): within the tolerance of what is free it becomes all of the free space,
		beyond it the step fails before `lvextend`."""
		if self.grow.size is None:
			return self.grow
		group = self.context.measured.vgs.get(lv.vg) or next((row for row in StepIo.reader(ctx).vgs() if row.name == lv.vg), None)
		if group is None:
			raise StepFailedError(f"volume group {lv.vg} cannot be read; nothing was changed by this step")
		if group.free >= self.grow.size:
			return self.grow
		if self.grow.size - group.free > EXTENT_TOLERANCE:
			raise StepFailedError(
				f"grow_by {SizeFormatter.format(self.grow.size)} asks for more than volume group {lv.vg} has free ({SizeFormatter.format(group.free)}); nothing was changed by this step"
			)
		ctx.out(f"Volume group {lv.vg} has {SizeFormatter.format(group.free)} free, just under the {SizeFormatter.format(self.grow.size)} asked for: extending by all of it")
		return GrowBy()

	def __lv(self) -> LvInfo:
		if self.state.lv is None:
			raise StepFailedError("there is no logical volume to grow")
		return self.state.lv


class FilesystemGrowStep(LvmStep):
	"""Grows the filesystem to fill its container: `resize2fs` for ext*, `xfs_growfs` and `btrfs filesystem resize max` by mount point."""

	undo_hint = "not reversible; shrinking a filesystem by hand risks the data"

	def __init__(self, context: LvmPlanContext, needed: bool, grow: GrowBy) -> None:
		super().__init__(context, needed)
		self.grow = grow
		self.title = f"Grow the {self.state.fstype} filesystem on {self.state.target}"

	def change(self, ctx: "TaskContext") -> list[Command]:
		device = self.state.lv.path if self.state.lv is not None else self.state.mount.device
		return [LvmCommands.filesystem_grow(self.state.fstype, device, self.state.target)]

	def verify(self, ctx: "TaskContext") -> bool:
		target, lv, measured = self.state.target, self.state.lv, self.context.measured
		# The container was measured by the state guard or by the check of the step that grew it; it is read here only when it was not.
		if lv is not None:
			unknown = lv.path not in measured.lvs
			reads = [LvmCommands.df(target, needs_root=unknown), *([LvmCommands.report("lvs")] if unknown else [])]
		else:
			unknown = self.state.members[0].kname not in measured.kernel
			reads = [LvmCommands.df(target), *([LvmCommands.lsblk()] if unknown else [])]
		reader = StepIo.reader(ctx)
		reader.prefetch(reads)
		measured.take(reader, lvs=unknown and lv is not None, blocks=unknown and lv is None, df=target)
		if lv is not None:
			volume = measured.lvs.get(lv.path)
			container = None if volume is None else volume.size
		else:
			container = measured.kernel.get(self.state.members[0].kname)
		if container is None:
			raise StepFailedError(f"{lv.path if lv is not None else self.state.mount.device} is no longer listed")
		return not LvmState.fs_behind(container, measured.df[target].size)

	def expected(self, ctx: "TaskContext") -> str:
		return f"fills ~{SizeFormatter.format(self.state.fs_container(self.grow))} (now {SizeFormatter.format(self.state.df.size)})"


class NewDiskStep(LvmStep):
	"""A step that adds the disk of the state (`disk_device`, the one member) to its volume group."""

	undo_hint = "removing a PV needs pvmove and vgreduce; not reversible by this script"

	@property
	def disk(self) -> str:
		return self.state.disk_device

	@property
	def vg(self) -> VgInfo:
		if self.state.vg is None:
			raise StepFailedError("there is no volume group to add the disk to")
		return self.state.vg

	@property
	def capacity(self) -> int:
		return self.state.members[0].size


class PvCreateStep(NewDiskStep):
	"""Makes the blank disk a physical volume. The state guard runs the whole unused-disk check on the disk again right before the
	plan's first change, and `pvcreate -qq` answers no should pvcreate still find a signature to ask about. Nothing here ever wipes a
	signature."""

	def __init__(self, context: LvmPlanContext, needed: bool) -> None:
		super().__init__(context, needed)
		self.title = f"Initialise {self.state.disk_device} as an LVM physical volume"

	def preview(self, ctx: "TaskContext") -> list[Command]:
		return [LvmCommands.pvcreate(self.disk, test=True)]

	def change(self, ctx: "TaskContext") -> list[Command]:
		return [LvmCommands.pvcreate(self.disk)]

	def verify(self, ctx: "TaskContext") -> bool:
		self.context.measured.take(StepIo.reader(ctx), pvs=True)
		return self.disk in self.context.measured.pvs

	def expected(self, ctx: "TaskContext") -> str:
		return f"~{SizeFormatter.format(self.capacity)}"


class VgExtendStep(NewDiskStep):
	"""Adds the physical volume on the disk to the volume group. It acts only on a PV that the latest read shows in no group, so vgextend
	never has to initialise (and possibly wipe) the disk itself."""

	def __init__(self, context: LvmPlanContext, needed: bool, *, labelled: bool) -> None:
		super().__init__(context, needed)
		self.labelled = labelled
		self.title = f"Add {self.state.disk_device} to volume group {self.vg.name}"

	def preview(self, ctx: "TaskContext") -> list[Command]:
		# Before pvcreate the disk is no physical volume yet, so there is nothing vgextend --test could check.
		return [LvmCommands.vgextend(self.vg.name, self.disk, test=True)] if self.labelled else []

	def change(self, ctx: "TaskContext") -> list[Command]:
		now = self.context.measured.pvs.get(self.disk)
		if now is None or now.vg:
			where = "no physical volume" if now is None else f"in volume group {now.vg}"
			raise StepFailedError(f"{self.disk} is {where}, not a physical volume in no group; nothing was changed by this step")
		return [LvmCommands.vgextend(self.vg.name, self.disk)]

	def verify(self, ctx: "TaskContext") -> bool:
		reader = StepIo.reader(ctx)
		reader.prefetch([LvmCommands.report("pvs"), LvmCommands.report("vgs")])
		self.context.measured.take(reader, pvs=True, vgs=True)
		now = self.context.measured.pvs.get(self.disk)
		return now is not None and now.vg == self.vg.name

	def expected(self, ctx: "TaskContext") -> str:
		if not self.needed:
			return f"{self.disk} is already in {self.vg.name}"
		free = self.vg.free
		return f"~{SizeFormatter.format(free + self.capacity)} free (now {SizeFormatter.format(free)})"


# endregion
