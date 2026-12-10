# Docker and Podman reclaim: shows what each area would free, lets you pick areas, confirms, prunes and reports the space each prune freed.
# Running containers and in-use images, networks and volumes are never candidates; anything labelled transitus.keep is kept where the prune supports labels.
# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Removes unused Docker or Podman containers, images, build cache and volumes, and can truncate oversized container logs"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "engine"
# type = "choice"
# label = "Container engine"
# description = "Auto uses docker when it is installed, else podman"
# choices = ["auto", "docker", "podman"]
# default = "auto"
# [[parameter]]
# name = "until"
# type = "integer"
# label = "Older than (hours)"
# description = "Applies to stopped containers, images and build cache: only items older than this many hours are removed, for example 168 for one week; 0 removes everything eligible whatever its age"
# min = 0
# max = 99999
# default = 168
# [[parameter]]
# name = "volumes_scope"
# type = "choice"
# label = "Volumes to prune"
# description = "Anonymous: unused anonymous volumes only; all_unused: also named unused volumes (asks you to type a confirmation that lists them)"
# choices = ["anonymous", "all_unused"]
# default = "anonymous"
# [[parameter]]
# name = "truncate_logs_over"
# type = "string"
# label = "Truncate container logs over (for example 100M)"
# description = "Lists json-file and local container logs larger than this size and truncates the ones you pick (rootful Docker only); empty keeps log truncation off"
# pattern = "^([0-9]+(\\.[0-9]+)?(B|K|M|G|T|P|KiB|MiB|GiB|TiB|PiB|kB|MB|GB|TB|PB)?)?$"
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# description = "Show the plan and stop before anything is changed"
# default = false

"""Docker and Podman cleanup (21-docker-cleanup). Built on `transitus_sysadmin`: every value that reaches a command is validated, every
command is an argument vector, and nothing that removes data runs before the plan is confirmed."""

# region Imports

# Python native packages
import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum

# Local packages
from transitus_sysadmin import (
	BatchOutput,
	BatchRead,
	CancelledError,
	Choice,
	Command,
	DistroFamily,
	ParamSpec,
	ParamType,
	Plan,
	RefusedError,
	RunReport,
	SizeFormatter,
	SizeParser,
	Step,
	StepFailedError,
	SysadminError,
	SysadminRunner,
	SysadminTask,
	Table,
	TaskContext,
	ValidationError,
	ValidatorKind,
	Validators,
	require_api,
	tail,
)
from transitus_sysadmin.command import SLOW_TIMEOUT_S
from transitus_sysadmin.validators import TerminalText

# endregion

# region Globals

SLUG = "docker-cleanup"
# `volume prune` takes `label!=` on Docker only; Podman 4.3 rejects it, which is why Podman volumes stay hidden (see `selective_volume_prune`).
KEEP_LABEL = "label!=transitus.keep"
ENGINES = ("docker", "podman")
BUILTIN_NETWORKS = frozenset({"bridge", "host", "none"})
# Docker 23 (API 1.42) made `volume prune` remove anonymous volumes only and added `--all`; older versions remove every unused volume.
MIN_SELECTIVE_VOLUME_MAJOR = 23
ANONYMOUS_VOLUME = re.compile(r"[0-9a-f]{64}")
UNTIL_MAX_HOURS = 99999
LOG_SIZE_PATTERN = r"[0-9]+(?:\.[0-9]+)?(?:B|K|M|G|T|P|KiB|MiB|GiB|TiB|PiB|kB|MB|GB|TB|PB)?"
LOG_SIZE_FORMS = "a size such as 100M or 1G (units B, K, M, G, T, P, KiB, MiB, GiB, TiB, PiB, kB, MB, GB, TB, PB); empty keeps log truncation off"
RECLAIMED_LINE = re.compile(r"^(?:Total reclaimed space|Total):[ \t]*(?P<size>[0-9]+(?:\.[0-9]+)?[ ]?[A-Za-z]*)[ \t\r]*$", re.MULTILINE)
VERSION_LINE = re.compile(r"^[0-9]+\.[0-9]+[^\s]*$")
STAT_LINE = re.compile(r"^(?P<size>[0-9]+) (?P<path>/\S+)$")
# Pruning a large image or build cache store can take minutes, more than any read.
PRUNE_TIMEOUT_S = 900
INSPECT_BATCH = 20
# A `stat` line stays well under the 2 KiB command line limit of `Command`.
STAT_BATCH_CHARS = 1200
SHOWN_LINES = 40
DIALOG_NAMES = 10
DAEMON_JSON = (
	"{",
	'  "log-driver": "json-file",',
	'  "log-opts": {',
	'    "max-size": "10m",',
	'    "max-file": "3"',
	"  }",
	"}",
)

# endregion


# region Enums


class Area(Enum):
	"""What can be cleaned. The checklist shows the areas in this order; `APPLY_ORDER` is the order they are applied in."""

	CONTAINERS = "containers"
	DANGLING_IMAGES = "dangling_images"
	UNUSED_IMAGES = "unused_images"
	BUILD_CACHE = "build_cache"
	NETWORKS = "networks"
	VOLUMES = "volumes"
	LOGS = "logs"

	@classmethod
	def _missing_(cls, value: object) -> "Area | None":
		if isinstance(value, str):
			for area in cls:
				if area.value == value.strip().lower():
					return area
		return None

	def __str__(self) -> str:
		return self.value


AREA_TITLES = {
	Area.CONTAINERS: "Stopped containers",
	Area.DANGLING_IMAGES: "Dangling images",
	Area.UNUSED_IMAGES: "Unused images (-a)",
	Area.BUILD_CACHE: "Build cache",
	Area.NETWORKS: "Unused networks",
	Area.VOLUMES: "Unused volumes",
	Area.LOGS: "Container logs",
}

# Volumes, images and the rest first, stopped containers last: an image or volume that only a stopped container uses is then not
# removed in this run, so a prune never removes more than the preview showed. Logs go before the containers that own them.
APPLY_ORDER = (Area.VOLUMES, Area.DANGLING_IMAGES, Area.UNUSED_IMAGES, Area.NETWORKS, Area.BUILD_CACHE, Area.LOGS, Area.CONTAINERS)

# endregion


# region Classes


@dataclass(frozen=True)
class ContainerRow:
	id: str
	name: str
	status: str


@dataclass(frozen=True)
class ImageRow:
	id: str
	repository: str
	size: int


@dataclass(frozen=True)
class LogFile:
	path: str
	container: str
	driver: str
	size: int


@dataclass(frozen=True)
class DfRow:
	"""One row of `docker system df`: sizes in bytes, counts as numbers."""

	kind: str
	total: int
	active: int
	size: int
	reclaimable: int


class SizeText:
	"""Sizes as Docker prints them (`1.2GB`, `12.29kB`, `1.5GiB`, `0B`, with an optional ` (45%)` after them)."""

	@staticmethod
	def parse(text: str) -> int:
		"""The byte count of `text`, 0 when it holds none (`N/A`)."""
		try:
			return SizeParser.parse(text.split("(")[0].strip())
		except ValidationError:
			return 0

	@staticmethod
	def show(size: int) -> str:
		return SizeFormatter.format(size, binary=False)


class DfSnapshot:
	"""`docker system df --format '{{json .}}'`: one JSON object per row (Type, TotalCount, Active, Size, Reclaimable)."""

	def __init__(self, rows: list[DfRow]) -> None:
		self.__rows = {row.kind: row for row in rows}

	@property
	def rows(self) -> list[DfRow]:
		return list(self.__rows.values())

	def row(self, kind: str) -> DfRow | None:
		return self.__rows.get(kind)

	def reclaimable(self, kind: str) -> int:
		row = self.row(kind)
		return row.reclaimable if row is not None else 0

	@classmethod
	def read(cls, ctx: TaskContext, access: "EngineAccess") -> "DfSnapshot":
		"""Runs `system df` for the engine and parses it."""
		return cls.parse(ctx.output_of(access.command("system", "df", "--format", "{{json .}}")))

	@classmethod
	def parse(cls, text: str) -> "DfSnapshot":
		rows: list[DfRow] = []
		for line in text.splitlines():
			line = line.strip()
			if not line.startswith(("{", "[")):
				continue
			try:
				decoded = json.loads(line)
			except json.JSONDecodeError:
				continue
			for item in decoded if isinstance(decoded, list) else [decoded]:
				if isinstance(item, dict) and isinstance(item.get("Type"), str):
					rows.append(
						DfRow(
							TerminalText.clean(item["Type"], 40),
							cls.__count(item.get("TotalCount", item.get("Total"))),
							cls.__count(item.get("Active")),
							SizeText.parse(str(item.get("Size", ""))),
							SizeText.parse(str(item.get("Reclaimable", ""))),
						)
					)
		if not rows:
			raise StepFailedError("`system df` printed no rows this script can read")
		return cls(rows)

	@staticmethod
	def __count(value: object) -> int:
		text = str(value).strip() if value is not None else ""
		return int(text) if text.isdigit() else 0

	def table(self) -> str:
		table = Table(["Type", "Total", "Active", "Size", "Reclaimable"])
		for row in self.__rows.values():
			table.add(row.kind, row.total, row.active, SizeText.show(row.size), SizeText.show(row.reclaimable))
		return table.render()

	def comparison(self, after: "DfSnapshot") -> str:
		table = Table(["Type", "Size before", "Size after", "Reclaimable before", "Reclaimable after"])
		for row in self.__rows.values():
			other = after.row(row.kind)
			table.add(
				row.kind,
				SizeText.show(row.size),
				SizeText.show(other.size) if other is not None else "?",
				SizeText.show(row.reclaimable),
				SizeText.show(other.reclaimable) if other is not None else "?",
			)
		return table.render()


class ReclaimedParser:
	"""The size a prune reports on its `Total reclaimed space: 1.2GB` line (`Total: 1.2GB` for the build cache)."""

	@staticmethod
	def parse(output: str) -> int | None:
		"""Bytes, or None when the prune printed no such line (network prune does not)."""
		matches = RECLAIMED_LINE.findall(output)
		if not matches:
			return None
		try:
			return SizeParser.parse(matches[-1])
		except ValidationError:
			return None


@dataclass(frozen=True)
class EngineAccess:
	"""Which engine runs and how: `use_sudo` puts `sudo -n` in front of its commands, `rootless` means no root is ever involved."""

	engine: str
	use_sudo: bool
	rootless: bool
	version: str = ""

	@property
	def is_docker(self) -> bool:
		return self.engine == "docker"

	@property
	def major(self) -> int | None:
		match = re.match(r"([0-9]+)\.", self.version)
		return int(match.group(1)) if match else None

	@property
	def selective_volume_prune(self) -> bool:
		"""Whether `volume prune` can be limited to anonymous volumes. Podman and Docker before 23 remove every unused volume."""
		return self.is_docker and self.major is not None and self.major >= MIN_SELECTIVE_VOLUME_MAJOR

	@property
	def can_truncate_logs(self) -> bool:
		"""Rootful Docker keeps its json-file and local logs under its root directory, which only root reads."""
		return self.is_docker and not self.rootless

	@property
	def label(self) -> str:
		mode = "rootless" if self.rootless else ("rootful, through sudo" if self.use_sudo else "rootful")
		return f"{self.engine} {self.version} ({mode})".replace("  ", " ")

	def command(self, *words: str, mutates: bool = False, timeout_s: int = SLOW_TIMEOUT_S) -> Command:
		return Command.argv(self.engine, *words, mutates=mutates, needs_root=self.use_sudo, timeout_s=timeout_s)


class EngineProbe:
	"""Finds the engine and whether the login user can talk to it or `sudo -n docker` is needed."""

	def __init__(self, ctx: TaskContext, preference: str) -> None:
		self.__ctx = ctx
		self.__preference = preference

	def detect(self) -> EngineAccess:
		engine = self.__choose()
		return self.__docker() if engine == "docker" else self.__podman()

	def __choose(self) -> str:
		names = ENGINES if self.__preference == "auto" else (self.__preference,)
		for name in names:
			result = self.__ctx.run(Command.tool_probe(name))
			if result.ok and result.output.strip():
				return name
		raise RefusedError(f"{' or '.join(names)} is not installed on this host")

	def __docker(self) -> EngineAccess:
		use_sudo = False
		reads = self.__daemon_reads(use_sudo=False)
		result = reads.get("version")
		if result is None or not result.ok:
			output = result.output if result is not None else ""
			if "permission denied" not in output.lower():
				raise RefusedError(f"the docker daemon is not reachable: {tail(output, 2, 300)}")
			use_sudo = True
			reads = self.__daemon_reads(use_sudo=True)
			result = reads.get("version")
			if result is None or not result.ok:
				raise RefusedError(f"the docker daemon is not reachable through sudo either: {tail(result.output if result is not None else '', 2, 300)}")
		security = reads.get("security")
		rootless = security is not None and security.ok and "rootless" in security.output.lower()
		return EngineAccess("docker", use_sudo and not rootless, rootless, self.__version(result.output))

	def __daemon_reads(self, *, use_sudo: bool) -> BatchOutput:
		"""The daemon's version and security options in one read."""
		batch = BatchRead(needs_root=use_sudo)
		batch.add("version", Command.argv("docker", "version", "--format", "{{.Server.Version}}", mutates=False, needs_root=use_sudo, timeout_s=SLOW_TIMEOUT_S))
		batch.add("security", Command.argv("docker", "info", "--format", "{{.SecurityOptions}}", mutates=False, needs_root=use_sudo, timeout_s=SLOW_TIMEOUT_S))
		return batch.run(self.__ctx)

	def __podman(self) -> EngineAccess:
		result = self.__ctx.run(Command.argv("podman", "info", "--format", "{{.Host.Security.Rootless}}", mutates=False, timeout_s=SLOW_TIMEOUT_S))
		if not result.ok:
			raise RefusedError(f"podman is not usable by this user: {tail(result.output, 2, 300)}")
		return EngineAccess("podman", False, "true" in result.output.lower(), "")

	@staticmethod
	def __version(output: str) -> str:
		for line in output.splitlines():
			if VERSION_LINE.fullmatch(line.strip()):
				return line.strip()
		return ""


@dataclass(frozen=True)
class HiddenArea:
	"""An area this host cannot offer, with the reason; the checklist shows each of its rows greyed out."""

	areas: tuple[Area, ...]
	title: str
	reason: str
	verb: str = "is"

	@property
	def note(self) -> str:
		return f"{self.title} {self.verb} hidden: {self.reason}"

	def choices(self) -> list[Choice]:
		return [Choice(area.value, AREA_TITLES[area], self.reason, disabled=True) for area in self.areas]


class PruneSupport:
	"""Whether an area's prune may be offered. Docker's prune commands are known; Podman's `--filter` support is read from the
	help text of each prune, and an area is hidden when the help does not name `--filter` and `label`. The help never lists the filter keys, so `until`
	is taken as supported with `--filter`: Podman 4.3, 4.9 and 5.8 accept it on container and image prune."""

	NOUNS = ("container", "image", "network")

	def __init__(self, access: EngineAccess, reads: BatchOutput | None = None) -> None:
		self.__access = access
		self.__help: Mapping[str, str] = {}
		if reads is not None:
			self.__help = {noun: result.output.lower() for noun in self.NOUNS if (result := reads.get(f"help-{noun}")) is not None and result.ok}
		self.hidden: list[HiddenArea] = []

	@classmethod
	def reads(cls, access: EngineAccess) -> list[tuple[str, Command]]:
		"""The help reads a podman host needs, as batch parts."""
		return [] if access.is_docker else [(f"help-{noun}", access.command(noun, "prune", "--help", mutates=False)) for noun in cls.NOUNS]

	def allows(self, noun: str, areas: tuple[Area, ...], *, label: str) -> bool:
		if self.__access.is_docker:
			return True
		text = self.__help.get(noun, "")
		missing = [name for name in ("--filter", "label") if name not in text]
		if missing:
			self.hidden.append(HiddenArea(areas, label, f"`podman {noun} prune --help` does not confirm {', '.join(missing)} on this host"))
			return False
		return True


@dataclass
class Inventory:
	"""What the read-only preview found."""

	df: DfSnapshot
	containers: list[ContainerRow]
	images: list[ImageRow]
	volumes: list[str]
	networks: list[str]
	build_reclaimable: int
	logs: list[LogFile]
	hidden: list[str]
	unavailable: list[HiddenArea]
	areas: set[Area]

	@property
	def anonymous_volumes(self) -> list[str]:
		return [name for name in self.volumes if ANONYMOUS_VOLUME.fullmatch(name)]

	@property
	def named_volumes(self) -> list[str]:
		return [name for name in self.volumes if not ANONYMOUS_VOLUME.fullmatch(name)]

	@property
	def unused_image_count(self) -> int:
		row = self.df.row("Images")
		return max(0, row.total - row.active) if row is not None else 0


class LogScanner:
	"""Finds container logs over the threshold: `docker ps -aq`, `docker inspect` for the log driver and path, `stat` for the size under sudo.
	Only a path of the form `<DockerRootDir>/containers/<64 hex>/<64 hex>-json.log` (json-file) or `.../local-logs/container.log` (local) counts."""

	ROOT_DIR = ("info", "--format", "{{.DockerRootDir}}")
	CONTAINER_IDS = ("ps", "-aq")

	def __init__(self, ctx: TaskContext, access: EngineAccess, threshold: int, reads: BatchOutput) -> None:
		self.__ctx = ctx
		self.__access = access
		self.__threshold = threshold
		self.__reads = reads
		self.skipped = 0

	def scan(self) -> list[LogFile]:
		root = self.__root_dir()
		if root is None:
			return []
		ids = [line.strip() for line in self.__reads.output_of("ids").splitlines() if Validators.is_valid(ValidatorKind.HEX_ID, line.strip())]
		candidates: list[tuple[str, str, str]] = []
		batches = -(-len(ids) // INSPECT_BATCH)
		for number, start in enumerate(range(0, len(ids), INSPECT_BATCH), start=1):
			self.__ctx.progress(number / batches, f"Inspecting containers (batch {number} of {batches})")
			batch = ids[start : start + INSPECT_BATCH]
			result = self.__ctx.run(self.__access.command("inspect", "--format", "{{.Name}} {{.HostConfig.LogConfig.Type}} {{.LogPath}}", *batch))
			candidates += self.__candidates(result.output, batch, root)
		sizes = self.__sizes([path for path, _, _ in candidates])
		found = [LogFile(path, name, driver, sizes[path]) for path, name, driver in candidates if sizes.get(path, 0) > self.__threshold]
		return sorted(found, key=lambda log: log.size, reverse=True)

	def __root_dir(self) -> str | None:
		result = self.__reads.get("rootdir")
		lines = [line.strip() for line in result.output.splitlines() if line.strip()] if result is not None else []
		if result is None or not result.ok or not lines:
			return None
		try:
			return Validators.abs_path(lines[-1]).rstrip("/")
		except ValidationError:
			return None

	def __candidates(self, output: str, batch: list[str], root: str) -> list[tuple[str, str, str]]:
		folder = re.escape(root) + "/containers"
		patterns = {
			"json-file": re.compile(rf"{folder}/(?P<id>[0-9a-f]{{64}})/(?P=id)-json\.log"),
			"local": re.compile(rf"{folder}/(?P<id>[0-9a-f]{{64}})/local-logs/container\.log"),
		}
		found: list[tuple[str, str, str]] = []
		for line in output.splitlines():
			parts = line.strip().split(" ")
			if len(parts) < 3 or parts[1] not in patterns:
				continue
			match = patterns[parts[1]].fullmatch(parts[2])
			if match is None or not any(match.group("id").startswith(short) for short in batch):
				self.skipped += 1
				continue
			found.append((parts[2], parts[0].lstrip("/"), parts[1]))
		return found

	def __sizes(self, paths: list[str]) -> dict[str, int]:
		sizes: dict[str, int] = {}
		batch: list[str] = []
		for path in [*paths, ""]:
			if path and sum(len(item) + 1 for item in batch) + len(path) < STAT_BATCH_CHARS:
				batch.append(path)
				continue
			if batch:
				result = self.__ctx.run(Command.argv("stat", "-c", "%s %n", *batch, mutates=False, needs_root=True, timeout_s=SLOW_TIMEOUT_S))
				for line in result.output.splitlines():
					match = STAT_LINE.fullmatch(line.strip())
					if match is not None:
						sizes[match.group("path")] = int(match.group("size"))
			batch = [path] if path else []
		return sizes


class InventoryReader:
	"""The read-only preview: sizes from `system df`, the candidates of each area from `ps`, `images`, `volume ls`, `network ls` and `builder du`."""

	LISTING_PS = ("ps", "-a", "--filter", "status=exited", "--filter", "status=created", "--format", "{{.ID}} {{.Names}} {{.Status}}")
	LISTING_IMAGES = ("images", "--filter", "dangling=true", "--format", "{{.ID}} {{.Repository}} {{.Size}}")
	LISTING_NETWORKS = ("network", "ls", "--format", "{{.ID}} {{.Name}}")
	LISTING_VOLUMES = ("volume", "ls", "--filter", "dangling=true", "--format", "{{.Name}}")

	def __init__(self, ctx: TaskContext, access: EngineAccess, *, log_threshold: int | None) -> None:
		"""`log_threshold` is the size above which a container log is offered for truncation; `None` keeps log truncation off."""
		self.__ctx = ctx
		self.__access = access
		self.__log_threshold = log_threshold

	def read(self) -> Inventory:
		"""Reads everything the preview needs in one round trip, then judges it area by area."""
		access = self.__access
		scan_logs = self.__log_threshold is not None and access.can_truncate_logs
		batch = BatchRead(needs_root=access.use_sudo).add("df", access.command("system", "df", "--format", "{{json .}}"))
		for name, command in PruneSupport.reads(access):
			batch.add(name, command)
		batch.add("containers", access.command(*self.LISTING_PS)).add("images", access.command(*self.LISTING_IMAGES)).add("networks", access.command(*self.LISTING_NETWORKS))
		if access.selective_volume_prune:
			batch.add("volumes", access.command(*self.LISTING_VOLUMES))
		if access.is_docker:
			batch.add("builder", access.command("builder", "du"))
		if scan_logs:
			batch.add("rootdir", access.command(*LogScanner.ROOT_DIR)).add("ids", access.command(*LogScanner.CONTAINER_IDS))
		reads = batch.run(self.__ctx)
		support = PruneSupport(access, reads)
		df = DfSnapshot.parse(reads.output_of("df"))
		notes: list[str] = []
		unavailable: list[HiddenArea] = []
		containers: list[ContainerRow] = []
		images: list[ImageRow] = []
		volumes: list[str] = []
		networks: list[str] = []
		build = 0
		logs: list[LogFile] = []
		areas: set[Area] = set()
		if support.allows("container", (Area.CONTAINERS,), label="Stopped containers"):
			containers = self.__containers(reads.output_of("containers"))
			areas.add(Area.CONTAINERS)
		if support.allows("image", (Area.DANGLING_IMAGES, Area.UNUSED_IMAGES), label="Images"):
			images = self.__images(reads.output_of("images"))
			areas |= {Area.DANGLING_IMAGES, Area.UNUSED_IMAGES}
		if support.allows("network", (Area.NETWORKS,), label="Unused networks"):
			networks = self.__networks(reads.output_of("networks"))
			areas.add(Area.NETWORKS)
		if not access.selective_volume_prune:
			reason = (
				"only Docker 23 or newer can limit `volume prune` to anonymous volumes, "
				f"and `{access.engine} volume prune` here would also remove named ones (this host runs {access.label})"
			)
			unavailable.append(HiddenArea((Area.VOLUMES,), "Unused volumes", reason, "are"))
		elif support.allows("volume", (Area.VOLUMES,), label="Unused volumes"):
			volumes = [line.strip() for line in reads.output_of("volumes").splitlines() if line.strip()]
			areas.add(Area.VOLUMES)
		if access.is_docker:
			build = self.__build_reclaimable(reads, df)
			areas.add(Area.BUILD_CACHE)
		else:
			unavailable.append(HiddenArea((Area.BUILD_CACHE,), "Build cache", "podman has no verified build cache prune"))
		if scan_logs and self.__log_threshold is not None:
			scanner = LogScanner(self.__ctx, access, self.__log_threshold, reads)
			logs = scanner.scan()
			areas.add(Area.LOGS)
			if scanner.skipped:
				notes.append(f"{scanner.skipped} container log(s) were skipped: their path is not under the Docker root directory")
		elif self.__log_threshold is not None:
			unavailable.append(HiddenArea((Area.LOGS,), "Container logs", "log truncation is only offered for rootful Docker", "are"))
		unavailable += support.hidden
		return Inventory(df, containers, images, volumes, networks, build, logs, [*(hidden.note for hidden in unavailable), *notes], unavailable, areas)

	@staticmethod
	def __build_reclaimable(reads: BatchOutput, df: DfSnapshot) -> int:
		result = reads.get("builder")
		if result is not None and result.ok:
			for line in result.output.splitlines():
				key, _, value = line.partition(":")
				if key.strip() == "Reclaimable" and value.strip():
					return SizeText.parse(value.strip())
		return df.reclaimable("Build Cache")

	@staticmethod
	def __containers(output: str) -> list[ContainerRow]:
		rows: list[ContainerRow] = []
		for line in output.splitlines():
			parts = line.strip().split(" ", 2)
			if len(parts) >= 2 and parts[0]:
				rows.append(ContainerRow(parts[0], parts[1], parts[2] if len(parts) > 2 else ""))
		return rows

	@staticmethod
	def __images(output: str) -> list[ImageRow]:
		rows: list[ImageRow] = []
		for line in output.splitlines():
			parts = line.strip().split(" ")
			if len(parts) >= 3 and parts[0]:
				rows.append(ImageRow(parts[0], parts[1], SizeText.parse(parts[-1])))
		return rows

	@staticmethod
	def __networks(output: str) -> list[str]:
		names: list[str] = []
		for line in output.splitlines():
			parts = line.strip().split(" ", 1)
			if len(parts) == 2 and parts[1] not in BUILTIN_NETWORKS:
				names.append(parts[1])
		return names


class PruneCommands:
	"""The prune commands. Every value that reaches one is the validated `until` or a constant, and `label!=transitus.keep` is on every
	prune that takes labels (not `builder prune`)."""

	def __init__(self, access: EngineAccess, until: str) -> None:
		self.__access = access
		self.__until = ["--filter", f"until={until}"] if until else []

	def containers(self) -> Command:
		return self.__prune("container", [], until=True)

	def dangling_images(self) -> Command:
		return self.__prune("image", [], until=True)

	def unused_images(self) -> Command:
		return self.__prune("image", ["-a"], until=True)

	def build_cache(self) -> Command:
		return self.__access.command("builder", "prune", "-f", *self.__until, mutates=True, timeout_s=PRUNE_TIMEOUT_S)

	def networks(self) -> Command:
		return self.__prune("network", [], until=False)

	def volumes(self, *, everything: bool) -> Command:
		return self.__prune("volume", ["--all"] if everything else [], until=False)

	def __prune(self, noun: str, flags: list[str], *, until: bool) -> Command:
		filters = self.__until if until else []
		return self.__access.command(noun, "prune", "-f", *flags, *filters, "--filter", KEEP_LABEL, mutates=True, timeout_s=PRUNE_TIMEOUT_S)


class PruneStep(Step):
	"""One area: its apply commands run here (not returned), so the size each prune reports can be read from its own output."""

	def __init__(self, area: Area, title: str, commands: list[Command], expected: str, *, needs_root: bool) -> None:
		self.area = area
		self.title = title
		self.commands = commands
		self.expected_text = expected
		self.needs_root = needs_root
		self.reclaimed: int | None = None
		self.applied = False

	def apply(self, ctx: TaskContext) -> list[Command]:
		total: int | None = None
		for command in self.commands:
			reported = ReclaimedParser.parse(ctx.output_of(command))
			if reported is not None:
				total = (total or 0) + reported
		self.reclaimed = total
		self.applied = True
		return []

	def expected(self, ctx: TaskContext) -> str:
		return self.expected_text

	@property
	def measured(self) -> str:
		return "from the prune output"


class VolumePruneStep(PruneStep):
	"""`volume prune`. With `--all` it also removes named volumes: destructive, typed confirmation, and the volume list is read again
	just before so nothing outside the confirmed list can be removed."""

	def __init__(self, title: str, command: Command, expected: str, *, listing: Command, confirmed: list[str], everything: bool, needs_root: bool) -> None:
		super().__init__(Area.VOLUMES, title, [command], expected, needs_root=needs_root)
		self.destructive = everything
		self.confirmed = confirmed
		self.__listing = listing
		self.__everything = everything

	def confirm_phrase(self, ctx: TaskContext) -> str:
		return f"DELETE {len(self.confirmed)} VOLUMES"

	def apply(self, ctx: TaskContext) -> list[Command]:
		if self.__everything:
			current = {line.strip() for line in ctx.output_of(self.__listing).splitlines() if line.strip()}
			unknown = current - set(self.confirmed)
			if unknown:
				raise StepFailedError(f"{len(unknown)} unused volume(s) appeared since the preview, so none were removed; run the script again to review them")
		return super().apply(ctx)


class LogTruncateStep(PruneStep):
	"""`truncate -s 0` per log file. The daemon keeps its file handle, so this is safe for running containers; the freed size is the size at preview."""

	def __init__(self, title: str, commands: list[Command], expected: str, estimate: int) -> None:
		super().__init__(Area.LOGS, title, commands, expected, needs_root=True)
		self.__estimate = estimate

	def apply(self, ctx: TaskContext) -> list[Command]:
		for command in self.commands:
			ctx.output_of(command)
		self.reclaimed = self.__estimate
		self.applied = True
		return []

	@property
	def measured(self) -> str:
		return "estimated from the log size at preview"


class DockerPlan(Plan):
	"""Every area removes data, so the confirmation always carries the danger flag."""

	@property
	def destructive(self) -> bool:
		return True


class DockerCleanupTask(SysadminTask):
	"""Preview per area, pick areas, confirm, prune, report what each prune freed."""

	slug = SLUG
	title = "Docker and Podman cleanup"
	mutating = True
	supported_families = frozenset(DistroFamily)
	probe_needs_root = False

	def __init__(self) -> None:
		self.__access: EngineAccess | None = None
		self.__inventory: Inventory | None = None
		self.__before: DfSnapshot | None = None
		self.__until = "168h"
		self.__scope = "anonymous"
		self.__steps: list[PruneStep] = []

	def __age(self) -> str:
		"""The age limit as it reads in a sentence: `until=0` has no limit."""
		return f"older than {self.__until}" if self.__until else "of any age"

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("engine", ParamType.CHOICE, default="auto", choices=("auto", "docker", "podman")),
			ParamSpec("until", ParamType.INTEGER, default="168", minimum=0, maximum=UNTIL_MAX_HOURS),
			ParamSpec("volumes_scope", ParamType.CHOICE, default="anonymous", choices=("anonymous", "all_unused")),
			ParamSpec("truncate_logs_over", ParamType.STRING, pattern=LOG_SIZE_PATTERN, pattern_hint=LOG_SIZE_FORMS),
		]

	def probe(self, ctx: TaskContext) -> None:
		params = ctx.params
		hours = params.integer("until")
		self.__until = f"{hours}h" if hours else ""
		self.__scope = params.require_text("volumes_scope")
		access = EngineProbe(ctx, params.require_text("engine")).detect()
		self.__access = access
		ctx.out(f"Engine: {access.label}")
		over = params.text("truncate_logs_over")
		reader = InventoryReader(ctx, access, log_threshold=None if over is None else SizeParser.parse(Validators.size(over)))
		inventory = reader.read()
		self.__before = inventory.df
		ctx.out(f"{access.engine} system df (before):\n{inventory.df.table()}")
		self.__inventory = inventory

	def build_plan(self, ctx: TaskContext) -> Plan:
		access, inventory = self.__known()
		notes: list[str] = []
		for hidden in inventory.hidden:
			ctx.out(f"Note: {hidden}")
		offers = self.__offers(access, inventory)
		if not offers:
			ctx.out("Nothing to clean up: no area has anything to remove")
			return DockerPlan([], notes=notes)
		ctx.out(
			"Running containers and anything in use are never touched, and anything labelled transitus.keep is kept. "
			f"Candidates {self.__age()} are removed for containers, images and build cache."
		)
		chosen = ctx.ui.checklist("Choose what to clean", self.__choices(offers, inventory.unavailable), title=self.title, minimum=1)
		if chosen is None:
			raise CancelledError("no area was chosen")
		commands = PruneCommands(access, self.__until)
		built = {area: self.__step(area, access, inventory, commands) for area in APPLY_ORDER if area.value in chosen}
		self.__steps = [built[area] for area in APPLY_ORDER if area in built]
		# The exact commands go to the run log, one per line; the dialog lists the steps and what is deleted with data.
		for step in self.__steps:
			suffix = " (as root through sudo -n)" if step.needs_root and not ctx.facts.is_root else ""
			if step.area is Area.LOGS:
				ctx.out(f"Note: {step.title}: truncate -s 0 on {len(step.commands)} log file(s){suffix}")
				continue
			for command in step.commands:
				ctx.out(f"Note: {step.title}: {command.display()}{suffix}")
		self.__describe(ctx, inventory)
		ctx.out("Note: The lists show every candidate; the age filter and the transitus.keep label can only narrow them")
		for step in self.__steps:
			if isinstance(step, VolumePruneStep) and step.destructive:
				notes.append(self.__volume_note(step.confirmed))
			if isinstance(step, LogTruncateStep):
				notes.append(self.__log_note(inventory.logs))
		return DockerPlan(self.__steps, notes=notes)

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		access = self.__access
		applied = [step for step in self.__steps if step.applied]
		if access is None or not applied:
			return
		table = Table(["Area", "Reclaimed", "How measured"])
		total = 0
		for step in applied:
			total += step.reclaimed or 0
			table.add(step.area.value, SizeText.show(step.reclaimed) if step.reclaimed is not None else "not reported", step.measured)
		report.notes.append(f"Reclaimed per area:\n{table.render()}\nTotal reclaimed: {SizeText.show(total)}")
		report.add_row("Engine", access.engine)
		report.add_row("Total reclaimed", SizeText.show(total))
		report.add_section("Reclaimed per area", table.render(), monospace=True)
		if self.__before is not None:
			ctx.progress(None, f"Reading {access.engine} system df after the cleanup")
			try:
				after = DfSnapshot.read(ctx, access)
				report.notes.append(f"{access.engine} system df, before and after:\n{self.__before.comparison(after)}")
			except SysadminError as error:
				report.notes.append(f"Could not read {access.engine} system df after the cleanup: {TerminalText.clean(str(error), 200)}")
		if any(step.area is Area.CONTAINERS for step in applied) and any(step.area in (Area.VOLUMES, Area.UNUSED_IMAGES, Area.DANGLING_IMAGES, Area.NETWORKS) for step in applied):
			report.next_actions.append("run the cleanup again to also reclaim images, volumes and networks that only the removed containers used")
		if any(step.area is Area.LOGS for step in applied):
			report.result_note(
				"Recommended /etc/docker/daemon.json (merge it into the existing file; it only affects containers created after a Docker daemon restart; this script never edits it):\n"
				+ "\n".join(DAEMON_JSON)
			)
			report.next_actions.append("add the log options above to /etc/docker/daemon.json and restart the Docker daemon so new containers rotate their logs")

	def __known(self) -> tuple[EngineAccess, Inventory]:
		if self.__access is None or self.__inventory is None:
			raise RefusedError("the host was not probed")
		return self.__access, self.__inventory

	@staticmethod
	def __choices(offers: list[tuple[Area, str, str, bool]], unavailable: list[HiddenArea]) -> list[Choice]:
		"""The offered areas plus the unavailable ones greyed out, in the order of `Area`."""
		choices = [Choice(area.value, label, description, checked) for area, label, description, checked in offers]
		choices += [choice for hidden in unavailable for choice in hidden.choices()]
		order = [area.value for area in Area]
		return sorted(choices, key=lambda choice: order.index(choice.value))

	def __offers(self, access: EngineAccess, inventory: Inventory) -> list[tuple[Area, str, str, bool]]:
		offers: list[tuple[Area, str, str, bool]] = []
		df = inventory.df
		if Area.CONTAINERS in inventory.areas and inventory.containers:
			offers.append(
				(
					Area.CONTAINERS,
					f"Stopped containers: {len(inventory.containers)} found",
					f"about {SizeText.show(df.reclaimable('Containers'))} reclaimable; only those {self.__age()}",
					True,
				)
			)
		if Area.DANGLING_IMAGES in inventory.areas and inventory.images:
			size = sum(image.size for image in inventory.images)
			offers.append((Area.DANGLING_IMAGES, f"Dangling images: {len(inventory.images)} found", f"about {SizeText.show(size)}; only those {self.__age()}", True))
		unused = df.reclaimable("Images")
		if Area.UNUSED_IMAGES in inventory.areas and unused > 0 and inventory.unused_image_count > len(inventory.images):
			offers.append(
				(
					Area.UNUSED_IMAGES,
					f"Unused images (-a): {inventory.unused_image_count} found",
					f"up to {SizeText.show(unused)}, every image no container uses; only those {self.__age()}",
					False,
				)
			)
		if Area.BUILD_CACHE in inventory.areas and inventory.build_reclaimable > 0:
			offers.append((Area.BUILD_CACHE, "Build cache", f"about {SizeText.show(inventory.build_reclaimable)}; only entries {self.__age()}", True))
		if Area.NETWORKS in inventory.areas and inventory.networks:
			offers.append(
				(Area.NETWORKS, f"Unused networks: up to {len(inventory.networks)} user-defined", "only networks no container uses are removed; bridge, host and none stay", True)
			)
		volumes = inventory.volumes if self.__scope == "all_unused" else inventory.anonymous_volumes
		if Area.VOLUMES in inventory.areas and volumes:
			scope = f"ALL unused volumes incl. {len(inventory.named_volumes)} named" if self.__scope == "all_unused" else "anonymous unused volumes"
			note = "a typed confirmation lists them" if self.__scope == "all_unused" else "named volumes are never touched"
			offers.append((Area.VOLUMES, f"Unused volumes: {len(volumes)} ({scope})", f"up to {SizeText.show(df.reclaimable('Local Volumes'))}; {note}", False))
		if Area.LOGS in inventory.areas and inventory.logs:
			size = sum(log.size for log in inventory.logs)
			offers.append(
				(
					Area.LOGS,
					f"Container logs: {len(inventory.logs)} over the threshold",
					f"{SizeText.show(size)} in json-file and local logs; running containers keep logging",
					False,
				)
			)
		return offers

	def __step(self, area: Area, access: EngineAccess, inventory: Inventory, commands: PruneCommands) -> PruneStep:
		df = inventory.df
		root = access.use_sudo
		match area:
			case Area.CONTAINERS:
				expected = f"removes up to {len(inventory.containers)} stopped containers {self.__age()}"
				return PruneStep(area, "Prune stopped containers", [commands.containers()], expected, needs_root=root)
			case Area.DANGLING_IMAGES:
				expected = f"removes up to {len(inventory.images)} dangling images {self.__age()}"
				return PruneStep(area, "Prune dangling images", [commands.dangling_images()], expected, needs_root=root)
			case Area.UNUSED_IMAGES:
				expected = f"removes up to {SizeText.show(df.reclaimable('Images'))} of unused images {self.__age()}"
				return PruneStep(area, "Prune all unused images", [commands.unused_images()], expected, needs_root=root)
			case Area.BUILD_CACHE:
				expected = f"removes up to {SizeText.show(inventory.build_reclaimable)} of build cache {self.__age()}"
				return PruneStep(area, "Prune build cache", [commands.build_cache()], expected, needs_root=root)
			case Area.NETWORKS:
				return PruneStep(area, "Prune unused networks", [commands.networks()], "removes user-defined networks no container uses", needs_root=root)
			case Area.VOLUMES:
				everything = self.__scope == "all_unused"
				listing = access.command("volume", "ls", "--filter", "dangling=true", "--format", "{{.Name}}")
				if everything:
					expected = f"removes up to {len(inventory.volumes)} unused volumes, named ones included"
					return VolumePruneStep(
						"Prune ALL unused volumes (named included)",
						commands.volumes(everything=True),
						expected,
						listing=listing,
						confirmed=list(inventory.volumes),
						everything=True,
						needs_root=root,
					)
				expected = f"removes up to {len(inventory.anonymous_volumes)} unused anonymous volumes"
				return VolumePruneStep(
					"Prune unused anonymous volumes",
					commands.volumes(everything=False),
					expected,
					listing=listing,
					confirmed=list(inventory.anonymous_volumes),
					everything=False,
					needs_root=root,
				)
			case Area.LOGS:
				return LogTruncateStep(
					"Truncate container logs",
					[Command.argv("truncate", "-s", "0", log.path, mutates=True, needs_root=True) for log in inventory.logs],
					f"empties {len(inventory.logs)} log file(s), about {SizeText.show(sum(log.size for log in inventory.logs))}",
					sum(log.size for log in inventory.logs),
				)
		raise AssertionError(f"unhandled area {area}")

	def __describe(self, ctx: TaskContext, inventory: Inventory) -> None:
		"""What would be removed, per chosen area, in the run log."""
		chosen = {step.area for step in self.__steps}
		if Area.CONTAINERS in chosen:
			self.__list(ctx, "Stopped containers (candidates)", [f"{row.id} {row.name} {row.status}" for row in inventory.containers])
		if Area.DANGLING_IMAGES in chosen:
			self.__list(ctx, "Dangling images (candidates)", [f"{row.id} {row.repository} {SizeText.show(row.size)}" for row in inventory.images])
		if Area.NETWORKS in chosen:
			self.__list(ctx, "User-defined networks (only unused ones are removed)", inventory.networks)
		if Area.VOLUMES in chosen:
			everything = self.__scope == "all_unused"
			volumes = inventory.volumes if everything else inventory.anonymous_volumes
			self.__list(
				ctx, "Unused volumes that would be removed", [f"{name} ({'anonymous' if ANONYMOUS_VOLUME.fullmatch(name) else 'NAMED'})" for name in volumes], limit=len(volumes)
			)
		if Area.LOGS in chosen:
			self.__list(
				ctx,
				"Container logs that would be truncated",
				[f"{log.path} {SizeText.show(log.size)} ({log.driver}, {log.container})" for log in inventory.logs],
				limit=len(inventory.logs),
			)

	@staticmethod
	def __list(ctx: TaskContext, title: str, lines: list[str], limit: int = SHOWN_LINES) -> None:
		shown = [TerminalText.clean(line, 200) for line in lines[:limit]]
		more = [f"... and {len(lines) - limit} more"] if len(lines) > limit else []
		ctx.out("\n".join([f"{title}: {len(lines)}", *("  " + line for line in [*shown, *more])]))

	@staticmethod
	def __volume_note(names: list[str]) -> str:
		shown = ", ".join(TerminalText.clean(name, 128) for name in names[:DIALOG_NAMES])
		more = f" and {len(names) - DIALOG_NAMES} more (all of them are in the run log)" if len(names) > DIALOG_NAMES else ""
		return f"Volumes deleted with their data ({len(names)}): {shown}{more}"

	@staticmethod
	def __log_note(logs: list[LogFile]) -> str:
		shown = ", ".join(f"{TerminalText.clean(log.container, 64)} ({SizeText.show(log.size)})" for log in logs[:DIALOG_NAMES])
		more = f" and {len(logs) - DIALOG_NAMES} more (all of them are in the run log)" if len(logs) > DIALOG_NAMES else ""
		return f"Log files truncated to 0 bytes ({len(logs)}), by container: {shown}{more}"


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(DockerCleanupTask()))


# endregion

if __name__ == "__main__":
	main()
