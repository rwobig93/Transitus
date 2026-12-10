# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Measures what can be reclaimed from temp files, package caches, the journal, rotated logs, old kernels, core dumps, caches and orphan packages, then deletes the areas you tick"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "tmp_age_days"
# type = "integer"
# label = "Temp file age (days)"
# description = "Delete files in /tmp that were not used for this many days; /var/tmp uses three times as many"
# default = 10
# min = 1
# max = 3650
# [[parameter]]
# name = "journal_keep"
# type = "string"
# label = "Journal size to keep (for example 500M)"
# description = "Archived journal files are removed until the journal is at most this big: a number with an optional unit (B, K, M, G, T, P, KiB, MiB, GiB, TiB, PiB, kB, MB, GB, TB, PB), such as 500M"
# default = "200M"
# pattern = "^[0-9]+(\\.[0-9]+)?(B|K|M|G|T|P|KiB|MiB|GiB|TiB|PiB|kB|MB|GB|TB|PB)?$"
# [[parameter]]
# name = "journal_time"
# type = "string"
# label = "Journal age to keep (for example 2weeks)"
# description = "Archived journal files older than this are removed: a number and one of s, m, h, days, weeks, months, years, such as 2weeks"
# default = "2weeks"
# pattern = "^[0-9]+(s|m|h|days|weeks|months|years)$"
# [[parameter]]
# name = "log_age_days"
# type = "integer"
# label = "Log and user cache age (days)"
# description = "Rotated logs in /var/log and files in the user caches older than this many days are deleted"
# default = 30
# min = 1
# max = 3650
# [[parameter]]
# name = "kernels_keep"
# type = "integer"
# label = "Kernels to keep"
# description = "Old kernels are only removed while at least this many stay installed (at least 2)"
# default = 2
# min = 2
# max = 50
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# description = "Show the plan and stop before anything is changed"
# default = false

"""Disk cleanup: measures what can be reclaimed per area, lets the user tick the areas (the labels carry the measured sizes), shows the
exact deletions, asks once, applies area by area, measures again and summarises the reclaimed bytes.

Safety rules: deletion roots come from a hard-coded allowlist (plus the login user's cache folders), every root must resolve to itself
(`realpath -e`) and is never `/`, `/usr`, `/etc`, `/var`, `/home` or `/boot`; every `find` carries `-P` and `-xdev`; files are deleted with
`find -delete`, folders only when empty; nothing else deletes anything. The dry run only measures and lists."""

# region Imports

# Python native packages
import contextlib
import re
import sys
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from typing import ClassVar

# Local packages
from transitus_sysadmin import (
	BatchOutput,
	BatchRead,
	CancelledError,
	Choice,
	Command,
	CommandResult,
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
from transitus_sysadmin.accounts import FIRST_HUMAN_UID
from transitus_sysadmin.command import PACKAGE_TIMEOUT_S

# endregion

# region Globals

SLUG = "disk-cleanup"
DEFAULT_TMP_DAYS = 10
DEFAULT_LOG_DAYS = 30
DEFAULT_KEEP_KERNELS = 2
DEFAULT_JOURNAL_KEEP = "200M"
DEFAULT_JOURNAL_TIME = "2weeks"
# /var/tmp is kept longer than /tmp (tmpfiles ages differ per distribution, so the age is shown in the label and the plan).
VAR_TMP_FACTOR = 3
MAX_OTHER_HOMES = 30
LIST_LIMIT = 15
# The host rejects a checklist value, label or description longer than 200 characters.
ROW_LIMIT = 200
ROW_NAMES = 3
# The names listed in a row stay within this many characters so the rest of the row text fits the limit.
ROW_NAMES_CHARS = 90
MAX_USER_UID = 60000
JOURNAL_TIME = re.compile(r"[0-9]{1,6}(?:s|m|h|days|weeks|months|years)")
JOURNAL_SIZE = r"[0-9]+(?:\.[0-9]+)?(?:B|K|M|G|T|P|KiB|MiB|GiB|TiB|PiB|kB|MB|GB|TB|PB)?"
JOURNAL_SIZE_FORMS = "a number with an optional unit (B, K, M, G, T, P, KiB, MiB, GiB, TiB, PiB, kB, MB, GB, TB, PB), such as 500M or 1.5G"
JOURNAL_TIME_FORMS = "a number and one of s, m, h, days, weeks, months, years, such as 2weeks"
KERNEL_ID = re.compile(r"[0-9][A-Za-z0-9._+~-]*")
HOME_PATH = re.compile(r"/home/[^/]+(?:/[^/]+)?")
DEBIAN_KERNEL_PACKAGE = re.compile(r"ii\s+linux-image-(?:unsigned-)?(?P<id>[0-9][A-Za-z0-9._+~-]*)")
APT_REMOVAL = re.compile(r"(?:Remv|Purg)\s+(?P<name>\S+)")
DNF_BLOCK = re.compile(r"Removing(?: dependent packages| unused dependencies)?:")
NEVRA = re.compile(r"(?P<name>[A-Za-z0-9_+.-]+?)-(?:(?P<epoch>[0-9]+):)?(?P<version>[0-9][^-\s]*)-(?P<release>[^-\s]+)\.(?P<arch>[A-Za-z0-9_]+)")
ZYPPER_KERNEL = re.compile(r"kernel-(?P<flavor>[a-z0-9]+)-(?P<version>[0-9][^\s]*)")
ARCHES = frozenset({"x86_64", "aarch64", "noarch", "i686", "i386", "ppc64le", "s390x", "armv7hl"})
KERNEL_NAMES = frozenset({"kernel", "kernel-core"})
JOURNAL_USAGE = re.compile(r"take up (?P<size>[0-9]+(?:\.[0-9]+)?[BKMGTP]?)\b")
DUMP_LINE = re.compile(r"[A-Z][a-z]{2}\s+[0-9]{4}-[0-9]{2}-[0-9]{2}")

# endregion


# region Classes


class JournalSettings:
	"""The two journald vacuum limits; both end up in one `journalctl` command, so both are checked."""

	@staticmethod
	def size(text: str) -> str:
		try:
			return Validators.size(text)
		except ValidationError:
			raise ValidationError(f"parameter `journal_keep`: expected {JOURNAL_SIZE_FORMS}") from None

	@staticmethod
	def time(text: str) -> str:
		if JOURNAL_TIME.fullmatch(text) is None:
			raise ValidationError(f"parameter `journal_time`: expected {JOURNAL_TIME_FORMS}")
		return text


class Numbers:
	"""Reads the single number a measuring pipeline prints."""

	@staticmethod
	def last(output: str) -> int | None:
		for line in reversed(output.splitlines()):
			text = line.strip()
			if text.isascii() and text.isdigit():
				return int(text)
		return None


class RootPolicy:
	"""Which folders may be cleaned at all: the fixed allowlist and the cache folders of validated home folders. Everything else, and
	in particular `/`, `/usr`, `/etc`, `/var`, `/home` and `/boot`, is refused before a command mentions it."""

	FIXED: ClassVar[frozenset[str]] = frozenset(
		{
			"/tmp",
			"/var/tmp",
			"/var/cache/dnf",
			"/var/cache/libdnf5",
			"/var/cache/apt/archives",
			"/var/cache/zypp",
			"/var/log",
			"/var/lib/systemd/coredump",
			"/var/crash",
		}
	)
	NEVER: ClassVar[frozenset[str]] = frozenset(
		{"/", "/usr", "/etc", "/var", "/home", "/boot", "/root", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/srv", "/proc", "/sys", "/dev", "/run"}
	)
	HOME_SUBDIRS: ClassVar[tuple[str, ...]] = (".cache", ".npm/_cacache", ".local/share/Trash")

	def __init__(self) -> None:
		self.__home_roots: set[str] = set()

	def check(self, root: str) -> str:
		"""`root` when it may be cleaned; `RefusedError` otherwise."""
		Validators.abs_path(root)
		if root in self.NEVER or root.endswith("/"):
			raise RefusedError(f"refusing to clean `{root}`: it is a system folder")
		if root not in self.FIXED and root not in self.__home_roots:
			raise RefusedError(f"refusing to clean `{root}`: it is not on the cleanup allowlist")
		return root

	@staticmethod
	def home_problem(home: str, user: str) -> str | None:
		"""Why `home` cannot be the home folder of `user` for cleaning, or None."""
		try:
			Validators.abs_path(home)
		except ValidationError:
			return f"the home folder of {user} is not a plain absolute path"
		if home != "/root" and HOME_PATH.fullmatch(home) is None:
			return f"the home folder of {user} ({home}) is not /root or under /home"
		return None

	def allow_home(self, home: str, user: str) -> list[str]:
		"""The cache folders under a home folder that passed `home_problem`; they become cleanable."""
		problem = self.home_problem(home, user)
		if problem is not None:
			raise RefusedError(problem)
		roots = [f"{home}/{subdir}" for subdir in self.HOME_SUBDIRS]
		self.__home_roots.update(roots)
		return roots


class CleanupEnv:
	"""The parameters, the host facts and the helpers every area shares: policy-checked roots, measuring numbers, free space."""

	FREE = Command.argv("df", "-B1", "--output=avail", "/", mutates=False)

	def __init__(self, ctx: TaskContext) -> None:
		self.ctx = ctx
		self.policy = RootPolicy()
		params = ctx.params
		self.tmp_days = params.integer("tmp_age_days") or DEFAULT_TMP_DAYS
		self.log_days = params.integer("log_age_days") or DEFAULT_LOG_DAYS
		self.keep_kernels = max(2, params.integer("kernels_keep") or DEFAULT_KEEP_KERNELS)
		self.journal_keep = JournalSettings.size(params.text("journal_keep") or DEFAULT_JOURNAL_KEEP)
		self.journal_time = JournalSettings.time(params.text("journal_time") or DEFAULT_JOURNAL_TIME)
		self.refusals: list[str] = []
		self.__reads: list[BatchOutput] = []
		self.__resolved: dict[str, str] = {}
		self.__free_before: int | None = None

	def prefetch(self, fixed_roots: Sequence[str]) -> None:
		"""Reads what the areas need before they measure, in one batch without root and one with: the user database, the free space, whether
		`lsof` exists, the resolved allowlisted folders, the journal size and the core dump list."""
		ctx = self.ctx
		checked = list(dict.fromkeys(self.policy.check(root) for root in fixed_roots))
		plain = BatchRead().add("passwd", Command.argv("getent", "passwd", mutates=False)).add("free", self.FREE).add("lsof-tool", Command.tool_probe("lsof"))
		with contextlib.suppress(ValidationError):
			plain.add("passwd-user", Command.argv("getent", "passwd", Validators.username(ctx.facts.user), mutates=False))
		privileged = BatchRead(needs_root=True)
		if checked:
			privileged.add("realpath", self.__realpath(checked, as_root=True))
		if ctx.facts.has("systemctl"):
			privileged.add("journal", Journal.USAGE)
		privileged.add("coredumps", Command.argv("coredumpctl", "list", "--no-pager", mutates=False, needs_root=True))
		self.__reads = [plain.run(ctx), privileged.run(ctx)]
		if checked:
			realpath = self.prefetched("realpath")
			if realpath is None or not realpath.ok:
				raise StepFailedError(f"checking the folders failed (exit {realpath.exit_code if realpath is not None else 'none'})")
			self.__resolved = self.__parse_resolved(realpath.output, checked)

	def prefetched(self, name: str) -> CommandResult | None:
		"""What a part of the up-front batches printed, None when it was not read."""
		return next((result for output in self.__reads if (result := output.get(name)) is not None), None)

	def free_before(self) -> int:
		"""The space available on `/` as the up-front read saw it."""
		if self.__free_before is None:
			result = self.prefetched("free")
			value = Numbers.last(result.output) if result is not None and result.ok else None
			if value is None:
				raise StepFailedError(f"measuring with `df` failed (exit {result.exit_code if result is not None else 'none'})")
			self.__free_before = value
		return self.__free_before

	def number(self, command: Command) -> int:
		"""The number a measuring command prints; a command that fails or prints none stops the run."""
		result = self.ctx.run(command)
		value = Numbers.last(result.output) if result.ok else None
		if value is None:
			raise StepFailedError(f"measuring with `{command.head}` failed (exit {result.exit_code})")
		return value

	def free_bytes(self) -> int:
		"""What `df` reports as available on `/`."""
		return self.number(self.FREE)

	@staticmethod
	def __realpath(roots: Sequence[str], *, as_root: bool) -> Command:
		return Command.sh('for r in "$@"; do printf \'%s %s\\n\' "$r" "$(realpath -e -- "$r" 2>/dev/null)"; done', *roots, mutates=False, needs_root=as_root)

	@staticmethod
	def __parse_resolved(output: str, names: Sequence[str]) -> dict[str, str]:
		resolved: dict[str, str] = {}
		for line in output.splitlines():
			name, _, target = line.strip().partition(" ")
			if name in names:
				resolved[name] = target.strip()
		return resolved

	def verified_roots(self, roots: Sequence[str], *, as_root: bool = True) -> list[str]:
		"""The roots that exist and resolve to themselves; a root that resolves elsewhere (a symlink) is dropped and noted. A root the
		policy does not allow raises `RefusedError` before any command names it."""
		checked = [self.policy.check(root) for root in roots]
		if not checked:
			return []
		resolved = {root: self.__resolved[root] for root in checked if root in self.__resolved}
		unknown = [root for root in checked if root not in resolved]
		if unknown:
			result = self.ctx.run(self.__realpath(unknown, as_root=as_root))
			if not result.ok:
				raise StepFailedError(f"checking the folders failed (exit {result.exit_code})")
			resolved.update(self.__parse_resolved(result.output, unknown))
		good: list[str] = []
		for root in checked:
			target = resolved.get(root, "")
			if not target:
				continue
			if target != root:
				self.refusals.append(f"{root} resolves to {target}, so it is left alone")
				continue
			good.append(root)
		return good


@dataclass(frozen=True)
class FindExpression:
	"""One `find` over verified roots. The measuring, listing and deleting commands are built from the same words, so what the dry run
	shows is what the apply step deletes. `-P` never follows links, `-xdev` never leaves the filesystem."""

	roots: tuple[str, ...]
	tests: tuple[str, ...]

	@property
	def words(self) -> tuple[str, ...]:
		return ("find", "-P", *self.roots, "-xdev", *self.tests)

	def sum_bytes(self, *, as_root: bool) -> Command:
		return Command.sh('"$@" 2>/dev/null | awk \'{s+=$1} END {printf "%.0f\\n", s}\'', *self.words, "-printf", "%s\\n", mutates=False, needs_root=as_root)

	def listing(self, *, as_root: bool) -> Command:
		# The 15 biggest matches, then a count of the rest. awk keeps only those 15 while it streams, ordered like `sort -rn` (size, then line, descending).
		return Command.sh(
			'"$@" 2>/dev/null | awk \'function b(s,l,t,m){return s>t||(s==t&&l>m)} '
			"{n++;s=$1+0;if(n<=15){z[n]=s;r[n]=$0;if(n==1)w=1;else if(b(z[w],r[w],s,$0))w=n;next} "
			"if(!b(s,$0,z[w],r[w]))next;z[w]=s;r[w]=$0;w=1;for(i=2;i<=15;i++)if(b(z[w],r[w],z[i],r[i]))w=i} "
			"END{c=n<15?n:15;for(i=2;i<=c;i++){s=z[i];l=r[i];for(j=i-1;j>=1&&b(s,l,z[j],r[j]);j--){z[j+1]=z[j];r[j+1]=r[j]}z[j+1]=s;r[j+1]=l} "
			'for(i=1;i<=c;i++)print r[i];if(n>15)print "... and " n-15 " more"}\'',
			*self.words,
			"-printf",
			"%s %p\\n",
			mutates=False,
			needs_root=as_root,
		)

	def delete(self, *, as_root: bool) -> Command:
		return Command.argv(*self.words, "-delete", mutates=True, needs_root=as_root)


@dataclass(frozen=True)
class CleanSet:
	"""The files of one expression and, when folders are cleaned too, the empty folders (deleted after the files)."""

	files: FindExpression
	dirs: FindExpression | None = None


class RowText:
	"""Text for a checklist row, bounded so the host accepts it however long the package names or paths are."""

	@staticmethod
	def clip(text: str) -> str:
		return text if len(text) <= ROW_LIMIT else text[: ROW_LIMIT - 3] + "..."

	@staticmethod
	def names(items: Sequence[str], unit: str = "packages") -> str:
		"""A count and the first few names: `5 packages: a, b, c and 2 more`."""
		if not items:
			return "none"
		shown_items = [items[0]]
		for item in items[1:ROW_NAMES]:
			if len(", ".join([*shown_items, item])) > ROW_NAMES_CHARS:
				break
			shown_items.append(item)
		shown = ", ".join(shown_items)
		more = f" and {len(items) - len(shown_items)} more" if len(items) > len(shown_items) else ""
		return f"{len(items)} {unit}: {shown}{more}"


class Area(ABC):
	"""One thing that can be cleaned. `prepare` measures it (read-only) and sets `size`, or `reason` when it is not offered; `preview`
	and `apply` give the commands; `remeasure` reads the size again after the change."""

	key = ""
	title = ""
	default_on = False
	needs_root = True

	def __init__(self, env: CleanupEnv) -> None:
		self.env = env
		self.size: int | None = None
		self.reason: str | None = None
		self.detail = ""
		self.absorbed: Area | None = None

	@abstractmethod
	def prepare(self) -> None: ...

	@abstractmethod
	def preview(self) -> list[Command]: ...

	@abstractmethod
	def apply(self) -> list[Command]: ...

	@abstractmethod
	def remeasure(self) -> int | None: ...

	def empty(self) -> bool:
		return self.size == 0

	def fixed_roots(self) -> list[str]:
		"""The allowlisted folders this area cleans, resolved together with the other areas' before any area measures."""
		return []

	def label(self) -> str:
		return f"{self.title} ({SizeFormatter.format(self.size)})" if self.size is not None else self.title

	def description(self) -> str:
		return self.detail

	def choice(self) -> Choice:
		"""The checklist row: an area that is not offered shows greyed out with its reason."""
		if self.reason is not None:
			return Choice(self.key, self.title, RowText.clip(self.reason), disabled=True)
		return Choice(self.key, RowText.clip(self.label()), RowText.clip(self.description()), self.default_on and not self.empty())

	def expected(self) -> str:
		return f"frees up to {SizeFormatter.format(self.size)}" if self.size is not None else "removes the packages listed"

	def skip(self, reason: str) -> None:
		self.reason = reason


class FindArea(Area):
	"""An area measured and cleaned with `find` expressions."""

	absent = "none of its folders exists on this host"

	def __init__(self, env: CleanupEnv) -> None:
		super().__init__(env)
		self.sets: list[CleanSet] = []

	@abstractmethod
	def candidate_roots(self) -> list[str]: ...

	@abstractmethod
	def make_sets(self, roots: list[str]) -> list[CleanSet]: ...

	def prepare(self) -> None:
		roots = self.candidate_roots()
		if self.reason is not None:
			return
		verified = self.env.verified_roots(roots, as_root=self.needs_root)
		if not verified:
			self.skip(self.absent)
			return
		self.sets = self.make_sets(verified)
		self.size = self.remeasure()

	def remeasure(self) -> int | None:
		return sum(self.env.number(cleaning.files.sum_bytes(as_root=self.needs_root)) for cleaning in self.sets)

	def preview(self) -> list[Command]:
		commands: list[Command] = []
		for cleaning in self.sets:
			commands.append(cleaning.files.listing(as_root=self.needs_root))
			if cleaning.dirs is not None:
				commands.append(cleaning.dirs.listing(as_root=self.needs_root))
		return commands

	def apply(self) -> list[Command]:
		commands: list[Command] = []
		for cleaning in self.sets:
			commands.append(cleaning.files.delete(as_root=self.needs_root))
			if cleaning.dirs is not None:
				commands.append(cleaning.dirs.delete(as_root=self.needs_root))
		return commands


class TempFiles(FindArea):
	key = "temp"
	title = "Temp files"
	default_on = True

	# Folders other programs own while they run: private folders of services and the X11 and ICE socket folders.
	PROTECTED: ClassVar[tuple[str, ...]] = ("systemd-private-*", ".X11-unix", ".X11-unix/*", ".ICE-unix", ".ICE-unix/*")

	def candidate_roots(self) -> list[str]:
		return ["/tmp", "/var/tmp"]

	def fixed_roots(self) -> list[str]:
		return self.candidate_roots()

	def make_sets(self, roots: list[str]) -> list[CleanSet]:
		sets: list[CleanSet] = []
		ages: list[str] = []
		for root in roots:
			days = self.env.tmp_days if root == "/tmp" else self.env.tmp_days * VAR_TMP_FACTOR
			ages.append(f"{root}: unused for {days} days")
			sets.append(self.cleaning(root, days))
		self.detail = ", ".join(ages) + "; sockets and systemd-private folders are never touched"
		return sets

	@classmethod
	def cleaning(cls, root: str, days: int) -> CleanSet:
		"""Regular files not read and not changed for `days`, then folders that are empty and not changed for `days`; the protected
		names are skipped by both (an empty `.X11-unix` or the `tmp` folder inside a systemd-private folder must stay)."""
		protected = tuple(word for name in cls.PROTECTED for word in ("!", "-path", f"{root}/{name}"))
		age = ("-mtime", f"+{days}")
		files = FindExpression((root,), ("-mindepth", "1", "-type", "f", "-atime", f"+{days}", *age, *protected))
		dirs = FindExpression((root,), ("-mindepth", "1", "-type", "d", "-empty", *age, *protected))
		return CleanSet(files, dirs)


class PackageCaches(Area):
	key = "package_caches"
	title = "Package caches"
	default_on = True

	ROOTS: ClassVar[dict[DistroFamily, tuple[str, ...]]] = {
		DistroFamily.RHEL: ("/var/cache/dnf", "/var/cache/libdnf5"),
		DistroFamily.DEBIAN: ("/var/cache/apt/archives",),
		DistroFamily.SUSE: ("/var/cache/zypp",),
	}

	def __init__(self, env: CleanupEnv) -> None:
		super().__init__(env)
		self.roots: list[str] = []

	def fixed_roots(self) -> list[str]:
		return list(self.ROOTS.get(self.env.ctx.facts.family, ()))

	def prepare(self) -> None:
		facts = self.env.ctx.facts
		candidates = self.ROOTS.get(facts.family)
		if candidates is None:
			self.skip("the package caches of this distribution are not known")
			return
		if facts.family is DistroFamily.RHEL and facts.package_manager not in (PackageManager.DNF5, PackageManager.DNF, PackageManager.YUM):
			self.skip("neither dnf nor yum was found")
			return
		self.roots = self.env.verified_roots(candidates)
		self.size = self.remeasure()
		self.detail = "Downloaded package files and repository metadata; they are fetched again when needed"

	def remeasure(self) -> int | None:
		if not self.roots:
			return 0
		return self.env.number(Command.sh('du -sk "$@" 2>/dev/null | awk \'{s+=$1} END {printf "%.0f\\n", s*1024}\'', *self.roots, mutates=False, needs_root=True))

	def preview(self) -> list[Command]:
		return [Command.argv("du", "-sk", *self.roots, mutates=False, needs_root=True)] if self.roots else []

	def apply(self) -> list[Command]:
		facts = self.env.ctx.facts
		if facts.family is DistroFamily.DEBIAN:
			return [
				Command.argv("apt-get", "clean", mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S),
				Command.argv("apt-get", "autoclean", mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S),
			]
		if facts.family is DistroFamily.SUSE:
			return [Command.argv("zypper", "-n", "clean", "--all", mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S)]
		manager = facts.package_manager
		if manager is None:
			raise RefusedError("no package manager to clean the caches with")
		return [Command.argv(manager.value, "clean", "all", mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S)]


class Journal(Area):
	key = "journal"
	title = "Journal"
	default_on = True
	USAGE = Command.argv("journalctl", "--disk-usage", mutates=False, needs_root=True)

	def prepare(self) -> None:
		env = self.env
		if not env.ctx.facts.has("systemctl"):
			self.skip("this host does not run systemd")
			return
		self.size = self.__usage(env.prefetched("journal"))
		if self.size is None:
			self.skip("`journalctl --disk-usage` gave no answer")
			return
		self.detail = f"Archived journal files beyond {env.journal_keep} or {env.journal_time}; the active files stay"

	def remeasure(self) -> int | None:
		size = self.__usage(self.env.ctx.run(self.USAGE))
		if size is None:
			raise StepFailedError("`journalctl --disk-usage` gave no answer")
		return size

	@staticmethod
	def __usage(result: CommandResult | None) -> int | None:
		match = JOURNAL_USAGE.search(result.output) if result is not None and result.ok else None
		return SizeParser.parse(match.group("size")) if match is not None else None

	def empty(self) -> bool:
		return self.size is not None and self.size <= SizeParser.parse(self.env.journal_keep)

	def expected(self) -> str:
		return f"vacuums archived files to at most {self.env.journal_keep} and {self.env.journal_time}"

	def preview(self) -> list[Command]:
		return [self.USAGE]

	def apply(self) -> list[Command]:
		return [Command.argv("journalctl", f"--vacuum-size={self.env.journal_keep}", f"--vacuum-time={self.env.journal_time}", mutates=True, needs_root=True)]


class RotatedLogs(FindArea):
	key = "rotated_logs"
	title = "Rotated logs"
	default_on = True

	def candidate_roots(self) -> list[str]:
		return ["/var/log"]

	def fixed_roots(self) -> list[str]:
		return self.candidate_roots()

	def make_sets(self, roots: list[str]) -> list[CleanSet]:
		days = self.env.log_days
		self.detail = f"Rotated and compressed logs in /var/log older than {days} days; active *.log files and /var/log/journal are never touched"
		return [self.cleaning(roots[0], days)]

	@staticmethod
	def cleaning(root: str, days: int) -> CleanSet:
		"""Rotated log files older than `days`: names ending in `.gz`, `.old` or a single digit (`syslog.1`), and dated names that do not end in
		`.log` (`messages-20240101`, `dnf.log-20240101`). Active `*.log` files are never selected, even with a dash and a digit in the name
		(`postgresql-16-main.log`). Archived journal files are named like `system@...-0000...journal` and `user-1000.journal` and match the
		date pattern, so the `journal` folder is excluded and journalctl keeps them."""
		# A dash and a digit alone would also match an active log such as `postgresql-16-main.log`, so names ending in `.log` are left out of that alternative.
		names = ("(", "-name", "*.gz", "-o", "-name", "*.[0-9]", "-o", "-name", "*.old", "-o", "(", "-name", "*-[0-9]*", "!", "-name", "*.log", ")", ")")
		journal = ("!", "-path", f"{root}/journal", "!", "-path", f"{root}/journal/*")
		return CleanSet(FindExpression((root,), ("-type", "f", *names, "-mtime", f"+{days}", *journal)))


class RemovalArea(Area):
	"""Base of the areas that remove packages: the output parsers, the kernel guard and the package manager commands."""

	def __init__(self, env: CleanupEnv) -> None:
		super().__init__(env)
		self.packages: tuple[str, ...] = ()

	def empty(self) -> bool:
		return not self.packages and (self.absorbed is None or self.absorbed.empty())

	def label(self) -> str:
		return f"{self.title} ({len(self.packages)} packages)"

	def remeasure(self) -> int | None:
		return None

	def preview(self) -> list[Command]:
		# The packages come from the simulation of the probe and are listed in the plan notes; running it again would exit 1 (--assumeno).
		return []

	def guard(self, removal_kernels: Sequence[str]) -> str | None:
		"""Why the removal must not happen (the running kernel is in it, or too few kernels stay), or None."""
		facts = self.env.ctx.facts
		if not removal_kernels:
			return None
		installed = KernelInventory.installed(self.env)
		if not installed:
			return "the installed kernels could not be listed"
		return KernelGuard(facts.kernel, installed, self.env.keep_kernels).problem(removal_kernels)

	def apply_removal(self, *words: str) -> Command:
		return Command.argv(*words, mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S)

	def simulate(self, *words: str) -> Command:
		return Command.argv(*words, mutates=False, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S)


class OldKernels(RemovalArea):
	key = "kernels"
	title = "Old kernels"

	def __init__(self, env: CleanupEnv) -> None:
		super().__init__(env)
		self.names: tuple[str, ...] = ()

	def prepare(self) -> None:
		env = self.env
		facts = env.ctx.facts
		if KERNEL_ID.fullmatch(facts.kernel) is None:
			self.skip("the running kernel could not be read")
			return
		removal: Removal | None
		if facts.family is DistroFamily.RHEL:
			removal = self.__rhel()
		elif facts.family is DistroFamily.DEBIAN:
			removal = self.__debian()
		elif facts.family is DistroFamily.SUSE:
			removal = self.__suse()
		else:
			self.skip("old kernels are not handled on this distribution")
			return
		if removal is None:
			return
		problem = self.guard(removal.kernels)
		if problem is not None:
			self.skip(f"refused: {problem}")
			return
		self.packages = removal.packages
		self.names = removal.names
		self.detail = f"Keeps the running kernel and at least {env.keep_kernels} kernels; removes " + (RowText.names(removal.packages) if removal.packages else "nothing")

	def __rhel(self) -> "Removal | None":
		env = self.env
		manager = env.ctx.facts.package_manager
		keep = env.keep_kernels
		if manager is PackageManager.DNF5:
			result = env.ctx.run(self.simulate(manager.value, "remove", "--oldinstallonly", f"--limit={keep}", "--assumeno"))
			# --assumeno ends the transaction on purpose, which exits with 1.
			if result.exit_code not in (0, 1) or result.timed_out:
				self.skip(f"`{manager.value} remove --assumeno` failed (exit {result.exit_code})")
				return None
			return Removal.from_dnf(result.output)
		if manager is PackageManager.DNF:
			result = env.ctx.run(self.simulate("dnf", "repoquery", "--installonly", f"--latest-limit=-{keep}", "-q"))
			if not result.ok:
				self.skip(f"`dnf repoquery` failed (exit {result.exit_code})")
				return None
			removal = Removal.from_repoquery(result.output, env.ctx.facts.kernel)
			if removal is None:
				self.skip("a package name from `dnf repoquery` failed the name check")
			return removal
		self.skip("old kernels need dnf; yum is not handled")
		return None

	def __debian(self) -> "Removal | None":
		result = self.env.ctx.run(self.simulate("apt-get", "-s", "autoremove", "--purge"))
		if not result.ok:
			self.skip(f"`apt-get -s autoremove --purge` failed (exit {result.exit_code})")
			return None
		return Removal.from_apt(result.output)

	def __suse(self) -> "Removal | None":
		env = self.env
		multiversion = env.ctx.run(Command.argv("grep", "-E", "^[[:space:]]*multiversion\\.kernels", "/etc/zypp/zypp.conf", mutates=False))
		if not multiversion.ok:
			self.skip(
				"multiversion kernels are not enabled in /etc/zypp/zypp.conf; enable `multiversion.kernels` (see the SUSE multiversion documentation) so old kernels stay installed"
			)
			return None
		result = env.ctx.run(self.simulate("zypper", "-n", "purge-kernels", "--dry-run"))
		if not result.ok:
			self.skip(f"`zypper purge-kernels --dry-run` failed (exit {result.exit_code})")
			return None
		return Removal.from_zypper(result.output)

	def apply(self) -> list[Command]:
		facts = self.env.ctx.facts
		keep = self.env.keep_kernels
		if facts.family is DistroFamily.DEBIAN:
			return [self.apply_removal("apt-get", "-y", "autoremove", "--purge")]
		if facts.family is DistroFamily.SUSE:
			return [self.apply_removal("zypper", "-n", "purge-kernels")]
		manager = facts.package_manager
		if manager is PackageManager.DNF5:
			return [self.apply_removal(manager.value, "remove", "-y", "--oldinstallonly", f"--limit={keep}")]
		if not self.names:
			return []
		return [self.apply_removal("dnf", "remove", "-y", *self.names)]

	def expected(self) -> str:
		return f"removes {len(self.packages)} kernel packages" + (" and the orphan packages" if self.absorbed is not None else "")


class OrphanPackages(RemovalArea):
	key = "orphans"
	title = "Orphan packages"

	def prepare(self) -> None:
		env = self.env
		facts = env.ctx.facts
		if facts.family is DistroFamily.SUSE:
			self.skip("zypper has no autoremove, so unused packages cannot be listed safely")
			return
		removal: Removal | None
		if facts.family is DistroFamily.DEBIAN:
			result = env.ctx.run(self.simulate("apt-get", "-s", "autoremove"))
			if not result.ok:
				self.skip(f"`apt-get -s autoremove` failed (exit {result.exit_code})")
				return
			removal = Removal.from_apt(result.output)
		elif facts.family is DistroFamily.RHEL and facts.package_manager in (PackageManager.DNF5, PackageManager.DNF):
			manager = facts.package_manager
			result = env.ctx.run(self.simulate(manager.value, "autoremove", "--assumeno"))
			if result.exit_code not in (0, 1) or result.timed_out:
				self.skip(f"`{manager.value} autoremove --assumeno` failed (exit {result.exit_code})")
				return
			removal = Removal.from_dnf(result.output)
		else:
			self.skip("orphan packages are not handled on this distribution")
			return
		problem = self.guard(removal.kernels)
		if problem is not None:
			self.skip(f"refused: {problem}")
			return
		self.packages = removal.packages
		self.detail = "Dependencies that nothing needs any more: " + RowText.names(removal.packages)

	def apply(self) -> list[Command]:
		facts = self.env.ctx.facts
		if facts.family is DistroFamily.DEBIAN:
			return [self.apply_removal("apt-get", "-y", "autoremove")]
		manager = facts.package_manager
		return [self.apply_removal(manager.value if manager is not None else "dnf", "-y", "autoremove")]

	def expected(self) -> str:
		return f"removes {len(self.packages)} unused packages"


class CoreDumps(FindArea):
	key = "coredumps"
	title = "Core dumps"

	def candidate_roots(self) -> list[str]:
		return ["/var/lib/systemd/coredump", "/var/crash"]

	def fixed_roots(self) -> list[str]:
		return self.candidate_roots()

	def make_sets(self, roots: list[str]) -> list[CleanSet]:
		self.detail = "Crash dumps in " + ", ".join(roots) + "; coredumpctl has no delete command, so the files are deleted directly"
		listed = self.env.prefetched("coredumps")
		dumps = sum(1 for line in listed.output.splitlines() if DUMP_LINE.match(line.strip())) if listed is not None else 0
		if dumps:
			self.detail += f" ({dumps} recorded)"
		return [CleanSet(FindExpression(tuple(roots), ("-mindepth", "1", "-type", "f")))]


class UserCaches(FindArea):
	key = "user_caches"
	title = "User caches"
	needs_root = False

	def __init__(self, env: CleanupEnv) -> None:
		super().__init__(env)
		self.home = ""

	def candidate_roots(self) -> list[str]:
		facts = self.env.ctx.facts
		try:
			user = Validators.username(facts.user)
		except ValidationError:
			self.skip("the login user name is not a plain name")
			return []
		passwd = self.env.prefetched("passwd-user")
		entry = next((line.split(":") for line in passwd.output.splitlines() if line.startswith(f"{user}:")), None) if passwd is not None else None
		if passwd is None or not passwd.ok or entry is None or len(entry) < 6:
			self.skip(f"`getent passwd {user}` gave no home folder")
			return []
		home = entry[5]
		problem = RootPolicy.home_problem(home, user)
		if problem is not None:
			self.skip(f"refused: {problem}")
			return []
		owner = self.env.ctx.run(Command.argv("stat", "-c", "%U", home, mutates=False))
		if not owner.ok or owner.output.strip() != user:
			self.skip(f"refused: {home} is not owned by {user}")
			return []
		self.home = home
		return self.env.policy.allow_home(home, user)

	def make_sets(self, roots: list[str]) -> list[CleanSet]:
		days = self.env.log_days
		self.detail = f"Files in {RowText.names(roots, 'folders')} not changed for {days} days; they are rebuilt when needed"
		return [UserCacheSets.build(roots, days)]


class OtherUserCaches(FindArea):
	key = "other_caches"
	title = "Other users' caches"

	def __init__(self, env: CleanupEnv) -> None:
		super().__init__(env)
		self.users: list[str] = []

	def candidate_roots(self) -> list[str]:
		env = self.env
		passwd = env.prefetched("passwd")
		if passwd is None or not passwd.ok:
			self.skip("`getent passwd` failed")
			return []
		candidates: dict[str, str] = {}
		for line in passwd.output.splitlines():
			fields = line.strip().split(":")
			if len(fields) < 6 or not fields[2].isdigit() or not FIRST_HUMAN_UID <= int(fields[2]) < MAX_USER_UID:
				continue
			name, home = fields[0], fields[5]
			if name == env.ctx.facts.user or not Validators.is_valid(ValidatorKind.USERNAME, name) or RootPolicy.home_problem(home, name) is not None or home == "/root":
				continue
			candidates[name] = home
		if not candidates:
			self.skip("no other user with a home folder under /home")
			return []
		names = sorted(candidates)[:MAX_OTHER_HOMES]
		caches = {name: f"{candidates[name]}/.cache" for name in names}
		for name in names:
			env.policy.allow_home(candidates[name], name)
		stat = env.ctx.run(Command.argv("stat", "-c", "%U %n", *caches.values(), mutates=False, needs_root=True))
		owned: list[str] = []
		for line in stat.output.splitlines():
			owner, _, path = line.strip().partition(" ")
			if owner in caches and caches[owner] == path:
				owned.append(path)
				self.users.append(owner)
		return owned

	def make_sets(self, roots: list[str]) -> list[CleanSet]:
		days = self.env.log_days
		self.detail = f"Files in the .cache folder of {len(roots)} other users not changed for {days} days; each folder must belong to its user"
		return [UserCacheSets.build(roots, days)]


class UserCacheSets:
	"""The expressions of a cache cleanup: files and links not changed for `days`, then folders that are empty."""

	@staticmethod
	def build(roots: Sequence[str], days: int) -> CleanSet:
		age = ("-mtime", f"+{days}")
		files = FindExpression(tuple(roots), ("-mindepth", "1", "(", "-type", "f", "-o", "-type", "l", ")", *age))
		dirs = FindExpression(tuple(roots), ("-mindepth", "1", "-type", "d", "-empty", *age))
		return CleanSet(files, dirs)


class SuseKernel:
	"""SUSE kernel packages are named `kernel-<flavor>-<version>-<release>` (release `150600.23.14.1`), while `uname -r` shows the
	release without its last build number and with the flavor (`6.4.0-150600.23.14-default`)."""

	BUILD = re.compile(r"\.[0-9]+$")

	@classmethod
	def uname(cls, version_release: str, flavor: str) -> str:
		return f"{cls.BUILD.sub('', version_release)}-{flavor}"


@dataclass(frozen=True)
class Removal:
	"""What a package manager would remove: package names for display, kernel ids (the `uname -r` form) among them, and the names to
	pass to `dnf remove` when the command removes by name."""

	packages: tuple[str, ...] = ()
	kernels: tuple[str, ...] = ()
	names: tuple[str, ...] = ()

	@classmethod
	def from_dnf(cls, output: str) -> "Removal":
		"""The `Removing:` blocks of `dnf remove --assumeno` (dnf 4 and 5 print the same table)."""
		packages: list[str] = []
		kernels: list[str] = []
		inside = False
		for line in output.splitlines():
			if DNF_BLOCK.fullmatch(line.strip()) and not line.startswith(" "):
				inside = True
			elif inside and (not line.strip() or not line.startswith(" ")):
				inside = False
			elif inside:
				tokens = line.split()
				if len(tokens) >= 3 and tokens[1] in ARCHES:
					packages.append(f"{tokens[0]}-{tokens[2]}.{tokens[1]}")
					if tokens[0] in KERNEL_NAMES and f"{tokens[2]}.{tokens[1]}" not in kernels:
						kernels.append(f"{tokens[2]}.{tokens[1]}")
		return cls(tuple(packages), tuple(kernels))

	@classmethod
	def from_repoquery(cls, output: str, running: str) -> "Removal | None":
		"""The package lines of `dnf repoquery --installonly --latest-limit=-N -q` minus the running kernel; None when a name is unsafe."""
		packages: list[str] = []
		kernels: list[str] = []
		for line in output.splitlines():
			text = line.strip()
			parsed = NEVRA.fullmatch(text)
			if parsed is None:
				continue
			kernel_id = f"{parsed.group('version')}-{parsed.group('release')}.{parsed.group('arch')}"
			if kernel_id == running:
				continue
			if not Validators.is_valid(ValidatorKind.PACKAGE, text):
				return None
			packages.append(text)
			if parsed.group("name") in KERNEL_NAMES and kernel_id not in kernels:
				kernels.append(kernel_id)
		return cls(tuple(packages), tuple(kernels), tuple(packages))

	@classmethod
	def from_apt(cls, output: str) -> "Removal":
		"""The `Remv` and `Purg` lines of `apt-get -s autoremove`."""
		packages: list[str] = []
		kernels: list[str] = []
		for line in output.splitlines():
			match = APT_REMOVAL.match(line.strip())
			if match is None:
				continue
			name = match.group("name")
			packages.append(name)
			image = re.fullmatch(r"linux-image-(?:unsigned-)?(?P<id>[0-9][A-Za-z0-9._+~-]*)", name)
			if image is not None and image.group("id") not in kernels:
				kernels.append(image.group("id"))
		return cls(tuple(packages), tuple(kernels))

	@classmethod
	def from_zypper(cls, output: str) -> "Removal":
		"""The package list after `going to be REMOVED:` in the output of `zypper purge-kernels --dry-run`."""
		packages: list[str] = []
		kernels: list[str] = []
		inside = False
		for line in output.splitlines():
			if "going to be REMOVED" in line:
				inside = True
			elif inside and (not line.strip() or not line.startswith(" ")):
				inside = False
			elif inside:
				for token in line.split():
					packages.append(token)
					image = ZYPPER_KERNEL.fullmatch(token)
					kernel_id = SuseKernel.uname(image.group("version"), image.group("flavor")) if image is not None else ""
					if kernel_id and kernel_id not in kernels:
						kernels.append(kernel_id)
		return cls(tuple(packages), tuple(kernels))


class KernelInventory:
	"""The installed kernels of the host in the `uname -r` form."""

	@staticmethod
	def installed(env: CleanupEnv) -> list[str]:
		facts = env.ctx.facts
		ids: list[str] = []
		if facts.family is DistroFamily.RHEL:
			result = env.ctx.run(Command.argv("rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}.%{ARCH}\\n", "kernel-core", "kernel", mutates=False))
			ids = [line.strip() for line in result.output.splitlines() if KERNEL_ID.fullmatch(line.strip())]
		elif facts.family is DistroFamily.DEBIAN:
			result = env.ctx.run(Command.argv("dpkg-query", "-W", "-f", "${db:Status-Abbrev} ${Package}\\n", "linux-image-[0-9]*", "linux-image-unsigned-[0-9]*", mutates=False))
			for line in result.output.splitlines():
				match = DEBIAN_KERNEL_PACKAGE.fullmatch(line.strip())
				if match is not None:
					ids.append(match.group("id"))
		elif facts.family is DistroFamily.SUSE:
			result = env.ctx.run(Command.argv("rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}\\n", "kernel-default", mutates=False))
			ids = [SuseKernel.uname(line.strip(), "default") for line in result.output.splitlines() if KERNEL_ID.fullmatch(line.strip())]
		return list(dict.fromkeys(ids))


class KernelGuard:
	"""The two kernel rules: the running kernel is never removed, and at least `keep` kernels stay."""

	def __init__(self, running: str, installed: Sequence[str], keep: int) -> None:
		self.running = running
		self.installed = tuple(installed)
		self.keep = keep

	def problem(self, removed: Sequence[str]) -> str | None:
		if not removed:
			return None
		if self.running in removed:
			return f"it would remove the running kernel {self.running}"
		remaining = set(self.installed) - set(removed)
		if len(remaining) < self.keep:
			return f"it would leave {len(remaining)} kernel(s), fewer than the {self.keep} to keep"
		return None


@dataclass(frozen=True)
class Holder:
	"""A process that keeps a deleted file open."""

	command: str
	pid: str
	size: int


class OpenFiles:
	"""Deleted files that a process still holds open: they keep their space until the process closes them. Report only."""

	def __init__(self, env: CleanupEnv) -> None:
		self.env = env
		self.holders: list[Holder] = []
		self.available = False

	def scan(self) -> None:
		ctx = self.env.ctx
		tool = self.env.prefetched("lsof-tool")
		if not (tool.ok if tool is not None else ctx.run(Command.tool_probe("lsof")).ok):
			self.available = False
			self.holders = []
			return
		self.available = True
		result = ctx.run(
			Command.sh(
				"lsof -nP +L1 2>/dev/null | awk 'NR > 1 && $5 == \"REG\" && $7 ~ /^[0-9]+$/ {print $1, $2, $7}' | sort -k3,3nr | head -n 20",
				mutates=False,
				needs_root=True,
			)
		)
		holders: list[Holder] = []
		for line in result.output.splitlines():
			parts = line.split()
			if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
				holders.append(Holder(parts[0], parts[1], int(parts[2])))
		self.holders = holders

	@property
	def total(self) -> int:
		return sum(holder.size for holder in self.holders)

	def lines(self) -> list[str]:
		return [f"{holder.command} (pid {holder.pid}) holds {SizeFormatter.format(holder.size)}" for holder in self.holders[:5]]


class AreaStep(Step):
	"""One ticked area as a plan step. The plan as a whole asks for one dangerous-action confirmation, so the step is not `destructive`
	(that would ask for a typed phrase per area)."""

	def __init__(self, area: Area) -> None:
		self.area = area
		self.title = area.title if area.absorbed is None else f"{area.title} and {area.absorbed.title.lower()}"
		self.needs_root = area.needs_root

	def check(self, ctx: TaskContext) -> bool:
		return self.area.empty()

	def preview(self, ctx: TaskContext) -> list[Command]:
		commands = self.area.preview()
		if self.area.absorbed is not None:
			commands += self.area.absorbed.preview()
		return commands

	def apply(self, ctx: TaskContext) -> list[Command]:
		return self.area.apply()

	def expected(self, ctx: TaskContext) -> str:
		return self.area.expected()


class CleanupPlan(Plan):
	"""A plan whose confirmation always carries the danger flag: every step deletes something."""

	@property
	def destructive(self) -> bool:
		return bool(self.pending)


AREAS: tuple[type[Area], ...] = (TempFiles, PackageCaches, Journal, RotatedLogs, OldKernels, CoreDumps, UserCaches, OtherUserCaches, OrphanPackages)


class DiskCleanupTask(SysadminTask):
	slug = SLUG
	title = "Disk cleanup"
	mutating = True
	probe_needs_root = True

	def __init__(self) -> None:
		self.__env: CleanupEnv | None = None
		self.__areas: list[Area] = []
		self.__chosen: list[Area] = []
		self.__open: OpenFiles | None = None
		self.__free_before = 0

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("tmp_age_days", ParamType.INTEGER, default=str(DEFAULT_TMP_DAYS), minimum=1, maximum=3650),
			ParamSpec("journal_keep", ParamType.STRING, default=DEFAULT_JOURNAL_KEEP, pattern=JOURNAL_SIZE, pattern_hint=JOURNAL_SIZE_FORMS),
			ParamSpec("journal_time", ParamType.STRING, default=DEFAULT_JOURNAL_TIME, pattern=JOURNAL_TIME.pattern, pattern_hint=JOURNAL_TIME_FORMS),
			ParamSpec("log_age_days", ParamType.INTEGER, default=str(DEFAULT_LOG_DAYS), minimum=1, maximum=3650),
			ParamSpec("kernels_keep", ParamType.INTEGER, default=str(DEFAULT_KEEP_KERNELS), minimum=2, maximum=50),
		]

	def probe(self, ctx: TaskContext) -> None:
		env = CleanupEnv(ctx)
		self.__env = env
		self.__areas = [area_type(env) for area_type in AREAS]
		ctx.progress(None, "Reading the host")
		env.prefetch([root for area in self.__areas for root in area.fixed_roots()])
		for index, area in enumerate(self.__areas, start=1):
			ctx.progress(index / len(self.__areas), f"Measuring {area.title} ({index} of {len(self.__areas)})")
			area.prepare()
		self.__free_before = env.free_before()
		ctx.progress(None, "Looking for deleted files that are still open")
		open_files = OpenFiles(env)
		open_files.scan()
		self.__open = open_files

	def build_plan(self, ctx: TaskContext) -> Plan:
		env = self.__env
		assert env is not None
		offered = [area for area in self.__areas if area.reason is None]
		notes = [f"{area.title} is not offered: {area.reason}" for area in self.__areas if area.reason is not None] + env.refusals
		if self.__open is not None and self.__open.holders:
			notes.append(
				f"{SizeFormatter.format(self.__open.total)} is held by deleted files that processes still have open (restart them to free it): " + "; ".join(self.__open.lines())
			)
		if not offered:
			return CleanupPlan([], notes=notes)
		options = [area.choice() for area in self.__areas]
		answer = ctx.ui.checklist("Tick the areas to clean", options, title=self.title)
		if answer is None:
			raise CancelledError("the area dialog was closed")
		chosen = [area for area in offered if area.key in answer]
		kernels = next((area for area in chosen if isinstance(area, OldKernels)), None)
		orphans = next((area for area in chosen if isinstance(area, OrphanPackages)), None)
		if kernels is not None and orphans is not None and ctx.facts.family is DistroFamily.DEBIAN:
			# `apt-get autoremove --purge` does both: it runs once.
			kernels.absorbed = orphans
			chosen.remove(orphans)
			notes.append("Old kernels and orphan packages are removed by the same `apt-get autoremove --purge`, which runs once")
		self.__chosen = chosen
		# The dialog carries the steps and the packages to remove; the exact commands and what was left out go to the run log.
		for note in notes:
			ctx.out(f"Note: {note}")
		plan = CleanupPlan([AreaStep(area) for area in chosen])
		for area in chosen:
			for command in area.apply():
				ctx.out(f"Note: {area.title}: {command.display()}")
			if isinstance(area, OldKernels) and ctx.facts.family is DistroFamily.DEBIAN:
				plan.note("apt-get autoremove --purge removes every unused package it lists, not only kernels")
			for listed in (area, area.absorbed):
				if isinstance(listed, RemovalArea) and listed.packages:
					more = f" and {len(listed.packages) - LIST_LIMIT} more" if len(listed.packages) > LIST_LIMIT else ""
					plan.note(f"{listed.title} would remove {len(listed.packages)} packages: {', '.join(listed.packages[:LIST_LIMIT])}{more}")
		return plan

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		env = self.__env
		if env is None or not any(result.status in (StepStatus.APPLIED, StepStatus.FAILED) for result in report.results):
			return
		ctx.progress(None, "Re-measuring the cleaned areas")
		table = Table(["Area", "Before", "After", "Reclaimed"])
		for area in self.__chosen:
			if area.size is None:
				table.add(area.title, "-", "-", "see free space below")
				continue
			after = area.remeasure() or 0
			table.add(area.title, SizeFormatter.format(area.size), SizeFormatter.format(after), SizeFormatter.format(area.size - after))
		report.notes.append(table.render())
		report.add_section("Reclaimed per area", table.render(), monospace=True)
		free_after = env.free_bytes()
		report.add_row("Reclaimed", SizeFormatter.format(free_after - self.__free_before))
		report.add_change_row("Free space on /", SizeFormatter.format(self.__free_before), SizeFormatter.format(free_after))
		report.notes.append(
			f"Free space on /: {SizeFormatter.format(self.__free_before)} before, {SizeFormatter.format(free_after)} after, {SizeFormatter.format(free_after - self.__free_before)} reclaimed"
		)
		open_files = OpenFiles(env)
		open_files.scan()
		if open_files.holders:
			report.notes.append(f"Deleted files still held open: {SizeFormatter.format(open_files.total)}")
			report.next_actions += [f"restart the process: {line}" for line in open_files.lines()]


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(DiskCleanupTask()))


# endregion

if __name__ == "__main__":
	main()
