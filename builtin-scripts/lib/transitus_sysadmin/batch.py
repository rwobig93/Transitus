"""Read-only commands in one remote round trip: each part's output comes back in its own `@@name` section with its exit status, the way
the host probe reads the host in one go."""

# region Imports

# Python native packages
import re
import shlex
from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Protocol, Self

# Local packages
from .command import MAX_OUTPUT_BYTES, MAX_TIMEOUT_S, READ_TIMEOUT_S, Command
from .errors import StepFailedError, ValidationError
from .protocols import CommandResult
from .validators import TerminalText

if TYPE_CHECKING:
	from .task import TaskContext

# endregion

# region Globals

# Runs the parts given as positional arguments `name count word...`: prints `@@name`, the part's output, then `@@=<exit status>` on a line of
# its own, and `@@end` after the last part. A subshell keeps only the part's own words in "$@" (the `for` list is read once, so appending
# the first `count` words and shifting the rest away leaves exactly them), so a value never becomes shell text.
BATCH_SCRIPT = (
	'exec 2>&1; while [ "$#" -gt 1 ]; do n=$1; c=$2; shift 2; printf "@@%s\\n" "$n"; '
	'( m=$#; i=0; for a in "$@"; do [ "$i" -lt "$c" ] && set -- "$@" "$a"; i=$((i + 1)); done; shift "$m"; "$@" ); '
	'printf "\\n@@=%s\\n" "$?"; shift "$c"; done; echo @@end'
)
BATCH_NAME = "transitus-batch"
END_MARKER = "@@end"
TOOL_SCRIPT = 'for t in "$@"; do command -v "$t" >/dev/null 2>&1 && echo "$t"; done; exit 0'
_SECTION_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,39}")
_STATUS_LINE = re.compile(r"@@=(\d{1,3})")
_TOOL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")

# endregion


# region Classes


class CommandRunner(Protocol):
	"""Anything that runs one command: `TaskContext`, the run's guarded remote or a bound tab."""

	def run(self, command: Command) -> CommandResult: ...


class BatchOutput:
	"""What each part of a batched read printed and how it ended, by section name. A part the batch never reached (the output was cut,
	or the shell stopped) has no result."""

	def __init__(self, results: Mapping[str, CommandResult], heads: Mapping[str, str], *, complete: bool) -> None:
		self.__results = dict(results)
		self.__heads = dict(heads)
		self.__complete = complete

	@property
	def complete(self) -> bool:
		"""Whether every part ran and the end marker came back."""
		return self.__complete

	def get(self, name: str) -> CommandResult | None:
		return self.__results.get(name)

	def output_of(self, name: str) -> str:
		"""The output of a part that must succeed; `StepFailedError` otherwise, like `TaskContext.output_of`."""
		head = self.__heads.get(name, name)
		result = self.__results.get(name)
		if result is None:
			raise StepFailedError(f"`{head}` did not run: the batched read stopped before it")
		if not result.ok:
			raise StepFailedError(f"`{head}` failed (exit {result.exit_code})")
		return result.output

	@classmethod
	def parse(cls, result: CommandResult, heads: Mapping[str, str]) -> "BatchOutput":
		"""Reads the sections of `heads` (name to program) from the output of a batch command."""
		results: dict[str, CommandResult] = {}
		current: str | None = None
		lines: list[str] = []
		complete = False
		for raw in result.output.splitlines():
			line = raw.rstrip("\r")
			if current is None:
				if line.startswith("@@") and line[2:] in heads and line[2:] not in results:
					current, lines = line[2:], []
				elif line == END_MARKER and len(results) == len(heads):
					complete = True
				continue
			status = _STATUS_LINE.fullmatch(line)
			if status is None:
				lines.append(line)
				continue
			# The status line starts on a fresh line, so output that ended with a newline leaves one empty line before it.
			if lines and lines[-1] == "":
				lines.pop()
			results[current] = CommandResult(int(status.group(1)), "\n".join(lines), truncated=result.truncated)
			current = None
		return cls(results, heads, complete=complete)


class BatchRead:
	"""Read-only commands that run in one remote round trip, in the order they were added; `run` gives each part's output and exit status
	by name. Every part runs whether or not the one before it worked. All parts run with the same privilege: a root batch takes only
	parts that need root, a plain one only parts that do not. Parts that run as a user all run as the same one, and the whole batch then
	runs as that user.

	    batch = BatchRead(needs_root=True).add("pvs", pvs_command).add("vgs", vgs_command)
	    output = batch.run(ctx)
	    volumes = output.output_of("vgs")
	"""

	def __init__(self, *, needs_root: bool = False) -> None:
		self.__needs_root = needs_root
		self.__parts: dict[str, Command] = {}
		self.__user: str | None = None

	@property
	def names(self) -> tuple[str, ...]:
		return tuple(self.__parts)

	@property
	def needs_root(self) -> bool:
		return self.__needs_root

	def add(self, name: str, command: Command) -> Self:
		"""Adds `command` as the section `name` (lower case letters, digits, `_`, `.` and `-`)."""
		if _SECTION_NAME.fullmatch(name) is None or name == END_MARKER[2:]:
			raise ValidationError(f"batch: `{TerminalText.preview(name)}` is not a section name")
		if name in self.__parts:
			raise ValidationError(f"batch: the section `{name}` is added twice")
		if command.mutates or command.refresh or command.secret is not None:
			raise ValidationError(f"batch: `{command.head}` is not a plain read-only command")
		if command.needs_root != self.__needs_root:
			raise ValidationError(f"batch: `{command.head}` {'does not need' if self.__needs_root else 'needs'} root, unlike the batch")
		if self.__parts and command.run_as != self.__user:
			raise ValidationError(f"batch: `{command.head}` runs as another user than the batch")
		self.__user = command.run_as
		self.__parts[name] = command
		return self

	def command(self) -> Command:
		"""The one command that runs every part; its timeout and output cap are the parts' together, within the limits of a command."""
		if not self.__parts:
			raise ValidationError("batch: no command to run")
		words: list[str] = []
		for name, part in self.__parts.items():
			words += [name, str(len(part.words)), *part.words]
		timeout_s = min(MAX_TIMEOUT_S, sum(part.timeout_s for part in self.__parts.values()))
		max_output_bytes = min(MAX_OUTPUT_BYTES, sum(part.max_output_bytes for part in self.__parts.values()))
		return Command(
			("sh", "-c", BATCH_SCRIPT, BATCH_NAME, *words), mutates=False, timeout_s=timeout_s, needs_root=self.__needs_root, max_output_bytes=max_output_bytes, run_as=self.__user
		)

	def run(self, runner: CommandRunner) -> BatchOutput:
		"""Runs the batch once; refused with `StepFailedError` when the shell printed none of the sections. A batch that runs as a user can be
		stopped by that user, so there a failed run without sections is the result of every part instead, and one that claims success has none."""
		heads = {name: part.head for name, part in self.__parts.items()}
		result = runner.run(self.command())
		output = BatchOutput.parse(result, heads)
		if not any(output.get(name) is not None for name in heads):
			if self.__user is not None:
				return BatchOutput({} if result.ok else dict.fromkeys(heads, result), heads, complete=False)
			raise StepFailedError(f"the batched read ({', '.join(heads.values())}) printed no answer (exit {result.exit_code})")
		return output

	@staticmethod
	def split(words: Sequence[str]) -> list[tuple[str, tuple[str, ...]]] | None:
		"""The parts of a batch command's words as `(name, part words)`, or None when `words` are not a batch command."""
		if tuple(words[:4]) != ("sh", "-c", BATCH_SCRIPT, BATCH_NAME):
			return None
		parts: list[tuple[str, tuple[str, ...]]] = []
		rest = list(words[4:])
		while len(rest) > 1:
			name, count = rest[0], rest[1]
			if not count.isdigit() or int(count) > len(rest) - 2:
				return None
			parts.append((name, tuple(rest[2 : 2 + int(count)])))
			rest = rest[2 + int(count) :]
		return parts if not rest else None

	@classmethod
	def describe(cls, command: Command) -> str | None:
		"""The parts of a batch command for the run log (`batch: lsblk ...; pvs ...`), or None for any other command."""
		parts = cls.split(command.words)
		if parts is None:
			return None
		user = "" if command.run_as is None else f" as {command.run_as}"
		return f"batch{user}: " + "; ".join(shlex.join(words) for _, words in parts)

	@classmethod
	def head_of(cls, command: Command) -> str | None:
		"""The programs of a batch command's parts (`lsblk, pvs`), safe to name in a message, or None for any other command."""
		parts = cls.split(command.words)
		if parts is None:
			return None
		return ", ".join(Command(words, mutates=False).head for _, words in parts)


class BatchedReads:
	"""Read-only commands in as few round trips as the command line limit allows: the parts go into batches of about `LINE_BYTES` of words."""

	LINE_BYTES = 1300
	# What the line of a batch that runs as a user needs on top, for the words around it.
	USER_BYTES = 400

	@classmethod
	def run(cls, ctx: "TaskContext", parts: Sequence[tuple[str, Command]], *, needs_root: bool) -> dict[str, CommandResult | None]:
		"""The result of every part by name; None for a part the batch never reached."""
		return cls.run_groups(ctx, [parts], needs_root=needs_root)

	@classmethod
	def run_groups(cls, ctx: "TaskContext", groups: Sequence[Sequence[tuple[str, Command]]], *, needs_root: bool, progress: bool = True) -> dict[str, CommandResult | None]:
		"""Like `run`, but no batch holds parts of two groups. A program in a batch can print section markers, so parts that run as a user
		who is not trusted get their own group: what they print is then read for their own names only."""
		chunks = [chunk for group in groups for chunk in cls.chunks(group)]
		results: dict[str, CommandResult | None] = {}
		for number, chunk in enumerate(chunks, start=1):
			if progress:
				ctx.progress(number / len(chunks), f"Reading (batch {number} of {len(chunks)})")
			batch = BatchRead(needs_root=needs_root)
			for name, command in chunk:
				batch.add(name, command)
			output = batch.run(ctx)
			results.update({name: output.get(name) for name, _ in chunk})
		return results

	@classmethod
	def chunks(cls, parts: Sequence[tuple[str, Command]]) -> list[list[tuple[str, Command]]]:
		chunks: list[list[tuple[str, Command]]] = []
		size = 0
		for name, command in parts:
			weight = sum(len(word) + 3 for word in command.words) + len(name) + 8
			if not chunks or size + weight > cls.LINE_BYTES - (cls.USER_BYTES if command.run_as else 0):
				chunks.append([])
				size = 0
			chunks[-1].append((name, command))
			size += weight
		return chunks


class ToolCheck:
	"""Which programs the login user's shell finds, with one `command -v` loop and no root: a command that does not run through sudo has
	the sbin folders on its PATH, so this finds administration tools too."""

	@staticmethod
	def command(names: Iterable[str]) -> Command:
		tools = list(dict.fromkeys(names))
		if not tools:
			raise ValidationError("tool check: no program to look for")
		for tool in tools:
			if _TOOL_NAME.fullmatch(tool) is None:
				raise ValidationError(f"tool check: `{TerminalText.preview(tool)}` is not a program name")
		return Command.sh(TOOL_SCRIPT, *tools, mutates=False, timeout_s=READ_TIMEOUT_S)

	@staticmethod
	def parse(output: str, names: Iterable[str]) -> frozenset[str]:
		"""The names of `names` that the output lists as found."""
		wanted = set(names)
		return frozenset(line.strip() for line in output.splitlines() if line.strip() in wanted)

	@classmethod
	def found(cls, runner: CommandRunner, names: Iterable[str]) -> frozenset[str]:
		"""The programs of `names` that are installed; `StepFailedError` when the check itself did not run."""
		tools = list(dict.fromkeys(names))
		command = cls.command(tools)
		result = runner.run(command)
		if not result.ok:
			raise StepFailedError(f"the check for {', '.join(tools)} failed (exit {result.exit_code})")
		return cls.parse(result.output, tools)


# endregion
