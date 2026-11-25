# region Imports

# Python native packages
import json
import os
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from enum import StrEnum
from types import MappingProxyType, TracebackType
from typing import Any, Self

# Local packages
from ._default import DefaultClient, DefaultNamespace
from .errors import TransitusError

# endregion


# region Enums


class ResultStatus(StrEnum):
	"""How a run went, as its result shows it; the same values as `ResultStatus` in the stubs."""

	SUCCESS = "success"
	WARNING = "warning"
	ERROR = "error"
	INFO = "info"


# endregion


# region Classes


class _Limits:
	"""The limits the host enforces on progress and results (docs/user/scripting-api.md), checked here so a mistake fails before the call."""

	MAX_PROGRESS_MESSAGE = 200
	MAX_SUMMARY = 4000
	MAX_ROW_LABEL = 80
	MAX_ROW_VALUE = 1000
	MAX_ROWS = 40
	MAX_SECTIONS = 16
	MAX_SECTION_TITLE = 120
	MAX_SECTION_TEXT = 65536

	@staticmethod
	def text(name: str, value: str | None, limit: int) -> None:
		if value is not None and len(value) > limit:
			raise ValueError(f"{name} is {len(value)} characters long; at most {limit} are allowed")

	@staticmethod
	def count(name: str, size: int, limit: int) -> None:
		if size > limit:
			raise ValueError(f"{name} has {size} entries; at most {limit} are allowed")

	@classmethod
	def rows(cls, name: str, rows: Sequence[Mapping[str, str]]) -> None:
		cls.count(name, len(rows), cls.MAX_ROWS)
		for row in rows:
			cls.text(f"a label in {name}", row["label"], cls.MAX_ROW_LABEL)
			cls.text(f"the value of `{row['label']}` in {name}", row["value"], cls.MAX_ROW_VALUE)


ArgValue = str | int | float | bool | tuple[str, ...]


class RunArgs(Mapping[str, ArgValue]):
	"""The arguments of the calling run, read-only, typed by the script's `transitus:parameters` declarations: `Run.args["retries"]` is `3`
	for an `integer`, `True` for a `boolean`, a tuple of texts for a `multichoice`. An undeclared name, a `secret` (its handle) and a value that
	does not read as its type stay text. `texts` holds every value as text, the form `sys.argv` carries as `name=value` words.

	The runner names the arguments file in `TRANSITUS_RUN_ARGS_FILE`; it is read on first use. A script Transitus did not start has no file,
	so the mapping is empty and `supplied` is False.
	"""

	FILE_ENV = "TRANSITUS_RUN_ARGS_FILE"
	VERSION = 1

	def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
		"""Reads `path` instead of the file the runner names."""
		self.__path = path
		self.__loaded: tuple[Mapping[str, str], Mapping[str, ArgValue], bool] | None = None

	@property
	def texts(self) -> Mapping[str, str]:
		return self.__load()[0]

	@property
	def supplied(self) -> bool:
		"""Whether the runner gave this process its run's arguments."""
		return self.__load()[2]

	def __getitem__(self, name: str) -> ArgValue:
		return self.__load()[1][name]

	def __iter__(self) -> Iterator[str]:
		return iter(self.__load()[1])

	def __len__(self) -> int:
		return len(self.__load()[1])

	def __repr__(self) -> str:
		return f"RunArgs({dict(self)!r})"

	def __load(self) -> tuple[Mapping[str, str], Mapping[str, ArgValue], bool]:
		if self.__loaded is None:
			path = self.__path if self.__path is not None else os.environ.get(self.FILE_ENV)
			if not path:
				self.__loaded = (MappingProxyType({}), MappingProxyType({}), False)
			else:
				text, typed = self.__read(path)
				self.__loaded = (MappingProxyType(text), MappingProxyType(typed), True)
		return self.__loaded

	@classmethod
	def __read(cls, path: str | os.PathLike[str]) -> tuple[dict[str, str], dict[str, ArgValue]]:
		try:
			with open(path, encoding="utf-8") as file:
				data = json.load(file)
		except (OSError, ValueError) as error:
			raise TransitusError(f"cannot read the run's arguments from {os.fspath(path)}: {error}") from None
		if not isinstance(data, dict) or data.get("version") != cls.VERSION:
			found = data.get("version") if isinstance(data, dict) else None
			raise TransitusError(f"the run's arguments file has version {found!r}; this package reads version {cls.VERSION}")
		text = data.get("text")
		if not isinstance(text, dict) or not all(isinstance(value, str) for value in text.values()):
			raise TransitusError("the run's arguments file has no `text` map of strings")
		typed_values = data.get("typed")
		typed_values = typed_values if isinstance(typed_values, dict) else {}
		typed = {name: cls.__typed(typed_values.get(name), value) for name, value in text.items()}
		return dict(text), typed

	@staticmethod
	def __typed(value: object, text: str) -> ArgValue:
		"""`value` when it is a value an argument can have, else `text`."""
		if isinstance(value, str | int | float):
			return value
		if isinstance(value, list) and all(isinstance(item, str) for item in value):
			return tuple(value)
		return text


class Run(DefaultNamespace):
	"""The calling run: `Run.args["host"]`, `Run.progress(0.5, "Checking")`, `Run.result(status=ResultStatus.SUCCESS, summary="Done")`;
	`Run.info()` is the raw call."""

	_api_name = "run"
	args: RunArgs = RunArgs()

	@staticmethod
	def progress(fraction: float | None = None, message: str | None = None) -> None:
		"""Shows how far the run is; a fraction outside 0 to 1 is clamped, and each call replaces the previous one."""
		_Limits.text("message", message, _Limits.MAX_PROGRESS_MESSAGE)
		params: dict[str, Any] = {}
		if fraction is not None:
			params["fraction"] = min(1.0, max(0.0, fraction))
		if message is not None:
			params["message"] = message
		DefaultClient.call("run.set_progress", params)

	@staticmethod
	def result(
		*,
		status: ResultStatus | str | None = None,
		summary: str | None = None,
		rows: Sequence[Mapping[str, str]] = (),
		sections: Sequence[Mapping[str, Any]] = (),
	) -> None:
		"""Shows what the run found: `Run.result(status="success", rows=[{"label": "Hosts", "value": "12"}])`. Each call replaces the previous result."""
		_Limits.text("summary", summary, _Limits.MAX_SUMMARY)
		_Limits.rows("rows", rows)
		_Limits.count("sections", len(sections), _Limits.MAX_SECTIONS)
		for section in sections:
			title = section["title"]
			_Limits.text("a section title", title, _Limits.MAX_SECTION_TITLE)
			_Limits.text(f"the text of section `{title}`", section.get("text"), _Limits.MAX_SECTION_TEXT)
			_Limits.rows(f"the rows of section `{title}`", section.get("rows") or ())
		params: dict[str, Any] = {}
		if status is not None:
			params["status"] = ResultStatus(status).value
		if summary is not None:
			params["summary"] = summary
		if rows:
			params["rows"] = [dict(row) for row in rows]
		if sections:
			params["sections"] = [dict(section) for section in sections]
		DefaultClient.call("run.set_result", params)


class Progress:
	"""Reports progress of a loop without flooding the host: `with Progress("Syncing") as progress: progress.update(done / total)`.

	The first update and the final one always go out; the ones between are sent at most once per `min_interval` seconds. A clean exit sends 1.0;
	an exception sends nothing, so the last progress stays as it was.
	"""

	def __init__(
		self,
		message: str | None = None,
		*,
		min_interval: float = 0.25,
		clock: Callable[[], float] = time.monotonic,
		send: Callable[[float | None, str | None], None] = Run.progress,
	) -> None:
		self.__message = message
		self.__min_interval = min_interval
		self.__clock = clock
		self.__send = send
		self.__last_sent: float | None = None

	def update(self, fraction: float | None = None, message: str | None = None) -> None:
		"""Sets the fraction and, when given, the message; sends it unless the previous send was less than `min_interval` ago."""
		if message is not None:
			self.__message = message
		now = self.__clock()
		if self.__last_sent is None or now - self.__last_sent >= self.__min_interval:
			self.__last_sent = now
			self.__send(fraction, self.__message)

	def __enter__(self) -> Self:
		return self

	def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None) -> None:
		if exc_type is None:
			self.__send(1.0, self.__message)


# endregion
