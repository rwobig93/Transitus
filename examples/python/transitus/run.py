# region Imports

# Python native packages
import time
from collections.abc import Callable, Mapping, Sequence
from enum import StrEnum
from types import TracebackType
from typing import Any, Self

# Local packages
from ._default import DefaultClient, DefaultNamespace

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


class Run(DefaultNamespace):
	"""The calling run: `Run.progress(0.5, "Checking")`, `Run.result(status=ResultStatus.SUCCESS, summary="Done")`; `Run.info()` is the raw call."""

	_api_name = "run"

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
