"""Sizes, plain-text tables and log redaction."""

# region Imports

# Python native packages
import re
from collections.abc import Sequence
from decimal import Decimal, InvalidOperation

# Local packages
from .errors import ValidationError
from .validators import TerminalText

# endregion

# region Globals

PLACEHOLDER = "<secret>"
# Units are explicit: K, M, G, T, P and the KiB family are binary; kB, MB, GB, TB, PB (Docker style) are decimal.
UNITS: dict[str, int] = {
	"": 1,
	"B": 1,
	"K": 1024,
	"M": 1024**2,
	"G": 1024**3,
	"T": 1024**4,
	"P": 1024**5,
	"KiB": 1024,
	"MiB": 1024**2,
	"GiB": 1024**3,
	"TiB": 1024**4,
	"PiB": 1024**5,
	"kB": 1000,
	"MB": 1000**2,
	"GB": 1000**3,
	"TB": 1000**4,
	"PB": 1000**5,
}
_SIZE = re.compile(r"(?P<number>[0-9]+(?:\.[0-9]+)?)\s?(?P<unit>[A-Za-z]*)")
_HANDLE = re.compile(r"\bsec_[0-9A-Za-z]{16,}")

# endregion


# region Classes


class SizeParser:
	"""Reads sizes such as `20G`, `1.5GiB`, `512M`, `200MB` or `4096` into bytes."""

	@staticmethod
	def parse(text: str) -> int:
		match = _SIZE.fullmatch(text.strip())
		if match is None or match.group("unit") not in UNITS:
			raise ValidationError(f"size `{TerminalText.preview(text)}` is not a number with one of the units {', '.join(unit for unit in UNITS if unit)}")
		try:
			value = Decimal(match.group("number")) * UNITS[match.group("unit")]
		except InvalidOperation as error:
			raise ValidationError(f"size `{TerminalText.preview(text)}` is not a number") from error
		return int(value.to_integral_value())


class SizeFormatter:
	"""Writes byte counts for people: `1.5 GiB` (binary, the default) or `1.6 GB` (decimal)."""

	@staticmethod
	def format(size: int, *, binary: bool = True) -> str:
		step = 1024 if binary else 1000
		units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB") if binary else ("B", "kB", "MB", "GB", "TB", "PB")
		sign = "-" if size < 0 else ""
		value = float(abs(size))
		for unit in units:
			if value < step or unit == units[-1]:
				return f"{sign}{int(value)} {unit}" if unit == "B" else f"{sign}{value:.1f} {unit}"
			value /= step
		raise AssertionError("unreachable")


class Table:
	"""A plain-text table with aligned columns; cells are cleaned of control characters and cut at `max_cell` characters."""

	def __init__(self, headers: Sequence[str], *, max_cell: int = 80) -> None:
		self.__headers = [self.__cell(header, max_cell) for header in headers]
		self.__rows: list[list[str]] = []
		self.__max_cell = max_cell

	@property
	def row_count(self) -> int:
		return len(self.__rows)

	def add(self, *cells: object) -> "Table":
		if len(cells) != len(self.__headers):
			raise ValueError(f"a row needs {len(self.__headers)} cells, got {len(cells)}")
		self.__rows.append([self.__cell(str(cell), self.__max_cell) for cell in cells])
		return self

	def render(self) -> str:
		widths = [max(len(row[column]) for row in [self.__headers, *self.__rows]) for column in range(len(self.__headers))]
		lines = [self.__line(self.__headers, widths), self.__line(["-" * width for width in widths], widths)]
		lines += [self.__line(row, widths) for row in self.__rows]
		return "\n".join(lines)

	@staticmethod
	def __line(cells: Sequence[str], widths: Sequence[int]) -> str:
		return "  ".join(cell.ljust(width) for cell, width in zip(cells, widths, strict=True)).rstrip()

	@staticmethod
	def __cell(text: str, limit: int) -> str:
		return TerminalText.clean(text.replace("\n", " "), limit)


class Redactor:
	"""Removes registered strings and anything shaped like a secret handle from log text. Defence in depth only: the helper
	never holds a secret, and Transitus already scrubs a typed secret from command output."""

	def __init__(self) -> None:
		self.__secrets: set[str] = set()

	def register(self, text: str) -> None:
		if text:
			self.__secrets.add(text)

	def redact(self, text: str) -> str:
		for secret in sorted(self.__secrets, key=len, reverse=True):
			text = text.replace(secret, PLACEHOLDER)
		return _HANDLE.sub(PLACEHOLDER, text)


# endregion
