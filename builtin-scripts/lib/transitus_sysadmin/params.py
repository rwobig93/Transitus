"""Script parameters: the run's arguments (`Run.args` of the client, or the `key=value` words of `sys.argv[1:]`), checked against the task's spec."""

# region Imports

# Python native packages
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum

# Local packages
from .errors import ValidationError
from .validators import TerminalText, ValidatorKind, Validators

# endregion

# region Globals

DRY_RUN_ONLY = "dry_run_only"
# The one label and description of `dry_run_only` in every script manifest (the lint test compares them).
DRY_RUN_LABEL = "Dry run only"
DRY_RUN_DESCRIPTION = "Show the plan and stop before anything is changed"
MAX_VALUE_CHARS = 4096

# endregion


# region Enums


class ParamType(Enum):
	"""The parameter types of a `transitus:parameters` block that built-in scripts use (never `secret`)."""

	STRING = "string"
	INTEGER = "integer"
	NUMBER = "number"
	BOOLEAN = "boolean"
	CHOICE = "choice"
	MULTICHOICE = "multichoice"

	@classmethod
	def _missing_(cls, value: object) -> "ParamType | None":
		if isinstance(value, str):
			for kind in cls:
				if kind.value == value.strip().lower():
					return kind
		return None

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes

ParamValue = str | int | float | bool | tuple[str, ...]


@dataclass(frozen=True)
class ParamSpec:
	"""One parameter. `default` is the text form (as the runner would pass it); `kind` checks a string with `Validators`;
	`pattern` is a regex a string must fully match and `pattern_hint` says what it expects (shown as `expected <hint>`).
	`required_when=(param, value)` makes the parameter required while `param` has `value`; `ignored_unless=(param, value)` refuses a value given
	while `param` has another value (the parameter would be ignored). A value is compared as text: `true`, `false`, or the comma joined entries."""

	name: str
	type: ParamType = ParamType.STRING
	required: bool = False
	default: str | None = None
	choices: tuple[str, ...] = ()
	kind: ValidatorKind | None = None
	minimum: float | None = None
	maximum: float | None = None
	pattern: str | None = None
	pattern_hint: str = ""
	required_when: tuple[str, str] | None = None
	ignored_unless: tuple[str, str] | None = None


class Params:
	"""The checked parameter values; a missing optional value reads as None (or False, or an empty tuple)."""

	def __init__(self, values: dict[str, ParamValue]) -> None:
		self.__values = dict(values)

	def __contains__(self, name: object) -> bool:
		return name in self.__values

	def raw(self, name: str) -> ParamValue | None:
		return self.__values.get(name)

	def text(self, name: str) -> str | None:
		value = self.__values.get(name)
		if value is not None and not isinstance(value, str):
			raise TypeError(f"parameter {name} is not text")
		return value

	def require_text(self, name: str) -> str:
		value = self.text(name)
		if value is None:
			raise ValidationError(f"parameter `{name}` is required")
		return value

	def integer(self, name: str) -> int | None:
		value = self.__values.get(name)
		if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
			raise TypeError(f"parameter {name} is not an integer")
		return value

	def number(self, name: str) -> float | None:
		value = self.__values.get(name)
		if value is not None and (not isinstance(value, (int, float)) or isinstance(value, bool)):
			raise TypeError(f"parameter {name} is not a number")
		return None if value is None else float(value)

	def flag(self, name: str) -> bool:
		value = self.__values.get(name, False)
		if not isinstance(value, bool):
			raise TypeError(f"parameter {name} is not a boolean")
		return value

	def items(self, name: str) -> tuple[str, ...]:
		value = self.__values.get(name, ())
		if not isinstance(value, tuple):
			raise TypeError(f"parameter {name} is not a multichoice")
		return value

	@property
	def dry_run_only(self) -> bool:
		return self.flag(DRY_RUN_ONLY)


class ParamSet:
	"""Parses `key=value` words, or the run's argument texts, against the specs plus the built-in `dry_run_only` boolean. Unknown names, malformed words,
	duplicates and values that fail their type, range, choice or `kind` are refused with `ValidationError`."""

	def __init__(self, specs: Sequence[ParamSpec]) -> None:
		named = {spec.name: spec for spec in specs}
		if len(named) != len(specs):
			raise ValueError("parameter names must be unique")
		named.setdefault(DRY_RUN_ONLY, ParamSpec(DRY_RUN_ONLY, ParamType.BOOLEAN, default="false"))
		for spec in named.values():
			for relation in (spec.required_when, spec.ignored_unless):
				if relation is not None and (relation[0] not in named or relation[0] == spec.name):
					raise ValueError(f"parameter `{spec.name}` refers to `{relation[0]}`, which is not another parameter of the task")
		self.__specs = named
		self.__patterns = {spec.name: self.__compile(spec) for spec in named.values() if spec.pattern is not None}

	@property
	def specs(self) -> tuple[ParamSpec, ...]:
		return tuple(self.__specs.values())

	def parse_args(self, args: Mapping[str, str]) -> Params:
		"""Parses the run's argument texts (`Run.args.texts`) as the `name=value` words the runner also puts in `sys.argv`, so both sources
		pass and fail alike."""
		return self.parse([f"{name}={value}" for name, value in args.items()])

	def parse(self, argv: Sequence[str]) -> Params:
		given: dict[str, str] = {}
		for word in argv:
			name, sep, value = word.partition("=")
			if not sep or not name:
				raise ValidationError(f"argument `{TerminalText.preview(word)}` is not name=value")
			if name not in self.__specs:
				raise ValidationError(f"unknown parameter `{TerminalText.preview(name)}`; known: {', '.join(sorted(self.__specs))}")
			if name in given:
				raise ValidationError(f"parameter `{name}` is given twice")
			given[name] = value
		values: dict[str, ParamValue] = {}
		for name, spec in self.__specs.items():
			text = given.get(name)
			if text is None or (text == "" and spec.type is not ParamType.MULTICHOICE):
				text = spec.default
			if text is None:
				if spec.required:
					raise ValidationError(f"parameter `{name}` is required")
				continue
			values[name] = self.__convert(spec, text)
		for spec in self.__specs.values():
			self.__check_relations(spec, values, given)
		return Params(values)

	@staticmethod
	def __as_text(value: ParamValue | None) -> str | None:
		if value is None:
			return None
		if isinstance(value, bool):
			return "true" if value else "false"
		if isinstance(value, tuple):
			return ",".join(value)
		return str(value)

	@classmethod
	def __check_relations(cls, spec: ParamSpec, values: dict[str, ParamValue], given: Mapping[str, str]) -> None:
		if spec.required_when is not None:
			other, expected = spec.required_when
			if spec.name not in values and cls.__as_text(values.get(other)) == expected:
				raise ValidationError(f"parameter `{spec.name}` is required when `{other}` is `{expected}`")
		if spec.ignored_unless is not None and given.get(spec.name):
			other, expected = spec.ignored_unless
			actual = cls.__as_text(values.get(other))
			if actual != expected:
				raise ValidationError(
					f"parameter `{spec.name}` is only used when `{other}` is `{expected}` (`{other}` is `{actual if actual is not None else 'not set'}`); remove it or set `{other}={expected}`"
				)

	@staticmethod
	def __compile(spec: ParamSpec) -> re.Pattern[str]:
		assert spec.pattern is not None
		try:
			return re.compile(spec.pattern)
		except re.error as error:
			raise ValueError(f"parameter `{spec.name}` has an invalid pattern: {error}") from error

	def __convert(self, spec: ParamSpec, text: str) -> ParamValue:
		def wrong(expected: str) -> ValidationError:
			return ValidationError(f"parameter `{spec.name}`: expected {expected}, got `{TerminalText.preview(text)}`")

		if len(text) > MAX_VALUE_CHARS or TerminalText.unsafe_char(text) is not None:
			raise wrong("one line of plain text")
		match spec.type:
			case ParamType.STRING:
				if spec.kind is not None:
					try:
						Validators.check(spec.kind, text)
					except ValidationError as error:
						raise ValidationError(f"parameter `{spec.name}`: {error}") from error
				pattern = self.__patterns.get(spec.name)
				if pattern is not None and pattern.fullmatch(text) is None:
					raise wrong(spec.pattern_hint or f"text matching {spec.pattern}")
				return text
			case ParamType.INTEGER:
				if re.fullmatch(r"-?[0-9]{1,18}", text) is None:
					raise wrong("a whole number")
				number: int | float = int(text)
			case ParamType.NUMBER:
				if re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?", text) is None:
					raise wrong("a number")
				number = float(text)
				if not math.isfinite(number):
					raise wrong("a finite number")
			case ParamType.BOOLEAN:
				if text not in ("true", "false"):
					raise wrong("true or false")
				return text == "true"
			case ParamType.CHOICE:
				if text not in spec.choices:
					raise wrong("one of " + ", ".join(spec.choices))
				return text
			case ParamType.MULTICHOICE:
				items = tuple(text.split(",")) if text else ()
				unknown = [item for item in items if item not in spec.choices]
				if unknown or len(set(items)) != len(items):
					raise wrong("distinct entries of " + ", ".join(spec.choices))
				return items
		if (spec.minimum is not None and number < spec.minimum) or (spec.maximum is not None and number > spec.maximum):
			raise wrong(f"a value from {spec.minimum if spec.minimum is not None else '-inf'} to {spec.maximum if spec.maximum is not None else 'inf'}")
		return number


# endregion
