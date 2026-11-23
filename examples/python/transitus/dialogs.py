# region Imports

# Python native packages
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

# Local packages
from ._default import DefaultClient, DefaultNamespace

# endregion


# region Enums


class Outcome(StrEnum):
	"""How a dialog ended."""

	SUBMITTED = "submitted"
	CANCELLED = "cancelled"


class FieldType(StrEnum):
	"""The type of a form field, as `FormFieldType` in the stubs."""

	STRING = "string"
	INTEGER = "integer"
	NUMBER = "number"
	BOOLEAN = "boolean"
	CHOICE = "choice"
	MULTICHOICE = "multichoice"
	SECRET = "secret"


# endregion


# region Classes


class _Limits:
	"""The limits the host enforces on dialogs (crates/transitus-script/src/api/ui.rs), checked here so an over-long text fails before the call."""

	MAX_TITLE = 120
	MAX_MESSAGE = 4000
	MAX_LABEL = 200
	MAX_FIELD_NAME = 64
	MIN_OPTIONS = 1
	MAX_OPTIONS = 200
	MIN_FIELDS = 1
	MAX_FORM_FIELDS = 32

	@staticmethod
	def text(name: str, value: str | None, limit: int) -> None:
		if value is not None and len(value) > limit:
			raise ValueError(f"{name} is {len(value)} characters long; at most {limit} are allowed")

	@staticmethod
	def count(name: str, size: int, low: int, high: int) -> None:
		if not low <= size <= high:
			raise ValueError(f"{name} has {size} entries; {low} to {high} are allowed")


@dataclass(frozen=True)
class Option:
	"""One entry of `Ui.choose` or `Ui.checklist`: `Option("disk", "Disk space", checked=True)`."""

	value: str
	label: str | None = None
	description: str | None = None
	disabled: bool = False
	# Only a checklist reads it: the entry starts checked and is the answer of an unattended run.
	checked: bool = False

	def __post_init__(self) -> None:
		_Limits.text("option value", self.value, _Limits.MAX_LABEL)
		_Limits.text(f"label of option `{self.value}`", self.label, _Limits.MAX_LABEL)
		_Limits.text(f"description of option `{self.value}`", self.description, _Limits.MAX_LABEL)

	def to_dict(self, checkable: bool = False) -> dict[str, Any]:
		entry: dict[str, Any] = {"value": self.value}
		if self.label is not None:
			entry["label"] = self.label
		if self.description is not None:
			entry["description"] = self.description
		if self.disabled:
			entry["disabled"] = True
		if checkable and self.checked:
			entry["checked"] = True
		return entry


@dataclass(frozen=True)
class Field:
	"""One field of `Ui.form`: `Field("folder", FieldType.STRING, "Folder", default="Lab", required=True)`."""

	name: str
	type: FieldType = FieldType.STRING
	label: str | None = None
	description: str | None = None
	default: bool | int | float | str | list[str] | None = None
	required: bool | None = None
	choices: Sequence[Option] = ()
	min: float | None = None
	max: float | None = None
	max_length: int | None = None
	pattern: str | None = None
	multiline: bool | None = None

	def __post_init__(self) -> None:
		_Limits.text("field name", self.name, _Limits.MAX_FIELD_NAME)
		_Limits.text(f"label of field `{self.name}`", self.label, _Limits.MAX_LABEL)
		_Limits.text(f"description of field `{self.name}`", self.description, _Limits.MAX_LABEL)

	def to_dict(self) -> dict[str, Any]:
		entry: dict[str, Any] = {"name": self.name, "type": FieldType(self.type).value}
		for key in ("label", "description", "default", "required", "min", "max", "max_length", "pattern", "multiline"):
			value = getattr(self, key)
			if value is not None:
				entry[key] = value
		if self.choices:
			entry["choices"] = [{"value": choice.value} if choice.label is None else {"value": choice.value, "label": choice.label} for choice in self.choices]
		return entry


@dataclass(frozen=True)
class DialogResult:
	"""What a dialog returned; truthy only when the user submitted it, so `if Ui.confirm("Continue?"):` reads naturally."""

	outcome: Outcome

	@property
	def submitted(self) -> bool:
		return self.outcome is Outcome.SUBMITTED

	def __bool__(self) -> bool:
		return self.submitted


@dataclass(frozen=True)
class ConfirmResult(DialogResult):
	"""The host cannot tell No from closing the dialog, so both are `Outcome.CANCELLED`; only Yes is `Outcome.SUBMITTED`."""

	@property
	def confirmed(self) -> bool:
		return self.submitted


@dataclass(frozen=True)
class TextResult(DialogResult):
	value: str | None = None


@dataclass(frozen=True)
class ChoiceResult(DialogResult):
	value: str | None = None


@dataclass(frozen=True)
class ChecklistResult(DialogResult):
	values: tuple[str, ...] = ()


@dataclass(frozen=True)
class FormResult(DialogResult):
	"""`values` holds one entry per field that has a value; a `secret` field's value is a `SecretHandle`."""

	values: Mapping[str, Any] = field(default_factory=dict)


class Ui(DefaultNamespace):
	"""Dialogs shown to the user, on the shared client; the raw calls such as `Ui.secret(label=...)` work too.

	A helper never raises when the user cancels: it returns a falsy result with `Outcome.CANCELLED`. An `RpcError` from the host, such as an
	unattended run with no default to fall back on, still propagates.
	"""

	_api_name = "ui"

	@staticmethod
	def confirm(
		message: str,
		*,
		title: str | None = None,
		yes_label: str | None = None,
		no_label: str | None = None,
		danger: bool = False,
		default: bool | None = None,
		timeout_ms: int | None = None,
	) -> ConfirmResult:
		"""Asks a yes/no question: `if Ui.confirm("Restart the service?", danger=True): ...`"""
		_Limits.text("yes_label", yes_label, _Limits.MAX_LABEL)
		_Limits.text("no_label", no_label, _Limits.MAX_LABEL)
		params = Ui.__params(message, title, timeout_ms, yes_label=yes_label, no_label=no_label, danger=danger or None, default=default)
		answer = DefaultClient.call("ui.confirm", params)
		return ConfirmResult(Outcome.SUBMITTED if answer["confirmed"] else Outcome.CANCELLED)

	@staticmethod
	def ask(
		message: str,
		*,
		title: str | None = None,
		label: str | None = None,
		default: str | None = None,
		placeholder: str | None = None,
		multiline: bool = False,
		max_length: int | None = None,
		pattern: str | None = None,
		timeout_ms: int | None = None,
	) -> TextResult:
		"""Asks for text: `name = Ui.ask("Host name?").value`. Use `Ui.secret` for a password."""
		_Limits.text("label", label, _Limits.MAX_LABEL)
		params = Ui.__params(message, title, timeout_ms, label=label, default=default, placeholder=placeholder, multiline=multiline or None, max_length=max_length, pattern=pattern)
		answer = DefaultClient.call("ui.input", params)
		return TextResult(Ui.__outcome(answer), answer.get("value"))

	@staticmethod
	def choose(
		options: Sequence[Option | Mapping[str, Any]],
		*,
		message: str | None = None,
		title: str | None = None,
		default: str | None = None,
		filter: bool = False,
		timeout_ms: int | None = None,
	) -> ChoiceResult:
		"""Asks for one entry of a list: `Ui.choose([Option("lab"), Option("prod", "Production")]).value`."""
		entries = Ui.__entries("options", options, _Limits.MIN_OPTIONS, _Limits.MAX_OPTIONS, False)
		answer = DefaultClient.call("ui.select", Ui.__params(message, title, timeout_ms, options=entries, default=default, filter=filter or None))
		return ChoiceResult(Ui.__outcome(answer), answer.get("value"))

	@staticmethod
	def checklist(
		options: Sequence[Option | Mapping[str, Any]],
		*,
		message: str | None = None,
		title: str | None = None,
		min: int | None = None,
		max: int | None = None,
		timeout_ms: int | None = None,
	) -> ChecklistResult:
		"""Asks which entries to check, `values` in option order: `Ui.checklist([Option("disk", checked=True)], min=1).values`."""
		entries = Ui.__entries("options", options, _Limits.MIN_OPTIONS, _Limits.MAX_OPTIONS, True)
		answer = DefaultClient.call("ui.checklist", Ui.__params(message, title, timeout_ms, options=entries, min=min, max=max))
		return ChecklistResult(Ui.__outcome(answer), tuple(answer.get("values") or ()))

	@staticmethod
	def form(
		fields: Sequence[Field | Mapping[str, Any]],
		*,
		message: str | None = None,
		title: str | None = None,
		submit_label: str | None = None,
		timeout_ms: int | None = None,
	) -> FormResult:
		"""Asks for several typed values at once: `Ui.form([Field("dry_run", FieldType.BOOLEAN, default=True)]).values["dry_run"]`."""
		_Limits.text("submit_label", submit_label, _Limits.MAX_LABEL)
		entries = Ui.__entries("fields", fields, _Limits.MIN_FIELDS, _Limits.MAX_FORM_FIELDS, False)
		answer = DefaultClient.call("ui.form", Ui.__params(message, title, timeout_ms, fields=entries, submit_label=submit_label))
		return FormResult(Ui.__outcome(answer), answer.get("values") or {})

	@staticmethod
	def __params(message: str | None, title: str | None, timeout_ms: int | None, **extra: Any) -> dict[str, Any]:
		_Limits.text("title", title, _Limits.MAX_TITLE)
		_Limits.text("message", message, _Limits.MAX_MESSAGE)
		return {key: value for key, value in {"message": message, "title": title, "timeout_ms": timeout_ms, **extra}.items() if value is not None}

	@staticmethod
	def __entries(name: str, entries: Sequence[Option | Field | Mapping[str, Any]], low: int, high: int, checkable: bool) -> list[dict[str, Any]]:
		_Limits.count(name, len(entries), low, high)
		return [entry.to_dict(checkable) if isinstance(entry, Option) else entry.to_dict() if isinstance(entry, Field) else dict(entry) for entry in entries]

	@staticmethod
	def __outcome(answer: Mapping[str, Any]) -> Outcome:
		return Outcome.SUBMITTED if answer["submitted"] else Outcome.CANCELLED


# endregion
