"""Asks the user to pick from a list when a parameter was left empty, with one wording for the dialog title, the cancel and the unattended refusal."""

# region Imports

# Python native packages
from collections.abc import Sequence

# Local packages
from .errors import CancelledError, RefusedError
from .protocols import Choice
from .task import TaskContext

# endregion

__all__ = ["ListPicker"]


# region Classes


class ListPicker:
	"""Picks from `options` through `ctx.ui` when a parameter has no value, else keeps the value. Closing the dialog ends the run as cancelled; a run
	nobody can answer (the dialog refuses) or an empty list is refused naming the parameter that supplies the value."""

	@classmethod
	def one(cls, ctx: TaskContext, param: str, current: str | None, options: Sequence[Choice], *, question: str, title: str, default: str | None = None) -> str:
		if current:
			return current
		cls.__require(param, options)
		try:
			answer = ctx.ui.select(question, options, title=title, default=default)
		except RefusedError as error:
			raise cls.__unattended(param, error) from None
		if answer is None:
			raise cls.__cancelled(param)
		return answer

	@classmethod
	def many(
		cls,
		ctx: TaskContext,
		param: str,
		current: Sequence[str],
		options: Sequence[Choice],
		*,
		question: str,
		title: str,
		minimum: int | None = None,
		maximum: int | None = None,
	) -> tuple[str, ...]:
		if current:
			return tuple(current)
		cls.__require(param, options)
		try:
			answer = ctx.ui.checklist(question, options, title=title, minimum=minimum, maximum=maximum)
		except RefusedError as error:
			raise cls.__unattended(param, error) from None
		if answer is None:
			raise cls.__cancelled(param)
		return tuple(answer)

	@staticmethod
	def __require(param: str, options: Sequence[Choice]) -> None:
		if not any(not option.disabled for option in options):
			raise RefusedError(f"nothing to choose from for `{param}`; pass `{param}=...`")

	@staticmethod
	def __unattended(param: str, error: RefusedError) -> RefusedError:
		return RefusedError(f"`{param}` is empty and nobody can pick it in this run ({error}); pass `{param}=...`")

	@staticmethod
	def __cancelled(param: str) -> CancelledError:
		return CancelledError(f"no value was picked for `{param}`")


# endregion
