"""Secret handles: what a script holds for a secret the user typed into Transitus, which never sends the secret itself."""

# region Imports

# Python native packages
from typing import Any, NoReturn, Self, SupportsIndex

# endregion

# region Globals

PLACEHOLDER = "<secret>"

# endregion


# region Classes


class SecretHandle(str):
	"""Stands for a secret the user typed into `ui.secret` or a `secret` form field; Transitus keeps the secret for this run only.

	It prints, formats and represents as `<secret>`, cannot be joined to other text and cannot be pickled. JSON still encodes the handle itself,
	so pass it as the `secret_input` handle of `tabs.run_command`, which types the secret into the command. It means nothing outside its run.
	"""

	__slots__ = ()

	def __repr__(self) -> str:
		return PLACEHOLDER

	def __str__(self) -> str:
		return PLACEHOLDER

	def __format__(self, spec: str) -> str:
		return format(PLACEHOLDER, spec)

	def __add__(self, other: object) -> NoReturn:
		raise TypeError("a secret handle cannot be joined to text; pass it as the secret_input handle of tabs.run_command or the passphrase of export.write and import.apply")

	def __radd__(self, other: object) -> NoReturn:
		raise TypeError("a secret handle cannot be joined to text; pass it as the secret_input handle of tabs.run_command or the passphrase of export.write and import.apply")

	def __reduce__(self) -> NoReturn:
		raise TypeError("a secret handle cannot be pickled")

	def __reduce_ex__(self, protocol: SupportsIndex) -> NoReturn:
		raise TypeError("a secret handle cannot be pickled")

	def __copy__(self) -> Self:
		return self

	def __deepcopy__(self, memo: dict[int, Any]) -> Self:
		return self


class HandleSlots:
	"""Where a call's result holds secret handles, read from the call's own params: `handle` of `ui.secret` and the values of a `ui.form`'s
	`secret` fields."""

	@staticmethod
	def wrap(method: str, params: dict[str, Any], result: Any) -> Any:
		"""`result` with every handle it holds as a `SecretHandle`; every other value is left as it is."""
		if not isinstance(result, dict):
			return result
		if method == "ui.secret" and isinstance(result.get("handle"), str):
			result["handle"] = SecretHandle(result["handle"])
		values = result.get("values")
		if method == "ui.form" and isinstance(values, dict):
			for field in params.get("fields") or []:
				name = field.get("name") if isinstance(field, dict) else None
				if isinstance(field, dict) and field.get("type") == "secret" and isinstance(values.get(name), str):
					values[name] = SecretHandle(values[name])
		return result


# endregion
