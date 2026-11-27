"""Reads the `transitus:parameters` block of a built-in script, so a test can compare the wording a user sees with the shared definitions."""

# region Imports

# Python native packages
import tomllib
from typing import Any

# Local packages
from transitus_sysadmin.testing import ScriptLoader

from .test_script_lint import PARAMETERS_MARKER, ScriptLint

# endregion


# region Classes


class ScriptManifest:
	"""The declared parameters of one script by name (`ScriptManifest("lvm-expand").parameter("grow_by")["label"]`), as the app reads them."""

	def __init__(self, slug: str) -> None:
		text = ScriptLint.block(ScriptLoader.path_of(slug).read_text(encoding="utf-8"), PARAMETERS_MARKER) or ""
		self.__parameters: dict[str, dict[str, Any]] = {str(entry["name"]): entry for entry in tomllib.loads(text).get("parameter", [])}

	@property
	def names(self) -> list[str]:
		"""The parameter names in the order the app shows them."""
		return list(self.__parameters)

	def parameter(self, name: str) -> dict[str, Any]:
		return self.__parameters[name]


# endregion
