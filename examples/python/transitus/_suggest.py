# region Imports

# Python native packages
import difflib
import keyword
import re
from pathlib import Path

# endregion


# region Classes


class ApiNames:
	"""The namespaces and functions listed in the generated stubs (`api.pyi`), read once, for "did you mean" hints that need no server round trip."""

	__names: dict[str, tuple[str, ...]] | None = None

	@classmethod
	def suggest(cls, method: str) -> str | None:
		"""The closest valid `namespace.function` to `method`, or `None` when nothing is close or the stubs are missing."""
		names = cls.__load()
		namespace, _, function = method.partition(".")
		if namespace in names:
			close = difflib.get_close_matches(function, names[namespace], n=1)
			return f"{namespace}.{close[0]}" if close else None
		close = difflib.get_close_matches(namespace, names, n=1)
		if not close:
			return None
		return f"{close[0]}.{function}" if function in names[close[0]] else close[0]

	@classmethod
	def __load(cls) -> dict[str, tuple[str, ...]]:
		if cls.__names is None:
			cls.__names = cls.__parse(Path(__file__).with_name("api.pyi"))
		return cls.__names

	@staticmethod
	def __parse(stub: Path) -> dict[str, tuple[str, ...]]:
		try:
			lines = stub.read_text(encoding="utf-8").splitlines()
		except OSError:
			return {}
		# `Transitus` lists `sessions: TransitusSessions`; each `TransitusSessions` class lists its functions as `def list(self, ...)`.
		namespace_classes: dict[str, str] = {}
		functions: dict[str, list[str]] = {}
		current: str | None = None
		for line in lines:
			if line.startswith("class "):
				current = line.removeprefix("class ").split("(")[0].rstrip(":")
				functions.setdefault(current, [])
			elif current == "Transitus":
				match = re.match(r"\t(\w+): (Transitus\w+)$", line)
				if match:
					namespace_classes[match.group(1)] = match.group(2)
			elif current is not None:
				match = re.match(r"\tdef (\w+)\(self", line)
				if match:
					functions[current].append(match.group(1))
		return {
			(name[:-1] if name.endswith("_") and keyword.iskeyword(name[:-1]) else name): tuple(functions.get(class_name, ()))
			for name, class_name in namespace_classes.items()
		}


# endregion
