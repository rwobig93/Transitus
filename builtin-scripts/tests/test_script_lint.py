"""Lint pass over every built-in script (`builtin-scripts/linux/*.py`, and the manifest text of `builtin-scripts/inventory/*.py`): scopes, parameters, structure and forbidden constructs.
It passes with zero scripts; the synthetic scripts below prove each rule fails."""

# region Imports

# Python native packages
import ast
import re
import tempfile
import tomllib
import unittest
from collections.abc import Callable
from pathlib import Path

# Local packages
from transitus_sysadmin import ParamSpec, ParamType, SysadminTask
from transitus_sysadmin.params import DRY_RUN_DESCRIPTION, DRY_RUN_LABEL, DRY_RUN_ONLY
from transitus_sysadmin.testing import ScriptLoader

# endregion

# region Globals

SCRIPT_ROOT = Path(__file__).resolve().parents[1] / "linux"
INVENTORY_ROOT = SCRIPT_ROOT.parent / "inventory"
ALLOWED_API = frozenset({"sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"})
PARAMETER_TYPES = frozenset({"string", "integer", "number", "boolean", "choice", "multichoice"})
MAX_PARAMETERS = 32
MAX_DESCRIPTION = 200
MAX_FIELD_NAME = 64
MAX_CHOICES = 200
MAX_ANSWER = 4096
FORBIDDEN_TEXT = ("rm -rf", "curl ", "| sh", "--force", "wipefs -a", "-ff")
FORBIDDEN_CALLS = frozenset({"eval", "exec"})
CAPABILITIES_MARKER = "transitus:capabilities"
PARAMETERS_MARKER = "transitus:parameters"
SCRIPT_NAME = re.compile(r"^[0-9]{2}-[a-z0-9]+(?:-[a-z0-9]+)*\.py$")
# What each SDK call needs (`required_for` in crates/transitus-script/src/rpc/auth.rs). `run.*` needs none. A new call in `_binding.py` must be added here.
CALL_SCOPES = {
	"tabs.run_command": "tabs:exec",
	"tabs.send_keys": "tabs:write",
	"tabs.list": "tabs:read",
	"sessions.get": "sessions:read",
	"ui.confirm": "ui:prompt",
	"ui.select": "ui:prompt",
	"ui.checklist": "ui:prompt",
	"ui.input": "ui:prompt",
	"ui.secret": "ui:prompt",
	"run.set_progress": None,
	"run.set_result": None,
}
# The runner reads the tab (`tabs.list`, `sessions.get`) and runs the probe commands (`tabs.run_command`) for every script.
RUNNER_SCOPES = ("sessions:read", "tabs:read", "tabs:exec")
BINDING_PATH = SCRIPT_ROOT.parent / "lib" / "transitus_sysadmin" / "_binding.py"
DOCS_TABLE = SCRIPT_ROOT.parents[1] / "docs" / "user" / "builtin-scripts.md"

Reporter = Callable[[ast.AST | None, str], None]

# endregion


# region Classes


class ScriptLint:
	"""Checks one script's source; `check` returns the problems as `name:line: text` lines, none for a clean script."""

	def check(self, source: str, name: str = "script.py") -> list[str]:
		try:
			tree = ast.parse(source, filename=name)
		except SyntaxError as error:
			return [f"{name}:{error.lineno}: syntax error: {error.msg}"]
		problems: list[str] = []

		def report(node: ast.AST | None, text: str) -> None:
			problems.append(f"{name}:{getattr(node, 'lineno', 1)}: {text}")

		self.__manifest(source, tree, report)
		self.__parameters(source, report)
		self.__structure(tree, report)
		self.__constructs(tree, report)
		return problems

	@staticmethod
	def block(source: str, marker: str) -> str | None:
		"""The TOML text of the comment block after `marker` in the script's header, as the app reads it (blank lines and a shebang
		allowed first, then comment lines up to the first code line or the next marker)."""
		lines = source.splitlines()
		body: list[str] | None = None
		index = 0
		while index < len(lines):
			trimmed = lines[index].strip()
			index += 1
			if not trimmed or (index == 1 and trimmed.startswith("#!")):
				continue
			if not trimmed.startswith("#"):
				break
			if trimmed[1:].strip() != marker:
				continue
			body = []
			while index < len(lines) and lines[index].strip().startswith("#") and lines[index].strip()[1:].strip() not in (CAPABILITIES_MARKER, PARAMETERS_MARKER):
				body.append(lines[index].strip()[1:])
				index += 1
		return None if body is None else "\n".join(body)

	def __manifest(self, source: str, tree: ast.Module, report: "Reporter") -> None:
		text = self.block(source, CAPABILITIES_MARKER)
		if text is None:
			report(None, "no `transitus:capabilities` block: without an `api` list the run gets no token")
			return
		try:
			manifest = tomllib.loads(text)
		except tomllib.TOMLDecodeError as error:
			report(None, f"the capabilities block is not TOML: {error}")
			return
		api = manifest.get("api")
		if not isinstance(api, list) or not all(isinstance(scope, str) for scope in api):
			report(None, "the capabilities block needs `api = [...]` as a list of scope names")
			return
		for scope in api:
			if scope == "tabs:any":
				report(None, "`tabs:any` is never allowed: a built-in script acts on its own tab only")
			elif scope not in ALLOWED_API:
				report(None, f"scope `{scope}` is not one a built-in script may ask for ({', '.join(sorted(ALLOWED_API))})")
		if "tabs:write" in api and not any(self.__mutating(node) for node in ast.walk(tree)):
			report(None, "`tabs:write` is only for tasks with `mutating = True` (Ctrl-C recovery)")
		self.__scopes(tree, api, report)
		extra = sorted(set(manifest) - {"api"})
		if extra:
			report(None, f"Python scripts declare `api` scopes only, not {', '.join(extra)}")

	def __scopes(self, tree: ast.Module, api: list[str], report: "Reporter") -> None:
		"""Declared scopes must match what the script makes the SDK call: the runner always needs the tab and exec scopes, a mutating task
		interrupts with `tabs:write`, and a dialog opens for a `ctx.ui` call, a plan confirmation or the sudo password of a root command."""
		needed = {scope: "the runner reads the bound tab and runs commands on it" for scope in RUNNER_SCOPES}
		if any(self.__mutating(node) for node in ast.walk(tree)):
			needed["tabs:write"] = "a mutating task interrupts a running command with `tabs.send_keys`"
		prompt = self.__prompts(tree)
		if prompt is not None:
			needed["ui:prompt"] = prompt
		for scope, reason in needed.items():
			if scope not in api:
				report(None, f"scope `{scope}` is needed but not declared ({reason})")
		for scope in api:
			if scope in ALLOWED_API and scope not in needed:
				report(None, f"scope `{scope}` is declared but the script never needs it")

	@staticmethod
	def __prompts(tree: ast.Module) -> str | None:
		"""Why the script opens dialogs, or None. A mutating task confirms its plan; `ctx.ui` is a direct call; a command that needs root
		asks for the sudo password."""
		if any(ScriptLint.__mutating(node) for node in ast.walk(tree)):
			return "a mutating task asks to confirm its plan"
		for node in ast.walk(tree):
			if isinstance(node, ast.Attribute) and node.attr == "ui":
				return "it calls `ctx.ui`"
			if isinstance(node, ast.keyword) and node.arg == "needs_root" and not ScriptLint.__is_false(node.value):
				return "a command needs root, which may ask for the sudo password"
			if isinstance(node, ast.Assign | ast.AnnAssign) and node.value is not None and not ScriptLint.__is_false(node.value):
				targets = node.targets if isinstance(node, ast.Assign) else [node.target]
				if any(isinstance(target, ast.Name) and target.id in ("needs_root", "probe_needs_root") for target in targets):
					return "a step or the probe needs root, which may ask for the sudo password"
			if isinstance(node, ast.Call) and ScriptLint.__is_call(node, "write_file") and not any(keyword.arg == "needs_root" for keyword in node.keywords):
				return "`write_file` needs root by default"
		return None

	@staticmethod
	def __is_false(node: ast.expr) -> bool:
		return isinstance(node, ast.Constant) and node.value is False

	@staticmethod
	def __mutating(node: ast.AST) -> bool:
		if not isinstance(node, ast.ClassDef):
			return False
		for statement in node.body:
			if isinstance(statement, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "mutating" for target in statement.targets):
				return isinstance(statement.value, ast.Constant) and statement.value.value is True
			if isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name) and statement.target.id == "mutating":
				return isinstance(statement.value, ast.Constant) and statement.value.value is True
		return False

	@staticmethod
	def __description(description: object, report: "Reporter") -> None:
		if not isinstance(description, str) or not description.strip():
			report(None, "the parameters block needs a non-empty `description` (shown in the Properties window)")
		elif description != description.strip() or "\n" in description or "\r" in description:
			report(None, "the script description is one trimmed line")
		elif len(description) > MAX_DESCRIPTION:
			report(None, f"the script description is {len(description)} characters; at most {MAX_DESCRIPTION}")

	def __parameters(self, source: str, report: "Reporter") -> None:
		text = self.block(source, PARAMETERS_MARKER)
		if text is None:
			report(None, "no `transitus:parameters` block: it carries the script description")
			return
		try:
			block = tomllib.loads(text)
		except tomllib.TOMLDecodeError as error:
			report(None, f"the parameters block is not TOML: {error}")
			return
		self.__description(block.get("description"), report)
		declared = block.get("parameter", [])
		if not isinstance(declared, list) or not all(isinstance(parameter, dict) for parameter in declared):
			report(None, "the parameters block holds `[[parameter]]` tables")
			return
		if len(declared) > MAX_PARAMETERS:
			report(None, f"{len(declared)} parameters; at most {MAX_PARAMETERS}")
		names = [parameter.get("name") for parameter in declared]
		if len(set(map(str, names))) != len(names):
			report(None, "parameter names must be unique")
		for parameter in declared:
			kind = parameter.get("type")
			if kind == "secret":
				report(None, f"parameter `{parameter.get('name')}` is a secret: ask with `ui.secret` at run time instead")
			elif kind not in PARAMETER_TYPES:
				report(None, f"parameter `{parameter.get('name')}` has the type `{kind}`; use one of {', '.join(sorted(PARAMETER_TYPES))}")

	def __structure(self, tree: ast.Module, report: "Reporter") -> None:
		guard = next((node for node in tree.body if isinstance(node, ast.If) and self.__is_main_guard(node.test)), None)
		if guard is None:
			report(None, 'the file needs `if __name__ == "__main__":` around the call of main()')
		for node in tree.body:
			if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id == "main":
				report(node, 'main() runs on import; call it inside `if __name__ == "__main__":`')
		if not any(self.__is_call(node, "require_api") and isinstance(node, ast.Call) and node.args[:1] and ast.unparse(node.args[0]) == "1" for node in ast.walk(tree)):
			report(None, "the script must call `require_api(1)`")
		bodies = [tree.body] + [node.body for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
		if not any(body and self.__is_runner_exit(body[-1]) for body in bodies) and not (guard is not None and self.__is_runner_exit(guard.body[-1])):
			report(None, "the script must end in `sys.exit(SysadminRunner(...).run(...))`")

	@staticmethod
	def __is_main_guard(test: ast.expr) -> bool:
		return (
			isinstance(test, ast.Compare)
			and isinstance(test.left, ast.Name)
			and test.left.id == "__name__"
			and len(test.ops) == 1
			and isinstance(test.ops[0], ast.Eq)
			and len(test.comparators) == 1
			and isinstance(test.comparators[0], ast.Constant)
			and test.comparators[0].value == "__main__"
		)

	@staticmethod
	def __is_call(node: ast.AST, name: str) -> bool:
		if not isinstance(node, ast.Call):
			return False
		function = node.func
		return (isinstance(function, ast.Name) and function.id == name) or (isinstance(function, ast.Attribute) and function.attr == name)

	@classmethod
	def __is_runner_exit(cls, statement: ast.stmt) -> bool:
		if not (isinstance(statement, ast.Expr) and cls.__is_call(statement.value, "exit") and isinstance(statement.value, ast.Call)):
			return False
		argument = statement.value.args[0] if statement.value.args else None
		if not (isinstance(argument, ast.Call) and isinstance(argument.func, ast.Attribute) and argument.func.attr == "run"):
			return False
		return cls.__is_call(argument.func.value, "SysadminRunner")

	def __constructs(self, tree: ast.Module, report: "Reporter") -> None:
		for node in ast.walk(tree):
			if isinstance(node, ast.Import | ast.ImportFrom) and "subprocess" in self.__imported(node):
				report(node, "no `subprocess`: commands go through `Command` and the bound tab")
			elif isinstance(node, ast.Call):
				self.__call(node, report)
			elif isinstance(node, ast.Constant) and isinstance(node.value, str):
				# `| sh` is about a shell that runs what it is fed.
				value = node.value.replace("| sha256sum", "")
				for text in FORBIDDEN_TEXT:
					if text in value:
						report(node, f"the text `{text}` is not allowed in a built-in script")

	@staticmethod
	def __imported(node: ast.Import | ast.ImportFrom) -> set[str]:
		"""The top-level names an import statement brings in."""
		names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else [node.module or ""]
		return {name.split(".")[0] for name in names}

	def __call(self, node: ast.Call, report: "Reporter") -> None:
		function = node.func
		if any(keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True for keyword in node.keywords):
			report(node, "`shell=True` is not allowed")
		if isinstance(function, ast.Name) and function.id in FORBIDDEN_CALLS:
			report(node, f"`{function.id}()` is not allowed")
		if isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name):
			if function.value.id == "os" and function.attr == "system":
				report(node, "`os.system` is not allowed")
			if function.value.id == "Command" and function.attr == "sh":
				script = node.args[0] if node.args else next((keyword.value for keyword in node.keywords if keyword.arg == "script"), None)
				if not (isinstance(script, ast.Constant) and isinstance(script.value, str)):
					report(node, "the first argument of `Command.sh` must be a string literal; values travel as positional `$1`, `$2`")

	def check_path(self, path: Path) -> list[str]:
		problems = self.check(path.read_text(encoding="utf-8"), path.name)
		if SCRIPT_NAME.fullmatch(path.name) is None:
			problems.append(f"{path.name}:1: the file name must be `NN-slug.py` (two digits, lowercase words with hyphens)")
		return problems

	@staticmethod
	def slug_problems(source: str, name: str) -> list[str]:
		"""A script holds one module-level `SLUG` equal to the slug of its file name (`NN-<slug>.py`), and its task takes `slug = SLUG`."""
		tree = ast.parse(source, filename=name)
		expected = name[3:].removesuffix(".py")
		constants = [
			statement.value.value
			for statement in tree.body
			if isinstance(statement, ast.Assign)
			and any(isinstance(target, ast.Name) and target.id == "SLUG" for target in statement.targets)
			and isinstance(statement.value, ast.Constant)
			and isinstance(statement.value.value, str)
		]
		if constants != [expected]:
			return [f'{name}:1: the script needs one module-level `SLUG = "{expected}"`, the slug of its file name (found {constants})']
		uses = [
			node
			for node in ast.walk(tree)
			if isinstance(node, ast.Assign)
			and any(isinstance(target, ast.Name) and target.id == "slug" for target in node.targets)
			and isinstance(node.value, ast.Name)
			and node.value.id == "SLUG"
		]
		return [] if uses else [f"{name}:1: the task needs `slug = SLUG`"]


class ParameterLint:
	"""Compares the `transitus:parameters` block of a script with the `parameter_spec()` of its task: names, types, defaults, choices, bounds and
	`required`. `dry_run_only` is built into every task (`ParamSet` adds it), so the spec side never has to list it and the manifest side
	may declare it, as a boolean only; this is the one place that knows."""

	IMPLICIT = DRY_RUN_ONLY

	def compare(self, source: str, specs: list[ParamSpec], name: str = "script.py") -> list[str]:
		text = ScriptLint.block(source, PARAMETERS_MARKER)
		if text is None:
			return [f"{name}: no `transitus:parameters` block"]
		try:
			declared = tomllib.loads(text).get("parameter", [])
		except tomllib.TOMLDecodeError:
			return [f"{name}: the parameters block is not TOML"]
		manifest = {str(entry.get("name")): entry for entry in declared if isinstance(entry, dict)}
		coded = {spec.name: spec for spec in specs if spec.name != self.IMPLICIT}
		problems = [f"{name}: parameter `{key}` is in the manifest but not in parameter_spec()" for key in manifest if key not in coded and key != self.IMPLICIT]
		problems += [f"{name}: parameter `{key}` is in parameter_spec() but not in the manifest" for key in coded if key not in manifest]
		if self.IMPLICIT in manifest and manifest[self.IMPLICIT].get("type") != "boolean":
			problems.append(f"{name}: parameter `{self.IMPLICIT}` must be a boolean")
		for key, spec in coded.items():
			if key in manifest:
				problems += [f"{name}: parameter `{key}` {difference}" for difference in self.__differences(manifest[key], spec)]
		return problems

	@classmethod
	def __differences(cls, entry: dict[str, object], spec: ParamSpec) -> list[str]:
		found: list[str] = []
		if entry.get("type") != spec.type.value:
			found.append(f"is `{entry.get('type')}` in the manifest and `{spec.type.value}` in parameter_spec()")
		default = entry.get("default")
		if (None if default is None else cls.__text(default)) != spec.default:
			found.append(f"has the default {default!r} in the manifest and {spec.default!r} in parameter_spec()")
		choices = entry.get("choices")
		if tuple(choices if isinstance(choices, list) else ()) != spec.choices:
			found.append(f"has the choices {choices!r} in the manifest and {list(spec.choices)!r} in parameter_spec()")
		for key, limit in (("min", spec.minimum), ("max", spec.maximum)):
			value = entry.get(key)
			if (None if not isinstance(value, int | float) else float(value)) != (None if limit is None else float(limit)):
				found.append(f"has {key} {value!r} in the manifest and {limit!r} in parameter_spec()")
		if bool(entry.get("required", False)) != spec.required:
			found.append(f"has required {entry.get('required', False)!r} in the manifest and {spec.required!r} in parameter_spec()")
		return found

	@staticmethod
	def __text(value: object) -> str:
		"""The text form of a manifest default, as the runner would pass it (a multichoice list is comma separated)."""
		if isinstance(value, list):
			return ",".join(str(item) for item in value)
		return str(value).lower() if isinstance(value, bool) else str(value)

	@staticmethod
	def specs_of(path: Path) -> list[ParamSpec]:
		module = ScriptLoader.load(path.stem[3:])
		tasks = [value for value in vars(module).values() if isinstance(value, type) and issubclass(value, SysadminTask) and value.__module__ == module.__name__]
		return tasks[0]().parameter_spec() if tasks else []


class ManifestTextLint:
	"""Every parameter of the `transitus:parameters` block has a label and a description, `dry_run_only` carries the one shared label and description, and the block
	stays inside the limits the app's parameter parser enforces."""

	FIELD_NAME = re.compile(rf"[A-Za-z_][A-Za-z0-9_-]{{0,{MAX_FIELD_NAME - 1}}}")
	PARAMETER_KEYS = frozenset({"name", "type", "label", "description", "default", "required", "choices", "min", "max", "pattern", "max_length", "multiline"})
	BLOCK_KEYS = frozenset({"description", "ask", "parameter", "result_window"})

	def check(self, source: str, name: str = "script.py") -> list[str]:
		text = ScriptLint.block(source, PARAMETERS_MARKER)
		if text is None:
			return []
		try:
			block = tomllib.loads(text)
			declared = block.get("parameter", [])
		except tomllib.TOMLDecodeError:
			return []
		problems = [f"{name}: the parameters block has the unknown key `{unknown}`" for unknown in sorted(set(block) - self.BLOCK_KEYS)]
		script_description = block.get("description")
		if isinstance(script_description, str) and script_description.strip():
			problems += [f"{name}: the script description {problem}" for problem in self.sentence_problems(script_description, True)]
		for entry in declared:
			if not isinstance(entry, dict):
				continue
			key = entry.get("name")
			for field in ("label", "description"):
				value = entry.get(field)
				if not isinstance(value, str) or not value.strip():
					problems.append(f"{name}: parameter `{key}` needs a non-empty `{field}`")
				else:
					problems += [f"{name}: the {field} of parameter `{key}` {problem}" for problem in self.sentence_problems(value, field == "description")]
			if key == DRY_RUN_ONLY:
				for field, shared in (("label", DRY_RUN_LABEL), ("description", DRY_RUN_DESCRIPTION)):
					if entry.get(field) is not None and entry.get(field) != shared:
						problems.append(f"{name}: parameter `{key}` has the {field} {entry.get(field)!r}; use {shared!r}")
		return problems + self.limits(declared, name)

	@staticmethod
	def sentence_problems(text: str, sentences_allowed: bool) -> list[str]:
		"""A text is one trimmed line whose sentences start with a capital; a single sentence has no final period and several sentences each end with one.
		A label (`sentences_allowed` false) is never more than one sentence."""
		problems: list[str] = []
		if text != text.strip() or "\n" in text or "\r" in text:
			problems.append("is not one trimmed line")
		sentences = text.split(". ")
		for sentence in sentences:
			if not sentence[:1] or not (sentence[0].isupper() or sentence[0].isdigit()):
				problems.append(f"has the sentence `{sentence}` without a capital")
		if len(sentences) > 1 and not sentences_allowed:
			problems.append("has several sentences")
		elif len(sentences) > 1 and not text.endswith("."):
			problems.append("has several sentences and no final period")
		elif len(sentences) == 1 and text.endswith("."):
			problems.append("is one sentence and has a final period")
		return problems

	@classmethod
	def limits(cls, declared: list[object], name: str) -> list[str]:
		"""What the app's parameter parser (`Parameters::parse` and `FormField::validate`) refuses, so a script that would fail to load fails here."""
		problems: list[str] = []
		for entry in declared:
			if not isinstance(entry, dict):
				continue
			key = str(entry.get("name"))
			kind = entry.get("type")
			if cls.FIELD_NAME.fullmatch(key) is None:
				problems.append(f"{name}: parameter `{key}` has a name that does not match [A-Za-z_][A-Za-z0-9_-]{{0,{MAX_FIELD_NAME - 1}}}")
			for field in ("label", "description"):
				value = entry.get(field)
				if isinstance(value, str) and len(value) > MAX_DESCRIPTION:
					problems.append(f"{name}: parameter `{key}` has a {field} of {len(value)} characters; at most {MAX_DESCRIPTION}")
			for unknown in sorted(set(entry) - cls.PARAMETER_KEYS):
				problems.append(f"{name}: parameter `{key}` has the unknown key `{unknown}`")
			choices = entry.get("choices")
			if isinstance(choices, list):
				problems += cls.__choice_problems(choices, key, name)
			if kind in ("choice", "multichoice") and not isinstance(choices, list):
				problems.append(f"{name}: parameter `{key}` is a {kind} and needs `choices`")
			if choices is not None and kind not in ("choice", "multichoice"):
				problems.append(f"{name}: parameter `{key}` has `choices` but is not a choice or multichoice")
			if ("min" in entry or "max" in entry) and kind not in ("integer", "number"):
				problems.append(f"{name}: parameter `{key}` has min or max but is not an integer or number")
			low, high = entry.get("min"), entry.get("max")
			if isinstance(low, int | float) and isinstance(high, int | float) and low > high:
				problems.append(f"{name}: parameter `{key}` has min above max")
			if ("pattern" in entry or "multiline" in entry) and kind != "string":
				problems.append(f"{name}: parameter `{key}` has pattern or multiline but is not a string")
			if "max_length" in entry:
				length = entry["max_length"]
				if kind != "string":
					problems.append(f"{name}: parameter `{key}` has max_length but is not a string")
				elif not isinstance(length, int) or isinstance(length, bool) or not 1 <= length <= MAX_ANSWER:
					problems.append(f"{name}: parameter `{key}` has max_length {length!r}; use 1 to {MAX_ANSWER}")
			if kind == "boolean" and "required" in entry:
				problems.append(f"{name}: parameter `{key}` is a boolean and cannot be required")
		return problems

	@staticmethod
	def __choice_problems(choices: list[object], key: str, name: str) -> list[str]:
		problems: list[str] = []
		if not 1 <= len(choices) <= MAX_CHOICES:
			problems.append(f"{name}: parameter `{key}` has {len(choices)} choices; use 1 to {MAX_CHOICES}")
		seen: set[str] = set()
		for choice in choices:
			value = choice if isinstance(choice, str) else choice.get("value") if isinstance(choice, dict) else None
			label = choice.get("label") if isinstance(choice, dict) else None
			if not isinstance(value, str) or not value:
				problems.append(f"{name}: parameter `{key}` has a choice without a value")
				continue
			if len(value) > MAX_DESCRIPTION:
				problems.append(f"{name}: parameter `{key}` has the choice `{value[:20]}...` of {len(value)} characters; at most {MAX_DESCRIPTION}")
			if "," in value:
				problems.append(f"{name}: parameter `{key}` has the choice `{value}` with a comma")
			if value in seen:
				problems.append(f"{name}: parameter `{key}` has the choice `{value}` twice")
			seen.add(value)
			if isinstance(label, str) and len(label) > MAX_DESCRIPTION:
				problems.append(f"{name}: parameter `{key}` has the label of choice `{value}` of {len(label)} characters; at most {MAX_DESCRIPTION}")
		return problems


class DocsLint:
	"""Compares the parameter names of each script's `transitus:parameters` block with the `Main parameters` column of the scripts table of
	the user documentation, so the two cannot drift. The table has one row per script: script, what it does, changes things, needs root,
	main parameters, systems."""

	ROW = re.compile(r"^\| `(?P<script>[0-9]{2}-[a-z0-9-]+)` \|(?P<cells>.*)\|\s*$")
	CELLS = 5
	PARAMETERS_CELL = 3

	def documented(self, table: str) -> dict[str, set[str]]:
		"""The parameter names of each script row of the scripts table (rows with another number of columns are other tables)."""
		found: dict[str, set[str]] = {}
		for line in table.splitlines():
			match = self.ROW.match(line)
			if match is None:
				continue
			cells = match.group("cells").split("|")
			if len(cells) == self.CELLS:
				found[match.group("script")] = set(re.findall(r"`([a-z_]+)`", cells[self.PARAMETERS_CELL]))
		return found

	def declared(self, source: str) -> set[str]:
		text = ScriptLint.block(source, PARAMETERS_MARKER) or ""
		return {str(entry.get("name")) for entry in tomllib.loads(text).get("parameter", []) if isinstance(entry, dict)}

	def compare(self, table: str, sources: dict[str, str]) -> list[str]:
		documented = self.documented(table)
		problems = [f"{script}: the scripts table has no row" for script in sources if script not in documented]
		problems += [f"{script}: the scripts table has a row but there is no script" for script in documented if script not in sources]
		for script, source in sources.items():
			if script not in documented:
				continue
			declared = self.declared(source)
			problems += [f"{script}: parameter `{name}` is in the manifest but not in the docs row" for name in sorted(declared - documented[script])]
			problems += [f"{script}: parameter `{name}` is in the docs row but not in the manifest" for name in sorted(documented[script] - declared)]
		return problems


# endregion

# region Samples

CLEAN = """#!/usr/bin/env python3
# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Sample script for the lint rules"
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# description = "Show the plan and stop before anything is changed"
# [[parameter]]
# name = "mode"
# type = "choice"
# choices = ["a", "b"]
# label = "Mode"
# description = "How to run"

import sys

from transitus_sysadmin import Command, Plan, SysadminRunner, SysadminTask, require_api


class Sample(SysadminTask):
	slug = "sample"
	mutating = True

	def build_plan(self, ctx):
		ctx.run(Command.sh("df -h | tail -n 1", mutates=False))
		ctx.run(Command.sh('test -d "$1"', "/var", mutates=False))
		return Plan([])


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(Sample()))


if __name__ == "__main__":
	main()
"""

# endregion


# region Classes


class ScriptLintTests(unittest.TestCase):
	def problems(self, source: str) -> list[str]:
		return ScriptLint().check(source)

	def broken(self, old: str, new: str) -> list[str]:
		self.assertIn(old, CLEAN)
		return self.problems(CLEAN.replace(old, new))

	def assertProblem(self, problems: list[str], text: str) -> None:
		self.assertTrue(any(text in problem for problem in problems), f"{text!r} not found in {problems}")

	def test_a_clean_script_passes(self) -> None:
		self.assertEqual(self.problems(CLEAN), [])

	def test_every_script_passes(self) -> None:
		for path in sorted(SCRIPT_ROOT.glob("*.py")):
			with self.subTest(script=path.name):
				self.assertEqual(ScriptLint().check_path(path), [])

	def test_every_script_declares_its_slug_once_and_its_task_uses_it(self) -> None:
		for path in sorted(SCRIPT_ROOT.glob("*.py")):
			with self.subTest(script=path.name):
				self.assertEqual(ScriptLint.slug_problems(path.read_text(encoding="utf-8"), path.name), [])

	def test_a_slug_that_differs_from_the_file_name_or_is_not_used_is_reported(self) -> None:
		source = 'SLUG = "sample"\n\n\nclass Task:\n\tslug = SLUG\n'
		self.assertEqual(ScriptLint.slug_problems(source, "10-sample.py"), [])
		self.assertProblem(ScriptLint.slug_problems(source, "10-other.py"), 'SLUG = "other"')
		self.assertProblem(ScriptLint.slug_problems(source.replace('SLUG = "sample"\n', ""), "10-sample.py"), "found []")
		self.assertProblem(ScriptLint.slug_problems(source.replace("slug = SLUG", 'slug = "sample"'), "10-sample.py"), "slug = SLUG")

	def test_a_file_name_must_be_numbered_and_hyphenated(self) -> None:
		self.assertEqual(ScriptLint().check_path(self.__written("01-lvm-expand.py")), [])
		self.assertProblem(ScriptLint().check_path(self.__written("lvm_expand.py")), "file name")

	def test_scopes_outside_the_allowed_set_fail(self) -> None:
		self.assertProblem(self.broken('"ui:prompt", "tabs:write"]', '"ui:prompt", "tabs:any"]'), "tabs:any")
		self.assertProblem(self.broken('"ui:prompt", "tabs:write"]', '"ui:prompt", "vault:read"]'), "vault:read")
		self.assertProblem(self.broken("# api = ", '# exec = ["ssh"]\n# api = '), "not exec")

	def test_tabs_write_needs_a_mutating_task(self) -> None:
		self.assertProblem(self.broken("mutating = True", "mutating = False"), "tabs:write")
		read_only = CLEAN.replace("mutating = True", "mutating = False").replace(', "ui:prompt", "tabs:write"', "")
		self.assertEqual(self.problems(read_only), [])

	def test_a_scope_the_script_needs_must_be_declared(self) -> None:
		self.assertProblem(self.broken('"tabs:exec", ', ""), "`tabs:exec` is needed but not declared")
		self.assertProblem(self.broken('"tabs:read", ', ""), "`tabs:read` is needed but not declared")
		self.assertProblem(self.broken('"sessions:read", ', ""), "`sessions:read` is needed but not declared")
		self.assertProblem(self.broken(', "tabs:write"]', "]"), "`tabs:write` is needed but not declared")
		self.assertProblem(self.broken(', "ui:prompt"', ""), "`ui:prompt` is needed but not declared")

	def test_a_declared_scope_the_script_never_needs_is_reported(self) -> None:
		read_only = CLEAN.replace("mutating = True", "mutating = False")
		self.assertProblem(self.problems(read_only), "`tabs:write` is declared but the script never needs it")
		self.assertProblem(self.problems(read_only), "`ui:prompt` is declared but the script never needs it")

	def test_a_dialog_call_or_a_root_command_needs_the_prompt_scope(self) -> None:
		read_only = CLEAN.replace("mutating = True", "mutating = False").replace(', "tabs:write"', "")
		for statement in ('ctx.ui.confirm("go?")', 'Command.argv("id", mutates=False, needs_root=True)', 'Command.write_file("/etc/x", ["a"])', "probe_needs_root = True"):
			with self.subTest(statement=statement):
				self.assertEqual(self.problems(read_only.replace("\t\treturn Plan([])", f"\t\t{statement}\n\t\treturn Plan([])")), [])
		prompting = read_only.replace(', "ui:prompt"', "").replace("\t\treturn Plan([])", '\t\tctx.ui.confirm("go?")\n\t\treturn Plan([])')
		self.assertProblem(self.problems(prompting), "`ui:prompt` is needed")

	def test_every_sdk_call_has_a_known_scope(self) -> None:
		calls = set(re.findall(r"self\.__client\.([a-z_]+\.[a-z_]+)\(", BINDING_PATH.read_text(encoding="utf-8")))
		self.assertEqual(sorted(calls - CALL_SCOPES.keys()), [], "add the scope of a new SDK call to CALL_SCOPES and the lint rules")

	def test_the_manifest_must_match_parameter_spec(self) -> None:
		def compare(source: str, specs: list[ParamSpec]) -> list[str]:
			return ParameterLint().compare(source, specs)

		clean_specs = [ParamSpec("mode", ParamType.CHOICE, default="a", choices=("a", "b"))]
		manifest = CLEAN.replace('# type = "choice"', '# type = "choice"\n# default = "a"')
		self.assertEqual(compare(manifest, clean_specs), [])
		self.assertEqual(compare(manifest, clean_specs + [ParamSpec("dry_run_only", ParamType.BOOLEAN, default="false")]), [])
		self.assertProblem(compare(manifest, []), "`mode` is in the manifest but not in parameter_spec()")
		self.assertProblem(compare(manifest, clean_specs + [ParamSpec("extra", ParamType.STRING)]), "`extra` is in parameter_spec() but not in the manifest")
		self.assertProblem(compare(manifest, [ParamSpec("mode", ParamType.STRING, default="a", choices=("a", "b"))]), "is `choice` in the manifest and `string`")
		self.assertProblem(compare(manifest, [ParamSpec("mode", ParamType.CHOICE, default="b", choices=("a", "b"))]), "default 'a' in the manifest and 'b'")
		self.assertProblem(compare(manifest, [ParamSpec("mode", ParamType.CHOICE, default="a", choices=("a",))]), "the choices")
		self.assertProblem(compare(manifest, [ParamSpec("mode", ParamType.CHOICE, default="a", choices=("a", "b"), minimum=1)]), "min None in the manifest and 1")
		self.assertProblem(compare(manifest, [ParamSpec("mode", ParamType.CHOICE, default="a", choices=("a", "b"), required=True)]), "required")
		self.assertProblem(compare(manifest.replace('# name = "dry_run_only"\n# type = "boolean"', '# name = "dry_run_only"\n# type = "string"'), clean_specs), "must be a boolean")

	def test_every_script_manifest_matches_its_parameter_spec(self) -> None:
		for path in sorted(SCRIPT_ROOT.glob("*.py")):
			with self.subTest(script=path.name):
				source = path.read_text(encoding="utf-8")
				self.assertEqual(ParameterLint().compare(source, ParameterLint.specs_of(path), path.name), [])

	def test_the_docs_row_of_every_script_lists_exactly_its_manifest_parameters(self) -> None:
		if not DOCS_TABLE.is_file():
			self.skipTest("the user documentation is not part of this checkout")
		sources = {path.stem: path.read_text(encoding="utf-8") for path in sorted(SCRIPT_ROOT.glob("*.py"))}
		self.assertEqual(DocsLint().compare(DOCS_TABLE.read_text(encoding="utf-8"), sources), [])

	def test_a_docs_row_that_drifts_from_the_manifest_is_reported(self) -> None:
		source = CLEAN
		row = "| `10-sample` | Does a thing | Yes | Yes | `mode`, `dry_run_only` | RHEL |"
		table = f"| Script | What | Changes | Root | Parameters | Systems |\n| --- | --- | --- | --- | --- | --- |\n{row}\n| `10-sample` | Typed phrase | You type |\n"
		self.assertEqual(DocsLint().compare(table, {"10-sample": source}), [])
		self.assertProblem(DocsLint().compare(table.replace("`mode`, ", ""), {"10-sample": source}), "parameter `mode` is in the manifest but not in the docs row")
		self.assertProblem(DocsLint().compare(table.replace("`mode`", "`mode`, `extra`"), {"10-sample": source}), "parameter `extra` is in the docs row but not in the manifest")
		self.assertProblem(DocsLint().compare(table, {"10-sample": source, "11-other": source}), "11-other: the scripts table has no row")
		self.assertProblem(DocsLint().compare(table, {}), "10-sample: the scripts table has a row but there is no script")

	def manifest_problems(self, source: str) -> list[str]:
		return ManifestTextLint().check(source)

	def test_a_clean_manifest_has_no_text_problems(self) -> None:
		self.assertEqual(self.manifest_problems(CLEAN), [])

	def test_a_parameter_without_a_label_or_description_is_reported(self) -> None:
		self.assertProblem(self.manifest_problems(CLEAN.replace('# label = "Mode"\n', "")), "parameter `mode` needs a non-empty `label`")
		self.assertProblem(self.manifest_problems(CLEAN.replace('# description = "How to run"\n', "")), "parameter `mode` needs a non-empty `description`")
		self.assertProblem(self.manifest_problems(CLEAN.replace('# label = "Mode"', '# label = "  "')), "parameter `mode` needs a non-empty `label`")

	def test_text_longer_than_the_app_accepts_is_reported(self) -> None:
		self.assertProblem(self.manifest_problems(CLEAN.replace('"How to run"', f'"{"D" * 201}"')), "parameter `mode` has a description of 201 characters; at most 200")
		self.assertProblem(self.manifest_problems(CLEAN.replace('"Mode"', f'"{"l" * 201}"')), "parameter `mode` has a label of 201 characters")
		self.assertEqual(self.manifest_problems(CLEAN.replace('"How to run"', f'"{"D" * 200}"')), [])

	CHOICE = '# type = "choice"\n# choices = ["a", "b"]'

	def test_a_parameter_the_app_refuses_is_reported(self) -> None:
		cases = (
			('# name = "mode"', '# name = "1mode"', "name that does not match"),
			(self.CHOICE, '# type = "choice"\n# choices = ["a", "a"]', "`a` twice"),
			(self.CHOICE, '# type = "choice"\n# choices = ["a,b"]', "with a comma"),
			(self.CHOICE, '# type = "choice"\n# choices = []', "0 choices"),
			(self.CHOICE, '# type = "choice"\n# choices = [{ value = "a", label = "' + "x" * 201 + '" }]', "label of choice `a`"),
			(self.CHOICE, '# type = "choice"\n# choices = ["' + "x" * 201 + '"]', "of 201 characters"),
			(self.CHOICE, '# type = "multichoice"', "needs `choices`"),
			(self.CHOICE, '# type = "string"\n# choices = ["a"]', "has `choices`"),
			(self.CHOICE, '# type = "string"\n# min = 1', "min or max"),
			(self.CHOICE, '# type = "integer"\n# min = 5\n# max = 1', "min above max"),
			(self.CHOICE, '# type = "integer"\n# pattern = "a"', "pattern or multiline"),
			(self.CHOICE, '# type = "string"\n# max_length = 5000', "max_length 5000"),
			(self.CHOICE, '# type = "integer"\n# max_length = 5', "max_length but"),
			(self.CHOICE, '# type = "boolean"\n# required = true', "cannot be required"),
			(self.CHOICE, '# type = "string"\n# colour = "red"', "unknown key `colour`"),
		)
		for old, new, text in cases:
			with self.subTest(text=text):
				self.assertProblem(self.manifest_problems(CLEAN.replace(old, new)), text)
		self.assertProblem(self.manifest_problems(CLEAN.replace("# [[parameter]]", '# colour = "red"\n# [[parameter]]', 1)), "unknown key `colour`")

	def test_a_dry_run_label_or_description_that_differs_is_reported(self) -> None:
		self.assertProblem(self.manifest_problems(CLEAN.replace('# label = "Dry run only"', '# label = "Plan only"')), "`dry_run_only` has the label 'Plan only'")
		self.assertProblem(
			self.manifest_problems(CLEAN.replace(DRY_RUN_DESCRIPTION, "Show the plan, then stop.")), "`dry_run_only` has the description 'Show the plan, then stop.'"
		)
		self.assertProblem(self.manifest_problems(CLEAN.replace('# label = "Dry run only"\n', "")), "parameter `dry_run_only` needs a non-empty `label`")

	def test_manifest_text_sentence_rules_are_reported_for_every_text(self) -> None:
		script = '# description = "Sample script for the lint rules"'
		label = '# label = "Mode"'
		description = '# description = "How to run"'
		cases = (
			(script, '# description = "Ends with a period."', "script description is one sentence and has a final period"),
			(script, '# description = "One. Two"', "script description has several sentences and no final period"),
			(script, '# description = "One. two."', "script description has the sentence `two.` without a capital"),
			(script, '# description = "lower case"', "script description has the sentence `lower case` without a capital"),
			(label, '# label = "Mode."', "label of parameter `mode` is one sentence and has a final period"),
			(label, '# label = "mode"', "label of parameter `mode` has the sentence `mode` without a capital"),
			(label, '# label = "Mode. Other."', "label of parameter `mode` has several sentences"),
			(description, '# description = "How to run."', "description of parameter `mode` is one sentence and has a final period"),
			(description, '# description = "How to run. Then stop"', "description of parameter `mode` has several sentences and no final period"),
			(description, '# description = "How to run. then stop."', "description of parameter `mode` has the sentence `then stop.` without a capital"),
			(description, '# description = "how to run"', "description of parameter `mode` has the sentence `how to run` without a capital"),
			(description, '# description = " How to run"', "description of parameter `mode` is not one trimmed line"),
			(description, '# description = "How to run\\nnow"', "description of parameter `mode` is not one trimmed line"),
		)
		for old, new, text in cases:
			with self.subTest(text=text):
				self.assertProblem(self.manifest_problems(CLEAN.replace(old, new)), text)
		self.assertEqual(self.manifest_problems(CLEAN.replace(script, '# description = "One. Two."').replace(description, '# description = "Run it. 2 modes exist."')), [])

	def test_every_script_manifest_text_is_complete_and_shared(self) -> None:
		for path in sorted(SCRIPT_ROOT.glob("*.py")):
			with self.subTest(script=path.name):
				self.assertEqual(ManifestTextLint().check(path.read_text(encoding="utf-8"), path.name), [])

	def test_every_inventory_script_manifest_text_is_complete(self) -> None:
		paths = sorted(INVENTORY_ROOT.glob("*.py"))
		self.assertEqual([path.name for path in paths], ["inventory_nautobot.py", "inventory_netbox.py"])
		for path in paths:
			with self.subTest(script=path.name):
				self.assertEqual(ManifestTextLint().check(path.read_text(encoding="utf-8"), path.name), [])

	def test_a_script_without_a_manifest_fails(self) -> None:
		self.assertProblem(self.broken("# transitus:capabilities", "# nothing"), "no `transitus:capabilities` block")

	def test_parameter_rules(self) -> None:
		self.assertProblem(self.broken('# type = "choice"', '# type = "secret"'), "is a secret")
		self.assertProblem(self.broken('# type = "choice"', '# type = "date"'), "`date`")
		self.assertProblem(self.broken('# name = "mode"', '# name = "dry_run_only"'), "unique")
		many = "".join(f'# [[parameter]]\n# name = "p{number}"\n# type = "string"\n' for number in range(33))
		self.assertProblem(self.broken('# [[parameter]]\n# name = "dry_run_only"', many + '# [[parameter]]\n# name = "dry_run_only"'), "parameters; at most 32")
		self.assertProblem(self.broken('# type = "choice"', "# type = "), "not TOML")

	def test_the_description_rules(self) -> None:
		line = '# description = "Sample script for the lint rules"'
		self.assertProblem(self.broken(line + "\n", ""), "non-empty `description`")
		self.assertProblem(self.broken(line, '# description = "  "'), "non-empty `description`")
		self.assertProblem(self.broken(line, '# description = " padded"'), "one trimmed line")
		self.assertProblem(self.broken(line, '# description = "two\\nlines"'), "one trimmed line")
		self.assertProblem(self.broken(line, f'# description = "{"D" * 201}"'), "at most 200")
		self.assertEqual(self.broken(line, f'# description = "{"d" * 200}"'), [])

	def test_a_script_without_a_parameters_block_fails(self) -> None:
		self.assertProblem(self.broken("# transitus:parameters", "# nothing"), "no `transitus:parameters` block")

	def test_main_must_be_guarded_and_the_runner_must_end_the_script(self) -> None:
		self.assertProblem(self.broken('if __name__ == "__main__":\n\tmain()', "main()"), "__main__")
		self.assertProblem(self.broken("\trequire_api(1)\n", ""), "require_api(1)")
		self.assertProblem(self.broken("\trequire_api(1)\n", "\trequire_api(2)\n"), "require_api(1)")
		self.assertProblem(self.broken("\tsys.exit(SysadminRunner().run(Sample()))", "\tSysadminRunner().run(Sample())"), "sys.exit")
		self.assertProblem(self.broken("\tsys.exit(SysadminRunner().run(Sample()))", "\tsys.exit(0)"), "sys.exit")

	def test_unsafe_constructs_fail(self) -> None:
		for statement, text in (
			('subprocess.run("ls", shell=True)', "shell=True"),
			('os.system("ls")', "os.system"),
			("import subprocess", "subprocess"),
			("from subprocess import run", "subprocess"),
			('eval("1")', "eval"),
			('exec("x = 1")', "exec"),
			('Command.argv("sh", "-c", "rm -rf /tmp/x", mutates=True)', "rm -rf"),
			('Command.argv("curl", "-s", "x", mutates=False); y = "curl http://x"', "curl "),
			('y = "wget x | sh"', "| sh"),
			('y = "dnf install --force"', "--force"),
			('y = "wipefs -a /dev/sdb"', "wipefs -a"),
			('y = "pvcreate -ff /dev/sdb"', "-ff"),
		):
			with self.subTest(statement=statement):
				self.assertProblem(self.broken("\t\treturn Plan([])", f"\t\t{statement}\n\t\treturn Plan([])"), text)

	def test_command_sh_needs_a_literal_script(self) -> None:
		for argument in ("script", 'f"echo {1}"', '"echo " + "x"', "ctx.params.script"):
			with self.subTest(argument=argument):
				self.assertProblem(self.broken('Command.sh("df -h | tail -n 1", mutates=False)', f"Command.sh({argument}, mutates=False)"), "string literal")
		self.assertProblem(self.broken('Command.sh("df -h | tail -n 1", mutates=False)', "Command.sh(mutates=False)"), "string literal")
		self.assertEqual(self.broken('Command.sh("df -h | tail -n 1", mutates=False)', 'Command.sh("echo " "a", mutates=False)'), [])

	def test_a_syntax_error_is_reported(self) -> None:
		self.assertProblem(self.problems("def broken(:\n"), "syntax error")

	def __written(self, name: str) -> Path:
		folder = tempfile.TemporaryDirectory(prefix="transitus-lint-")
		self.addCleanup(folder.cleanup)
		path = Path(folder.name) / name
		path.write_text(CLEAN, encoding="utf-8")
		return path


# endregion
