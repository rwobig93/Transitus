"""Lint pass over every built-in script (`builtin-scripts/linux/*.py`): scopes, parameters, structure and forbidden constructs.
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

# endregion

# region Globals

SCRIPT_ROOT = Path(__file__).resolve().parents[1] / "linux"
ALLOWED_API = frozenset({"sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"})
PARAMETER_TYPES = frozenset({"string", "integer", "number", "boolean", "choice", "multichoice"})
MAX_PARAMETERS = 32
MAX_DESCRIPTION = 200
FORBIDDEN_TEXT = ("rm -rf", "curl ", "| sh", "--force", "wipefs -a", "-ff")
FORBIDDEN_CALLS = frozenset({"eval", "exec"})
CAPABILITIES_MARKER = "transitus:capabilities"
PARAMETERS_MARKER = "transitus:parameters"
SCRIPT_NAME = re.compile(r"^[0-9]{2}-[a-z0-9]+(?:-[a-z0-9]+)*\.py$")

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
		extra = sorted(set(manifest) - {"api"})
		if extra:
			report(None, f"Python scripts declare `api` scopes only, not {', '.join(extra)}")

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
		elif description.endswith("."):
			report(None, "the script description has no trailing period")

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
				for text in FORBIDDEN_TEXT:
					if text in node.value:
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
# [[parameter]]
# name = "mode"
# type = "choice"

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

	def test_a_file_name_must_be_numbered_and_hyphenated(self) -> None:
		self.assertEqual(ScriptLint().check_path(self.__written("01-lvm-expand.py")), [])
		self.assertProblem(ScriptLint().check_path(self.__written("lvm_expand.py")), "file name")

	def test_scopes_outside_the_allowed_set_fail(self) -> None:
		self.assertProblem(self.broken('"ui:prompt", "tabs:write"]', '"ui:prompt", "tabs:any"]'), "tabs:any")
		self.assertProblem(self.broken('"ui:prompt", "tabs:write"]', '"ui:prompt", "vault:read"]'), "vault:read")
		self.assertProblem(self.broken("# api = ", '# exec = ["ssh"]\n# api = '), "not exec")

	def test_tabs_write_needs_a_mutating_task(self) -> None:
		self.assertProblem(self.broken("mutating = True", "mutating = False"), "tabs:write")
		read_only = CLEAN.replace("mutating = True", "mutating = False").replace(', "tabs:write"', "")
		self.assertEqual(self.problems(read_only), [])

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
		self.assertProblem(self.broken(line, f'# description = "{"d" * 201}"'), "at most 200")
		self.assertProblem(self.broken(line, '# description = "Ends with a period."'), "trailing period")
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
