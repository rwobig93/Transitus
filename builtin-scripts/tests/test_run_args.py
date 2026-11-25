"""Built-in scripts read their parameters from `Run.args`, the arguments file the Python runner writes, and fall back to the `name=value`
words of `sys.argv` only when the runner gave none. For every built-in manifest both sources give the same values and the same errors."""

# region Imports

# Python native packages
import json
import os
import tempfile
import tomllib
import unittest
from collections.abc import Mapping
from pathlib import Path
from unittest import mock

# Non-native packages
from transitus import Run, RunArgs

# Local packages
from transitus_sysadmin import ExitCode, Outcome, Params, ParamSet, ParamSpec, SysadminRunner, ValidationError

from .core.test_runner import Clock, FileStep, Harness, SampleTask
from .test_script_lint import PARAMETERS_MARKER, SCRIPT_ROOT, ParameterLint, ScriptLint

# endregion


# region Classes


class RunnerArgs:
	"""Writes an arguments file the way crates/transitus-script/src/python/run_args.rs does."""

	def __init__(self, folder: Path) -> None:
		self.__folder = folder
		self.__count = 0

	@staticmethod
	def text(value: object) -> str:
		"""A manifest default as the host passes it (`FormValue::to_arg`)."""
		if isinstance(value, bool):
			return "true" if value else "false"
		if isinstance(value, list):
			return ",".join(str(item) for item in value)
		return str(value)

	def write(self, text: Mapping[str, str], typed: Mapping[str, object] | None = None) -> RunArgs:
		self.__count += 1
		path = self.__folder / f"args-{self.__count}.json"
		path.write_text(json.dumps({"version": RunArgs.VERSION, "text": dict(text), "typed": dict(typed if typed is not None else text)}), encoding="utf-8")
		return RunArgs(path)


class Outcomes:
	"""What a parse gave: the value of every spec, or the error's text."""

	@staticmethod
	def of(specs: list[ParamSpec], parse: Mapping[str, str] | list[str]) -> object:
		parser = ParamSet(specs)
		try:
			params = parser.parse_args(parse) if isinstance(parse, Mapping) else parser.parse(parse)
		except ValidationError as error:
			return ("error", str(error))
		return ("values", Outcomes.values(parser, params))

	@staticmethod
	def values(parser: ParamSet, params: Params) -> dict[str, object]:
		return {spec.name: params.raw(spec.name) for spec in parser.specs}


class BuiltinManifestTests(unittest.TestCase):
	"""Every built-in script: its manifest defaults, sent through the arguments file, parse as the same `sys.argv` words do."""

	def setUp(self) -> None:
		folder = tempfile.TemporaryDirectory()
		self.addCleanup(folder.cleanup)
		self.files = RunnerArgs(Path(folder.name))

	def test_run_args_and_argv_parse_alike_for_every_builtin_manifest(self) -> None:
		scripts = sorted(SCRIPT_ROOT.glob("[0-9][0-9]-*.py"))
		self.assertTrue(scripts, "no built-in scripts found")
		for path in scripts:
			block = ScriptLint.block(path.read_text(encoding="utf-8"), PARAMETERS_MARKER)
			self.assertIsNotNone(block, path.name)
			assert block is not None
			declared = [entry for entry in tomllib.loads(block).get("parameter", []) if isinstance(entry, dict)]
			defaults = {str(entry["name"]): RunnerArgs.text(entry["default"]) for entry in declared if "default" in entry}
			specs = ParameterLint.specs_of(path)
			cases: dict[str, dict[str, str]] = {
				"defaults": defaults,
				"nothing given": {},
				"plan only": {**defaults, "dry_run_only": "true"},
				"unknown name": {**defaults, "not_a_parameter": "1"},
			}
			for label, text in cases.items():
				with self.subTest(script=path.name, case=label):
					words = [f"{name}={value}" for name, value in text.items()]
					self.assertEqual(Outcomes.of(specs, self.files.write(text).texts), Outcomes.of(specs, words))

	def test_a_missing_required_parameter_fails_alike(self) -> None:
		specs = [ParamSpec("domain", required=True)]
		with self.assertRaises(ValidationError) as from_argv:
			ParamSet(specs).parse([])
		with self.assertRaises(ValidationError) as from_args:
			ParamSet(specs).parse_args(self.files.write({}).texts)
		self.assertEqual(str(from_args.exception), str(from_argv.exception))
		self.assertEqual(str(from_args.exception), "parameter `domain` is required")


class RunnerSourceTests(unittest.TestCase):
	"""Where `SysadminRunner()` without `argv` takes the parameters from."""

	def setUp(self) -> None:
		folder = tempfile.TemporaryDirectory()
		self.addCleanup(folder.cleanup)
		self.folder = Path(folder.name)
		self.files = RunnerArgs(self.folder)

	@staticmethod
	def run_without_argv(args: RunArgs, argv: list[str]) -> tuple[ExitCode, Harness]:
		harness = Harness()
		runner = SysadminRunner(harness.binding, clock=Clock(), out=harness.log.append)
		with mock.patch.object(Run, "args", args), mock.patch("sys.argv", argv):
			return runner.run(SampleTask([FileStep("a")])), harness

	def test_run_args_wins_over_argv(self) -> None:
		code, harness = self.run_without_argv(self.files.write({"dry_run_only": "true"}, {"dry_run_only": True}), ["script.py", "dry_run_only=false"])
		self.assertEqual(code, ExitCode.OK)
		self.assertIn(f"Outcome: {Outcome.DRY_RUN_ONLY}", harness.text)
		self.assertEqual(harness.mutating(), [])

	def test_without_run_args_the_argv_words_are_read(self) -> None:
		with mock.patch.dict(os.environ) as environment:
			environment.pop(RunArgs.FILE_ENV, None)
			code, harness = self.run_without_argv(RunArgs(), ["script.py", "dry_run_only=true"])
		self.assertEqual(code, ExitCode.OK)
		self.assertIn(f"Outcome: {Outcome.DRY_RUN_ONLY}", harness.text)

	def test_a_bad_run_args_value_is_refused_like_a_bad_word(self) -> None:
		code, harness = self.run_without_argv(self.files.write({"dry_run_only": "yes"}), ["script.py"])
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertEqual(harness.ui.prompts, [])

	def test_an_unreadable_arguments_file_refuses_the_run_unchanged(self) -> None:
		code, harness = self.run_without_argv(RunArgs(self.folder / "absent.json"), ["script.py", "dry_run_only=true"])
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertIn("cannot read the run's arguments", harness.text)
		self.assertEqual(harness.mutating(), [])


# endregion


if __name__ == "__main__":
	unittest.main()
