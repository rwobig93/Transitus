"""Tests of `Run.args`, the run's arguments file the Python runner writes, without a server. The file shape is the one
crates/transitus-script/src/python/run_args.rs writes."""

# region Imports

# Python native packages
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any, ClassVar
from unittest import mock

# Local packages
from transitus import Run, RunArgs, TransitusError

# endregion


# region Classes


class RunArgsTests(unittest.TestCase):
	TEXT: ClassVar[dict[str, str]] = {"retries": "3", "ratio": "0.25", "dry_run": "true", "sections": "cpu,disk", "none_of": "", "credential": "sec_0123", "extra": "7"}
	TYPED: ClassVar[dict[str, Any]] = {"retries": 3, "ratio": 0.25, "dry_run": True, "sections": ["cpu", "disk"], "none_of": [], "credential": "sec_0123", "extra": "7"}

	def setUp(self) -> None:
		folder = tempfile.TemporaryDirectory()
		self.addCleanup(folder.cleanup)
		self.folder = Path(folder.name)

	def write(self, data: object) -> Path:
		path = self.folder / "args.json"
		path.write_text(json.dumps(data), encoding="utf-8")
		return path

	def test_declared_parameters_have_their_declared_types(self) -> None:
		args = RunArgs(self.write({"version": 1, "text": self.TEXT, "typed": self.TYPED}))

		self.assertTrue(args.supplied)
		self.assertEqual(args["retries"], 3)
		self.assertIsInstance(args["retries"], int)
		self.assertEqual(args["ratio"], 0.25)
		self.assertIs(args["dry_run"], True)
		self.assertEqual(args["sections"], ("cpu", "disk"))
		self.assertEqual(args["none_of"], ())
		self.assertEqual(args["credential"], "sec_0123")
		self.assertEqual(args["extra"], "7")
		self.assertEqual(dict(args.texts), self.TEXT)
		self.assertEqual(set(args), set(self.TEXT))

	def test_the_mappings_are_read_only(self) -> None:
		args = RunArgs(self.write({"version": 1, "text": self.TEXT, "typed": self.TYPED}))

		with self.assertRaises(TypeError):
			args["retries"] = 4  # type: ignore[index]
		with self.assertRaises(TypeError):
			args.texts["retries"] = "4"  # type: ignore[index]

	def test_a_value_without_a_usable_type_is_its_text(self) -> None:
		args = RunArgs(self.write({"version": 1, "text": {"a": "1", "b": "x,y", "c": "z"}, "typed": {"a": None, "b": [1, 2]}}))

		self.assertEqual(dict(args), {"a": "1", "b": "x,y", "c": "z"})

	def test_without_typed_values_every_value_is_its_text(self) -> None:
		self.assertEqual(dict(RunArgs(self.write({"version": 1, "text": {"a": "1"}}))), {"a": "1"})

	def test_a_script_transitus_did_not_start_has_no_arguments(self) -> None:
		with mock.patch.dict(os.environ, clear=False) as environment:
			environment.pop(RunArgs.FILE_ENV, None)
			args = RunArgs()

			self.assertFalse(args.supplied)
			self.assertEqual(dict(args), {})
			self.assertEqual(dict(args.texts), {})

	def test_the_runner_names_the_file_in_the_environment(self) -> None:
		path = self.write({"version": 1, "text": {"host": "core-sw1"}, "typed": {"host": "core-sw1"}})
		with mock.patch.dict(os.environ, {RunArgs.FILE_ENV: str(path)}):
			self.assertEqual(dict(RunArgs()), {"host": "core-sw1"})

	def test_run_args_is_a_run_args_mapping(self) -> None:
		self.assertIsInstance(Run.args, RunArgs)

	def test_a_missing_or_foreign_file_fails_loudly(self) -> None:
		cases: list[tuple[str, Path]] = [
			("missing", self.folder / "absent.json"),
			("newer version", self.write({"version": 2, "text": {}})),
		]
		for label, path in cases:
			with self.subTest(label), self.assertRaises(TransitusError):
				dict(RunArgs(path))
		broken = self.folder / "broken.json"
		broken.write_text("{", encoding="utf-8")
		with self.assertRaises(TransitusError):
			self.assertTrue(RunArgs(broken).supplied)
		with self.assertRaises(TransitusError):
			dict(RunArgs(self.write({"version": 1, "text": {"a": 1}})))


# endregion


if __name__ == "__main__":
	unittest.main()
