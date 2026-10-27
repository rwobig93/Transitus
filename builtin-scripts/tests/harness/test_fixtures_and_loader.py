# region Imports

# Python native packages
import sys
import tempfile
import unittest
from pathlib import Path

# Local packages
from transitus_sysadmin import Command, HostFacts, HostProbe
from transitus_sysadmin.testing import DISTROS, FIXTURE_ROOT, CommandTable, FakeRemote, FixtureError, FixtureSet, Harness, ProbeOutput, ScriptLoader, UnexpectedCommand

# endregion

# region Globals

DF = "command: df -B1 --output=size,avail /\nexit: 0\nsource: authored\n\n         1B-blocks          Avail\n       21464350720    20390000000\n"

# endregion


# region Classes


class FixtureCase(unittest.TestCase):
	def folder(self) -> Path:
		temp = tempfile.TemporaryDirectory(prefix="transitus-fixtures-")
		self.addCleanup(temp.cleanup)
		return Path(temp.name)

	def fixtures(self, distro: str, slug: str, **files: str) -> Path:
		root = self.folder()
		(root / distro / slug).mkdir(parents=True)
		for name, text in files.items():
			(root / distro / slug / f"{name}.txt").write_bytes(text.encode("utf-8"))
		return root


class FixtureSetTests(FixtureCase):
	def test_a_fixture_answers_its_exact_command_with_the_output_verbatim(self) -> None:
		root = self.fixtures("rhel9", "lvm-expand", df=DF)
		fixtures = FixtureSet.load("rhel9", "lvm-expand", root)
		(fixture,) = fixtures.fixtures
		self.assertEqual((fixture.command, fixture.is_regex, fixture.exit_code, fixture.source), ("df -B1 --output=size,avail /", False, 0, "authored"))
		remote = FakeRemote(fixtures.install(CommandTable()))
		result = remote.run(Command.argv("df", "-B1", "--output=size,avail", "/", mutates=False))
		self.assertEqual(result.output, "         1B-blocks          Avail\n       21464350720    20390000000\n")
		with self.assertRaises(UnexpectedCommand):
			remote.run(Command.argv("df", "-B1", "--output=size,avail", "/var", mutates=False))

	def test_a_set_is_read_once_per_distro_script_and_root(self) -> None:
		root = self.fixtures("rhel9", "x", a=DF)
		first = FixtureSet.load("rhel9", "x", root)
		self.assertIs(FixtureSet.load("rhel9", "x", root), first)
		(root / "rhel9" / "x" / "b.txt").write_bytes(DF.encode("utf-8"))
		self.assertEqual(len(FixtureSet.load("rhel9", "x", root).fixtures), 1)
		other = self.fixtures("rhel9", "x", a=DF)
		self.assertIsNot(FixtureSet.load("rhel9", "x", other), first)
		self.assertIs(FixtureSet.load("rhel9", "lvm-expand"), FixtureSet.load("rhel9", "lvm-expand"))

	def test_a_regex_command_and_a_failing_exit_code(self) -> None:
		root = self.fixtures("debian12", "x", grep="command: re:^grep -c .* /etc/fstab$\nexit: 1\n\n")
		remote = FakeRemote(FixtureSet.load("debian12", "x", root).install(CommandTable()))
		result = remote.run(Command.argv("grep", "-c", "ext4", "/etc/fstab", mutates=False))
		self.assertEqual((result.exit_code, result.output), (1, ""))

	def test_output_keeps_blank_lines_and_a_missing_final_newline(self) -> None:
		root = self.fixtures("sles15", "x", a="command: lsblk\nexit: 0\n\nfirst\n\nthird")
		self.assertEqual(FixtureSet.load("sles15", "x", root).fixtures[0].output, "first\n\nthird")

	def test_the_source_defaults_to_authored_and_may_be_captured(self) -> None:
		root = self.fixtures("rhel9", "x", a="command: a\nexit: 0\n\n", b="command: b\nexit: 0\nsource: captured\n\n")
		self.assertEqual([fixture.source for fixture in FixtureSet.load("rhel9", "x", root).fixtures], ["authored", "captured"])

	def test_the_image_header_is_read_and_defaults_to_empty(self) -> None:
		root = self.fixtures("rhel9", "x", a="command: a\nexit: 0\n\n", b="command: b\nexit: 0\nsource: captured\nimage: registry.example/os:1@sha256:" + "a" * 64 + "\n\n")
		self.assertEqual([fixture.image for fixture in FixtureSet.load("rhel9", "x", root).fixtures], ["", "registry.example/os:1@sha256:" + "a" * 64])

	def test_every_captured_fixture_names_the_image_digest_it_was_recorded_on(self) -> None:
		captured = 0
		for path in sorted(FIXTURE_ROOT.rglob("*.txt")):
			header = path.read_text(encoding="utf-8").split("\n\n", 1)[0]
			if "source: captured" not in header.splitlines():
				continue
			captured += 1
			images = [line for line in header.splitlines() if line.startswith("image: ")]
			self.assertEqual(len(images), 1, f"{path.relative_to(FIXTURE_ROOT)} is captured but names no image")
			self.assertRegex(images[0], r"@sha256:[0-9a-f]{64}$", str(path.relative_to(FIXTURE_ROOT)))
		self.assertGreater(captured, 0)

	def test_a_malformed_header_is_rejected(self) -> None:
		for name, text in {
			"no command": "exit: 0\n\nout",
			"no exit": "command: ls\n\nout",
			"exit not a number": "command: ls\nexit: ok\n\nout",
			"unknown key": "command: ls\nexit: 0\nnote: x\n\nout",
			"no separator": "command ls\nexit: 0\n\nout",
			"duplicate key": "command: ls\ncommand: pwd\nexit: 0\n\nout",
			"no blank line": "command: ls\nexit: 0",
			"empty command": "command: \nexit: 0\n\n",
			"bad source": "command: ls\nexit: 0\nsource: guessed\n\n",
		}.items():
			with self.subTest(case=name), self.assertRaises(FixtureError):
				FixtureSet.load("rhel9", "x", self.fixtures("rhel9", "x", bad=text))

	def test_an_unknown_distro_or_an_empty_folder_is_rejected(self) -> None:
		with self.assertRaises(FixtureError):
			FixtureSet.load("arch", "x", self.fixtures("rhel9", "x", a=DF))
		with self.assertRaises(FixtureError):
			FixtureSet.load("rhel9", "missing", self.folder())
		self.assertEqual(DISTROS, ("rhel9", "fedora41", "debian12", "ubuntu2404", "sles15"))


class ProbeOutputTests(unittest.TestCase):
	def test_each_distro_probes_to_its_family_and_package_manager(self) -> None:
		expected = {"rhel9": ("rhel", "dnf"), "fedora41": ("rhel", "dnf5"), "debian12": ("debian", "apt-get"), "ubuntu2404": ("debian", "apt-get"), "sles15": ("suse", "zypper")}
		for distro, (family, manager) in expected.items():
			with self.subTest(distro=distro):
				facts = HostProbe.run(FakeRemote(probe=ProbeOutput(distro)))
				self.assertEqual((str(facts.family), str(facts.package_manager)), (family, manager))

	def test_the_probe_output_parses_to_the_chosen_user_and_shell(self) -> None:
		facts = HostFacts.parse(ProbeOutput("debian12", uid=0, user="root", shell="zsh").text())
		self.assertEqual((facts.uid, facts.user, facts.shell, facts.version_id), (0, "root", "zsh", "12"))

	def test_an_unknown_distro_is_a_harness_error(self) -> None:
		with self.assertRaises(AssertionError):
			ProbeOutput("arch").text()

	def test_a_harness_run_uses_the_distro(self) -> None:
		self.assertEqual(HostProbe.run(Harness(distro="ubuntu2404").remote).distro_id, "ubuntu")


class ScriptLoaderTests(unittest.TestCase):
	def write(self, name: str, text: str) -> Path:
		temp = tempfile.TemporaryDirectory(prefix="transitus-scripts-")
		self.addCleanup(temp.cleanup)
		(Path(temp.name) / name).write_text(text, encoding="utf-8")
		return Path(temp.name)

	def test_a_hyphen_named_script_loads_without_running_main(self) -> None:
		root = self.write(
			"01-lvm-expand.py",
			'import dataclasses\n\nVALUE = 7\n\n\n@dataclasses.dataclass\nclass Plan:\n\tsize: int = 1\n\n\ndef main() -> None:\n\traise SystemExit(3)\n\n\nif __name__ == "__main__":\n\tmain()\n',
		)
		module = ScriptLoader.load("lvm-expand", root)
		self.assertEqual(module.VALUE, 7)
		self.assertEqual(module.Plan().size, 1)
		self.assertTrue(callable(module.main))
		self.assertIn(module.__name__, sys.modules)
		self.assertEqual(ScriptLoader.path_of("lvm-expand", root).name, "01-lvm-expand.py")

	def test_a_missing_or_ambiguous_script_or_a_bad_slug_is_rejected(self) -> None:
		root = self.write("01-a.py", "")
		(root / "02-a.py").write_text("")
		with self.assertRaises(FixtureError):
			ScriptLoader.load("a", root)
		with self.assertRaises(FixtureError):
			ScriptLoader.load("missing", root)
		for slug in ("../x", "A", "a b", ""):
			with self.subTest(slug=slug), self.assertRaises(FixtureError):
				ScriptLoader.path_of(slug, root)

	def test_a_script_that_fails_at_import_is_not_left_loaded(self) -> None:
		root = self.write("03-broken.py", "raise RuntimeError('boom')\n")
		with self.assertRaises(RuntimeError):
			ScriptLoader.load("broken", root)
		self.assertNotIn("builtin_script_broken", sys.modules)


# endregion
