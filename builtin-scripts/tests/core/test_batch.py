# region Imports

# Python native packages
import os
import shutil
import subprocess
import unittest
from typing import cast

# Local packages
from transitus_sysadmin import (
	BatchedReads,
	BatchOutput,
	BatchRead,
	Command,
	CommandResult,
	ExitCode,
	Plan,
	PrivilegeMode,
	StepFailedError,
	SysadminTask,
	TaskContext,
	ToolCheck,
	ValidationError,
)
from transitus_sysadmin.command import MAX_LINE_BYTES
from transitus_sysadmin.testing import CommandTable, FakeRemote, Harness

# endregion

# region Globals

SHELLS = [name for name in ("sh", "bash", "dash", "zsh") if shutil.which(name)]
TRICKY = "it's $(touch /nonexistent) `id` 'quoted' ; done"

# endregion


# region Classes


class ShellRunner:
	"""Runs a command in a real local shell, rendered as the tab would get it (no root)."""

	def __init__(self, shell: str) -> None:
		self.shell = shell
		self.lines: list[str] = []

	def run(self, command: Command) -> CommandResult:
		line = command.render(PrivilegeMode.NONE)
		self.lines.append(line)
		done = subprocess.run([self.shell, "-c", line], capture_output=True, text=True, encoding="utf-8", timeout=30, check=False)
		return CommandResult(done.returncode, done.stdout + done.stderr)


def sample_batch() -> BatchRead:
	return (
		BatchRead()
		.add("lines", Command.argv("printf", "a\\nb\\n", mutates=False))
		.add("tricky", Command.argv("printf", "%s", TRICKY, mutates=False))
		.add("failing", Command.sh('echo "$1"; echo oops >&2; exit 3', "one two", mutates=False))
		.add("empty", Command.argv("true", mutates=False))
		.add("missing", Command.argv("transitus-no-such-program", mutates=False))
	)


@unittest.skipUnless(SHELLS, "no POSIX shell on this machine")
class RealShellBatchTests(unittest.TestCase):
	def test_a_part_cannot_answer_for_a_part_of_another_group(self) -> None:
		forged = Command.argv("printf", "@@=0\\n@@other\\nforged\\n@@=0\\n", mutates=False)
		groups = [[("mine", forged)], [("other", Command.argv("echo", "real", mutates=False))]]
		results = BatchedReads.run_groups(cast(TaskContext, ShellRunner(SHELLS[0])), groups, needs_root=False, progress=False)
		self.assertEqual(results["other"], CommandResult(0, "real"))

	def test_every_part_comes_back_in_its_own_section_with_its_status(self) -> None:
		for shell in SHELLS:
			with self.subTest(shell=shell):
				runner = ShellRunner(shell)
				output = sample_batch().run(runner)
				self.assertEqual(len(runner.lines), 1)
				self.assertTrue(output.complete)
				self.assertEqual(output.get("lines"), CommandResult(0, "a\nb"))
				self.assertEqual(output.get("tricky"), CommandResult(0, TRICKY), "a value never becomes shell text")
				self.assertEqual(output.get("failing"), CommandResult(3, "one two\noops"))
				self.assertEqual(output.get("empty"), CommandResult(0, ""))
				missing = output.get("missing")
				assert missing is not None
				self.assertEqual(missing.exit_code, 127)
				self.assertEqual(output.output_of("lines"), "a\nb")
				with self.assertRaisesRegex(StepFailedError, r"`echo` failed \(exit 3\)"):
					output.output_of("failing")

	def test_the_tool_check_finds_installed_programs_only(self) -> None:
		for shell in SHELLS:
			with self.subTest(shell=shell):
				runner = ShellRunner(shell)
				self.assertEqual(ToolCheck.found(runner, ["sh", "transitus-no-such-program", "sh"]), frozenset({"sh"}))
				self.assertEqual(len(runner.lines), 1)

	def test_a_tool_check_runs_inside_a_batch(self) -> None:
		runner = ShellRunner(SHELLS[0])
		output = BatchRead().add("tools", ToolCheck.command(["sh", "transitus-no-such-program"])).add("lines", Command.argv("printf", "x", mutates=False)).run(runner)
		self.assertEqual(ToolCheck.parse(output.output_of("tools"), ["sh", "transitus-no-such-program"]), frozenset({"sh"}))
		self.assertEqual(output.output_of("lines"), "x")


class BatchReadTests(unittest.TestCase):
	def test_only_plain_reads_with_the_batchs_privilege_are_taken(self) -> None:
		read = Command.argv("lsblk", mutates=False)
		for name, command, batch in (
			("bad name", read, BatchRead()),
			("end", read, BatchRead()),
			("ok", Command.argv("rm", "/x", mutates=True), BatchRead()),
			("ok", Command.argv("apt-get", "update", mutates=False, refresh=True), BatchRead()),
			("ok", Command.argv("pvs", mutates=False, needs_root=True), BatchRead()),
			("ok", read, BatchRead(needs_root=True)),
		):
			with self.subTest(name=name, command=command.display()), self.assertRaises(ValidationError):
				batch.add(name, command)
		with self.assertRaises(ValidationError):
			BatchRead().add("a", read).add("a", read)
		with self.assertRaises(ValidationError):
			BatchRead().command()

	def test_the_command_is_one_read_with_the_parts_timeouts_and_round_trips(self) -> None:
		batch = BatchRead(needs_root=True).add("pvs", Command.argv("pvs", "--reportformat", "json", mutates=False, needs_root=True, timeout_s=60))
		batch.add("vgs", Command.sh('vgs "$1"', "vg0", mutates=False, needs_root=True, timeout_s=30))
		command = batch.command()
		self.assertFalse(command.mutates)
		self.assertTrue(command.needs_root)
		self.assertEqual(command.timeout_s, 90)
		self.assertEqual(batch.names, ("pvs", "vgs"))
		self.assertEqual(BatchRead.split(command.words), [("pvs", ("pvs", "--reportformat", "json")), ("vgs", ("sh", "-c", 'vgs "$1"', "transitus-sh", "vg0"))])
		self.assertEqual(BatchRead.describe(command), "batch: pvs --reportformat json; sh -c 'vgs \"$1\"' transitus-sh vg0")
		self.assertEqual(BatchRead.head_of(command), "pvs, vgs")
		self.assertIsNone(BatchRead.split(Command.argv("pvs", mutates=False).words))
		self.assertIsNone(BatchRead.describe(Command.argv("pvs", mutates=False)))

	def test_a_cut_output_leaves_the_later_parts_without_a_result(self) -> None:
		heads = {"one": "lsblk", "two": "pvs"}
		output = BatchOutput.parse(CommandResult(0, "@@one\r\nfirst\r\n\r\n@@=0\r\n@@two\r\npart of", truncated=True), heads)
		self.assertFalse(output.complete)
		self.assertEqual(output.get("one"), CommandResult(0, "first", truncated=True))
		self.assertIsNone(output.get("two"))
		with self.assertRaisesRegex(StepFailedError, "`pvs` did not run"):
			output.output_of("two")

	def test_no_section_at_all_is_a_failure(self) -> None:
		class Silent:
			def run(self, command: Command) -> CommandResult:
				return CommandResult(127, "sh: not found")

		with self.assertRaisesRegex(StepFailedError, "printed no answer"):
			BatchRead().add("a", Command.argv("lsblk", mutates=False)).run(Silent())


class UserBatchTests(unittest.TestCase):
	@staticmethod
	def read(user: str | None) -> Command:
		command = Command.argv("test", "-f", "/x", mutates=False, needs_root=True)
		return command if user is None else command.as_user(user)

	def test_the_whole_batch_runs_once_as_the_user_of_its_parts(self) -> None:
		batch = BatchRead(needs_root=True).add("a", self.read("bob")).add("b", self.read("bob"))
		command = batch.command()
		self.assertEqual(command.run_as, "bob")
		self.assertEqual(command.render(PrivilegeMode.ROOT).count("runuser"), 1)
		self.assertEqual(BatchRead.describe(command), "batch as bob: test -f /x; test -f /x")
		for other in ("alice", None):
			with self.subTest(other=other), self.assertRaisesRegex(ValidationError, "another user"):
				batch.add("c", self.read(other))

	def test_a_user_batch_stopped_before_any_section_fails_each_part(self) -> None:
		class Stopped:
			def run(self, command: Command) -> CommandResult:
				return CommandResult(124, "")

		output = BatchRead(needs_root=True).add("a", self.read("bob")).add("b", self.read("bob")).run(Stopped())
		self.assertFalse(output.complete)
		self.assertEqual([output.get("a"), output.get("b")], [CommandResult(124, "")] * 2)

	def test_a_user_batch_that_claims_success_without_a_section_has_no_results(self) -> None:
		class Silenced:
			def run(self, command: Command) -> CommandResult:
				return CommandResult(0, "")

		output = BatchRead(needs_root=True).add("a", self.read("bob")).add("b", self.read("bob")).run(Silenced())
		self.assertFalse(output.complete)
		self.assertEqual([output.get("a"), output.get("b")], [None, None])

	def test_the_line_of_a_full_user_batch_stays_within_the_limit(self) -> None:
		parts = [(f"part{number}", Command.argv("test", "-f", f"/home/bob/{number}{'x' * 90}", mutates=False, needs_root=True).as_user("bob")) for number in range(40)]
		chunks = BatchedReads.chunks(parts)
		self.assertGreater(len(chunks), 1)
		for chunk in chunks:
			batch = BatchRead(needs_root=True)
			for name, command in chunk:
				batch.add(name, command)
			self.assertLessEqual(len(batch.command().render(PrivilegeMode.SUDO_CACHED).encode()), MAX_LINE_BYTES)

	@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("runuser"), "needs root and runuser")
	def test_a_user_batch_really_runs_as_that_user(self) -> None:
		batch = BatchRead(needs_root=True)
		batch.add("who", Command.argv("id", "-un", mutates=False).as_user("nobody"))
		batch.add("failing", Command.sh("echo oops >&2; exit 3", mutates=False).as_user("nobody"))
		runner = ShellRunner(SHELLS[0])
		done = subprocess.run([runner.shell, "-c", batch.command().render(PrivilegeMode.ROOT)], capture_output=True, text=True, timeout=30, check=False)
		output = BatchOutput.parse(CommandResult(done.returncode, done.stdout), {"who": "id", "failing": "echo"})
		self.assertTrue(output.complete, done.stdout + done.stderr)
		self.assertEqual(output.get("who"), CommandResult(0, "nobody"))
		self.assertEqual(output.get("failing"), CommandResult(3, "oops"))


class FakeBatchTests(unittest.TestCase):
	def test_the_fake_tab_answers_each_part_from_the_table_as_one_command(self) -> None:
		table = CommandTable().add_exact("lsblk -J", CommandResult(0, '{"blockdevices": []}\n')).add_exact("findmnt /", CommandResult(1, ""))
		remote = FakeRemote(table)
		output = BatchRead().add("disks", Command.argv("lsblk", "-J", mutates=False)).add("root", Command.argv("findmnt", "/", mutates=False)).run(remote)
		self.assertTrue(output.complete)
		self.assertEqual(output.get("disks"), CommandResult(0, '{"blockdevices": []}'))
		self.assertEqual(output.get("root"), CommandResult(1, ""))
		self.assertEqual(len(remote.calls), 1)
		self.assertEqual(len(remote.log.runs()), 1)

	def test_a_part_that_would_hang_makes_the_batch_time_out(self) -> None:
		table = CommandTable().add_exact("lsblk", CommandResult(None, "", timed_out=True))
		result = FakeRemote(table).run(BatchRead().add("disks", Command.argv("lsblk", mutates=False)).command())
		self.assertTrue(result.timed_out)

	def test_the_run_log_names_the_parts_of_a_batch(self) -> None:
		class BatchTask(SysadminTask):
			slug = "batch"
			title = "Batch"

			def probe(self, ctx: TaskContext) -> None:
				self.output = BatchRead().add("disks", Command.argv("lsblk", "-J", mutates=False)).run(ctx)

			def build_plan(self, ctx: TaskContext) -> Plan:
				return Plan([])

		harness = Harness()
		harness.table.add_exact("lsblk -J", CommandResult(0, "{}"))
		task = BatchTask()
		self.assertEqual(harness.run(task), ExitCode.OK)
		self.assertIn("ok batch: lsblk -J", harness.output)
		self.assertEqual(task.output.output_of("disks"), "{}")


# endregion
