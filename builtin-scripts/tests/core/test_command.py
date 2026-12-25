# region Imports

# Python native packages
import contextlib
import dataclasses
import os
import select
import shlex
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

# Local packages
from transitus_sysadmin import Command, PrivilegeMode, SecretRef, ValidationError
from transitus_sysadmin.command import DEFAULT_TIMEOUT_S, ENV_PREFIX, MAX_LINE_BYTES, SBIN_PATH_WORD
from transitus_sysadmin.testing import ScriptLoader

# endregion

# region Globals

HOSTILE_ARGS = [
	"; touch PWNED",
	"$(touch PWNED)",
	"`touch PWNED`",
	"' ; touch PWNED ; '",
	'" ; touch PWNED ; "',
	"a b  c",
	"*",
	"!!",
	"!-1",
	"#comment",
	"a#b",
	"&& touch PWNED",
	"| touch PWNED",
	"\\",
	"trailing\\",
	"$HOME",
	"${IFS}",
	"~root",
	"-n",
	"",
	"caf\xe9 \N{CHECK MARK}",
]
SHELLS = [name for name in ("sh", "bash", "dash", "zsh") if shutil.which(name)]
AS_USER_POSSIBLE = hasattr(os, "geteuid") and os.geteuid() == 0 and bool(shutil.which("runuser"))
SELINUX = bool(shutil.which("chcon") and shutil.which("selinuxenabled") and subprocess.run(["selinuxenabled"], check=False).returncode == 0)

# endregion


# region Classes


class MarkerRule:
	"""The check Transitus makes before appending its marker to a shell-mode command (api/request.rs marker_can_follow):
	no `#` comment at a word start outside quotes, no open quote or escape, no trailing `&`, `|` or `;`."""

	@staticmethod
	def allows(command: str) -> bool:
		quote: str | None = None
		escaped = False
		word_start = True
		for char in command:
			if escaped:
				escaped = False
				word_start = False
				continue
			if quote == char and char in "'\"":
				quote = None
			elif char == "\\" and quote in (None, '"'):
				escaped = True
			elif quote is None and char in "'\"":
				quote = char
			elif quote is None and char == "#" and word_start:
				return False
			word_start = quote is None and (char.isspace() or char in ";&|()")
		return quote is None and not escaped and not command.rstrip().endswith(("&", "|", ";"))


class CommandTests(unittest.TestCase):
	def test_argv_keeps_each_metacharacter_value_one_argument(self) -> None:
		command = Command.argv("printf", "%s\\n", *HOSTILE_ARGS, mutates=False)
		self.assertEqual(shlex.split(command.display()), ["printf", "%s\\n", *HOSTILE_ARGS])
		self.assertEqual(shlex.split(command.render(PrivilegeMode.NONE)), ["command", *ENV_PREFIX, SBIN_PATH_WORD, "printf", "%s\\n", *HOSTILE_ARGS])

	def test_every_rendered_line_passes_the_marker_rule(self) -> None:
		commands = [
			Command.argv("printf", "%s\\n", *HOSTILE_ARGS, mutates=False),
			Command.sh('printf "%s\\n" "$@" | sort; echo "#done"', *HOSTILE_ARGS, mutates=False),
			Command.write_file("/etc/motd", ["# managed", "it's ok; $(not run)"], "0644"),
		]
		for command in commands:
			for mode in PrivilegeMode:
				with self.subTest(command=command.head, mode=mode):
					self.assertTrue(MarkerRule.allows(command.render(mode)))

	def test_sudo_is_added_only_for_root_commands_of_a_non_root_run(self) -> None:
		root = Command.argv("systemctl", "restart", "nginx.service", mutates=True, needs_root=True)
		plain = Command.argv("systemctl", "status", "nginx.service", mutates=False)
		self.assertEqual(root.render(PrivilegeMode.SUDO_PASSWORD).split()[:3], ["command", "sudo", "-n"])
		self.assertEqual(root.render(PrivilegeMode.SUDO_CACHED).split()[:3], ["command", "sudo", "-n"])
		self.assertNotIn("sudo", root.render(PrivilegeMode.ROOT))
		self.assertNotIn("sudo", plain.render(PrivilegeMode.SUDO_PASSWORD))
		self.assertEqual(root.display(), "systemctl restart nginx.service")

	def test_the_environment_prefix_is_fixed(self) -> None:
		line = Command.argv("dnf", "check-update", mutates=False, refresh=True).render(PrivilegeMode.ROOT)
		self.assertTrue(line.startswith("command env LC_ALL=C PAGER=cat SYSTEMD_PAGER= DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a dnf "))

	def test_a_non_root_command_gets_the_sbin_folders_appended_to_the_shells_path(self) -> None:
		line = Command.argv("realm", "list", mutates=False).render(PrivilegeMode.NONE)
		self.assertIn(f' {" ".join(ENV_PREFIX)} "{SBIN_PATH_WORD}" realm list', line)
		self.assertEqual(SBIN_PATH_WORD, "PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin")

	def test_root_and_sudo_lines_carry_no_path_word(self) -> None:
		root = Command.argv("realm", "list", mutates=False, needs_root=True)
		plain = Command.argv("realm", "list", mutates=False)
		self.assertEqual(root.render(PrivilegeMode.SUDO_CACHED), f"command sudo -n {' '.join(ENV_PREFIX)} realm list")
		self.assertEqual(root.render(PrivilegeMode.ROOT), f"command {' '.join(ENV_PREFIX)} realm list")
		self.assertEqual(plain.render(PrivilegeMode.ROOT), f"command {' '.join(ENV_PREFIX)} realm list")

	def test_the_line_length_check_counts_the_path_word(self) -> None:
		base = len(Command.argv("echo", mutates=False).render(PrivilegeMode.NONE).encode()) + 1
		Command.argv("echo", "x" * (MAX_LINE_BYTES - base), mutates=False)
		with self.assertRaises(ValidationError):
			Command.argv("echo", "x" * (MAX_LINE_BYTES - base + 1), mutates=False)

	def test_lines_over_two_kib_are_refused(self) -> None:
		Command.argv("echo", "x" * 1800, mutates=False)
		with self.assertRaises(ValidationError):
			Command.argv("echo", "x" * MAX_LINE_BYTES, mutates=False)

	def test_write_file_over_two_kib_is_refused(self) -> None:
		with self.assertRaises(ValidationError):
			Command.write_file("/etc/x.conf", ["y" * 100] * 21, "0644")

	def test_write_file_checks_path_mode_and_lines(self) -> None:
		for path, lines, mode in (
			("relative.conf", ["a"], "0644"),
			("/etc/../x", ["a"], "0644"),
			("/etc/", ["a"], "0644"),
			("/etc/x", ["a"], "644; reboot"),
			("/etc/x", ["a\nb"], "0644"),
			("/etc/x", ["a\x1bb"], "0644"),
			("/etc/x", [], "0644"),
		):
			with self.subTest(path=path, lines=lines, mode=mode), self.assertRaises(ValidationError):
				Command.write_file(path, lines, mode)
		command = Command.write_file("/etc/x.conf", ["a = 1"], "0600")
		self.assertTrue(command.mutates)
		self.assertTrue(command.needs_root)

	def test_control_characters_are_refused_in_any_word(self) -> None:
		for word in ("a\nb", "a\rb", "a\tb", "\x03", "\x1b[A", "\x7f", "\x85", "\N{RIGHT-TO-LEFT OVERRIDE}", "\N{LINE SEPARATOR}"):
			with self.subTest(word=repr(word)), self.assertRaises(ValidationError):
				Command.argv("echo", word, mutates=False)
		with self.assertRaises(ValidationError):
			Command.sh("echo a\necho b", mutates=False)

	def test_refresh_cannot_mutate(self) -> None:
		with self.assertRaises(ValidationError):
			Command.argv("apt-get", "update", mutates=True, refresh=True)
		self.assertTrue(Command.argv("apt-get", "update", mutates=False, refresh=True, needs_root=True).refresh)

	def test_timeouts_and_output_caps_are_bounded(self) -> None:
		for timeout_s, max_output_bytes in ((0, 1), (3601, 1), (1, 0), (1, 8 * 1024 * 1024 + 1)):
			with self.subTest(timeout_s=timeout_s, max_output_bytes=max_output_bytes), self.assertRaises(ValidationError):
				Command.argv("true", mutates=False, timeout_s=timeout_s, max_output_bytes=max_output_bytes)

	def test_head_names_the_program_only(self) -> None:
		self.assertEqual(Command.argv("/usr/sbin/lvextend", "-r", "secretish", mutates=True).head, "lvextend")
		self.assertEqual(Command.sh('df -B1 "$1" | tail -n 1', "/", mutates=False).head, "df")

	def test_as_user_runs_the_program_through_runuser_as_root_and_head_skips_it(self) -> None:
		command = Command.argv("test", "-f", "/home/bob/.ssh/authorized_keys", mutates=False).as_user("bob")
		self.assertTrue(command.needs_root)
		self.assertEqual(command.display(), "runuser -u bob -- test -f /home/bob/.ssh/authorized_keys")
		self.assertEqual(command.words, ("test", "-f", "/home/bob/.ssh/authorized_keys"))
		self.assertTrue(command.render(PrivilegeMode.SUDO_CACHED).startswith("command sudo -n env "))
		line = command.render(PrivilegeMode.ROOT)
		self.assertIn(f" setsid -w timeout -k 5 {DEFAULT_TIMEOUT_S - 10} sh -c ", line)
		# Root's environment is dropped before the user owns a process.
		self.assertIn(" transitus-user env -i LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin " + command.display(), line)
		# The limit follows a timeout the run cut to what is left of its time budget.
		self.assertIn(" timeout -k 5 20 ", dataclasses.replace(command, timeout_s=30).render(PrivilegeMode.ROOT))
		self.assertEqual(shlex.join(Command.unwrap(shlex.split(line)[1 + len(ENV_PREFIX) :])), command.display())
		self.assertEqual(command.head, "test")
		self.assertEqual(Command.sh('grep x "$1"', "/f", mutates=False).as_user("bob").head, "grep")
		for name in ("-l", "bob;id", "", "a b"):
			with self.subTest(name=name), self.assertRaises(ValidationError):
				command.as_user(name)

	def test_a_secret_and_its_prompt_go_together(self) -> None:
		base = Command.argv("realm", "join", mutates=True)
		secret = SecretRef()
		with self.assertRaises(ValidationError):
			dataclasses.replace(base, secret=secret)
		with self.assertRaises(ValidationError):
			dataclasses.replace(base, secret_prompt="Password")
		joined = base.with_secret(secret, "Password for")
		self.assertIs(joined.secret, secret)
		self.assertEqual(joined.secret_prompt, "Password for")

	def test_a_secret_never_shows_in_the_repr_or_the_rendered_line(self) -> None:
		base = Command.argv("realm", "join", mutates=True, needs_root=True)
		joined = base.with_secret(SecretRef(), "Password for")
		self.assertIn("<secret>", repr(joined))
		self.assertEqual(joined.render(PrivilegeMode.ROOT), base.render(PrivilegeMode.ROOT))
		self.assertEqual(joined.display(), base.display())
		self.assertEqual(joined.words, base.words)

	def test_sh_passes_values_only_as_positional_arguments(self) -> None:
		command = Command.sh('test -d "$1"', "$(reboot)", mutates=False)
		self.assertEqual(command.words, ("sh", "-c", 'test -d "$1"', "transitus-sh", "$(reboot)"))


@unittest.skipUnless(SHELLS, "no POSIX shell on this machine")
class RealShellTests(unittest.TestCase):
	"""The rendered lines run in real shells: every value comes back unchanged and nothing it holds runs."""

	def setUp(self) -> None:
		self.work = Path(tempfile.mkdtemp(prefix="transitus-sysadmin-"))

	def tearDown(self) -> None:
		shutil.rmtree(self.work)

	def run_line(self, shell: str, line: str) -> str:
		done = subprocess.run([shell, "-c", line], cwd=self.work, capture_output=True, text=True, encoding="utf-8", timeout=30, check=False)
		self.assertEqual(done.returncode, 0, done.stderr)
		return done.stdout

	def test_argv_values_arrive_unchanged(self) -> None:
		command = Command.argv("printf", "<%s>\\n", *HOSTILE_ARGS, mutates=False)
		for shell in SHELLS:
			with self.subTest(shell=shell):
				output = self.run_line(shell, command.render(PrivilegeMode.ROOT))
				self.assertEqual(output, "".join(f"<{arg}>\n" for arg in HOSTILE_ARGS))
				self.assertFalse((self.work / "PWNED").exists())

	def test_the_shell_expands_its_own_path_in_front_of_the_sbin_folders(self) -> None:
		command = Command.argv("printenv", "PATH", mutates=False)
		for shell in SHELLS:
			with self.subTest(shell=shell):
				self.assertEqual(self.run_line(shell, command.render(PrivilegeMode.NONE)).strip(), os.environ["PATH"] + ":/usr/local/sbin:/usr/sbin:/sbin")
				self.assertEqual(self.run_line(shell, command.render(PrivilegeMode.ROOT)).strip(), os.environ["PATH"])

	def test_sh_script_receives_hostile_values_as_data(self) -> None:
		command = Command.sh('for a in "$@"; do printf "<%s>\\n" "$a"; done', *HOSTILE_ARGS, mutates=False)
		for shell in SHELLS:
			with self.subTest(shell=shell):
				self.assertEqual(self.run_line(shell, command.render(PrivilegeMode.ROOT)), "".join(f"<{arg}>\n" for arg in HOSTILE_ARGS))
				self.assertFalse((self.work / "PWNED").exists())

	@unittest.skipUnless(os.name == "posix", "needs a POSIX system with symlinks")
	def test_the_key_file_rewrite_and_backup_do_not_write_through_planted_links(self) -> None:
		script = ScriptLoader.load("user-ssh-keys")
		target = self.work / "target"
		keys = self.work / "authorized_keys"
		target.write_text("untouched\n")
		keys.write_text("first\nsecond\n")
		os.symlink(target, f"{keys}.transitus-new")
		os.symlink(target, f"{keys}.transitus-bak-1")
		account = script.Account("bob", 1000, 1000, str(self.work), "/bin/sh")
		account_keys = dataclasses.make_dataclass("Keys", ["name", "key_file", "ssh_dir"])(account.name, str(keys), str(self.work))
		state = script.AccountState(account_keys)
		line = script.KeyLine(1, "first", script.Fingerprint("256", "SHA256:x", "", "ED25519"))
		backup, rewrite = script.RemoveKeyStep(state, [line], "1", None, own=False).commands()
		# Without the user: the scripts themselves are what is under test.
		for command, code in ((backup, 1), (rewrite, 0)):
			done = subprocess.run(list(command.words), capture_output=True, text=True, timeout=30, check=False)
			self.assertEqual(done.returncode, code, done.stdout + done.stderr)
		self.assertEqual(target.read_text(), "untouched\n")
		self.assertEqual(keys.read_text(), "second\n")
		self.assertEqual(sorted(path.name for path in self.work.glob("*.transitus-new.*")), [])

	def test_write_file_writes_atomically_with_the_mode(self) -> None:
		target = self.work / "app.conf"
		target.write_text("old\n")
		lines = ["# managed by transitus", "value = $(touch PWNED)", "quote = 'a' \"b\"", ""]
		command = Command.write_file(str(target), lines, "0640", needs_root=False)
		for shell in SHELLS:
			with self.subTest(shell=shell):
				self.run_line(shell, command.render(PrivilegeMode.NONE))
				self.assertEqual(target.read_text(), "".join(f"{line}\n" for line in lines))
				self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
				self.assertEqual(sorted(os.listdir(self.work)), ["app.conf"])
				self.assertFalse((self.work / "PWNED").exists())

	def test_write_file_into_a_missing_folder_fails_and_leaves_nothing(self) -> None:
		command = Command.write_file(str(self.work / "missing" / "x.conf"), ["a"], "0644", needs_root=False)
		done = subprocess.run([SHELLS[0], "-c", command.render(PrivilegeMode.NONE)], cwd=self.work, capture_output=True, text=True, encoding="utf-8", timeout=30, check=False)
		self.assertNotEqual(done.returncode, 0)
		self.assertEqual(os.listdir(self.work), [])

	def write(self, target: Path, mode: str | None) -> None:
		self.run_line(SHELLS[0], Command.write_file(str(target), ["# managed", "value = 1"], mode, needs_root=False).render(PrivilegeMode.NONE))

	def test_write_file_keeps_the_permissions_of_an_existing_file_unless_a_mode_is_given(self) -> None:
		target = self.work / "app.conf"
		target.write_text("old\n")
		target.chmod(0o640)
		self.write(target, None)
		self.assertEqual(target.read_text(), "# managed\nvalue = 1\n")
		self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
		self.write(target, "0600")
		self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

	def test_write_file_gives_a_new_file_the_default_or_the_given_mode(self) -> None:
		first, second = self.work / "first.conf", self.work / "second.conf"
		self.write(first, None)
		self.write(second, "0600")
		self.assertEqual((stat.S_IMODE(first.stat().st_mode), stat.S_IMODE(second.stat().st_mode)), (0o644, 0o600))
		self.assertEqual(sorted(os.listdir(self.work)), ["first.conf", "second.conf"])

	def test_write_file_keeps_extended_attributes_like_a_security_label(self) -> None:
		target = self.work / "labelled.conf"
		target.write_text("old\n")
		try:
			os.setxattr(target, "user.transitus.test", b"kept")
		except (AttributeError, OSError):
			self.skipTest("this filesystem has no user extended attributes")
		self.write(target, None)
		self.assertEqual(os.getxattr(target, "user.transitus.test"), b"kept")

	@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "needs root to give a file to another user")
	def test_write_file_keeps_the_owner_and_group_of_an_existing_file(self) -> None:
		target = self.work / "owned.conf"
		target.write_text("old\n")
		os.chown(target, 65534, 65533)
		self.write(target, None)
		self.assertEqual((target.stat().st_uid, target.stat().st_gid), (65534, 65533))
		self.assertEqual(target.read_text(), "# managed\nvalue = 1\n")

	@unittest.skipUnless(SELINUX, "SELinux is not enabled here")
	def test_write_file_keeps_the_selinux_context_of_an_existing_file(self) -> None:
		target = self.work / "labelled.conf"
		target.write_text("old\n")
		subprocess.run(["chcon", "-t", "user_home_t", str(target)], check=True)
		before = subprocess.run(["stat", "-c", "%C", str(target)], capture_output=True, text=True, check=True).stdout
		self.write(target, None)
		self.assertEqual(subprocess.run(["stat", "-c", "%C", str(target)], capture_output=True, text=True, check=True).stdout, before)


@unittest.skipUnless(AS_USER_POSSIBLE, "needs root and runuser")
class AsUserShellTests(unittest.TestCase):
	"""Commands run as `nobody`, standing for an account whose owner is hostile."""

	def setUp(self) -> None:
		self.work = Path(tempfile.mkdtemp(prefix="transitus-sysadmin-"))
		self.work.chmod(0o755)

	def tearDown(self) -> None:
		shutil.rmtree(self.work)

	@staticmethod
	def line(command: Command) -> str:
		return command.as_user("nobody").render(PrivilegeMode.ROOT)

	def run_command(self, command: Command, **env: str) -> "subprocess.CompletedProcess[str]":
		return subprocess.run(["sh", "-c", self.line(command)], capture_output=True, text=True, timeout=30, check=False, env={**os.environ, **env})

	def test_the_user_and_the_exit_status_are_kept_and_error_text_is_output(self) -> None:
		for command, expected in (
			(Command.argv("id", "-un", mutates=False), (0, "nobody\n")),
			(Command.sh("echo broken >&2; exit 3", mutates=False), (3, "broken\n")),
			(Command.argv("test", "-e", "/nonexistent", mutates=False), (1, "")),
		):
			done = self.run_command(command)
			self.assertEqual((done.returncode, done.stdout), expected, done.stderr)

	def test_a_command_that_never_ends_fails_within_its_time_limit(self) -> None:
		fifo = self.work / "authorized_keys"
		os.mkfifo(fifo, 0o644)
		cases = {
			"fifo": Command.argv("cat", str(fifo), mutates=False, timeout_s=12),
			"stopped": Command.sh("kill -STOP $$", mutates=False, timeout_s=12),
			"ignores TERM": Command.sh('trap "" TERM; sleep 40', mutates=False, timeout_s=12),
			"leaves a process holding the output": Command.sh('setsid sleep 40 & cat "$1"', str(fifo), mutates=False, timeout_s=12),
		}
		try:
			for name, command in cases.items():
				with self.subTest(name):
					started = time.monotonic()
					done = self.run_command(command)
					self.assertLess(time.monotonic() - started, command.timeout_s)
					# Neither success nor the 1 that `test` answers for "no such file".
					self.assertNotIn(done.returncode, (0, 1), done.stdout + done.stderr)
		finally:
			with contextlib.suppress(OSError):
				os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))

	def test_the_environment_of_root_is_not_passed_on(self) -> None:
		done = self.run_command(Command.argv("cat", "/proc/self/environ", mutates=False), TRANSITUS_ROOT_SECRET="hunter2")
		self.assertEqual(done.returncode, 0, done.stdout)
		self.assertNotIn("hunter2", done.stdout)
		names = {entry.split("=", 1)[0] for entry in done.stdout.split("\0") if entry}
		# `runuser` itself sets these to the account's own values.
		self.assertLessEqual(names, {"LC_ALL", "PATH", "HOME", "SHELL", "USER", "LOGNAME"})

	def test_no_terminal_reaches_the_user_and_output_cannot_drive_it(self) -> None:
		probe = 'for fd in 0 1 2; do [ -t "$fd" ] && echo "terminal $fd"; done; readlink /proc/$$/fd/*; true < /dev/tty && echo controlling; printf "\\033]52;c;eA==\\007\\n"; echo end >&2'
		master, slave = os.openpty()
		try:
			done = subprocess.run(
				["sh", "-c", self.line(Command.sh(probe, mutates=False))], stdin=slave, stdout=slave, stderr=slave, start_new_session=True, timeout=30, check=False
			)
			output = b""
			while select.select([master], [], [], 0.5)[0]:
				output += os.read(master, 65536)
		finally:
			os.close(master)
			os.close(slave)
		self.assertEqual(done.returncode, 0, output)
		self.assertIn(b"/dev/null", output)
		self.assertIn(b"end", output)
		for unwanted in (b"terminal ", b"/dev/pts", b"controlling\r", b"\x1b", b"\x07"):
			self.assertNotIn(unwanted, output)


# endregion
