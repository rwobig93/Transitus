"""Tests of `linux/02-lvm-add-disk.py` and of the unused-disk survey and new-disk steps of `transitus_sysadmin.lvm`, on the simulated
LVM host (`LvmToolHost` answers `/proc/mdstat` and the backup check) and on authored per-distribution fixtures. Every rule that keeps a
disk from being offered has one case that breaks only that rule, so dropping the rule fails its case."""

# region Imports

# Python native packages
import json
import re
import unittest
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any, cast

# Non-native packages
from transitus import TransitusClient

# Local packages
from transitus_sysadmin import Command, CommandResult, ExitCode, RefusedError, ResultStatus, SysadminRunner, ValidationError
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.lvm import DiskVerdict, GrowBy, LvmCommands, LvmStateReader, UnusedDiskFinder
from transitus_sysadmin.params import DRY_RUN_DESCRIPTION, DRY_RUN_LABEL
from transitus_sysadmin.testing import (
	GIB,
	MIB,
	SSH_TAB,
	Answer,
	CommandTable,
	FakeBinding,
	FakeRemote,
	FakeTransitusClient,
	FakeUi,
	FixtureSet,
	Harness,
	InvalidAnswer,
	Invocation,
	LvmToolHost,
	ProbeOutput,
	ResultReview,
	ScriptLoader,
	SimulatedLvmHost,
)

from ._lvm_shortfall import Shortfall
from ._manifest import ScriptManifest

# endregion

# region Globals

MODULE = ScriptLoader.load("lvm-add-disk")
LvmAddDiskTask = MODULE.LvmAddDiskTask
STAMP = "20261021-120000"
BACKUP = f"/root/transitus-vg-rhel-{STAMP}.vg"
ROOT_LV = "/dev/rhel/root"
DISK = "/dev/sdb"
FIXED_NOW = datetime(2026, 10, 21, 12, 0, 0, tzinfo=UTC)
FIRST_RUN = [f"vgcfgbackup -f {BACKUP} rhel", f"pvcreate -qq {DISK}", f"vgextend rhel {DISK}", f"lvextend -r -l +100%FREE {ROOT_LV}"]
PV_TITLE = f"Initialise {DISK} as an LVM physical volume"
VG_TITLE = f"Add {DISK} to volume group rhel"
WHICH_DISK = "Which disk"
GROW_BY_FORMS = "expected `all` or a size such as `20G`, `512M` or `1.5GiB`"

# endregion


# region Classes


Override = Callable[[Invocation], Answer | None]


class Rig:
	"""A simulated host (by default the root LV on `sda` plus a blank 10 GiB `sdb`) and the host answers; `session()` builds a fresh
	harness over it, so one host can be run twice."""

	def __init__(self, sim: SimulatedLvmHost | None = None, *, distro: str = "rhel9", fsadm: bool = True) -> None:
		self.sim = sim or SimulatedLvmHost.single_disk(20 * GIB).add_disk("sdb", 10 * GIB, model="QEMU HARDDISK")
		if fsadm:
			self.sim.tools.add("fsadm")
		self.distro = distro
		self.host = LvmToolHost(self.sim)

	def session(self, *, uid: int = 1000, password: bool = False, overrides: Sequence[Override] = ()) -> Harness:
		harness = Harness(distro=self.distro, uid=uid)
		for override in overrides:
			harness.table.add_handler(override)
		harness.table.add_handler(self.host).add_handler(self.sim)
		if password:
			harness.table.with_sudo_password()
		else:
			harness.table.with_sudo_cached()
		return harness

	@staticmethod
	def confirmed(harness: Harness, disk: str | None = None, typed: str | None = DISK) -> Harness:
		"""Scripts the typed disk path and, for a host with more than one unused disk, the disk to pick."""
		if disk is not None:
			harness.ui.answer("select", disk, matching=WHICH_DISK)
		if typed is not None:
			harness.ui.answer("text", typed)
		return harness

	def run(self, *argv: str, harness: Harness | None = None, overrides: Sequence[Override] = ()) -> tuple[ExitCode, Harness]:
		session = harness or self.confirmed(self.session(overrides=overrides))
		return session.run(LvmAddDiskTask(lambda: FIXED_NOW), argv), session


class Patch:
	"""Command overrides that change one thing the simulator would answer."""

	@staticmethod
	def lsblk(sim: SimulatedLvmHost, kname: str, **fields: Any) -> Override:
		"""`lsblk` as the simulator answers it, with the fields of the top-level device `kname` replaced."""

		def override(invocation: Invocation) -> Answer | None:
			if invocation.words != SimulatedLvmHost.LSBLK:
				return None
			answer = sim(invocation)
			assert answer is not None
			tree = json.loads(answer.result.output)
			for node in tree["blockdevices"]:
				if node["kname"] == kname:
					node.update(fields)
			return Answer(CommandResult(0, json.dumps(tree)), mutates=False)

		return override

	@staticmethod
	def child(sim: SimulatedLvmHost, path: Sequence[int], **fields: Any) -> Override:
		"""`lsblk` with the fields of one nested device (by index path from the first top-level device) replaced."""

		def override(invocation: Invocation) -> Answer | None:
			if invocation.words != SimulatedLvmHost.LSBLK:
				return None
			answer = sim(invocation)
			assert answer is not None
			tree = json.loads(answer.result.output)
			node = tree["blockdevices"][path[0]]
			for index in path[1:]:
				node = node["children"][index]
			node.update(fields)
			return Answer(CommandResult(0, json.dumps(tree)), mutates=False)

		return override

	@staticmethod
	def md_array(sim: SimulatedLvmHost) -> Override:
		"""`lsblk` as the simulator answers it, plus a disk `sdz` whose partition holds the software RAID array md0, so /proc/mdstat is read."""

		def override(invocation: Invocation) -> Answer | None:
			if invocation.words != SimulatedLvmHost.LSBLK:
				return None
			answer = sim(invocation)
			assert answer is not None
			tree = json.loads(answer.result.output)
			array = {"name": "md0", "kname": "md0", "type": "raid1", "size": GIB, "fstype": None, "mountpoint": None, "pkname": "sdz1"}
			member = {"name": "sdz1", "kname": "sdz1", "type": "part", "size": GIB, "fstype": "linux_raid_member", "mountpoint": None, "pkname": "sdz", "children": [array]}
			tree["blockdevices"].append({"name": "sdz", "kname": "sdz", "type": "disk", "size": 2 * GIB, "fstype": None, "mountpoint": None, "pkname": None, "children": [member]})
			return Answer(CommandResult(0, json.dumps(tree)), mutates=False)

		return override

	@staticmethod
	def answer(words: tuple[str, ...], *results: CommandResult) -> Override:
		"""Answers `words` with `results` in turn (the last one repeats)."""
		calls: list[int] = []

		def override(invocation: Invocation) -> Answer | None:
			if invocation.words != words:
				return None
			calls.append(1)
			return Answer(results[min(len(calls), len(results)) - 1], mutates=False)

		return override


class UnattendedUi(FakeUi):
	"""Dialogs of a run nobody can answer: a select is refused like the host does."""

	def select(self, text: str, options: Sequence[Any], *, title: str | None = None, default: str | None = None) -> str | None:
		raise RefusedError("this run has no dialogs")


class LaxUi(FakeUi):
	"""A text field that accepts whatever is typed, ignoring the pattern, so the runner's own comparison is what is tested."""

	def text(self, text: str, *, title: str | None = None, pattern: str | None = None, default: str | None = None) -> str | None:
		return super().text(text, title=title, pattern=None, default=default)


def mutating(harness: Harness) -> list[str]:
	return [event.text for event in harness.log.runs() if event.mutates]


def ran(harness: Harness) -> list[str]:
	return [call.display for call in harness.remote.calls]


def log_text(harness: Harness) -> str:
	return "\n".join(harness.output)


def line_of(text: str, title: str) -> str:
	"""The summary row of the step titled `title`."""
	return next(line for line in reversed(text.splitlines()) if title in line and line[:1].isdigit())


class LvmAddDiskCase(unittest.TestCase):
	def assertRefused(self, harness: Harness, code: ExitCode, cause: str) -> None:
		self.assertEqual(code, ExitCode.REFUSED, log_text(harness))
		self.assertEqual(mutating(harness), [])
		self.assertIn(cause, log_text(harness))
		harness.log.assert_pure_before_confirm()
		self.assertEqual(harness.log.prompts("confirm"), [])

	def assertNoForbiddenCommand(self, commands: Sequence[str]) -> None:
		"""Nothing that wipes or forces: no `wipefs -a`, `-ff`, `--force`, `--yes`, `pvcreate -f` or `dd`."""
		for line in commands:
			words = line.split()
			self.assertNotEqual(words[:1], ["dd"], line)
			self.assertFalse(words[:1] == ["wipefs"] and ("-a" in words or "--all" in words or "-n" not in words), line)
			self.assertFalse({"-ff", "--force", "-y", "--yes"} & set(words), line)
			self.assertFalse(words[:1] in (["pvcreate"], ["vgextend"], ["lvextend"]) and "-f" in words, line)


class AddDiskTests(LvmAddDiskCase):
	def test_a_blank_disk_is_added_and_the_volume_grows_by_it_and_a_second_run_skips_everything(self) -> None:
		rig = Rig()
		lv, df = rig.sim.lv_size("rhel", "root"), rig.sim.df_size("/")
		code, first = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(first))
		self.assertEqual(mutating(first), FIRST_RUN)
		added = rig.sim.pv_size("sdb")
		self.assertGreater(added, 10 * GIB - 8 * MIB)
		self.assertEqual(rig.sim.lv_size("rhel", "root"), lv + added)
		self.assertEqual(rig.sim.df_size("/"), df + added)
		self.assertEqual(rig.sim.vg_free("rhel"), 0)
		first.log.assert_pure_before_confirm()
		first.ui.assert_all_used()
		text = log_text(first)
		titles = ["Back up the metadata of volume group rhel", PV_TITLE, VG_TITLE, f"Grow logical volume {ROOT_LV} and its filesystem"]
		positions = [text.index(title) for title in titles]
		self.assertEqual(positions, sorted(positions))
		self.assertIn(f"pvcreate --test {DISK}", [event.text for event in first.log.runs()])
		self.assertIn(f"-- dry run of {PV_TITLE}", text)
		self.assertIn(f"LVM metadata backup: {BACKUP}", text)
		self.assertIn("Sizes before and after:", text)
		self.assertIn(f"vgreduce rhel {DISK}", text)
		self.assertIn("Outcome: applied", text)
		# The only unused disk is used without a picker; the one dialog asks for its path.
		self.assertIn(f"Disk: {DISK}  10G  QEMU HARDDISK (the only one that can be added)", text)
		(typed,) = first.ui.prompts
		self.assertEqual((typed.dialog, typed.pattern), ("text", "^/dev/sdb$"))
		self.assertEqual(
			typed.text,
			"Planned changes:\n"
			f"1. Back up the metadata of volume group rhel -> {BACKUP}\n"
			f"2. {PV_TITLE} -> ~10.0 GiB [destructive]\n"
			f"3. {VG_TITLE} -> ~10.0 GiB free (now 0 B)\n"
			f"4. Grow logical volume {ROOT_LV} and its filesystem -> ~29.0 GiB (now 19.0 GiB)\n"
			f"Note: Disk: {DISK}  10G  QEMU HARDDISK (blank)\n"
			"Note: Taking the disk out again needs pvmove and vgreduce\n\n"
			f"Type {DISK} to go ahead.",
		)

		code, second = rig.run(harness=rig.session())
		self.assertEqual(code, ExitCode.OK, log_text(second))
		self.assertEqual(mutating(second), [])
		self.assertEqual(second.log.prompts("confirm"), [])
		again = log_text(second)
		self.assertIn("Outcome: nothing to do", again)
		self.assertIn("already a physical volume of rhel", again)
		for title in (PV_TITLE, VG_TITLE):
			self.assertIn("skipped", line_of(again, title))
		group_rows = [line for line in again.splitlines() if VG_TITLE in line and line[:1].isdigit()]
		self.assertTrue(group_rows)
		for row in group_rows:
			self.assertNotIn("->", row)
		self.assertIn(f"{DISK} is already in rhel", again)
		self.assertNoForbiddenCommand(ran(first) + ran(second))

	def test_a_run_that_stopped_after_pvcreate_is_finished_without_a_second_pvcreate(self) -> None:
		rig = Rig()
		rig.sim.add_pv("sdb")
		code, harness = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness), [FIRST_RUN[0], *FIRST_RUN[2:]])
		self.assertIn(f"vgextend --test rhel {DISK}", [event.text for event in harness.log.runs()])
		text = log_text(harness)
		self.assertIn("in no volume group", text)
		self.assertIn("skipped", line_of(text, PV_TITLE))
		self.assertEqual(rig.sim.vg_free("rhel"), 0)

	def test_a_sized_grow_adds_exactly_that_much_and_a_too_large_size_is_refused(self) -> None:
		rig = Rig()
		lv = rig.sim.lv_size("rhel", "root")
		code, harness = rig.run("grow_by=3G")
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness)[-1], f"lvextend -r -L +3072m {ROOT_LV}")
		self.assertEqual(rig.sim.lv_size("rhel", "root"), lv + 3 * GIB)
		self.assertEqual(rig.sim.vg_free("rhel"), rig.sim.pv_size("sdb") - 3 * GIB)
		harness = Rig().session()
		harness.ui.answer("select", DISK)
		code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), ["grow_by=20G"])
		self.assertRefused(harness, code, "asks for more than the volume group will have free")

	def test_a_size_just_above_the_predicted_capacity_of_the_new_disk_is_refused_at_the_probe(self) -> None:
		harness = Rig().session()
		harness.ui.answer("select", DISK)
		code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), ["grow_by=10G"])
		self.assertRefused(harness, code, "asks for more than the volume group will have free (10.0 GiB)")

	def test_a_size_a_little_above_the_real_free_space_extends_by_all_of_it_and_says_so(self) -> None:
		rig = Rig()
		lv = rig.sim.lv_size("rhel", "root")
		shortfall = Shortfall(rig.sim, "rhel", 4 * MIB, after="vgextend")
		code, harness = rig.run("grow_by=10236M", harness=rig.confirmed(rig.session(overrides=[shortfall])))
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertTrue(shortfall.taken)
		self.assertEqual(mutating(harness)[-1], f"lvextend -r -l +100%FREE {ROOT_LV}")
		self.assertIn("extending by all of it", log_text(harness))
		self.assertEqual(rig.sim.lv_size("rhel", "root"), lv + rig.sim.pv_size("sdb") - 4 * MIB)

	def test_a_size_far_above_the_real_free_space_fails_before_any_lvextend(self) -> None:
		rig = Rig()
		shortfall = Shortfall(rig.sim, "rhel", 64 * MIB, after="vgextend")
		code, harness = rig.run("grow_by=10236M", harness=rig.confirmed(rig.session(overrides=[shortfall])))
		self.assertEqual(code, ExitCode.FAILED, log_text(harness))
		self.assertFalse([line for line in mutating(harness) if line.startswith("lvextend")])
		self.assertIn("asks for more than volume group rhel has free", log_text(harness))

	def test_without_fsadm_each_filesystem_has_its_own_step(self) -> None:
		for fstype, grow in (("xfs", "xfs_growfs /"), ("ext4", f"resize2fs {ROOT_LV}"), ("btrfs", "btrfs filesystem resize max /")):
			with self.subTest(fstype=fstype):
				sim = SimulatedLvmHost.single_disk(20 * GIB, fstype=fstype).add_disk("sdb", 10 * GIB)
				rig = Rig(sim, fsadm=False)
				code, harness = rig.run()
				self.assertEqual(code, ExitCode.OK, log_text(harness))
				self.assertEqual(mutating(harness)[-2:], [f"lvextend -l +100%FREE {ROOT_LV}", grow])
				self.assertEqual(rig.sim.fs_size("rhel", "root"), rig.sim.lv_size("rhel", "root"))
				self.assertEqual(len(harness.log.prompts("text")), 1)

	def test_the_group_and_the_volume_are_chosen_from_lists_and_only_unused_disks_are_offered(self) -> None:
		sim = SimulatedLvmHost.single_disk(20 * GIB).add_disk("sdc", 10 * GIB).add_disk("sdb", 10 * GIB).add_disk("sdd", 10 * GIB, fstype="ext4")
		sim.add_pv("sdc").add_vg("data", "sdc").add_lv("data", "vol", fstype="xfs", mountpoint="/data")
		rig = Rig(sim)
		harness = rig.session()
		harness.ui.answer("select", "data", matching="volume group gets").answer("select", DISK, matching=WHICH_DISK)
		harness.ui.answer("confirm", True).answer("text", DISK)
		code, harness = rig.run(harness=harness)
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(
			mutating(harness),
			[f"vgcfgbackup -f /root/transitus-vg-data-{STAMP}.vg data", f"pvcreate -qq {DISK}", f"vgextend data {DISK}", "lvextend -r -l +100%FREE /dev/data/vol"],
		)
		groups, disks = harness.ui.prompts[0], harness.ui.prompts[1]
		self.assertEqual([option.value for option in groups.options], ["rhel", "data"])
		# sdc already is a PV of the chosen group, so it is offered to finish a half-done run; sda holds / and sdd an ext4 signature.
		self.assertEqual([option.value for option in disks.options], ["/dev/sdc", DISK])
		text = log_text(harness)
		self.assertIn("Not offered: /dev/sda: it holds /", text)
		self.assertIn("Not offered: /dev/sdd: lsblk shows a ext4 signature", text)
		self.assertEqual(sim.vg_free("data"), 0)


class OfferedDiskTests(LvmAddDiskCase):
	"""Each case changes one thing about `sdb`; the verdict must name exactly that one rule."""

	@staticmethod
	def verdict(sim: SimulatedLvmHost, *overrides: Override, mdstat: str | None = None, device: str = DISK, vg: str = "rhel") -> DiskVerdict:
		tools = LvmToolHost(sim)
		if mdstat is not None:
			tools.mdstat = mdstat
		table = CommandTable()
		for override in overrides:
			table.add_handler(override)
		table.add_handler(tools).add_handler(sim)
		verdicts = UnusedDiskFinder(LvmStateReader(FakeRemote(table).run)).survey(vg)
		return next(verdict for verdict in verdicts if verdict.device == device)

	@staticmethod
	def host(**disk: Any) -> SimulatedLvmHost:
		return SimulatedLvmHost.single_disk(20 * GIB).add_disk("sdb", disk.pop("size", 10 * GIB), model="QEMU HARDDISK", **disk)

	def assertOnlyReason(self, verdict: DiskVerdict, cause: str) -> None:
		self.assertFalse(verdict.offered)
		self.assertEqual(len(verdict.reasons), 1, verdict.reasons)
		self.assertIn(cause, verdict.reasons[0])

	def test_a_blank_disk_is_offered_with_its_size_and_model(self) -> None:
		verdict = self.verdict(self.host())
		self.assertTrue(verdict.offered, verdict.reasons)
		self.assertEqual(verdict.label(), "/dev/sdb  10G  QEMU HARDDISK")
		self.assertIn("blank", verdict.state_text())

	def test_a_signature_lsblk_shows_is_refused(self) -> None:
		self.assertOnlyReason(self.verdict(self.host(fstype="ext4")), "lsblk shows a ext4 signature")

	def test_a_signature_only_wipefs_finds_is_refused(self) -> None:
		sim = self.host()
		found = CommandResult(0, "DEVICE OFFSET TYPE UUID LABEL\nsdb 0x438 ext4 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0 data\n")
		self.assertOnlyReason(self.verdict(sim, Patch.answer(("wipefs", "-n", DISK), found)), "wipefs -n finds a ext4 signature")

	def test_wipefs_output_that_is_not_its_table_is_refused(self) -> None:
		sim = self.host()
		self.assertOnlyReason(self.verdict(sim, Patch.answer(("wipefs", "-n", DISK), CommandResult(0, "something else\n"))), "not understood")

	def test_a_partition_table_only_blkid_finds_is_refused(self) -> None:
		sim = self.host()
		found = CommandResult(0, '/dev/sdb: PTUUID="1a2b3c4d" PTTYPE="dos"\n')
		self.assertOnlyReason(self.verdict(sim, Patch.answer(("blkid", "-p", DISK), found)), "blkid -p finds something (exit 0): PTTYPE=dos")

	def test_a_disk_with_partitions_is_refused(self) -> None:
		sim = self.host()
		sim.add_partition("sdb", GIB)
		self.assertOnlyReason(self.verdict(sim), "it has partitions (sdb1)")

	def test_a_mounted_disk_is_refused(self) -> None:
		sim = self.host()
		self.assertOnlyReason(self.verdict(sim, Patch.lsblk(sim, "sdb", mountpoint="/srv")), "it is mounted at /srv")

	def test_a_physical_volume_of_another_group_is_refused(self) -> None:
		sim = self.host()
		sim.add_pv("sdb").add_vg("data", "sdb")
		self.assertOnlyReason(self.verdict(sim, Patch.lsblk(sim, "sdb", fstype=None)), "it is a physical volume of volume group data")

	def test_a_software_raid_member_is_refused(self) -> None:
		sim = self.host()
		mdstat = "Personalities : [raid1]\nmd0 : active raid1 sdz1[1] sdb[0]\n      10476544 blocks super 1.2 [2/2] [UU]\n\nunused devices: <none>\n"
		self.assertOnlyReason(self.verdict(sim, Patch.md_array(sim), mdstat=mdstat), "software RAID array")

	def test_a_raid_member_by_partition_name_is_refused_and_a_similar_name_is_not(self) -> None:
		sim = self.host()
		self.assertOnlyReason(self.verdict(sim, Patch.md_array(sim), mdstat="md0 : active raid1 sdb1[0] sdz1[1]\n"), "software RAID array")
		self.assertTrue(self.verdict(sim, Patch.md_array(sim), mdstat="md0 : active raid1 sdbb[0] sdz1[1]\n").offered)

	def test_mdstat_is_not_read_when_lsblk_shows_no_software_raid(self) -> None:
		verdict = self.verdict(self.host(), Patch.answer(("cat", "/proc/mdstat"), CommandResult(0, "md0 : active raid1 sdb[0] sdc[1]\n")))
		self.assertTrue(verdict.offered, verdict.reasons)

	def test_the_disk_of_the_root_filesystem_is_refused(self) -> None:
		sim = self.host()
		root = Patch.answer(("findmnt", "-no", "SOURCE,FSTYPE,TARGET", "/"), CommandResult(0, "/dev/sdb xfs /\n"))
		self.assertOnlyReason(self.verdict(sim, root), "it holds /")
		self.assertIn("it holds /", " ".join(self.verdict(sim, device="/dev/sda").reasons))

	def test_a_disk_with_a_device_mapper_holder_is_refused(self) -> None:
		for kind, name in (("crypt", "luks-data"), ("mpath", "mpatha"), ("lvm", "data-vol")):
			with self.subTest(kind=kind):
				sim = self.host()
				holder = {"name": name, "kname": "dm-7", "type": kind, "size": 10 * GIB, "fstype": None, "mountpoint": None, "pkname": "sdb"}
				self.assertOnlyReason(self.verdict(sim, Patch.lsblk(sim, "sdb", children=[holder])), f"it is in use by {kind} {name}")

	def test_a_device_that_is_not_a_disk_is_refused(self) -> None:
		sim = self.host()
		self.assertOnlyReason(self.verdict(sim, Patch.lsblk(sim, "sdb", type="loop")), "it is a loop device, not a disk")

	def test_a_disk_name_that_is_not_a_whole_disk_is_refused(self) -> None:
		sim = SimulatedLvmHost.single_disk(20 * GIB).add_disk("mmcblk0", 10 * GIB)
		self.assertOnlyReason(self.verdict(sim, device="/dev/mmcblk0"), "its name is not a whole disk")

	def test_a_disk_under_1_gib_is_refused(self) -> None:
		self.assertOnlyReason(self.verdict(self.host(size=512 * MIB)), "smaller than")

	def test_a_nvme_namespace_is_offered(self) -> None:
		sim = SimulatedLvmHost.single_disk(20 * GIB).add_disk("nvme1n1", 10 * GIB)
		self.assertTrue(self.verdict(sim, device="/dev/nvme1n1").offered)

	def test_a_physical_volume_in_no_group_is_offered_only_with_nothing_but_its_label(self) -> None:
		sim = self.host()
		sim.add_pv("sdb")
		verdict = self.verdict(sim)
		self.assertTrue(verdict.offered, verdict.reasons)
		self.assertIn("in no volume group", verdict.state_text())
		both = CommandResult(0, "DEVICE OFFSET TYPE UUID LABEL\nsdb 0x218 LVM2_member a - \nsdb 0x438 ext4 b - \n")
		self.assertOnlyReason(self.verdict(sim, Patch.answer(("wipefs", "-n", DISK), both)), "wipefs -n finds a ext4 signature")

	def test_the_script_refuses_when_no_disk_qualifies_and_never_asks(self) -> None:
		rig = Rig(SimulatedLvmHost.single_disk(20 * GIB).add_disk("sdb", 10 * GIB, fstype="xfs"))
		harness = rig.session()
		code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), [])
		self.assertRefused(harness, code, "no disk can be added to volume group rhel")
		self.assertEqual(harness.log.prompts(), [])
		self.assertIn("/dev/sdb: lsblk shows a xfs signature", log_text(harness))


class SafetyTests(LvmAddDiskCase):
	def test_a_disk_that_gets_a_signature_after_the_plan_is_not_touched(self) -> None:
		blank, found = CommandResult(0, ""), CommandResult(0, "DEVICE OFFSET TYPE UUID LABEL\nsdb 0x0 xfs - -\n")
		rig = Rig()
		code, harness = rig.run(overrides=[Patch.answer(("wipefs", "-n", DISK), blank, found)])
		self.assertEqual(code, ExitCode.FAILED, log_text(harness))
		# The state guard judges the disk again right before the first change, so not even the metadata backup runs.
		self.assertEqual(mutating(harness), [])
		self.assertIn(f"{DISK} changed since the plan was made (wipefs -n finds a xfs signature); nothing was changed", log_text(harness))
		self.assertNotIn(f"pvcreate -qq {DISK}", ran(harness))

	def test_a_physical_volume_taken_by_another_group_after_the_plan_is_not_extended(self) -> None:
		rig = Rig()
		rig.sim.add_pv("sdb")
		root, added = rig.sim.pv_size("sda2"), rig.sim.pv_size("sdb")
		words = ("pvs", *SimulatedLvmHost.LVM_REPORT, SimulatedLvmHost.LVM_COLUMNS["pvs"])
		free, taken = (CommandResult(0, f"  /dev/sda2|rhel|{root}|0\n  {DISK}|{group}|{added}|{added}\n") for group in ("", "data"))
		# The probe and the survey see a PV in no group; by the time the plan's first change would run, another group holds it.
		code, harness = rig.run(overrides=[Patch.answer(words, free, taken)])
		self.assertEqual(code, ExitCode.FAILED, log_text(harness))
		self.assertEqual(mutating(harness), [])
		self.assertIn(f"{DISK} changed since the plan was made (it is a physical volume of volume group data;", log_text(harness))

	def test_a_group_on_encrypted_raid_or_multipath_devices_is_refused(self) -> None:
		for kind, cause in (("crypt", "encrypted (LUKS)"), ("raid1", "software RAID"), ("mpath", "multipath")):
			with self.subTest(kind=kind):
				rig = Rig()
				harness = rig.session(overrides=[Patch.child(rig.sim, (0, 1), type=kind)])
				code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), [])
				self.assertRefused(harness, code, cause)

	def test_a_group_with_a_missing_physical_volume_is_refused(self) -> None:
		rig = Rig()
		rig.sim.set_missing_pvs("rhel", 1)
		harness = rig.session()
		code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), [])
		self.assertRefused(harness, code, "reports 1 missing physical volume")

	def test_missing_lvm2_names_the_install_command_of_each_family_and_installs_nothing(self) -> None:
		for distro, command in (
			("rhel9", "dnf install -y lvm2"),
			("fedora41", "dnf5 install -y lvm2"),
			("ubuntu2404", "apt-get install -y lvm2"),
			("sles15", "zypper -n install lvm2"),
		):
			with self.subTest(distro=distro):
				rig = Rig(distro=distro)
				rig.sim.tools.discard("pvcreate")
				harness = rig.session()
				code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), [])
				self.assertRefused(harness, code, command)

	def test_missing_probe_tools_are_refused_because_blankness_cannot_be_proven(self) -> None:
		for tool in ("wipefs", "blkid"):
			with self.subTest(tool=tool):
				rig = Rig()
				rig.sim.tools.discard(tool)
				harness = rig.session()
				code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), [])
				self.assertRefused(harness, code, "cannot prove that a disk is blank")

	def test_the_command_builders_never_force_or_wipe(self) -> None:
		commands: list[Command] = [
			LvmCommands.wipefs_probe(DISK),
			LvmCommands.blkid_probe(DISK),
			LvmCommands.pvcreate(DISK),
			LvmCommands.pvcreate(DISK, test=True),
			LvmCommands.vgextend("rhel", DISK),
			LvmCommands.vgextend("rhel", DISK, test=True),
			LvmCommands.lvextend(ROOT_LV, GrowBy(), resize_fs=True),
		]
		self.assertNoForbiddenCommand([command.display() for command in commands])
		self.assertTrue(all(not command.mutates for command in commands[:2] + [commands[3], commands[5]]))
		self.assertTrue(all(command.mutates and command.needs_root for command in (commands[2], commands[4])))
		for bad in ("/dev/sdb1", "/dev/nvme0n1p1", "/dev/mapper/x", "/dev/md0", "/dev/loop0", "/dev/sdb; rm", "-ff"):
			with self.subTest(device=bad), self.assertRaises(ValidationError):
				LvmCommands.pvcreate(bad)
		with self.assertRaises(ValidationError):
			LvmCommands.vgextend("-ff", DISK)


class ConfirmationTests(LvmAddDiskCase):
	def test_dry_run_only_stops_after_the_plan_and_runs_only_reads(self) -> None:
		rig = Rig()
		harness = rig.session()
		harness.ui.answer("select", DISK)
		code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), ["dry_run_only=true"])
		self.assertEqual((code, mutating(harness), harness.log.prompts("confirm")), (ExitCode.OK, [], []))
		text = log_text(harness)
		self.assertIn("Outcome: dry run only, nothing was changed", text)
		self.assertIn("TEST MODE", text)
		self.assertIn("pvmove and vgreduce", text)
		self.assertFalse(rig.host.backups)
		self.assertEqual(rig.sim.vg_free("rhel"), 0)

	def test_the_confirmation_dialog_asks_for_the_disk_and_names_the_disk_group_and_volume(self) -> None:
		rig = Rig()
		_, harness = rig.run()
		(dialog,) = [prompt for prompt in harness.ui.prompts if prompt.dialog == "text"]
		self.assertEqual(dialog.pattern, "^/dev/sdb$")
		for text in (DISK, "volume group rhel", ROOT_LV, "[destructive]"):
			self.assertIn(text, dialog.text)

	def test_a_declined_confirm_applies_nothing(self) -> None:
		rig = Rig()
		harness = rig.session()
		harness.ui.answer("select", DISK).answer("text", None)
		code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.DECLINED)
		self.assertEqual(mutating(harness), [])
		harness.log.assert_nothing_applied_after_decline()
		self.assertIn("Outcome: declined", log_text(harness))
		self.assertEqual(harness.log.prompts("confirm"), [])

	def test_the_typed_path_must_be_exact(self) -> None:
		pattern = "^/dev/sdb$"
		for wrong in ("/dev/sdc", "/dev/sdb ", " /dev/sdb", "", "/dev/sd", "/dev/sdb1", "/dev/sdbb"):
			with self.subTest(typed=wrong):
				self.assertIsNone(re.search(pattern, wrong))
				harness = Rig.confirmed(Rig().session(), typed=wrong)
				with self.assertRaises(InvalidAnswer):
					harness.run(LvmAddDiskTask(lambda: FIXED_NOW), [])
				self.assertEqual(mutating(harness), [])
				(typed,) = harness.ui.prompts[-1:]
				self.assertEqual((typed.dialog, typed.pattern), ("text", pattern))

	def test_a_wrong_path_from_a_field_without_the_pattern_is_still_refused_by_the_runner(self) -> None:
		for typed, applied in (("/dev/sdc", []), ("/dev/sdb ", []), ("", []), (None, []), (DISK, FIRST_RUN)):
			with self.subTest(typed=typed):
				rig = Rig()
				harness = self.lax(rig.session())
				Rig.confirmed(harness, typed=None).ui.answer("text", typed)
				code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), [])
				self.assertEqual(code, ExitCode.OK if applied else ExitCode.DECLINED, log_text(harness))
				self.assertEqual(mutating(harness), applied)
				if not applied:
					self.assertIn("declined", log_text(harness))
					self.assertEqual(rig.sim.vg_size("rhel"), rig.sim.pv_size("sda2"))

	@staticmethod
	def lax(harness: Harness) -> Harness:
		harness.ui = LaxUi(log=harness.log, vault=harness.vault)
		harness.binding.ui = harness.ui
		return harness

	def test_the_sudo_password_never_reaches_a_command_a_dialog_or_the_log(self) -> None:
		rig = Rig()
		harness = rig.session(password=True)
		harness.ui.answer("secret", True)
		Rig.confirmed(harness)
		code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		harness.assert_no_secret_leaks()
		self.assertEqual(harness.remote.secret_feeds, 1)
		self.assertEqual(mutating(harness), FIRST_RUN)


class ResultTests(LvmAddDiskCase):
	@staticmethod
	def rows(harness: Harness) -> dict[str, str]:
		assert harness.result is not None
		return {row.label: row.value for row in harness.result.rows}

	def test_an_applied_run_reports_the_disk_the_group_the_sizes_and_the_backup(self) -> None:
		code, harness = Rig().run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		rows = self.rows(harness)
		self.assertEqual(list(rows), ["Host", "Changes applied", "Disk", "Volume group", "VG size", "Metadata backup"])
		self.assertEqual((rows["Disk"], rows["Volume group"]), (DISK, "rhel"))
		self.assertEqual(rows["VG size"], "19.0 GiB -> 29.0 GiB")
		self.assertEqual(rows["Metadata backup"], BACKUP)
		assert harness.result is not None
		self.assertEqual(ResultReview.repeats(harness.result), [])
		harness.assert_no_secret_leaks()

	def test_a_declined_run_reports_the_current_size_and_no_size_after(self) -> None:
		harness = Rig().session()
		harness.ui.answer("select", DISK).answer("text", None)
		harness.run(LvmAddDiskTask(lambda: FIXED_NOW), [])
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.INFO)
		rows = self.rows(harness)
		self.assertEqual(rows["VG size"], "19.0 GiB")
		self.assertNotIn("Metadata backup", rows)

	def test_the_reads_and_the_survey_are_reported_as_progress(self) -> None:
		_, harness = Rig().run()
		steps = [(fraction, message) for fraction, message in harness.progress if message is not None and "disks" in message]
		self.assertEqual(steps, [(None, "Reading the disks, volume groups and logical volumes"), (None, "Surveying the disks")])


class CommandCountTests(LvmAddDiskCase):
	def test_adding_a_disk_takes_fourteen_commands_and_reads_each_report_once_for_the_plan(self) -> None:
		code, harness = Rig().run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		# Host probe, sudo check, two snapshot reads (tools, wipefs and blkid in them), pvcreate --test, state guard, then 4 changes and
		# 4 checks after them; the summary reads nothing more.
		self.assertEqual(len(harness.remote.calls), 14, "\n".join(call.display for call in harness.remote.calls))
		self.assertEqual(mutating(harness), FIRST_RUN)
		self.assertFalse([call for call in harness.remote.calls if 'command -v "$1"' in call.display])
		self.assertEqual([call.display for call in harness.remote.calls if call.display.startswith(("wipefs", "blkid", "lsblk", "findmnt", "cat"))], [])


class ParameterTests(LvmAddDiskCase):
	def test_the_manifest_uses_the_shared_dry_run_wording_and_lists_the_size_forms(self) -> None:
		manifest = ScriptManifest("lvm-add-disk")
		self.assertEqual(manifest.names, ["vg", "lv", "grow_by", "dry_run_only"])
		dry = manifest.parameter("dry_run_only")
		self.assertEqual((dry["label"], dry["description"]), (DRY_RUN_LABEL, DRY_RUN_DESCRIPTION))
		for example in ("all", "20G", "512M"):
			self.assertIn(example, manifest.parameter("grow_by")["description"])

	@staticmethod
	def two_groups_with_two_volumes() -> Rig:
		sim = SimulatedLvmHost.single_disk(20 * GIB).add_disk("sdc", 10 * GIB).add_disk("sdb", 10 * GIB)
		sim.add_pv("sdc").add_vg("data", "sdc")
		sim.add_lv("data", "vol", 4 * GIB, fstype="xfs", mountpoint="/data").add_lv("data", "logs", 4 * GIB, fstype="ext4", mountpoint="/logs")
		return Rig(sim)

	def test_an_empty_volume_asks_which_one_among_several_and_a_given_one_does_not(self) -> None:
		rig = self.two_groups_with_two_volumes()
		harness = rig.session()
		harness.ui.answer("select", "/dev/data/logs", matching="Which logical volume")
		rig.confirmed(harness, disk=DISK)
		code, harness = rig.run("vg=data", harness=harness)
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness)[-1], "lvextend -r -l +100%FREE /dev/data/logs")
		lvs = harness.ui.prompts[0]
		self.assertEqual([option.value for option in lvs.options], ["/dev/data/vol", "/dev/data/logs"])
		code, given = rig.run("vg=data", "lv=vol", harness=rig.confirmed(rig.session(), disk=DISK))
		self.assertEqual(code, ExitCode.OK, log_text(given))
		self.assertEqual([prompt.text for prompt in given.ui.prompts if "Which logical volume" in prompt.text], [])

	def test_a_closed_group_or_volume_dialog_cancels_naming_the_parameter(self) -> None:
		for argv, asked, cause in (([], "volume group gets", "no value was picked for `vg`"), (["vg=data"], "Which logical volume", "no value was picked for `lv`")):
			with self.subTest(argv=argv):
				harness = self.two_groups_with_two_volumes().session()
				harness.ui.answer("select", None, matching=asked)
				code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), argv)
				self.assertNotEqual(code, ExitCode.FAILED, log_text(harness))
				self.assertIn(cause, log_text(harness))
				self.assertEqual(mutating(harness), [])
				self.assertEqual(harness.log.prompts("confirm"), [])

	def test_an_unattended_run_with_an_empty_group_or_volume_is_refused_naming_the_parameter(self) -> None:
		for argv, cause in (([], "`vg` is empty and nobody can pick it in this run"), (["vg=data"], "`lv` is empty and nobody can pick it in this run")):
			with self.subTest(argv=argv):
				harness = self.two_groups_with_two_volumes().session()
				harness.ui = UnattendedUi(log=harness.log, vault=harness.vault)
				harness.binding = FakeBinding(harness.remote, harness.ui, harness.reporter)
				code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), argv)
				self.assertRefused(harness, code, cause)

	def test_hostile_and_bad_parameters_are_refused_before_they_reach_a_command(self) -> None:
		for argv, cause in (
			(["vg=rhel; rm -rf /"], "vg"),
			(["vg=-ff"], "vg"),
			(["lv=../root"], "lv"),
			(["lv=root$(reboot)"], "lv"),
			(["grow_by=-5G"], GROW_BY_FORMS),
			(["grow_by=banana"], GROW_BY_FORMS),
			(["grow_by=10G; rm"], GROW_BY_FORMS),
			(["grow_by=1M"], "smaller than"),
			(["colour=red"], "unknown parameter"),
		):
			with self.subTest(argv=argv):
				harness = Rig().session()
				code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), argv)
				self.assertRefused(harness, code, cause)
				self.assertTrue(all("rm" not in line.split() and "reboot" not in line for line in harness.remote.lines()))

	def test_an_unknown_group_or_volume_is_refused_with_the_names_there_are(self) -> None:
		for argv, cause in ((["vg=data"], "volume group data does not exist; the groups are rhel"), (["lv=home"], "has no logical volume home; it has root")):
			with self.subTest(argv=argv):
				harness = Rig().session()
				code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), argv)
				self.assertRefused(harness, code, cause)


class FixtureTests(LvmAddDiskCase):
	def test_the_fixture_plans_show_each_distribution_layout(self) -> None:
		for distro, disk, vg, lv in (
			("rhel9", "/dev/sdb", "rl", "/dev/rl/root"),
			("ubuntu2404", "/dev/vdb", "ubuntu-vg", "/dev/ubuntu-vg/ubuntu-lv"),
			("sles15", "/dev/nvme0n2", "system", "/dev/system/root"),
		):
			with self.subTest(distro=distro):
				harness = Harness(distro=distro, uid=1000)
				harness.table.with_sudo_cached()
				FixtureSet.load(distro, "lvm-add-disk").install(harness.table)
				code = harness.run(LvmAddDiskTask(lambda: FIXED_NOW), ["dry_run_only=true"])
				self.assertEqual(code, ExitCode.OK, log_text(harness))
				self.assertEqual(mutating(harness), [])
				harness.log.assert_pure_before_confirm()
				self.assertEqual(harness.ui.prompts, [])
				text = log_text(harness)
				self.assertIn(f"Disk: {disk}  ", text)
				self.assertIn(f"to volume group {vg}", text)
				self.assertIn(f"Grow logical volume {lv}", text)
				self.assertIn(f"pvcreate --test {disk}", ran(harness))
				self.assertIn("it holds /", text)
				self.assertIn("Outcome: dry run only, nothing was changed", text)


class SdkRouteTests(unittest.TestCase):
	def test_the_whole_flow_runs_through_the_fake_sdk_client_and_the_real_binding(self) -> None:
		rig = Rig()
		df = rig.sim.df_size("/")
		table = CommandTable().with_sudo_cached().add_handler(rig.host).add_handler(rig.sim)
		ui = FakeUi().answer("text", DISK)
		client = FakeTransitusClient(table, ui, probe=ProbeOutput("rhel9", 1000))
		lines: list[str] = []
		binding = SdkBinding(cast(TransitusClient, client), SSH_TAB.tab)
		code = SysadminRunner(binding, argv=[], out=lines.append).run(LvmAddDiskTask(lambda: FIXED_NOW))
		self.assertEqual(code, ExitCode.OK, "\n".join(lines))
		client.log.assert_pure_before_confirm()
		self.assertEqual(rig.sim.df_size("/"), df + rig.sim.pv_size("sdb"))
		self.assertEqual([call.display for call in client.terminal.calls if call.mutates], FIRST_RUN)
		self.assertTrue(client.closed)


# endregion
