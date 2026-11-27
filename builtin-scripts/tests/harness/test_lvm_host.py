# region Imports

# Python native packages
import json
import unittest

# Local packages
from transitus_sysadmin import Command, CommandResult, ExitCode
from transitus_sysadmin.testing import EXTENT, GIB, MIB, CommandTable, FakeRemote, Harness, HarnessError, SimulatedLvmHost, UnexpectedCommand

from ._samples import GrowRootTask

# endregion

# region Globals

ROOT_LV = "/dev/mapper/rhel-root"
PVS = ("pvs", "--noheadings", "--separator", "|", "--units", "b", "--nosuffix", "-o", "pv_name,vg_name,pv_size,pv_free")
VGS = ("vgs", "--noheadings", "--separator", "|", "--units", "b", "--nosuffix", "-o", "vg_name,vg_size,vg_free,vg_missing_pv_count")
LVS = ("lvs", "--noheadings", "--separator", "|", "--units", "b", "--nosuffix", "-o", "lv_path,vg_name,lv_size")
LSBLK = ("lsblk", "-J", "-b", "-o", "NAME,KNAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,PKNAME")

# endregion


# region Classes


class LvmCase(unittest.TestCase):
	def setUp(self) -> None:
		self.host = SimulatedLvmHost.single_disk(20 * GIB)
		self.remote = FakeRemote(CommandTable().add_handler(self.host))

	def run_words(self, *words: str, mutates: bool = False) -> CommandResult:
		return self.remote.run(Command.argv(*words, mutates=mutates))

	def grow_chain(self, *, resize: bool = True) -> None:
		self.run_words("growpart", "/dev/sda", "2", mutates=True)
		self.run_words("pvresize", "/dev/sda2", mutates=True)
		self.run_words("lvextend", *(["-r"] if resize else []), "-l", "+100%FREE", ROOT_LV, mutates=True)


class GrowTests(LvmCase):
	def test_growing_the_disk_then_the_chain_grows_the_lv_and_df_by_the_same_amount(self) -> None:
		lv, fs, df = self.host.lv_size("rhel", "root"), self.host.fs_size("rhel", "root"), self.host.df_size("/")
		self.host.grow_disk("sda", 10 * GIB)
		self.grow_chain()
		self.assertEqual(self.host.lv_size("rhel", "root"), lv + 10 * GIB)
		self.assertEqual(self.host.fs_size("rhel", "root"), fs + 10 * GIB)
		self.assertEqual(self.host.df_size("/"), df + 10 * GIB)
		self.assertEqual(self.host.vg_free("rhel"), 0)

	def test_a_second_growpart_exits_one_with_nochange(self) -> None:
		self.host.grow_disk("sda", 10 * GIB)
		self.assertTrue(self.run_words("growpart", "/dev/sda", "2", mutates=True).output.startswith("CHANGED: partition=2"))
		again = self.run_words("growpart", "/dev/sda", "2", mutates=True)
		self.assertEqual(again.exit_code, 1)
		self.assertTrue(again.output.startswith("NOCHANGE: partition 2 is size"))

	def test_lvextend_before_pvresize_changes_nothing(self) -> None:
		self.host.grow_disk("sda", 10 * GIB)
		self.run_words("growpart", "/dev/sda", "2", mutates=True)
		before = (self.host.lv_size("rhel", "root"), self.host.fs_size("rhel", "root"), self.host.vg_free("rhel"))
		result = self.run_words("lvextend", "-r", "-l", "+100%FREE", ROOT_LV, mutates=True)
		self.assertIn("unchanged", result.output)
		self.assertEqual((self.host.lv_size("rhel", "root"), self.host.fs_size("rhel", "root"), self.host.vg_free("rhel")), before)

	def test_a_sized_lvextend_without_free_extents_fails_and_changes_nothing(self) -> None:
		result = self.run_words("lvextend", "-L", "+10G", ROOT_LV, mutates=True)
		self.assertEqual(result.exit_code, 5)
		self.assertIn("Insufficient free space", result.output)

	def test_a_sized_lvextend_takes_exactly_that_much(self) -> None:
		self.host.grow_disk("sda", 10 * GIB)
		self.run_words("growpart", "/dev/sda", "2", mutates=True)
		self.run_words("pvresize", "/dev/sda2", mutates=True)
		before = self.host.lv_size("rhel", "root")
		self.run_words("lvextend", "-L", "+3G", ROOT_LV, mutates=True)
		self.assertEqual(self.host.lv_size("rhel", "root"), before + 3 * GIB)
		self.assertEqual(self.host.fs_size("rhel", "root"), before)

	def test_growth_the_kernel_has_not_seen_waits_for_the_rescan(self) -> None:
		self.host.grow_disk("sda", 10 * GIB, visible=False)
		self.assertEqual(self.run_words("growpart", "/dev/sda", "2", mutates=True).exit_code, 1)
		rescan = Command.sh(SimulatedLvmHost.RESCAN_SCRIPT, "sda", mutates=True)
		self.assertTrue(self.remote.run(rescan).ok)
		self.assertEqual(self.host.disk_size("sda"), 30 * GIB)
		self.assertTrue(self.run_words("growpart", "/dev/sda", "2", mutates=True).ok)

	def test_the_dry_run_forms_change_nothing(self) -> None:
		self.host.grow_disk("sda", 10 * GIB)
		before = (self.host.partition_size("sda2"), self.host.pv_size("sda2"), self.host.lv_size("rhel", "root"))
		self.assertTrue(self.run_words("growpart", "--dry-run", "/dev/sda", "2").output.startswith("CHANGE: partition=2"))
		self.run_words("pvresize", "--test", "/dev/sda2")
		self.run_words("lvextend", "-t", "-r", "-l", "+100%FREE", ROOT_LV)
		self.assertEqual((self.host.partition_size("sda2"), self.host.pv_size("sda2"), self.host.lv_size("rhel", "root")), before)

	def test_a_command_flagged_with_the_wrong_mutates_is_caught(self) -> None:
		with self.assertRaises(HarnessError):
			self.run_words("lvextend", "-t", "-l", "+100%FREE", ROOT_LV, mutates=True)
		with self.assertRaises(HarnessError):
			self.run_words("growpart", "/dev/sda", "2", mutates=False)

	def test_a_command_the_host_does_not_know_is_unexpected(self) -> None:
		with self.assertRaises(UnexpectedCommand):
			self.run_words("lvremove", "-y", ROOT_LV, mutates=True)
		with self.assertRaises(UnexpectedCommand):
			self.run_words("pvs", "-o", "pv_name")


class FilesystemTests(unittest.TestCase):
	def grown(self, fstype: str) -> tuple[SimulatedLvmHost, FakeRemote]:
		host = SimulatedLvmHost.single_disk(20 * GIB, fstype=fstype)
		host.grow_disk("sda", 10 * GIB)
		remote = FakeRemote(CommandTable().add_handler(host))
		for words in (("growpart", "/dev/sda", "2"), ("pvresize", "/dev/sda2"), ("lvextend", "-l", "+100%FREE", ROOT_LV)):
			remote.run(Command.argv(*words, mutates=True))
		return host, remote

	def test_each_filesystem_tool_grows_its_own_type_only(self) -> None:
		for fstype, words in (("ext4", ("resize2fs", ROOT_LV)), ("xfs", ("xfs_growfs", "/")), ("btrfs", ("btrfs", "filesystem", "resize", "max", "/"))):
			with self.subTest(fstype=fstype):
				host, remote = self.grown(fstype)
				self.assertLess(host.fs_size("rhel", "root"), host.lv_size("rhel", "root"))
				self.assertTrue(remote.run(Command.argv(*words, mutates=True)).ok)
				self.assertEqual(host.fs_size("rhel", "root"), host.lv_size("rhel", "root"))

	def test_the_wrong_tool_for_the_type_fails_and_changes_nothing(self) -> None:
		host, remote = self.grown("xfs")
		before = host.fs_size("rhel", "root")
		self.assertEqual(remote.run(Command.argv("resize2fs", ROOT_LV, mutates=True)).exit_code, 1)
		self.assertEqual(remote.run(Command.argv("btrfs", "filesystem", "resize", "max", "/", mutates=True)).exit_code, 1)
		self.assertEqual(host.fs_size("rhel", "root"), before)
		_, ext_remote = self.grown("ext4")
		self.assertEqual(ext_remote.run(Command.argv("xfs_growfs", "/", mutates=True)).exit_code, 1)

	def test_lvextend_r_grows_the_filesystem_of_every_supported_type(self) -> None:
		for fstype in ("ext4", "xfs", "btrfs"):
			with self.subTest(fstype=fstype):
				host = SimulatedLvmHost.single_disk(20 * GIB, fstype=fstype).grow_disk("sda", GIB)
				remote = FakeRemote(CommandTable().add_handler(host))
				for words in (("growpart", "/dev/sda", "2"), ("pvresize", "/dev/sda2"), ("lvextend", "-r", "-l", "+100%FREE", ROOT_LV)):
					remote.run(Command.argv(*words, mutates=True))
				self.assertEqual(host.fs_size("rhel", "root"), host.lv_size("rhel", "root"))


class ReportTests(LvmCase):
	def test_lsblk_json_round_trips_with_the_requested_columns(self) -> None:
		tree = json.loads(self.run_words(*LSBLK).output)
		(disk,) = tree["blockdevices"]
		self.assertEqual(list(disk), ["name", "kname", "type", "size", "fstype", "mountpoint", "pkname", "children"])
		self.assertEqual((disk["name"], disk["type"], disk["size"], disk["pkname"]), ("sda", "disk", 20 * GIB, None))
		boot, lvm = disk["children"]
		self.assertEqual((boot["name"], boot["type"], boot["fstype"], boot["mountpoint"], boot["pkname"]), ("sda1", "part", "xfs", "/boot", "sda"))
		self.assertEqual((lvm["name"], lvm["fstype"], lvm["mountpoint"]), ("sda2", "LVM2_member", None))
		(root,) = lvm["children"]
		self.assertEqual((root["name"], root["kname"], root["type"], root["fstype"], root["mountpoint"], root["pkname"]), ("rhel-root", "dm-0", "lvm", "xfs", "/", "sda2"))
		self.assertEqual(root["size"], self.host.lv_size("rhel", "root"))

	def test_lsblk_can_quote_the_sizes_like_older_versions(self) -> None:
		host = SimulatedLvmHost.single_disk(GIB * 8)
		host.quoted_sizes = True
		remote = FakeRemote(CommandTable().add_handler(host))
		self.assertEqual(json.loads(remote.run(Command.argv(*LSBLK, mutates=False)).output)["blockdevices"][0]["size"], str(8 * GIB))

	def test_lsblk_shows_a_pending_disk_size_only_after_the_rescan(self) -> None:
		self.host.grow_disk("sda", 10 * GIB, visible=False)
		self.assertEqual(json.loads(self.run_words(*LSBLK).output)["blockdevices"][0]["size"], 20 * GIB)

	def test_the_lvm_reports_use_the_canonical_columns(self) -> None:
		size = self.host.pv_size("sda2")
		self.assertEqual(self.run_words(*PVS).output, f"  /dev/sda2|rhel|{size}|0\n")
		self.assertEqual(self.run_words(*VGS).output, f"  rhel|{size}|0|0\n")
		self.assertEqual(self.run_words(*LVS).output, f"  /dev/rhel/root|rhel|{size}\n")
		self.assertEqual(size % EXTENT, 0)

	def test_free_space_shows_after_pvresize_in_every_report(self) -> None:
		self.host.grow_disk("sda", 10 * GIB)
		self.run_words("growpart", "/dev/sda", "2", mutates=True)
		self.run_words("pvresize", "/dev/sda2", mutates=True)
		self.assertTrue(self.run_words(*PVS).output.endswith(f"|{10 * GIB}\n"))
		self.assertIn(f"|{10 * GIB}|0\n", self.run_words(*VGS).output)

	def test_missing_physical_volumes_are_counted(self) -> None:
		self.host.set_missing_pvs("rhel", 1)
		self.assertTrue(self.run_words(*VGS).output.endswith("|1\n"))

	def test_findmnt_df_and_the_partition_number(self) -> None:
		self.assertEqual(self.run_words("findmnt", "-no", "SOURCE,FSTYPE,TARGET", "/").output, "/dev/mapper/rhel-root xfs /\n")
		self.assertEqual(self.run_words("findmnt", "-no", "SOURCE,FSTYPE,TARGET", "/boot").output, "/dev/sda1 xfs /boot\n")
		self.assertEqual(self.run_words("findmnt", "-no", "SOURCE,FSTYPE,TARGET", "/nowhere").exit_code, 1)
		self.assertEqual(self.run_words("cat", "/sys/class/block/sda2/partition").output, "2\n")
		self.assertEqual(self.run_words("cat", "/sys/class/block/sda/partition").exit_code, 1)
		size = self.host.df_size("/")
		header, row = self.run_words("df", "-B1", "--output=size,avail", "/var/log").output.splitlines()
		self.assertEqual((header.split(), row.split()), (["1B-blocks", "Avail"], [str(size), str(size - GIB)]))

	def test_command_v_answers_for_both_spellings(self) -> None:
		self.assertTrue(self.run_words("command", "-v", "growpart").ok)
		self.assertTrue(self.remote.run(Command.sh('command -v "$1"', "growpart", mutates=False)).ok)
		self.host.tools.discard("growpart")
		self.assertEqual(self.run_words("command", "-v", "growpart").exit_code, 1)

	def test_vgcfgbackup_reports_the_group(self) -> None:
		self.assertIn('Volume group "rhel" successfully backed up', self.run_words("vgcfgbackup", "-f", "/root/rhel.vg", "rhel", mutates=True).output)


class NewDiskTests(LvmCase):
	def setUp(self) -> None:
		super().setUp()
		self.host.add_disk("sdb", 5 * GIB)

	def test_a_new_disk_joins_the_volume_group(self) -> None:
		self.assertEqual(self.run_words("wipefs", "-n", "/dev/sdb").output, "")
		self.run_words("pvcreate", "--test", "/dev/sdb")
		self.assertNotIn("sdb", self.run_words(*PVS).output)
		self.assertTrue(self.run_words("pvcreate", "/dev/sdb", mutates=True).ok)
		self.assertIn("LVM2_member", self.run_words("wipefs", "-n", "/dev/sdb").output)
		self.run_words("vgextend", "--test", "rhel", "/dev/sdb")
		self.assertEqual(self.host.vg_free("rhel"), 0)
		self.assertTrue(self.run_words("vgextend", "rhel", "/dev/sdb", mutates=True).ok)
		self.assertEqual(self.host.vg_free("rhel"), 5 * GIB - 4 * MIB)
		self.assertIn("|rhel|", self.run_words(*PVS).output.splitlines()[1])

	def test_pvcreate_refuses_a_disk_with_partitions_or_a_signature_or_a_known_pv(self) -> None:
		self.assertEqual(self.run_words("pvcreate", "/dev/sda", mutates=True).exit_code, 5)
		self.host.add_partition("sdb", GIB, fstype="xfs")
		self.assertEqual(self.run_words("pvcreate", "/dev/sdb1", mutates=True).exit_code, 5)
		self.assertEqual(self.run_words("pvcreate", "/dev/sdb", mutates=True).exit_code, 5)

	def test_vgextend_refuses_a_missing_group_or_a_device_that_is_no_pv(self) -> None:
		self.assertEqual(self.run_words("vgextend", "nope", "/dev/sdb", mutates=True).exit_code, 5)
		self.assertEqual(self.run_words("vgextend", "rhel", "/dev/sdb", mutates=True).exit_code, 5)
		self.assertEqual(self.run_words("vgextend", "rhel", "/dev/sda2", mutates=True).exit_code, 5)


class RunnerOnTheSimulatorTests(unittest.TestCase):
	def test_a_grow_task_runs_through_the_real_runner(self) -> None:
		host = SimulatedLvmHost.single_disk(20 * GIB).grow_disk("sda", 10 * GIB)
		before = host.df_size("/")
		harness = Harness()
		harness.table.add_handler(host).with_sudo_cached()
		harness.ui.answer("confirm", True)
		self.assertEqual(harness.run(GrowRootTask()), ExitCode.OK)
		self.assertEqual(host.df_size("/"), before + 10 * GIB)
		harness.log.assert_pure_before_confirm()
		self.assertEqual(len([event for event in harness.log.runs() if event.mutates]), 3)

	def test_declining_leaves_the_simulated_host_untouched(self) -> None:
		host = SimulatedLvmHost.single_disk(20 * GIB).grow_disk("sda", 10 * GIB)
		before = host.lv_size("rhel", "root")
		harness = Harness()
		harness.table.add_handler(host).with_sudo_cached()
		harness.ui.answer("confirm", False)
		self.assertEqual(harness.run(GrowRootTask()), ExitCode.DECLINED)
		self.assertEqual(host.lv_size("rhel", "root"), before)
		harness.log.assert_nothing_applied_after_decline()


# endregion
