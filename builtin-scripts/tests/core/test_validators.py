# region Imports

# Python native packages
import unittest

# Local packages
from transitus_sysadmin import Command, ValidationError, ValidatorKind, Validators

# endregion

# region Globals

ACCEPTED: dict[ValidatorKind, list[str]] = {
	ValidatorKind.DOMAIN: ["corp.example.com", "ad.example", "x1.y-2.example.org"],
	ValidatorKind.HOSTNAME: ["dc01", "dc01.corp.example.com", "10.0.0.5", "web-1"],
	ValidatorKind.DN: ["OU=Servers,DC=corp,DC=example,DC=com", "OU=Linux Servers,OU=Lab,DC=example,DC=com", "cn=admins,dc=example,dc=com"],
	ValidatorKind.USERNAME: ["alice", "_svc", "john.doe", "deploy-01", "Administrator"],
	ValidatorKind.GROUP: ["wheel", "Domain Admins", "linux-admins@corp.example.com"],
	ValidatorKind.UNIT: ["nginx.service", "getty@tty1.service", "dev-disk-by\\x2duuid.swap", "logrotate.timer", "systemd-journald.socket"],
	ValidatorKind.ABS_PATH: ["/", "/var/log", "/etc/letsencrypt/live", "/opt/app-1/data_2.d", "/srv/a:b/c=d"],
	ValidatorKind.DEVICE: ["/dev/sda", "/dev/nvme0n1p2", "/dev/mapper/vg0-root", "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4"],
	ValidatorKind.VG_LV: ["vg0", "rhel_host", "data.lv", "lv+1"],
	ValidatorKind.SIZE: ["20G", "1.5GiB", "512M", "200MB", "4096", "10kB", "2T"],
	ValidatorKind.PACKAGE: ["curl", "kernel-core-5.14.0-427.13.1.el9_4.x86_64", "linux-image-6.8.0-31-generic", "libc6:amd64", "g++"],
	ValidatorKind.ENDPOINT: ["example.com:443", "10.0.0.5:8443", "[2001:db8::1]:636", "dc01:389"],
	ValidatorKind.HEX_ID: ["0123456789ab", "a" * 64],
}
# Shell metacharacters, terminal keys, option injection and traversal; every kind refuses every one of them.
HOSTILE = [
	"",
	"a;b",
	"x; rm -rf /",
	"$(id)",
	"a$(id)",
	"`id`",
	"a\nb",
	"a\rb",
	"name\n",
	"a\tb",
	"a\x03b",
	"a\x1b[2Jb",
	"a\x00b",
	"a\N{RIGHT-TO-LEFT OVERRIDE}b",
	"a\N{LINE SEPARATOR}b",
	"-rf",
	"--force",
	"../etc",
	"/etc/../shadow",
	"a|b",
	"a&b",
	"a>b",
	"a'b",
	'a"b',
	"a\\nb",
	"a*b",
]
SPACE_KINDS = {ValidatorKind.DN, ValidatorKind.GROUP}

# endregion


# region Classes


class ValidatorsTests(unittest.TestCase):
	def test_every_kind_accepts_its_examples(self) -> None:
		self.assertEqual(set(ACCEPTED), set(ValidatorKind))
		for kind, values in ACCEPTED.items():
			for value in values:
				with self.subTest(kind=kind, value=value):
					self.assertEqual(Validators.check(kind, value), value)
					self.assertEqual(getattr(Validators, kind.value)(value), value)

	def test_every_kind_refuses_hostile_values(self) -> None:
		for kind in ValidatorKind:
			for value in HOSTILE:
				if kind is ValidatorKind.UNIT and value == "a\\nb":
					continue
				with self.subTest(kind=kind, value=value), self.assertRaises(ValidationError):
					Validators.check(kind, value)

	def test_unit_names_keep_systemd_escapes_but_no_other_metacharacters(self) -> None:
		self.assertTrue(Validators.is_valid("unit", "dev-x\\x2dy.swap"))
		self.assertFalse(Validators.is_valid("unit", "nginx"))
		self.assertFalse(Validators.is_valid("unit", "a b.service"))

	def test_spaces_are_refused_except_inside_names_that_allow_them(self) -> None:
		for kind in ValidatorKind:
			for value in (" lead", "trail ", "a  b"):
				with self.subTest(kind=kind, value=value):
					self.assertFalse(Validators.is_valid(kind, value))
			if kind not in SPACE_KINDS:
				with self.subTest(kind=kind, value="a b"):
					self.assertFalse(Validators.is_valid(kind, "a b"))

	def test_kind_specific_limits(self) -> None:
		refused = [
			(ValidatorKind.DOMAIN, "localhost"),
			(ValidatorKind.DOMAIN, "a" * 64 + ".com"),
			(ValidatorKind.HOSTNAME, "-web"),
			(ValidatorKind.HOSTNAME, "web_1"),
			(ValidatorKind.DN, "OU=Servers;DC=corp"),
			(ValidatorKind.DN, "OU=a\\,b,DC=x"),
			(ValidatorKind.DN, "XX=a,DC=x"),
			(ValidatorKind.USERNAME, "a" * 33),
			(ValidatorKind.USERNAME, "1abc"),
			(ValidatorKind.ABS_PATH, "relative/path"),
			(ValidatorKind.ABS_PATH, "/a//b"),
			(ValidatorKind.ABS_PATH, "/a/./b"),
			(ValidatorKind.ABS_PATH, "/a b"),
			(ValidatorKind.DEVICE, "/etc/passwd"),
			(ValidatorKind.DEVICE, "/dev/./sda"),
			(ValidatorKind.DEVICE, "/dev/"),
			(ValidatorKind.VG_LV, "."),
			(ValidatorKind.SIZE, "20X"),
			(ValidatorKind.SIZE, "1e9"),
			(ValidatorKind.SIZE, "G"),
			(ValidatorKind.ENDPOINT, "example.com"),
			(ValidatorKind.ENDPOINT, "example.com:0"),
			(ValidatorKind.ENDPOINT, "example.com:70000"),
			(ValidatorKind.ENDPOINT, "[zz::1]:443"),
			(ValidatorKind.ENDPOINT, "exa_mple.com:443"),
			(ValidatorKind.HEX_ID, "0123456789AB"),
			(ValidatorKind.HEX_ID, "abc"),
		]
		for kind, value in refused:
			with self.subTest(kind=kind, value=value):
				self.assertFalse(Validators.is_valid(kind, value))

	def test_the_error_names_the_kind_and_escapes_the_value(self) -> None:
		with self.assertRaises(ValidationError) as caught:
			Validators.domain("evil\n$(reboot)")
		message = str(caught.exception)
		self.assertIn("domain", message)
		self.assertNotIn("\n", message)

	def test_a_bad_value_never_produces_a_command(self) -> None:
		built: list[Command] = []
		for kind, value in ((ValidatorKind.DOMAIN, "corp.example.com;reboot"), (ValidatorKind.DN, "OU=x$(id),DC=y"), (ValidatorKind.UNIT, "x.service\nreboot")):
			with self.subTest(kind=kind), self.assertRaises(ValidationError):
				built.append(Command.argv("realm", "join", Validators.check(kind, value), mutates=True))
		self.assertEqual(built, [])

	def test_a_kind_is_found_by_its_name(self) -> None:
		self.assertIs(ValidatorKind(" Abs_Path "), ValidatorKind.ABS_PATH)
		self.assertEqual(str(ValidatorKind.HEX_ID), "hex_id")
		with self.assertRaises(ValueError):
			ValidatorKind("nope")


# endregion
