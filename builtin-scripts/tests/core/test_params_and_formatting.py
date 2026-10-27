# region Imports

# Python native packages
import unittest

# Local packages
import transitus_sysadmin
from transitus_sysadmin import ApiVersionError, ParamSet, ParamSpec, ParamType, Redactor, SizeFormatter, SizeParser, Table, ValidationError, ValidatorKind, require_api

# endregion

# region Globals

SPECS = [
	ParamSpec("vg", ParamType.STRING, kind=ValidatorKind.VG_LV),
	ParamSpec("days", ParamType.INTEGER, default="10", minimum=1, maximum=365),
	ParamSpec("ratio", ParamType.NUMBER, default="0.5", minimum=0, maximum=1),
	ParamSpec("force_reload", ParamType.BOOLEAN, default="false"),
	ParamSpec("scope", ParamType.CHOICE, default="failed", choices=("failed", "running", "all")),
	ParamSpec("sections", ParamType.MULTICHOICE, default="load,disks", choices=("load", "disks", "memory")),
	ParamSpec("domain", ParamType.STRING, required=True, kind=ValidatorKind.DOMAIN),
]

# endregion


# region Classes


class ParamSetTests(unittest.TestCase):
	def test_values_and_defaults(self) -> None:
		params = ParamSet(SPECS).parse(["domain=corp.example.com", "days=30", "sections=memory,load", "force_reload=true", "vg=", "ratio=0.25"])
		self.assertEqual(params.text("domain"), "corp.example.com")
		self.assertIsNone(params.text("vg"))
		self.assertEqual(params.integer("days"), 30)
		self.assertEqual(params.number("ratio"), 0.25)
		self.assertTrue(params.flag("force_reload"))
		self.assertEqual(params.text("scope"), "failed")
		self.assertEqual(params.items("sections"), ("memory", "load"))
		self.assertFalse(params.dry_run_only)
		self.assertEqual(ParamSet(SPECS).parse(["domain=a.example", "sections="]).items("sections"), ())

	def test_dry_run_only_is_always_known(self) -> None:
		self.assertTrue(ParamSet([]).parse(["dry_run_only=true"]).dry_run_only)
		self.assertIn("dry_run_only", [spec.name for spec in ParamSet([]).specs])

	def test_bad_arguments_are_refused(self) -> None:
		bad = [
			[],
			["domain"],
			["=x", "domain=a.example"],
			["domain=a.example", "domain=b.example"],
			["domain=a.example", "unknown=1"],
			["domain=a.example;reboot"],
			["domain=a.example", "vg=$(id)"],
			["domain=a.example", "vg=-x"],
			["domain=a.example", "days=0"],
			["domain=a.example", "days=1_0"],
			["domain=a.example", "days=+5"],
			["domain=a.example", "days=ten"],
			["domain=a.example", "ratio=nan"],
			["domain=a.example", "ratio=2"],
			["domain=a.example", "force_reload=yes"],
			["domain=a.example", "scope=some"],
			["domain=a.example", "sections=load,load"],
			["domain=a.example", "sections=load,cpu"],
			["domain=a.example", "dry_run_only=1"],
			["domain=a.example\nreboot"],
		]
		for argv in bad:
			with self.subTest(argv=argv), self.assertRaises(ValidationError):
				ParamSet(SPECS).parse(argv)

	def test_duplicate_specs_are_a_programming_error(self) -> None:
		with self.assertRaises(ValueError):
			ParamSet([ParamSpec("a"), ParamSpec("a")])

	def test_a_pattern_accepts_a_full_match_and_names_the_hint_otherwise(self) -> None:
		specs = [ParamSpec("until", default="168h", pattern=r"[0-9]{1,5}h", pattern_hint="a whole number of hours such as 168h")]
		self.assertEqual(ParamSet(specs).parse(["until=24h"]).text("until"), "24h")
		self.assertEqual(ParamSet(specs).parse([]).text("until"), "168h")
		for bad in ("24", "24h ", "x24h", "24hh"):
			with self.subTest(bad=bad), self.assertRaises(ValidationError) as caught:
				ParamSet(specs).parse([f"until={bad}"])
			self.assertIn("parameter `until`: expected a whole number of hours such as 168h, got `", str(caught.exception))

	def test_a_pattern_without_a_hint_quotes_the_regex(self) -> None:
		with self.assertRaisesRegex(ValidationError, r"expected text matching a\+"):
			ParamSet([ParamSpec("name", pattern="a+")]).parse(["name=b"])

	def test_an_invalid_pattern_is_a_programming_error(self) -> None:
		with self.assertRaises(ValueError):
			ParamSet([ParamSpec("name", pattern="(")])


class FormattingTests(unittest.TestCase):
	def test_sizes(self) -> None:
		cases = {
			"4096": 4096,
			"1K": 1024,
			"20G": 20 * 1024**3,
			"1.5GiB": 3 * 1024**3 // 2,
			"512M": 512 * 1024**2,
			"200MB": 200 * 1000**2,
			"10kB": 10_000,
			"2T": 2 * 1024**4,
			"7B": 7,
		}
		for text, size in cases.items():
			with self.subTest(text=text):
				self.assertEqual(SizeParser.parse(text), size)
		for text in ("", "G", "20X", "20 gb", "1e3", "-5G", "20KB"):
			with self.subTest(text=text), self.assertRaises(ValidationError):
				SizeParser.parse(text)

	def test_size_formatting(self) -> None:
		self.assertEqual(SizeFormatter.format(512), "512 B")
		self.assertEqual(SizeFormatter.format(3 * 1024**3 // 2), "1.5 GiB")
		self.assertEqual(SizeFormatter.format(1_600_000_000, binary=False), "1.6 GB")
		self.assertEqual(SizeFormatter.format(-2048), "-2.0 KiB")

	def test_table_aligns_and_cleans(self) -> None:
		table = Table(["Name", "Size"]).add("root\x1b[31m", "20 GiB").add("data\nlv", "1 TiB")
		self.assertEqual(table.render().splitlines(), ["Name       Size", "---------  ------", "root [31m  20 GiB", "data lv    1 TiB"])
		with self.assertRaises(ValueError):
			table.add("one")

	def test_redactor(self) -> None:
		redactor = Redactor()
		redactor.register("hunter2")
		self.assertEqual(redactor.redact("pw hunter2 and sec_0123456789abcdef0123 but ipsec_tunnel"), "pw <secret> and <secret> but ipsec_tunnel")


class ApiVersionTests(unittest.TestCase):
	def test_require_api(self) -> None:
		self.assertEqual(transitus_sysadmin.API_VERSION, 1)
		require_api(1)
		with self.assertRaises(ApiVersionError) as caught:
			require_api(2)
		self.assertIn("API 2", str(caught.exception))


# endregion
