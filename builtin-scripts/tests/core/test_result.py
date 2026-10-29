# region Imports

# Python native packages
import unittest
from typing import Any

# Local packages
from transitus_sysadmin import RESULT_LIMITS, NullReporter, ResultRow, ResultSection, ResultStatus, RunResult
from transitus_sysadmin.protocols import CUT_MARKER
from transitus_sysadmin.testing import FakeReporter, HarnessError

# endregion

# region Globals

LIMITS = RESULT_LIMITS

# endregion


# region Classes


class ToParamsTests(unittest.TestCase):
	def assert_cut(self, text: str, limit: int) -> None:
		self.assertEqual(len(text), limit)
		self.assertTrue(text.endswith(CUT_MARKER), text[-12:])

	def test_an_empty_result_sends_nothing_and_a_set_field_is_sent(self) -> None:
		self.assertEqual(RunResult().to_params(), {})
		section = ResultSection("t", "x", (ResultRow("c", "d"),), True)
		params = RunResult(ResultStatus.WARNING, "s", (ResultRow("a", "b"),), (section,)).to_params()
		expected = {"title": "t", "text": "x", "rows": [{"label": "c", "value": "d"}], "monospace": True}
		self.assertEqual(params, {"status": "warning", "summary": "s", "rows": [{"label": "a", "value": "b"}], "sections": [expected]})

	def test_each_text_is_unchanged_at_its_limit_and_cut_with_a_marker_one_over(self) -> None:
		cases = [("summary", LIMITS.summary), ("label", LIMITS.row_label), ("value", LIMITS.row_value), ("title", LIMITS.section_title), ("text", LIMITS.section_text)]
		for what, limit in cases:
			for over in (0, 1):
				with self.subTest(what=what, over=over):
					text = "x" * (limit + over)
					result = RunResult(
						summary=text if what == "summary" else None,
						rows=(ResultRow(text if what == "label" else "l", text if what == "value" else "v"),),
						sections=(ResultSection(text if what == "title" else "t", text if what == "text" else None),),
					)
					params = result.to_params()
					sent: str = {
						"summary": params.get("summary", ""),
						"label": params["rows"][0]["label"],
						"value": params["rows"][0]["value"],
						"title": params["sections"][0]["title"],
						"text": params["sections"][0].get("text", ""),
					}[what]
					if over:
						self.assert_cut(sent, limit)
					else:
						self.assertEqual(sent, text)

	def test_single_line_texts_lose_their_line_breaks_and_the_summary_and_section_text_keep_them(self) -> None:
		params = RunResult(None, "a\nb", (ResultRow("la\nbel", "va\r\nlue\tx"),), (ResultSection("ti\ntle", "x\ny"),)).to_params()
		self.assertEqual(params["summary"], "a\nb")
		self.assertEqual(params["rows"], [{"label": "la bel", "value": "va lue x"}])
		self.assertEqual((params["sections"][0]["title"], params["sections"][0]["text"]), ("ti tle", "x\ny"))

	def test_rows_up_to_the_count_are_kept_and_more_become_one_entry(self) -> None:
		exactly = tuple(ResultRow(f"r{n}", "v") for n in range(LIMITS.rows))
		self.assertEqual(len(RunResult(rows=exactly).to_params()["rows"]), LIMITS.rows)
		self.assertEqual(RunResult(rows=exactly).to_params()["rows"][-1]["label"], f"r{LIMITS.rows - 1}")
		over = (*exactly, ResultRow("extra", "v"), ResultRow("extra2", "v"))
		rows = RunResult(rows=over).to_params()["rows"]
		self.assertEqual(len(rows), LIMITS.rows)
		self.assertEqual(rows[-1], {"label": "More", "value": "3 not shown"})
		self.assertEqual(rows[-2]["label"], f"r{LIMITS.rows - 2}")

	def test_rows_of_a_section_are_capped_like_the_rows_of_the_result(self) -> None:
		over = tuple(ResultRow(f"r{n}", "v") for n in range(LIMITS.rows + 1))
		rows = RunResult(sections=(ResultSection("t", rows=over),)).to_params()["sections"][0]["rows"]
		self.assertEqual(len(rows), LIMITS.rows)
		self.assertEqual(rows[-1], {"label": "More", "value": "2 not shown"})

	def test_sections_up_to_the_count_are_kept_and_more_become_one_entry(self) -> None:
		exactly = tuple(ResultSection(f"s{n}") for n in range(LIMITS.sections))
		self.assertEqual(len(RunResult(sections=exactly).to_params()["sections"]), LIMITS.sections)
		sections = RunResult(sections=(*exactly, ResultSection("one"), ResultSection("two"))).to_params()["sections"]
		self.assertEqual(len(sections), LIMITS.sections)
		self.assertEqual(sections[-1], {"title": "More", "text": "3 not shown"})

	def test_the_total_never_exceeds_the_limit(self) -> None:
		big = "x" * LIMITS.section_text
		rows = tuple(ResultRow("l", "v" * LIMITS.row_value) for _ in range(LIMITS.rows))
		sections = tuple(ResultSection(f"s{n}", big) for n in range(LIMITS.sections))
		result = RunResult(None, big[: LIMITS.summary], rows, sections)
		params: dict[str, Any] = result.to_params()
		total = len(params["summary"]) + sum(len(row["label"]) + len(row["value"]) for row in params["rows"])
		total += sum(len(section["title"]) + len(section["text"]) for section in params["sections"])
		self.assertLessEqual(total, LIMITS.total)
		self.assertGreater(total, LIMITS.total - 2 * LIMITS.reserve, "the budget is used, not wasted")
		self.assertEqual(params["sections"][-1]["text"], "")
		FakeReporter().result(result)

	def test_the_fake_reporter_refuses_what_transitus_would(self) -> None:
		reporter = FakeReporter()
		for fraction in (-0.1, 1.1):
			with self.assertRaises(HarnessError):
				reporter.progress(fraction, None)
		with self.assertRaises(HarnessError):
			reporter.progress(None, "a\nb")
		with self.assertRaises(HarnessError):
			reporter.progress(None, "m" * (LIMITS.progress_message + 1))
		reporter.progress(0.0, "m" * LIMITS.progress_message)
		reporter.progress(1.0, None)
		self.assertEqual(len(reporter.progress_calls), 2)

	def test_mapped_changes_every_text_and_texts_lists_them(self) -> None:
		result = RunResult(ResultStatus.INFO, "s", (ResultRow("a", "b"),), (ResultSection("t", "x", (ResultRow("c", "d"),), True), ResultSection("u")))
		self.assertEqual(result.texts(), ["s", "a", "b", "t", "x", "c", "d", "u"])
		mapped = result.mapped(str.upper)
		self.assertEqual(mapped.texts(), ["S", "A", "B", "T", "X", "C", "D", "U"])
		self.assertEqual((mapped.status, mapped.sections[0].monospace, mapped.sections[1].text), (ResultStatus.INFO, True, None))

	def test_the_null_reporter_takes_everything_and_shows_nothing(self) -> None:
		reporter = NullReporter()
		reporter.progress(0.5, "x")
		self.assertIsNone(reporter.result(RunResult(summary="x")))


# endregion
