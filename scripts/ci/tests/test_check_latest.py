"""The scheduled comparison of the latest GitHub and GitLab releases
(scripts/release/check_latest.py), with canned answers instead of the network.

Run: python3 -m unittest discover -s scripts/ci/tests -v
"""

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "release"))

from check_latest import GITHUB, GITLAB, ReleaseSources  # noqa: E402

NOW = datetime(2026, 1, 2, 12, 0, tzinfo=timezone.utc)
MANIFEST = ("release-manifest.json", "release-manifest.json.minisig")


class LatestReleases(unittest.TestCase):
    def check(self, github="v1.2.3", gitlab="v1.2.3", age=timedelta(days=1), assets=MANIFEST):
        answers = {
            GITHUB: {"tag_name": github, "assets": [{"name": name} for name in assets]},
            GITLAB: {"tag_name": gitlab, "released_at": (NOW - age).isoformat().replace("+00:00", ".000Z")},
        }
        return ReleaseSources(answers.__getitem__, lambda: NOW).check()

    def test_matching_latest_releases_pass(self):
        self.assertEqual(self.check()[0], 0)

    def test_an_older_github_release_fails_with_both_tags(self):
        code, message = self.check(github="v1.2.2")
        self.assertEqual(code, 1)
        self.assertIn("v1.2.2", message)
        self.assertIn("backfill-github.sh --only v1.2.3", message)

    def test_a_fresh_gitlab_release_is_given_time(self):
        code, message = self.check(github="v1.2.2", age=timedelta(minutes=30))
        self.assertEqual(code, 0)
        self.assertIn("in progress", message)

    def test_a_github_release_without_the_manifest_fails(self):
        code, message = self.check(assets=MANIFEST[:1])
        self.assertEqual(code, 1)
        self.assertIn("release-manifest.json.minisig", message)

    def test_a_source_that_cannot_be_read_three_times_fails(self):
        calls = []

        def fetch(url):
            calls.append(url)
            raise OSError("unreachable")

        code, message = ReleaseSources(fetch, lambda: NOW, lambda _seconds: None).check()
        self.assertEqual(code, 1)
        self.assertIn(GITHUB, message)
        self.assertEqual(calls, [GITHUB] * 3)


if __name__ == "__main__":
    unittest.main()
