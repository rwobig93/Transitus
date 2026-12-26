#!/usr/bin/env python3
"""Fails when GitHub and GitLab name different latest releases (ci/release.yml
`release:sources-agree`). Clients ask GitHub first and take its answer, so a GitHub publish that
failed leaves them on the older release until it is retried.

Usage: python3 scripts/release/check_latest.py

No token and no environment variable: both answers are public.
"""

import http.client
import json
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone

GITHUB = "https://api.github.com/repos/rwobig93/Transitus/releases/latest"
GITLAB = "https://gitlab.wobig.tech/api/v4/projects/applications%2Ftransitus/releases/permalink/latest"
MANIFEST_ASSETS = {"release-manifest.json", "release-manifest.json.minisig"}
# The tag pipeline publishes the GitHub release after the GitLab one.
GRACE = timedelta(hours=2)
ATTEMPTS = 3
RETRY_SECONDS = 20
MAX_BYTES = 4 * 1024 * 1024


class SourceError(Exception):
    """A release source gave no usable answer."""


class ReleaseSources:
    """The latest release of each source. `fetch` returns the parsed JSON behind a URL."""

    def __init__(self, fetch=None, clock=None, sleep=time.sleep):
        self.fetch = fetch or self.fetch_json
        self.clock = clock or self.utc_now
        self.sleep = sleep

    @staticmethod
    def utc_now():
        return datetime.now(timezone.utc)

    @staticmethod
    def fetch_json(url):
        request = urllib.request.Request(url, headers={"User-Agent": "transitus-ci"})
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read(MAX_BYTES))

    def read(self, url, parse):
        for attempt in range(1, ATTEMPTS + 1):
            try:
                return parse(self.fetch(url))
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as error:
                if attempt == ATTEMPTS:
                    raise SourceError(f"cannot read {url}: {error!r}") from error
                self.sleep(RETRY_SECONDS)

    @staticmethod
    def parse_github(release):
        return str(release["tag_name"]), {str(asset["name"]) for asset in release["assets"]}

    @staticmethod
    def parse_gitlab(release):
        return str(release["tag_name"]), datetime.fromisoformat(release["released_at"])

    def check(self):
        """Returns the exit code and the line to print."""
        try:
            github_tag, assets = self.read(GITHUB, self.parse_github)
            gitlab_tag, released_at = self.read(GITLAB, self.parse_gitlab)
            age = self.clock() - released_at
        except (SourceError, TypeError) as error:
            return 1, str(error)

        state = f"GitHub's latest release is {github_tag}, GitLab's is {gitlab_tag}"
        missing = sorted(MANIFEST_ASSETS - assets)
        if missing:
            state += f", and the GitHub release lacks {', '.join(missing)}"
        if github_tag == gitlab_tag and not missing:
            return 0, f"both sources name {gitlab_tag}"
        if age < GRACE:
            return 0, f"{state}; {gitlab_tag} is under 2 hours old, the release may still be in progress"
        return 1, (
            f"{state}. Retry the publish-github job of {gitlab_tag}, or run "
            f"scripts/release/backfill-github.sh --only {gitlab_tag}"
        )


def main():
    code, message = ReleaseSources().check()
    print(f"check_latest: {'error: ' if code else ''}{message}", file=sys.stderr if code else sys.stdout)
    return code


if __name__ == "__main__":
    sys.exit(main())
