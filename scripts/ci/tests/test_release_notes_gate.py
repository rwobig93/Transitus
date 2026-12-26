"""The publish gate for signed release notes (scripts/release/lib.sh) and the publish scripts'
use of the three notes files, with a stub minisign: signatures are not what is tested here.

Run: python3 -m unittest discover -s scripts/ci/tests -v
"""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
RELEASE = REPO / "scripts" / "release"
BASH = shutil.which("bash") or "bash"
VERSION = "1.2.3"
PLAIN = 'Fixes\n\n- SSH: Keep "quoted", back\\slash and\ttab\n'
APP = '## Fixes\n\n- **SSH:** Keep "quoted", back\\\\slash and\ttab\n'
PAGE = (
    "- x ([abc](https://gitlab.wobig.tech/applications/transitus/-/commit/abc))\n"
    "[key](https://gitlab.wobig.tech/applications/transitus/-/blob/v1.2.3/packaging/keys/transitus.pub)\n"
)


class Release:
    """A directory laid out like a tag pipeline's, ready for the publish scripts."""

    def __init__(self, root, plain=PLAIN, app=APP, signed_plain=None, signed_app=APP):
        self.root = Path(root)
        dist = self.root / "target" / "package" / "dist"
        out = self.root / "target" / "release"
        dist.mkdir(parents=True)
        out.mkdir(parents=True)

        sums = ""
        for name in (f"transitus-{VERSION}-linux-x86_64.deb", f"transitus-{VERSION}.cdx.json"):
            (dist / name).write_bytes(name.encode())
            sums += f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n"

        assets = [dict(zip(("sha256", "name"), line.split())) for line in sums.splitlines()]
        manifest = {
            "schema_version": 1,
            "version": VERSION,
            "assets": [{"name": a["name"], "sha256": a["sha256"]} for a in assets],
        }
        if signed_app is not None:
            manifest["release_notes_markdown"] = signed_app.strip()
        manifest["release_notes"] = (plain if signed_plain is None else signed_plain).strip()

        self._write(out / "SHA256SUMS", sums)
        text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
        self._write(out / "release-manifest.json", text)
        self._write(out / "release-manifest.json.minisig", "stub\n")
        self._write(out / "release-notes.md", PAGE)
        self._write(out / "release-notes.txt", plain)
        if app is not None:
            self._write(out / "release-notes.app.md", app)

        stub = self.root / "bin" / "minisign"
        stub.parent.mkdir()
        self._write(stub, "#!/bin/sh\nexit 0\n")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)

    @staticmethod
    def _write(path, text):
        path.write_bytes(text.encode())

    def _run(self, args, env):
        return subprocess.run(
            [BASH, *args],
            cwd=self.root,
            env={
                **os.environ,
                "PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}",
                **env,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def verify(self, version=VERSION, **env):
        script = (
            f'set -euo pipefail; source "{(RELEASE / "lib.sh").as_posix()}"; '
            f"release_verify_inputs {version} target/package/dist target/release/SHA256SUMS "
            "target/release/release-manifest.json target/release/release-notes.txt unused.pub "
            "target/release/release-notes.app.md"
        )
        return self._run(["-c", script], env)

    def publish(self, script, **env):
        return self._run(
            [(RELEASE / script).as_posix()],
            {
                "CI_COMMIT_TAG": f"v{VERSION}",
                "CI_COMMIT_SHA": "0" * 40,
                "CI_API_V4_URL": "https://gitlab.invalid/api/v4",
                "CI_PROJECT_ID": "0",
                "CI_PROJECT_PATH": "group/app",
                "RELEASE_DRY_RUN": "1",
                "TRANSITUS_PYTHON": Path(sys.executable).as_posix(),
                **env,
            },
        )


class ReleaseNotesGate(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "release"

    def assert_passes(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)

    def assert_fails(self, result, message):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

    def test_equal_notes_pass(self):
        self.assert_passes(Release(self.root).verify())

    def test_a_changed_plain_line_fails(self):
        release = Release(self.root, signed_plain=PLAIN.replace("Keep", "Drop"))
        self.assert_fails(release.verify(), "the release_notes in")

    def test_a_plain_prefix_cut_at_16_kib_passes(self):
        plain = "Fixes\n\n" + "- entry\n" * 4000
        cut = plain[: 16 * 1024 - 4].rstrip() + "\n..."
        self.assert_passes(Release(self.root, plain=plain, signed_plain=cut).verify())

    def test_a_changed_markdown_line_fails(self):
        release = Release(self.root, signed_app=APP.replace("Keep", "Drop"))
        self.assert_fails(release.verify(), "release_notes_markdown")

    def test_markdown_that_is_only_a_prefix_fails(self):
        release = Release(self.root, app=APP + "- more\n")
        self.assert_fails(release.verify(), "release_notes_markdown")

    def test_a_manifest_without_the_markdown_field_fails(self):
        release = Release(self.root, signed_app=None)
        self.assert_fails(release.verify(), "carries no release_notes_markdown")

    def test_a_missing_app_file_fails(self):
        self.assert_fails(Release(self.root, app=None).verify(), "release-notes.app.md")

    def test_an_old_manifest_passes_when_the_app_notes_are_optional(self):
        release = Release(self.root, app=None, signed_app=None)
        self.assert_passes(release.verify(RELEASE_APP_NOTES_OPTIONAL="1"))

    def test_publishing_fails_without_the_plain_or_the_page_file(self):
        for index, name in enumerate(("release-notes.txt", "release-notes.md")):
            release = Release(self.root / str(index))
            (release.root / "target" / "release" / name).unlink()
            for script in ("publish-release.sh", "publish-github.sh"):
                with self.subTest(name=name, script=script):
                    result = release.publish(script)
                    self.assert_fails(result, name)
                    self.assertNotIn("would upload", result.stdout)

    def test_the_github_description_links_to_the_mirror_only(self):
        result = Release(self.root).publish("publish-github.sh")
        self.assert_passes(result)
        line = next(line for line in result.stdout.splitlines() if line.startswith("{"))
        body = json.loads(line)["body"]
        self.assertIn("https://github.com/rwobig93/Transitus/commit/abc)", body)
        self.assertIn("https://github.com/rwobig93/Transitus/blob/v1.2.3/packaging/", body)
        self.assertNotIn("gitlab", body)


if __name__ == "__main__":
    unittest.main()
