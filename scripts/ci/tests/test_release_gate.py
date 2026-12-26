"""The publish gate comparing SHA256SUMS with the signed manifest (scripts/release/lib.sh), fed the
manifest xtask writes (the release contract fixtures), and the upload list of the publish scripts.

Run: python3 -m unittest discover -s scripts/ci/tests -v
"""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from test_release_notes_gate import REPO, VERSION, Release

FIXTURE = REPO / "crates/transitus-update/tests/fixtures/release-contract/release-manifest-1.2.4.json"
DIFFERENT = "list different assets"


class ContractRelease(Release):
    """A release built around the contract fixture: every asset's content is its file name."""

    def __init__(self, root):
        super().__init__(root)
        out = self.root / "target" / "release"
        dist = self.root / "target" / "package" / "dist"
        self.sums = out / "SHA256SUMS"
        self.manifest = out / "release-manifest.json"
        self.dist = dist
        text = FIXTURE.read_text(encoding="utf-8")
        fields = json.loads(text)
        self.version = fields["version"]
        self.names = [asset["name"] for asset in fields["assets"]]
        for name in self.names:
            (dist / name).write_bytes(name.encode())
        self.write_sums(self.names)
        self._write(self.manifest, text)
        self._write(out / "release-notes.txt", fields["release_notes"])
        self._write(out / "release-notes.app.md", fields["release_notes_markdown"])

    def write_sums(self, names):
        lines = (f"{hashlib.sha256((self.dist / n).read_bytes()).hexdigest()}  {n}\n" for n in names)
        self._write(self.sums, "".join(lines))

    def verify(self, **env):
        return super().verify(version=self.version, RELEASE_SBOM_OPTIONAL="1", **env)


class SumsMatchTheManifest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "release"

    def assert_fails(self, result, message):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

    def test_matching_lists_pass(self):
        result = ContractRelease(self.root).verify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_sums_line_missing_from_the_manifest_fails(self):
        release = ContractRelease(self.root)
        (release.dist / "extra.zip").write_bytes(b"extra")
        release.write_sums([*release.names, "extra.zip"])
        self.assert_fails(release.verify(), DIFFERENT)

    def test_a_different_hash_fails(self):
        release = ContractRelease(self.root)
        (release.dist / release.names[0]).write_bytes(b"swapped")
        release.write_sums(release.names)
        self.assert_fails(release.verify(), DIFFERENT)

    def test_an_extra_manifest_asset_fails(self):
        release = ContractRelease(self.root)
        release.write_sums(release.names[1:])
        self.assert_fails(release.verify(), DIFFERENT)

    def test_a_manifest_in_another_layout_fails(self):
        release = ContractRelease(self.root)
        fields = json.loads(release.manifest.read_text(encoding="utf-8"))
        text = json.dumps(fields, indent=4, ensure_ascii=False)
        notes = '\n    "release_notes'
        release._write(release.manifest, text.replace(notes, '\n  "release_notes') + "\n")
        self.assert_fails(release.verify(), "no assets found in")

    def test_a_bad_name_in_the_sums_stops_the_upload(self):
        release = Release(self.root)
        out = release.root / "target" / "release"
        name = "bad~name"
        (release.root / "target" / "package" / "dist" / name).write_bytes(name.encode())
        digest = hashlib.sha256(name.encode()).hexdigest()
        with (out / "SHA256SUMS").open("ab") as sums:
            sums.write(f"{digest}  {name}\n".encode())
        path = out / "release-manifest.json"
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest["assets"].append({"name": name, "sha256": digest})
        release._write(path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        self.assertEqual(release.verify().returncode, 0)
        for script in ("publish-release.sh", "publish-github.sh"):
            with self.subTest(script=script):
                result = release.publish(script)
                self.assert_fails(result, "unexpected asset name")
                self.assertNotIn("would upload", result.stdout)
                self.assertNotIn(f"transitus-{VERSION}", result.stdout)


if __name__ == "__main__":
    unittest.main()
