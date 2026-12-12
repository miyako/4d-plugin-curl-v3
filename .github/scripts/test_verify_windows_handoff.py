import hashlib
import io
from pathlib import Path
import tempfile
import unittest
import zipfile

import verify_windows_handoff as handoff


class WindowsHandoffTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name in sorted(handoff.FILES):
                (self.root / name).write_bytes(name.encode())
                archive.writestr(name, name.encode())
        self.archive = buffer.getvalue()
        digest = hashlib.sha256(self.archive).hexdigest()
        self.env = {"GITHUB_REPOSITORY": "miyako/4d-plugin-curl-v3", "GITHUB_RUN_ID": "10",
                    "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "a" * 40,
                    "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
                    "VERIFIED_ARTIFACT_ID": "20", "VERIFIED_ARTIFACT_DIGEST": digest}
        self.run = {"id": 10, "run_attempt": 1, "head_sha": "a" * 40, "head_branch": "main",
                    "event": "workflow_dispatch", "path": ".github/workflows/release.yml",
                    "repository": {"id": 353384057}}
        self.artifact = {"id": 20, "expired": False, "name": "verified-windows-release-10-1",
                         "digest": "sha256:" + digest,
                         "workflow_run": {"id": 10, "repository_id": 353384057, "head_sha": "a" * 40}}

    def verify(self):
        handoff.verify(self.root, self.env, self.run, self.artifact, self.archive)

    def test_exact_verified_current_run_handoff(self):
        self.verify()

    def test_stale_attempt_and_artifact_are_rejected(self):
        for obj, key, value in ((self.run, "run_attempt", 2),
                                (self.artifact, "name", "verified-windows-release-10-2"),
                                (self.artifact["workflow_run"], "head_sha", "b" * 40)):
            original = obj[key]
            obj[key] = value
            with self.assertRaises(ValueError):
                self.verify()
            obj[key] = original

    def test_tampered_or_extra_extracted_file_is_rejected(self):
        (self.root / "cURL.4DX").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.verify()
        (self.root / "cURL.4DX").write_bytes(b"cURL.4DX")
        (self.root / "extra").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
