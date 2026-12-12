import copy
import json
from pathlib import Path
import tempfile
import unittest

import release_materials
import test_release_materials
import verify_windows_canary as verify


class CanaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.result = root / "result"
        self.native = root / "native"
        for folder in (self.result / "original", self.result / "signed",
                       self.native / "test/Plugins/cURL.bundle/Contents/Windows64",
                       self.native / "native-trace"):
            folder.mkdir(parents=True)
        unsigned, signed = test_release_materials.WindowsSignatureComparisonTests.images()
        (self.result / "original/cURL.4DX").write_bytes(unsigned)
        (self.result / "signed/cURL.4DX").write_bytes(signed)
        native_binary = self.native / "test/Plugins/cURL.bundle/Contents/Windows64/cURL.4DX"
        native_binary.write_bytes(unsigned)
        original_hash = release_materials.digest(native_binary)
        signed_hash = release_materials.digest(self.result / "signed/cURL.4DX")
        (self.native / "native-trace/build-evidence.json").write_text(json.dumps({
            "target": "windows-x86_64", "binarySha256": original_hash, "sourceCommit": "a" * 40}))
        repo = "miyako/4d-plugin-curl-v3"
        ref = repo + "/.github/workflows/release.yml@refs/heads/main"
        self.env = {
            "GITHUB_REPOSITORY": repo, "GITHUB_RUN_ID": "10", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "GITHUB_REPOSITORY_ID": "353384057",
            "GITHUB_REPOSITORY_OWNER_ID": "1725068", "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_WORKFLOW_REF": ref,
            "SIGNED_ARTIFACT_ID": "20", "SIGNED_ARTIFACT_DIGEST": "sha256:" + "b" * 64,
            "UNSIGNED_ARTIFACT_ID": "19", "UNSIGNED_ARTIFACT_DIGEST": "c" * 64,
        }
        self.run = {"id": 10, "run_attempt": 1, "event": "workflow_dispatch",
                    "path": ".github/workflows/release.yml", "head_branch": "main",
                    "head_sha": "a" * 40, "repository": {"id": 353384057}}
        self.artifact = {"id": 20, "expired": False, "name": "windows-signed-10-1",
                         "digest": "b" * 64, "workflow_run": {
                             "id": 10, "head_sha": "a" * 40, "repository_id": 353384057}}
        self.evidence = {
            "schema_version": 1,
            "source": {"repository": repo, "repository_id": "353384057", "owner_id": "1725068",
                       "workflow_ref": ref, "service_workflow_ref": verify.SERVICE,
                       "ref": "refs/heads/main", "event": "workflow_dispatch",
                       "commit": "a" * 40, "run_id": "10", "run_attempt": "1",
                       "artifact_id": "19", "artifact_sha256": "c" * 64,
                       "policy_ref": verify.POLICY, "policy_sha": "d" * 40},
            "files": [{"path": "cURL.4DX", "original_sha256": original_hash, "signed_sha256": signed_hash,
                       "signature": {"path": "cURL.4DX", "valid": True, "timestamped": True,
                                     "subject": verify.PUBLISHER, "profile_eku": verify.EKU,
                                     "signer_root_sha256": verify.ROOT, "timestamp_root_sha256": verify.ROOT,
                                     "timestamp_subject": "timestamp", "signer_thumbprint": "e" * 40}}],
        }
        self.write_evidence()

    def write_evidence(self):
        (self.result / "evidence.json").write_text(json.dumps(self.evidence), encoding="utf-8")

    def check(self):
        return verify.verify(self.result, self.native, self.env, self.run, self.artifact)

    def test_accepts_exact_same_run_and_measured_binary(self):
        self.assertEqual(self.check(), "e" * 40)

    def test_rejects_stale_run_artifact_and_untrusted_evidence(self):
        for obj, key, value in ((self.run, "run_attempt", 2),
                                (self.artifact, "digest", "0" * 64),
                                (self.evidence["source"], "commit", "0" * 40),
                                (self.evidence["files"][0]["signature"], "timestamped", False)):
            before = copy.deepcopy(obj)
            obj[key] = value
            self.write_evidence()
            with self.assertRaises(ValueError):
                self.check()
            obj.clear()
            obj.update(before)

    def test_rejects_changed_code_even_if_evidence_hash_is_changed(self):
        path = self.result / "signed/cURL.4DX"
        data = bytearray(path.read_bytes())
        data[256] ^= 1
        path.write_bytes(data)
        self.evidence["files"][0]["signed_sha256"] = release_materials.digest(path)
        self.write_evidence()
        with self.assertRaisesRegex(ValueError, "outside the signature"):
            self.check()

    def test_rejects_extra_files(self):
        (self.result / "unexpected").write_text("extra")
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.check()

    def test_rejects_mismatched_measured_source_commit(self):
        path = self.native / "native-trace/build-evidence.json"
        record = json.loads(path.read_text())
        record["sourceCommit"] = "0" * 40
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "measured native build"):
            self.check()


if __name__ == "__main__":
    unittest.main()
