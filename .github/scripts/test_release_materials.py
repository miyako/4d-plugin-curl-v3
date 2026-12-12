import copy
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import release_materials as release


class SigningBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.unsigned = self.root / "unsigned"
        self.signed = self.root / "signed"
        self.evidence = self.root / "original.json"
        self.output = self.root / "derived.json"
        self.unsigned.write_bytes(b"unsigned fixture")
        self.signed.write_bytes(b"signed fixture")
        self.record = {
            "target": "macos-universal", "binarySha256": release.digest(self.unsigned),
            "originalSourceBuild": {"sourceCommit": "unchanged"},
        }
        self.evidence.write_text(json.dumps(self.record))

    def test_signature_only_derivation_preserves_original_record_and_source_identity(self):
        original = self.evidence.read_bytes()
        real_digest = release.digest

        # The workflow runs this suite on Linux as well, where /usr/bin/codesign
        # does not exist. The signature tooling is mocked here, so substitute a
        # stable digest for the one host binary the derivation would hash.
        def digest(path):
            return "0" * 64 if str(path) == "/usr/bin/codesign" else real_digest(path)

        with patch.object(release.subprocess, "run") as verify, patch.object(
                release, "normalized_code", return_value="same-code"), patch.object(
                release, "digest", side_effect=digest):
            result = release.rebind(self.unsigned, self.signed, self.evidence, self.output)
        self.assertEqual(self.evidence.read_bytes(), original)
        self.assertEqual(result["originalSourceBuild"], self.record["originalSourceBuild"])
        self.assertEqual(result["binarySha256"], release.digest(self.signed))
        self.assertEqual(result["codeSigningEvidence"]["originalUnsignedEvidenceSha256"],
                         release.digest(self.evidence))
        self.assertIn("--all-architectures", verify.call_args.args[0])

    def test_changed_code_rejected_not_silently_restamped(self):
        with patch.object(release.subprocess, "run"), patch.object(
                release, "normalized_code", side_effect=["old-code", "different-code"]):
            with self.assertRaisesRegex(ValueError, "outside bounded"):
                release.rebind(self.unsigned, self.signed, self.evidence, self.output)
        self.assertFalse(self.output.exists())

    def test_wrong_original_binary_rejected_before_signature_work(self):
        self.unsigned.write_bytes(b"changed after original capture")
        with patch.object(release.subprocess, "run") as verify:
            with self.assertRaisesRegex(ValueError, "binding changed"):
                release.rebind(self.unsigned, self.signed, self.evidence, self.output)
            verify.assert_not_called()

    def test_malformed_signature_range_not_treated_as_unsigned(self):
        header = bytearray(32)
        struct.pack_into("<II", header, 16, 1, 16)
        malformed = bytes(header) + struct.pack("<IIII", 0x1D, 16, 0, 1000)
        with patch.object(release.generate, "mac_slices", return_value={"macos-arm64": malformed}):
            with self.assertRaisesRegex(ValueError, "signature range"):
                release.has_signature(b"fixture")


class ReleasePipelineTests(unittest.TestCase):
    def test_windows_single_provider_download_retains_expected_directory(self):
        workflow = (release.ROOT / ".github/workflows/native-trace.yml").read_text()
        self.assertIn("name: isolated-provider-materials-windows-x86_64\n"
                      "          path: ${{ runner.temp }}/candidate-provider-materials/"
                      "isolated-provider-materials-windows-x86_64", workflow)

    def test_release_uses_read_only_source_build_and_verified_source_delivery(self):
        workflow = (release.ROOT / ".github/workflows/release.yml").read_text()
        source = workflow.split("  source-native:", 1)[1].split("  build-macos:", 1)[0]
        self.assertIn("uses: ./.github/workflows/native-trace.yml", source)
        self.assertNotIn("secrets:", source)
        self.assertNotIn("contents: write", source)
        self.assertLess(workflow.index("release_materials.py prepare"),
                        workflow.index("import Developer ID"))
        self.assertLess(workflow.index("release_materials.py rebind"),
                        workflow.index("notarytool submit"))
        self.assertLess(workflow.index("release_materials.py finalize"),
                        workflow.index("  publish:"))

    def test_release_uses_verified_windows_handoff_before_macos_signing(self):
        workflow = (release.ROOT / ".github/workflows/release.yml").read_text()
        stage = workflow.split("  stage-windows-canary:", 1)[1].split("  build-macos:", 1)[0]
        self.assertNotIn("if: ${{ inputs.windows-signing-canary }}", stage)
        mac = workflow.split("  build-macos:", 1)[1].split("  publish:", 1)[0]
        self.assertIn("needs: [version, source-native, verify-windows-canary]", mac)
        self.assertIn("--evidence verified-windows/build-evidence.json", mac)
        self.assertLess(mac.index("verify_windows_handoff.py"), mac.index("release_materials.py install-windows"))
        self.assertLess(mac.index("release_materials.py install-windows"), mac.index("name: codesign"))
        self.assertLess(mac.index("xcrun stapler staple"), mac.index("compare-containers"))
        self.assertLess(mac.index("compare-containers"), mac.index("release_materials.py finalize"))


class BundleContentTests(unittest.TestCase):
    def test_files_modes_symlinks_and_empty_directories_are_compared(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            first, second = root / "first", root / "second"
            for bundle in (first, second):
                (bundle / "Contents" / "empty").mkdir(parents=True)
                (bundle / "Contents" / "binary").write_bytes(b"binary")
                (bundle / "Contents" / "binary").chmod(0o644)
                (bundle / "Contents" / "link").symlink_to("binary")
            self.assertEqual(release.bundle_contents(first), release.bundle_contents(second))
            (second / "Contents" / "binary").write_bytes(b"changed")
            self.assertNotEqual(release.bundle_contents(first), release.bundle_contents(second))
            (second / "Contents" / "binary").write_bytes(b"binary")
            (second / "Contents" / "binary").chmod(0o755)
            self.assertNotEqual(release.bundle_contents(first), release.bundle_contents(second))
            (second / "Contents" / "binary").chmod(0o644)
            (second / "Contents" / "link").unlink()
            (second / "Contents" / "link").symlink_to("elsewhere")
            self.assertNotEqual(release.bundle_contents(first), release.bundle_contents(second))
            (second / "Contents" / "link").unlink()
            (second / "Contents" / "link").symlink_to("binary")
            (second / "Contents" / "empty").rmdir()
            self.assertNotEqual(release.bundle_contents(first), release.bundle_contents(second))


class CodeCanonicalizationTests(unittest.TestCase):
    @staticmethod
    def image(vmsize=4096, payload=b"abc", protection=1):
        header = struct.pack("<8I", 0xFEEDFACF, 0x01000007, 3, 6, 2, 144, 0, 0)
        text = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT", 0, 4096,
                           0, 4096, 5, 5, 0, 0)
        links = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__LINKEDIT", 4096, vmsize,
                            4096, len(payload), protection, protection, 0, 0)
        return (header + text + links).ljust(4096, b"\0") + payload

    def test_only_bounded_signer_linkedit_allocation_is_normalized(self):
        original, signed = self.image(), self.image(vmsize=65536)
        self.assertEqual(release.canonical_code(original, original),
                         release.canonical_code(signed, signed))
        changed = self.image(vmsize=65536, payload=b"abd")
        self.assertNotEqual(release.canonical_code(original, original),
                            release.canonical_code(changed, changed))
        for invalid in (self.image(vmsize=1 << 30), self.image(protection=5)):
            with self.assertRaises(ValueError):
                release.canonical_code(invalid, invalid)


class WindowsSignatureComparisonTests(unittest.TestCase):
    @staticmethod
    def images():
        unsigned = bytearray(257)
        unsigned[:2] = b"MZ"
        struct.pack_into("<I", unsigned, 0x3c, 64)
        unsigned[64:68] = b"PE\0\0"
        struct.pack_into("<H", unsigned, 68, 0x8664)
        struct.pack_into("<H", unsigned, 84, 152)
        struct.pack_into("<H", unsigned, 88, 0x20b)
        struct.pack_into("<I", unsigned, 196, 16)
        unsigned[-1] = 42
        signed = bytearray(unsigned)
        struct.pack_into("<I", signed, 152, 123)
        struct.pack_into("<II", signed, 232, 264, 16)
        signed.extend(b"\0" * 7 + struct.pack("<IHH", 12, 0x200, 2) + b"cert" + b"\0" * 4)
        return bytes(unsigned), bytes(signed)

    def test_only_checksum_and_appended_signature_are_excluded(self):
        unsigned, signed = self.images()
        self.assertEqual(len(release.compare_windows_signature(unsigned, signed)), 64)
        for offset in (10, 256):
            changed = bytearray(signed)
            changed[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "outside the signature"):
                release.compare_windows_signature(unsigned, changed)

    def test_invalid_certificates_and_signed_input_are_rejected(self):
        unsigned, signed = self.images()
        for changed in (signed[:-1], signed + b"extra",
                        signed[:264] + struct.pack("<I", 32) + signed[268:],
                        signed[:263] + b"x" + signed[264:]):
            with self.assertRaises(ValueError):
                release.compare_windows_signature(unsigned, changed)
        with self.assertRaisesRegex(ValueError, "already has"):
            release.compare_windows_signature(signed, signed)


class WindowsBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.unsigned, self.signed = root / "unsigned", root / "signed"
        before, after = WindowsSignatureComparisonTests.images()
        self.unsigned.write_bytes(before)
        self.signed.write_bytes(after)
        self.evidence, self.central, self.output = root / "build.json", root / "central.json", root / "derived.json"
        self.record = {"target": "windows-x86_64", "binarySha256": release.digest(self.unsigned),
                       "externalArchiveEvidence": {"binarySha256": release.digest(self.unsigned)}}
        self.evidence.write_text(json.dumps(self.record))
        self.central.write_text('{"sameRun":true}')

    def test_derivation_keeps_original_provenance(self):
        with patch.object(release.subprocess, "check_output", return_value="a" * 40) as check:
            derived = release.rebind_windows(self.unsigned, self.signed, self.evidence,
                                             self.central, "A" * 40, self.output)
        self.assertEqual(check.call_args.args[0][0], "pwsh")
        self.assertEqual(json.loads(self.evidence.read_text()), self.record)
        self.assertEqual(derived["externalArchiveEvidence"], self.record["externalArchiveEvidence"])
        self.assertEqual(derived["binarySha256"], release.digest(self.signed))
        self.assertEqual(derived["codeSigningEvidence"]["originalUnsignedEvidenceSha256"],
                         release.digest(self.evidence))

    def test_wrong_signer_and_modified_binary_are_rejected(self):
        with patch.object(release.subprocess, "check_output", return_value="b" * 40):
            with self.assertRaisesRegex(ValueError, "signer differs"):
                release.rebind_windows(self.unsigned, self.signed, self.evidence,
                                       self.central, "a" * 40, self.output)
        data = bytearray(self.signed.read_bytes())
        data[256] ^= 1
        self.signed.write_bytes(data)
        with patch.object(release.subprocess, "check_output") as check:
            with self.assertRaisesRegex(ValueError, "outside the signature"):
                release.rebind_windows(self.unsigned, self.signed, self.evidence,
                                       self.central, "a" * 40, self.output)
            check.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_install_checks_source_and_signing_evidence_before_replacing_binary(self):
        bundle = self.output.parent / "cURL.bundle"
        destination = bundle / "Contents/Windows64/cURL.4DX"
        destination.parent.mkdir(parents=True)
        destination.write_bytes(self.unsigned.read_bytes())
        with patch.object(release.subprocess, "check_output", return_value="a" * 40):
            release.rebind_windows(self.unsigned, self.signed, self.evidence,
                                   self.central, "a" * 40, self.output)
        receipt = self.output.parent / "windows-signing-evidence.json"
        self.central.write_text("changed")
        with self.assertRaisesRegex(ValueError, "measured release bundle"):
            release.install_windows(bundle, self.signed, self.output, self.evidence, self.central, receipt)
        self.assertEqual(destination.read_bytes(), self.unsigned.read_bytes())
        self.assertFalse(receipt.exists())
        self.central.write_text('{"sameRun":true}')
        release.install_windows(bundle, self.signed, self.output, self.evidence, self.central, receipt)
        self.assertEqual(destination.read_bytes(), self.signed.read_bytes())
        self.assertEqual(receipt.read_bytes(), self.central.read_bytes())


class FinalSourceBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source/corresponding-source"
        self.source.mkdir(parents=True)
        (self.source / release.relink_review_delivery.MANIFEST).write_text("original manifest")
        original_mac = {"binarySha256": "before", "selectedArchives": ["same"]}
        original_win = {"binarySha256": "windows", "selectedArchives": ["same"]}
        original_file = self.source.parent / "original-build-evidence-macos-universal.json"
        original_file.write_text(json.dumps(original_mac))
        (self.source.parent / "original-build-evidence-windows-x86_64.json").write_text(json.dumps(original_win))
        signed = {**original_mac, "binarySha256": "after", "codeSigningEvidence": {
            "originalUnsignedBinarySha256": "before", "signedBinarySha256": "after",
            "originalUnsignedEvidenceSha256": release.digest(original_file)}}
        original, final = [], []
        for target in ("macos-arm64", "macos-x86_64", "windows-x86_64"):
            mac = target.startswith("macos")
            original.append({"id": target, "binarySha256": "before" if mac else "windows",
                             "buildEvidence": original_mac if mac else original_win})
            final.append({"id": target, "binarySha256": "after" if mac else "windows",
                          "analyzedSha256": target, "buildEvidence": signed if mac else original_win})
        (self.source / "inventory.json").write_text(json.dumps({"targets": original}))
        self.paths = []
        (self.root / "sbom").mkdir()
        for suffix in ("zip", "dmg"):
            artifact = self.root / ("cURL-1.2.3." + suffix)
            artifact.write_bytes(suffix.encode())
            path = self.root / "sbom" / (artifact.name + ".inventory.json")
            path.write_text(json.dumps({
                "version": "1.2.3", "targets": copy.deepcopy(final),
                "artifact": {"name": artifact.name, "sha256": release.digest(artifact)}}))
            self.paths.append(path)

    def test_release_binding_does_not_invalidate_original_kit_manifest(self):
        original = {p.name: p.read_bytes() for p in self.source.iterdir()}
        output = self.root / "sources.zip"
        with patch.object(release.relink_review_delivery, "inspect"), patch.object(
                release, "require_source_inventory"):
            release.finalize(self.source, self.paths, output, "1.2.3")
        self.assertEqual(original, {p.name: p.read_bytes() for p in self.source.iterdir()})
        with zipfile.ZipFile(output) as archive:
            self.assertIn("cURL-1.2.3-sources/release-binding.json", archive.namelist())
            self.assertIn("cURL-1.2.3-sources/corresponding-source/inventory.json", archive.namelist())

    def test_changed_linker_evidence_cannot_inherit_original_source_kit(self):
        for path in self.paths:
            inventory = json.loads(path.read_text())
            inventory["targets"][0]["buildEvidence"]["selectedArchives"] = ["different"]
            path.write_text(json.dumps(inventory))
        output = self.root / "sources.zip"
        with patch.object(release.relink_review_delivery, "inspect"), patch.object(
                release, "require_source_inventory"):
            with self.assertRaisesRegex(ValueError, "evidence changed"):
                release.finalize(self.source, self.paths, output, "1.2.3")
        self.assertFalse(output.exists())

    def test_signed_windows_source_binding_and_tampering(self):
        original_file = self.source.parent / "original-build-evidence-windows-x86_64.json"
        receipt = self.source.parent / "windows-signing-evidence.json"
        receipt.write_text("central receipt")
        for path in self.paths:
            inventory = json.loads(path.read_text())
            target = inventory["targets"][2]
            target["binarySha256"] = "signed-windows"
            target["buildEvidence"]["binarySha256"] = "signed-windows"
            target["buildEvidence"]["codeSigningEvidence"] = {
                "evidenceType": "verified-authenticode-derived-binary-binding",
                "originalUnsignedBinarySha256": "windows", "signedBinarySha256": "signed-windows",
                "originalUnsignedEvidenceSha256": release.digest(original_file),
                "centralSigningEvidenceSha256": release.digest(receipt)}
            path.write_text(json.dumps(inventory))
        with patch.object(release.relink_review_delivery, "inspect"), patch.object(
                release, "require_source_inventory"):
            release.finalize(self.source, self.paths, self.root / "signed-sources.zip", "1.2.3")
            for path in self.paths:
                inventory = json.loads(path.read_text())
                inventory["targets"][2]["buildEvidence"]["codeSigningEvidence"][
                    "originalUnsignedBinarySha256"] = "wrong"
                path.write_text(json.dumps(inventory))
            with self.assertRaisesRegex(ValueError, "Signed Windows release"):
                release.finalize(self.source, self.paths, self.root / "bad.zip", "1.2.3")
